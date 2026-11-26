"""Machine-learning anomaly detection (Isolation Forest) for NetSentinel.

The rule engine in ``detector.py`` only catches the three patterns it was told about.
This module adds an *unsupervised* second opinion: it learns what "typical" traffic
looks like **inside the capture being analyzed** and flags source-IP time windows that
are statistically unusual, even if they match no rule.

Pipeline
--------
1. Events (metadata only) are grouped into per-source tumbling windows
   (``config.ML["window_seconds"]``).
2. Each window becomes a small feature vector (packets, distinct ports, distinct
   destinations, SYN ratio, mean packet length, UDP ratio).
3. scikit-learn's IsolationForest scores every window. Scores near 1 mean "easy to
   isolate" = unusual; scores near 0.5 or below mean "looks like everyone else".
4. Windows above the score threshold become ``ml_anomaly`` alerts. Each alert says
   *which features* were far above the capture's typical values, so the result is
   explainable instead of a black box.

Design choices (good viva answers)
----------------------------------
* No labels and no internet needed: the model is fitted on the capture itself.
* Only "unusually high" windows alert: Isolation Forest also isolates unusually quiet
  windows, which are not interesting for intrusion detection.
* Fixed random seed, so the same capture always gives the same alerts.
* scikit-learn is imported lazily; if it is missing the rest of the app still works.
* Limitation: if *every* host in a capture misbehaves, the model sees that as normal.
  The rules remain the safety net, and ML alerts are leads to investigate, not proof.
"""
import math
from collections import defaultdict

import config

FEATURES = (
    "packets",          # packets sent by the source in the window
    "distinct_ports",   # distinct destination ports contacted
    "distinct_hosts",   # distinct destination IPs contacted
    "syn_ratio",        # share of packets that are TCP SYN without ACK
    "mean_length",      # average packet length in bytes
    "udp_ratio",        # share of packets that are UDP
)

# Human-readable names used in explanations.
_LABELS = {
    "packets": "packets",
    "distinct_ports": "distinct destination ports",
    "distinct_hosts": "distinct destination hosts",
    "syn_ratio": "SYN share",
    "mean_length": "mean packet length",
    "udp_ratio": "UDP share",
}
_RATIO_FEATURES = {"syn_ratio", "udp_ratio"}


def sklearn_available():
    try:
        import numpy  # noqa: F401
        from sklearn.ensemble import IsolationForest  # noqa: F401
        return True
    except ImportError:
        return False


# ---------------------------------------------------------------- features
def build_windows(events, window_seconds):
    """Group events into per-(source, window) feature rows.

    Returns a list of dicts: {"src", "start", "dst", "dport", "proto", "features": [..]}
    where ``dst``/``dport``/``proto`` describe the most common target in that window
    (used only to make the alert readable).
    """
    groups = defaultdict(list)
    for e in events:
        groups[(e["src"], int(e["ts"] // window_seconds))].append(e)

    rows = []
    for (src, bucket), evs in groups.items():
        n = len(evs)
        ports = {e["dport"] for e in evs if e.get("dport") is not None}
        hosts = {e["dst"] for e in evs if e.get("dst")}
        syn = sum(1 for e in evs if e.get("proto") == "TCP"
                  and "S" in (e.get("flags") or "") and "A" not in (e.get("flags") or ""))
        udp = sum(1 for e in evs if e.get("proto") == "UDP")
        mean_len = sum(e.get("length", 0) for e in evs) / n
        top_dst = max(hosts, key=lambda h: sum(1 for e in evs if e.get("dst") == h)) if hosts else None
        top_port = None
        if ports:
            top_port = max(ports, key=lambda p: sum(1 for e in evs if e.get("dport") == p))
        protos = [e.get("proto", "OTHER") for e in evs]
        rows.append({
            "src": src,
            "start": bucket * window_seconds,
            "dst": top_dst,
            "dport": top_port if len(ports) == 1 else None,
            "proto": max(set(protos), key=protos.count),
            "features": [n, len(ports), len(hosts), syn / n, mean_len, udp / n],
        })
    rows.sort(key=lambda r: (r["start"], r["src"]))
    return rows


def _transform(matrix):
    """log1p for count-like features so one huge value does not swamp the rest."""
    out = []
    for row in matrix:
        out.append([v if FEATURES[i] in _RATIO_FEATURES else math.log1p(v)
                    for i, v in enumerate(row)])
    return out


def _median(values):
    s = sorted(values)
    m = len(s) // 2
    return s[m] if len(s) % 2 else (s[m - 1] + s[m]) / 2


def _deviation_table(raw, transformed):
    """Per-feature (median_raw, scale) so we can say how far a window is above typical."""
    medians_raw, scales = [], []
    for j in range(len(FEATURES)):
        col_t = [r[j] for r in transformed]
        med_t = _median(col_t)
        mad = _median([abs(v - med_t) for v in col_t])
        # floor stops a zero MAD (many identical windows) from creating infinite scores
        scales.append(max(1.4826 * mad, 0.25))
        medians_raw.append(_median([r[j] for r in raw]))
    return medians_raw, scales


def _fmt(feature, value):
    if feature in _RATIO_FEATURES:
        return f"{value * 100:.0f}%"
    return f"{value:.0f}" if value >= 10 else f"{value:.1f}".rstrip("0").rstrip(".")


# ---------------------------------------------------------------- severity
def _severity(score, cfg):
    if score >= cfg["high_score"]:
        return "HIGH"
    if score >= cfg["score_threshold"]:
        return "MEDIUM"
    return None


# ---------------------------------------------------------------- main API
def analyze(events, cfg=None, cooldown=None):
    """Run the anomaly detector. Returns ``(alerts, info)``.

    ``info`` always has ``status`` ("ok", "disabled", "unavailable", "skipped"),
    ``windows`` (feature rows built) and a human-readable ``message``.
    Alerts use the same dict shape as ``detector.py`` (rule = "ml_anomaly").
    """
    cfg = dict(config.ML if cfg is None else cfg)
    cooldown = config.ALERT_COOLDOWN_SECONDS if cooldown is None else cooldown

    if not cfg.get("enabled", True):
        return [], {"status": "disabled", "windows": 0, "message": "ML detection is disabled."}
    if not sklearn_available():
        return [], {"status": "unavailable", "windows": 0,
                    "message": "scikit-learn is not installed; ML detection was skipped. "
                               "Run: pip install -r requirements.txt"}

    import numpy as np
    from sklearn.ensemble import IsolationForest

    rows = build_windows(events, cfg["window_seconds"])
    if len(rows) < cfg["min_windows"]:
        return [], {"status": "skipped", "windows": len(rows),
                    "message": f"Not enough traffic for ML (needs at least "
                               f"{cfg['min_windows']} source-windows, found {len(rows)})."}

    raw = [r["features"] for r in rows]
    transformed = _transform(raw)
    model = IsolationForest(n_estimators=cfg["n_estimators"], contamination="auto",
                            random_state=cfg["random_state"])
    model.fit(np.array(transformed))
    # score_samples is negative; flip it to the paper's 0..1 anomaly score (higher = odder)
    scores = -model.score_samples(np.array(transformed))

    medians_raw, scales = _deviation_table(raw, transformed)
    med_t = [_median([r[j] for r in transformed]) for j in range(len(FEATURES))]

    candidates = []
    for row, score, vec_t in zip(rows, scores, transformed):
        sev = _severity(float(score), cfg)
        if sev is None:
            continue
        if row["features"][0] < cfg["min_packets"]:
            continue          # a handful of packets is noise: ratios like "100% UDP" mean nothing
        # which features are far ABOVE this capture's typical value?
        devs = [((vec_t[j] - med_t[j]) / scales[j], j) for j in range(len(FEATURES))]
        high = sorted([d for d in devs if d[0] >= cfg["feature_z"]], reverse=True)[:3]
        if not high:          # odd only because it is unusually quiet -> not interesting
            continue
        candidates.append((row, float(score), sev, high))

    alerts, last = [], {}
    for row, score, sev, high in sorted(candidates, key=lambda c: c[0]["start"]):
        ts = float(row["start"])
        prev = last.get(row["src"])
        if prev is not None and ts - prev < cooldown:
            continue                       # same cooldown idea as the rule engine
        last[row["src"]] = ts
        parts = [f"{_LABELS[FEATURES[j]]} {_fmt(FEATURES[j], row['features'][j])} "
                 f"(typical {_fmt(FEATURES[j], medians_raw[j])})" for _, j in high]
        alerts.append({
            "ts": ts, "rule": "ml_anomaly", "severity": sev, "src_ip": row["src"],
            "dst_ip": row["dst"], "dst_port": row["dport"], "protocol": row["proto"],
            "count": int(row["features"][0]),
            "explanation": (
                f"Isolation Forest scored {row['src']} at {score:.2f} (0 = normal, 1 = very "
                f"unusual) for a {cfg['window_seconds']}s window. Unusual: " + "; ".join(parts) +
                ". Statistical anomaly compared with the rest of this capture; "
                "investigate before concluding."),
        })
    return alerts, {"status": "ok", "windows": len(rows),
                    "message": f"ML analyzed {len(rows)} source-windows and raised {len(alerts)} alert(s)."}
