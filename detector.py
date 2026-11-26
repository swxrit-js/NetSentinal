"""Rule-based detection engine.

Input: a stream of event dicts (metadata only), sorted by timestamp:
    {"ts": float, "src": str, "dst": str, "proto": "TCP"|"UDP"|"ICMP"|...,
     "sport": int|None, "dport": int|None, "flags": str, "length": int}

Output: alert dicts. Rules use a sliding time window per source IP and a
cooldown so the same pattern does not create hundreds of alerts.
"""
from collections import defaultdict, deque
from copy import deepcopy

import config


def _severity(count, threshold, high_multiplier):
    """Map a count to a severity. Returns None if below threshold (and no near-miss)."""
    if count >= threshold * high_multiplier:
        return "HIGH"
    if count >= threshold:
        return "MEDIUM"
    if config.LOW_NEAR_MISS and count >= threshold * 0.8:
        return "LOW"
    return None


def _is_syn(flags):
    """True for a connection attempt: SYN set, ACK not set."""
    return "S" in flags and "A" not in flags


class Detector:
    def __init__(self, rules=None, cooldown=None):
        self.rules = deepcopy(rules if rules is not None else config.RULES)
        self.cooldown = config.ALERT_COOLDOWN_SECONDS if cooldown is None else cooldown
        # Per-source sliding windows
        self._scan = defaultdict(deque)    # (src,dst) -> deque[(ts, dport)]
        self._syn = defaultdict(deque)     # src -> deque[ts]
        self._spike = defaultdict(deque)   # src -> deque[ts]
        self._last_alert = {}              # key -> (ts, severity rank) of last alert
        self.events_processed = 0

    # ---- helpers ----
    @staticmethod
    def _trim(dq, now, window, key=lambda x: x):
        while dq and now - key(dq[0]) > window:
            dq.popleft()

    _RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

    def _cooling(self, key, now, sev):
        """True if this alert should be suppressed.

        An alert is suppressed while its (rule, source) key is in cooldown, UNLESS
        the severity has escalated (e.g. MEDIUM -> HIGH). Escalations are real news
        and are allowed through, so a growing flood is not hidden behind its first alert.
        """
        last = self._last_alert.get(key)
        if last is not None:
            last_ts, last_rank = last
            if now - last_ts < self.cooldown and self._RANK[sev] <= last_rank:
                return True
        self._last_alert[key] = (now, self._RANK[sev])
        return False

    @staticmethod
    def _alert(ts, rule, sev, src, dst, dport, proto, explanation, count):
        return {
            "ts": ts, "rule": rule, "severity": sev, "src_ip": src,
            "dst_ip": dst, "dst_port": dport, "protocol": proto,
            "explanation": explanation, "count": count,
        }

    # ---- main entry ----
    def process_event(self, ev):
        """Process one event, return a list of alerts (possibly empty)."""
        self.events_processed += 1
        alerts = []
        ts, src = ev["ts"], ev["src"]
        dst = ev.get("dst")
        proto = ev.get("proto", "OTHER")
        dport = ev.get("dport")
        flags = ev.get("flags", "") or ""

        # Rule a: port-scan-like behaviour (TCP/UDP with ports)
        r = self.rules.get("port_scan", {})
        if r.get("enabled") and dport is not None and dst:
            dq = self._scan[(src, dst)]
            dq.append((ts, dport))
            self._trim(dq, ts, r["window_seconds"], key=lambda x: x[0])
            distinct = len({p for _, p in dq})
            sev = _severity(distinct, r["distinct_ports_threshold"], r["high_multiplier"])
            if sev and not self._cooling(("port_scan", src, dst), ts, sev):
                alerts.append(self._alert(
                    ts, "port_scan", sev, src, dst, None, proto,
                    f"{src} contacted {distinct} distinct ports on {dst} within "
                    f"{r['window_seconds']}s (threshold {r['distinct_ports_threshold']}). "
                    "Suspicious pattern similar to a port scan; investigate before concluding.",
                    distinct))

        # Rule b: repeated TCP connection attempts
        r = self.rules.get("syn_flood", {})
        if r.get("enabled") and proto == "TCP" and _is_syn(flags):
            dq = self._syn[src]
            dq.append(ts)
            self._trim(dq, ts, r["window_seconds"])
            sev = _severity(len(dq), r["syn_threshold"], r["high_multiplier"])
            if sev and not self._cooling(("syn_flood", src), ts, sev):
                alerts.append(self._alert(
                    ts, "syn_flood", sev, src, dst, dport, proto,
                    f"{src} sent {len(dq)} TCP SYN packets within {r['window_seconds']}s "
                    f"(threshold {r['syn_threshold']}). Many connection attempts can indicate "
                    "scanning or a SYN flood, but can also be a busy client; investigate.",
                    len(dq)))

        # Rule c: traffic spike from one source
        r = self.rules.get("traffic_spike", {})
        if r.get("enabled"):
            dq = self._spike[src]
            dq.append(ts)
            self._trim(dq, ts, r["window_seconds"])
            sev = _severity(len(dq), r["packet_threshold"], r["high_multiplier"])
            if sev and not self._cooling(("traffic_spike", src), ts, sev):
                alerts.append(self._alert(
                    ts, "traffic_spike", sev, src, dst, dport, proto,
                    f"{src} sent {len(dq)} packets within {r['window_seconds']}s "
                    f"(threshold {r['packet_threshold']}). Unusual volume; could be a backup, "
                    "download or misbehaving host. Investigate.",
                    len(dq)))
        return alerts

    def process_events(self, events):
        """Process an iterable of events (sorted by time internally)."""
        alerts = []
        for ev in sorted(events, key=lambda e: e["ts"]):
            alerts.extend(self.process_event(ev))
        return alerts


def analyze(events, rules=None, cooldown=None):
    """Convenience: run a fresh Detector over events. Returns (alerts, processed_count)."""
    det = Detector(rules=rules, cooldown=cooldown)
    alerts = det.process_events(events)
    return alerts, det.events_processed
