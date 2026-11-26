"""NetSentinel configuration.

All detection thresholds live here so they are easy to tune.
Everything runs locally; nothing is sent over the network.
"""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
DB_PATH = DATA_DIR / "netsentinel.db"

# ---- Web server (bound to localhost only) ----
HOST = "127.0.0.1"
PORT = 5000
DEBUG = False  # never enable debug on a shared network

# ---- Upload safeguards ----
ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}
MAX_UPLOAD_MB = 25
MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024

# ---- Detection rules ----
# Each rule looks at one source IP inside a sliding time window (seconds).
RULES = {
    "port_scan": {
        "enabled": True,
        "window_seconds": 10,
        "distinct_ports_threshold": 15,   # distinct dst ports on the same dst host
        "high_multiplier": 3,             # HIGH if count >= threshold * multiplier
    },
    "syn_flood": {
        "enabled": True,
        "window_seconds": 10,
        "syn_threshold": 50,              # TCP SYN (no ACK) packets from one source
        "high_multiplier": 3,
    },
    "traffic_spike": {
        "enabled": True,
        "window_seconds": 10,
        "packet_threshold": 200,          # packets from one source
        "high_multiplier": 3,
    },
}

# After an alert fires for (rule, source[, destination]), the same key is
# suppressed for this many seconds to avoid alert floods.
ALERT_COOLDOWN_SECONDS = 60

# Severity rules: count >= threshold -> MEDIUM, count >= threshold * high_multiplier -> HIGH.
# LOW is used when the count is within 20% of the threshold ("near miss" worth a look)
# only if LOW_NEAR_MISS is True; otherwise nothing is emitted below the threshold.
LOW_NEAR_MISS = False

# ---- Machine-learning anomaly detection (see ml_detector.py) ----
# Unsupervised Isolation Forest fitted on the capture being analyzed.
ML = {
    "enabled": True,
    "window_seconds": 10,      # per-source tumbling window used to build features
    "min_windows": 30,         # below this many source-windows ML is skipped (too little data)
    "min_packets": 10,         # a window needs at least this many packets to raise an ML alert
    "n_estimators": 200,
    "random_state": 42,        # fixed seed -> same capture, same alerts
    "score_threshold": 0.60,   # anomaly score >= this -> MEDIUM  (0 = normal, 1 = very odd)
    "high_score": 0.72,        # anomaly score >= this -> HIGH
    "feature_z": 3.0,          # a feature counts as "unusual" if this many robust deviations above typical
}

SEVERITIES = ("LOW", "MEDIUM", "HIGH")
RULE_NAMES = ("port_scan", "syn_flood", "traffic_spike")
ML_RULE_NAME = "ml_anomaly"
# Every rule name that can appear in the alerts table / filters.
ALL_RULE_NAMES = RULE_NAMES + (ML_RULE_NAME,)

# Maximum alerts returned by the API / exported to CSV in one request.
MAX_ALERT_ROWS = 5000

DISCLAIMER = (
    "NetSentinel is an educational, defensive tool. Use it only on captures and "
    "networks you own or are authorized to analyze. Alerts mark suspicious "
    "patterns that need investigation; they do not prove an attack."
)
