# NetSentinel — Network Intrusion Detection System

A small, **defensive and educational** network monitoring tool. NetSentinel reads packet captures (PCAP/PCAPNG) or built-in synthetic demo events, applies three simple explainable rules plus an unsupervised **machine-learning anomaly detector (Isolation Forest)**, stores alerts in SQLite and shows them on a local dark-themed Flask dashboard.

> **Safe-use statement.** Use NetSentinel only on captures and networks you own or are authorized to analyze. It never scans, attacks or sends traffic, runs only on `127.0.0.1`, and stores no packet payloads. An alert is a *suspicious pattern that needs investigation*, not proof of an attack. Demo data and the sample PCAP are **synthetic**.

## Features (implemented)

- Dashboard: summary cards, alerts-by-severity chart, events-over-time chart, filterable alert table (severity, rule, source IP), refresh, CSV export, empty state and friendly errors.
- Charts use Chart.js from a CDN; if you are offline the dashboard shows text counts instead and everything else still works.
- Three rules (all thresholds in `config.py`): port-scan-like behaviour, repeated TCP SYN attempts, traffic spike per source.
- **AI / ML anomaly detection** (`ml_detector.py`): learns what typical traffic looks like inside the capture and flags unusual per-source 10 s windows as `ml_anomaly` alerts. Each alert names the features that were unusual (e.g. "distinct destination ports 40 (typical 1)"), so it stays explainable. No labels, no internet, no API key needed.
- Cooldown to avoid alert floods; a *higher* severity (MEDIUM → HIGH) is still allowed through during cooldown.
- Offline PCAP analysis with Scapy (IPv4 and IPv6, metadata only), upload safeguards, synthetic **Load Demo Data** button, lab-only synthetic PCAP generator.
- SQLite storage with parameterized queries, automatic table and index creation, confirmed "Clear Data".
- Unit tests (`unittest`).

**Not implemented (by design):** live packet capture (needs Npcap and administrator rights, risky for a one-week deadline), user accounts, supervised ML trained on labeled attack datasets. These are listed under future scope in the report.

## Architecture

```mermaid
flowchart LR
    A[PCAP / PCAPNG upload] --> B[packet_analyzer.py<br/>Scapy metadata extraction]
    S[Synthetic demo events] --> D
    B --> D[detector.py<br/>3 rules + cooldown]
    B --> M[ml_detector.py<br/>Isolation Forest]
    S --> M
    D --> E[(SQLite<br/>database.py)]
    M --> E
    E --> F[app.py Flask API]
    F --> G[Dashboard<br/>HTML / CSS / JS]
```

| File | Purpose |
|---|---|
| `app.py` | Flask routes, input validation, CSV export |
| `detector.py` | Rule engine (sliding windows, severity, cooldown) |
| `ml_detector.py` | Isolation Forest anomaly detection with per-alert explanations |
| `packet_analyzer.py` | PCAP reading and synthetic events |
| `database.py` | SQLite schema and queries |
| `config.py` | Thresholds, upload limit, host/port |
| `tools/generate_demo_data.py` | Writes a synthetic demo PCAP (file only, sends nothing) |
| `tests/` | Unit tests |

## Requirements

- Windows 10, Python 3.10 or newer (tested here on Python 3.13 for the non-Scapy parts), a modern browser.
- Packages: Flask, Scapy, scikit-learn (`requirements.txt`). No Npcap or administrator rights needed.

## Install and run (Windows 10)

**Easiest:** double-click `run.bat`. It checks Python, creates `.venv`, installs requirements and starts the app. Then open <http://127.0.0.1:5000>.

**PowerShell:**

```powershell
cd path\to\NetSentinel
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

**Command Prompt:**

```bat
cd path\to\NetSentinel
py -3 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python app.py
```

Then: open <http://127.0.0.1:5000>, click **Load Demo Data**, and optionally upload a PCAP on **Analyze PCAP** (max 25 MB; change `MAX_UPLOAD_MB` in `config.py`).

To create a synthetic PCAP to upload: `python tools\generate_demo_data.py` → `samples\synthetic_demo.pcap`.

## Expected demo result

Load Demo Data inserts 570 synthetic events and 7 alerts: 4 rule alerts (`port_scan` MEDIUM for 203.0.113.50, `syn_flood` MEDIUM then HIGH for 203.0.113.77, `traffic_spike` MEDIUM for 203.0.113.99) and 3 `ml_anomaly` HIGH alerts, one per synthetic attacker. The 5 background hosts raise nothing.

## Testing

```powershell
python -m unittest discover -s tests -v
```

The Flask tests need Flask; the PCAP-upload test needs Scapy and is skipped if Scapy is missing; the ML tests need scikit-learn and are skipped without it. Run it yourself and record the real output in the project report.

## Screenshots to capture

1. Empty dashboard on first launch
2. Dashboard after Load Demo Data (cards + both charts)
3. Alert table filtered by HIGH severity
4. Analyze PCAP result summary
5. CSV export opened in Excel
6. Test run output (`OK`)
7. Offline fallback (disconnect internet, refresh)

## Configuration quick reference (`config.py`)

| Rule | Default | Meaning |
|---|---|---|
| `port_scan` | 15 distinct ports / 10 s | Same source and destination; MEDIUM at threshold, HIGH at ×3 |
| `syn_flood` | 50 SYN (no ACK) / 10 s | Per source |
| `traffic_spike` | 200 packets / 10 s | Per source |
| `ALERT_COOLDOWN_SECONDS` | 60 | Suppress repeats of the same rule+source |
| `ML["score_threshold"]` / `ML["high_score"]` | 0.60 / 0.72 | Isolation Forest anomaly score for MEDIUM / HIGH (0 = normal, 1 = very odd) |
| `ML["min_packets"]` | 10 | A window needs this many packets to raise an ML alert (avoids noise from 1-2 packet windows) |
| `ML["min_windows"]` | 30 | ML is skipped on captures with fewer source-windows (too little data to learn from) |
| `ML["enabled"]` | True | Set to False to use rules only |

## How the AI part works

1. Events are grouped into per-source 10 s windows.
2. Each window becomes six numbers: packets, distinct ports, distinct destination hosts, SYN share, mean packet length, UDP share.
3. `IsolationForest` (scikit-learn, fixed seed) is fitted on those windows. Anomalous windows are *easy to isolate*, so they get scores near 1.
4. Windows scoring above the threshold, with enough packets and at least one feature far **above** the capture's typical value, become `ml_anomaly` alerts. Unusually *quiet* windows are ignored.

It is a second opinion next to the rules: it can flag a pattern no rule describes, and it needs no thresholds per attack type. Tested only on synthetic data so far; see Limitations.

## Limitations

The ML detector is fitted on the capture it analyzes, so if every host in a capture misbehaves the model treats that as normal (the rules still catch it). It has been checked only on synthetic traffic, not a labeled real-world dataset such as CICIDS2017, so do not quote detection rates until you evaluate it. Rules use fixed thresholds, so busy but legitimate hosts can cause false positives and slow scans can be missed. Analysis is offline and synchronous. Only IP traffic is analyzed. No authentication (local use only). Not a replacement for Snort, Suricata or Zeek.

## Troubleshooting (Windows)

| Problem | Fix |
|---|---|
| `python` / `py` not found | Reinstall Python from python.org and tick **Add Python to PATH**; reopen the terminal. |
| `pip install` fails | Check internet/proxy; run `python -m pip install --upgrade pip`; retry. |
| PowerShell blocks `Activate.ps1` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or use Command Prompt (`activate.bat`), or skip activation and call `.venv\Scripts\python.exe app.py`. |
| Port 5000 already in use | Close the other program or change `PORT` in `config.py`. Find it with `netstat -ano \| findstr :5000`. |
| Scapy install problems | Use Python 3.10–3.13, upgrade pip, retry. Demo mode works only after the app starts; Scapy is needed only for PCAP analysis. |
| "Scapy is not installed" in the UI | Run `python -m pip install -r requirements.txt` inside the venv. |
| Npcap missing | Not needed. Only a future live-capture feature would require Npcap and administrator rights. |
| Charts blank | Chart.js loads from a CDN; offline you will see text counts instead. |
