"""NetSentinel Flask application (local use only, bound to 127.0.0.1)."""
import csv
import io
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

import config
import detector
import ml_detector
import packet_analyzer
from database import Database

SRC_FILTER_RE = re.compile(r"^[0-9a-fA-F:.]{0,45}$")


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    db = Database(db_path)

    def fmt_ts(ts):
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    def parse_filters():
        sev = request.args.get("severity", "").upper()
        rule = request.args.get("rule", "")
        src = request.args.get("src_ip", "").strip()
        if sev and sev not in config.SEVERITIES:
            raise ValueError("Unknown severity filter.")
        if rule and rule not in config.ALL_RULE_NAMES:
            raise ValueError("Unknown rule filter.")
        if not SRC_FILTER_RE.match(src):
            raise ValueError("Source IP filter contains invalid characters.")
        return sev or None, rule or None, src or None

    def alert_rows(limit=200):
        sev, rule, src = parse_filters()
        rows = db.get_alerts(sev, rule, src, limit)
        for r in rows:
            r["time"] = fmt_ts(r["ts"])
            r["is_demo"] = r["source"] == "demo"
        return rows

    def run_detection(events):
        """Rules first, then the ML anomaly detector. Returns (alerts, n_events, ml_info)."""
        rule_alerts, n = detector.analyze(events)
        ml_alerts, ml_info = ml_detector.analyze(events)
        ml_info["alerts"] = len(ml_alerts)
        return rule_alerts + ml_alerts, n, ml_info

    # ---------- pages ----------
    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", disclaimer=config.DISCLAIMER,
                               rule_names=config.ALL_RULE_NAMES, severities=config.SEVERITIES,
                               active="dashboard")

    @app.get("/alerts")
    def alerts_page():
        return render_template("alerts.html", disclaimer=config.DISCLAIMER,
                               rule_names=config.ALL_RULE_NAMES, severities=config.SEVERITIES,
                               active="alerts")

    @app.get("/upload")
    def upload_page():
        return render_template("upload.html", disclaimer=config.DISCLAIMER,
                               max_mb=config.MAX_UPLOAD_MB, active="upload")

    # ---------- API ----------
    @app.get("/api/summary")
    def api_summary():
        s = db.summary()
        for t in s["traffic"]:
            t["label"] = datetime.fromtimestamp(
                t["bucket_ts"], tz=timezone.utc).strftime("%H:%M")
        return jsonify(s)

    @app.get("/api/alerts")
    def api_alerts():
        try:
            return jsonify({"alerts": alert_rows(int(request.args.get("limit", 200)))})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/demo")
    def api_demo():
        events = packet_analyzer.synthetic_events()
        alerts, n, ml_info = run_detection(events)
        db.add_events_summary(events, "demo")
        db.add_alerts(alerts, "demo")
        return jsonify({"message": f"Loaded {n} synthetic demo events and {len(alerts)} "
                                   "example alerts (synthetic, not real traffic).",
                        "events": n, "alerts": len(alerts), "ml": ml_info})

    @app.post("/api/analyze")
    def api_analyze():
        f = request.files.get("pcap")
        if f is None or not f.filename:
            return jsonify({"error": "Please choose a .pcap or .pcapng file."}), 400
        ext = Path(f.filename).suffix.lower()
        if ext not in config.ALLOWED_EXTENSIONS:
            return jsonify({"error": "Only .pcap and .pcapng files are accepted."}), 400
        safe_name = f"{uuid.uuid4().hex}{ext}"  # never use the client's filename on disk
        path = config.UPLOAD_DIR / safe_name
        try:
            f.save(path)
            events, skipped = packet_analyzer.read_pcap(path)
        except packet_analyzer.PcapError as exc:
            return jsonify({"error": str(exc)}), 400
        finally:
            path.unlink(missing_ok=True)  # captures are not kept after analysis
        if not events:
            return jsonify({"error": "No IP packets were found in this capture.",
                            "skipped": skipped}), 400
        label = "pcap:" + re.sub(r"[^A-Za-z0-9._-]", "_", Path(f.filename).name)[:60]
        alerts, n, ml_info = run_detection(events)
        db.add_events_summary(events, label)
        db.add_alerts(alerts, label)
        sev = {s: sum(1 for a in alerts if a["severity"] == s) for s in config.SEVERITIES}
        return jsonify({"message": "Analysis complete.", "events": n, "skipped": skipped,
                        "alerts": len(alerts), "by_severity": sev, "ml": ml_info})

    @app.post("/api/clear")
    def api_clear():
        body = request.get_json(silent=True) or {}
        if body.get("confirm") != "CLEAR":
            return jsonify({"error": "Confirmation missing; nothing was deleted."}), 400
        db.clear_all()
        return jsonify({"message": "All stored alerts and statistics were cleared."})

    @app.get("/export.csv")
    def export_csv():
        try:
            rows = alert_rows(config.MAX_ALERT_ROWS)
        except ValueError as exc:
            return Response(str(exc), status=400)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["time_utc", "src_ip", "dst_ip", "dst_port", "protocol", "rule",
                    "severity", "explanation", "source"])

        def safe(v):  # neutralise spreadsheet formula injection
            v = "" if v is None else str(v)
            return "'" + v if v[:1] in ("=", "+", "-", "@") else v

        for r in rows:
            w.writerow([safe(x) for x in (r["time"], r["src_ip"], r["dst_ip"], r["dst_port"],
                                          r["protocol"], r["rule"], r["severity"],
                                          r["explanation"], r["source"])])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=netsentinel_alerts.csv"})

    # ---------- errors ----------
    @app.errorhandler(413)
    def too_large(_):
        return jsonify({"error": f"File too large. Maximum size is {config.MAX_UPLOAD_MB} MB."}), 413

    @app.errorhandler(404)
    def not_found(_):
        return jsonify({"error": "Not found."}), 404

    @app.errorhandler(500)
    def server_error(_):
        return jsonify({"error": "Something went wrong on the server. Check the console."}), 500

    return app


if __name__ == "__main__":
    create_app().run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
