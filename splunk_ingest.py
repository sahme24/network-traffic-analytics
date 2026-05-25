"""
Splunk HEC Ingestor
Author: Salman Ahmed
Description: Reads the anomaly_report JSON and ships events to Splunk via
             the HTTP Event Collector (HEC) endpoint.
"""

import json
import sys
import os
import urllib.request
import urllib.error
from datetime import datetime

# ── Config (override via env vars) ───────────────────────────────────────────
SPLUNK_HOST  = os.getenv("SPLUNK_HOST",  "localhost")
SPLUNK_PORT  = os.getenv("SPLUNK_PORT",  "8088")
SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN", "YOUR-HEC-TOKEN-HERE")
SPLUNK_INDEX = os.getenv("SPLUNK_INDEX", "network_security")
HEC_URL      = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/services/collector/event"

RED   = "\033[91m"; GREEN = "\033[92m"; CYAN = "\033[96m"; RESET = "\033[0m"; BOLD = "\033[1m"


def send_event(alert_record: dict, verify_ssl: bool = False) -> bool:
    payload = {
        "time":       alert_record.get("timestamp", datetime.utcnow().isoformat()),
        "host":       "network-analytics-lab",
        "source":     "anomaly_detector.py",
        "sourcetype": "network:anomaly",
        "index":      SPLUNK_INDEX,
        "event":      alert_record,
    }
    data = json.dumps(payload).encode("utf-8")
    req  = urllib.request.Request(
        HEC_URL,
        data=data,
        headers={
            "Authorization": f"Splunk {SPLUNK_TOKEN}",
            "Content-Type":  "application/json",
        },
        method="POST",
    )
    import ssl
    ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
            body = json.loads(resp.read())
            return body.get("text") == "Success"
    except urllib.error.HTTPError as e:
        print(f"{RED}HEC error {e.code}: {e.read().decode()}{RESET}")
        return False
    except Exception as e:
        print(f"{RED}Connection failed: {e}{RESET}")
        return False


def ingest_report(report_path: str):
    print(f"{BOLD}{CYAN}Splunk HEC Ingestor — {report_path}{RESET}\n")
    with open(report_path) as f:
        report = json.load(f)

    alerts = report.get("alerts", [])
    if not alerts:
        print("No alerts found in report.")
        return

    print(f"Sending {len(alerts)} events to {HEC_URL}")
    print(f"Index: {SPLUNK_INDEX}\n")

    success = fail = 0
    for alert in alerts:
        ok = send_event(alert)
        if ok:
            print(f"  {GREEN}✓{RESET} [{alert['severity']}] {alert['category']} — {alert['source_ip']}")
            success += 1
        else:
            print(f"  {RED}✗{RESET} [{alert['severity']}] {alert['category']} — {alert['source_ip']}")
            fail += 1

    print(f"\n{BOLD}Done.{RESET} Sent: {GREEN}{success}{RESET}  Failed: {RED}{fail}{RESET}")
    if fail:
        print(f"\n{RED}Tip:{RESET} Check SPLUNK_HOST, SPLUNK_PORT, and SPLUNK_TOKEN env vars.")
        print("     Ensure HEC is enabled: Settings → Data Inputs → HTTP Event Collector")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python splunk_ingest.py <anomaly_report.json>")
        print(f"\nEnvironment variables:")
        print(f"  SPLUNK_HOST   (default: localhost)")
        print(f"  SPLUNK_PORT   (default: 8088)")
        print(f"  SPLUNK_TOKEN  (required: your HEC token)")
        print(f"  SPLUNK_INDEX  (default: network_security)")
        sys.exit(1)
    ingest_report(sys.argv[1])
