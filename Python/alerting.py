"""Alert dispatcher: console + JSON-lines log + optional webhook, with de-duplication.

Webhook URL is read from the environment variable ALERT_WEBHOOK_URL (never stored in the repo).
State of already-sent alerts: logs/alerts_state.json (same finding is not alerted twice).
"""
import hashlib
import json
import os
import urllib.request
from datetime import datetime

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def alert_id(f):
    key = "|".join(str(f[k]) for k in ("rule", "user", "first_event", "last_event"))
    return hashlib.sha1(key.encode()).hexdigest()[:16]


def dispatch(findings, min_severity="HIGH", log_dir="logs"):
    os.makedirs(log_dir, exist_ok=True)
    state_path = os.path.join(log_dir, "alerts_state.json")
    seen = set(json.load(open(state_path))) if os.path.exists(state_path) else set()
    threshold = SEVERITY_ORDER[min_severity]
    webhook = os.environ.get("ALERT_WEBHOOK_URL")
    sent = []
    with open(os.path.join(log_dir, "alerts.log"), "a", encoding="utf-8") as log:
        for f in findings:
            if SEVERITY_ORDER[f["severity"]] < threshold:
                continue
            aid = alert_id(f)
            if aid in seen:
                continue
            record = {"alert_id": aid, "raised_at": datetime.now().isoformat(timespec="seconds"), **f}
            log.write(json.dumps(record, ensure_ascii=False) + "\n")
            print(f"[ALERT {f['severity']}] {f['rule']} user={f['user']} :: {f['detail']}")
            if webhook:
                try:
                    req = urllib.request.Request(webhook, json.dumps(record).encode(),
                                                 {"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=5)
                except Exception as exc:                     # alerting must never crash the pipeline
                    print("  webhook failed:", exc)
            seen.add(aid)
            sent.append(record)
    json.dump(sorted(seen), open(state_path, "w"))
    return sent
