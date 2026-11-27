"""
IVAS webhook receiver.

Env vars:
    IVAS_SECRET  - the signing secret shown on the IVAS Webhooks page (required)
    VIEW_KEY     - password to view received messages at /messages?key=...

Local run:   pip install flask && IVAS_SECRET=xxx python ivas_webhook.py
Deploy run:  gunicorn ivas_webhook:app
"""
import hashlib
import hmac
import json
import os
from collections import deque
from datetime import datetime

from flask import Flask, jsonify, request

app = Flask(__name__)

SECRET = os.environ.get("IVAS_SECRET", "")
VIEW_KEY = os.environ.get("VIEW_KEY", "")

recent = deque(maxlen=100)       # last 100 events (in memory)
seen_deliveries = deque(maxlen=500)  # to ignore duplicate retries


def signature_ok(raw: bytes) -> bool:
    if not SECRET:
        return False  # refuse everything until a secret is configured
    sent = request.headers.get("X-IVAS-Signature", "")
    ts = request.headers.get("X-IVAS-Timestamp", "")
    key = SECRET.encode()

    # Not sure which exact scheme IVAS uses, so accept the two common ones:
    # 1) HMAC-SHA256(body)   2) HMAC-SHA256("<timestamp>.<body>")
    candidates = [
        hmac.new(key, raw, hashlib.sha256).hexdigest(),
        hmac.new(key, ts.encode() + b"." + raw, hashlib.sha256).hexdigest(),
    ]
    return any(hmac.compare_digest(sent, "sha256=" + c) for c in candidates)


@app.route("/ivas-webhook", methods=["POST"])
def ivas_webhook():
    raw = request.get_data()

    if not signature_ok(raw):
        return jsonify(error="invalid signature"), 401

    delivery = request.headers.get("X-IVAS-Delivery", "")
    if delivery in seen_deliveries:
        return jsonify(status="duplicate ignored"), 200
    seen_deliveries.append(delivery)

    body = request.get_json(silent=True) or {}
    event = request.headers.get("X-IVAS-Event") or body.get("event")
    data = body.get("data", {})

    entry = {
        "received_at": datetime.utcnow().isoformat() + "Z",
        "event": event,
        "data": data,
    }
    recent.appendleft(entry)
    print(json.dumps(entry, ensure_ascii=False))
    with open("ivas_log.jsonl", "a") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # ---- Your logic per event ----
    if event == "message.received":
        pass  # data["source"], data["number"], data["message"], data["rate"] ...
    elif event == "number.assigned":
        pass
    elif event == "number.removed":
        pass
    elif event == "earnings.daily":
        pass

    return jsonify(status="ok"), 200  # respond fast with 2xx


@app.route("/messages")
def messages():
    if not VIEW_KEY or request.args.get("key") != VIEW_KEY:
        return "forbidden", 403
    return jsonify(list(recent))


@app.route("/")
def health():
    return "IVAS webhook server running", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
