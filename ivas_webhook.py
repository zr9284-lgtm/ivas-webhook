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
import html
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


def key_ok() -> bool:
    return bool(VIEW_KEY) and hmac.compare_digest(
        request.args.get("key", ""), VIEW_KEY
    )


PAGE = """<!doctype html>
<html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="10">
<title>IVAS Messages</title>
<style>
  body{font-family:system-ui,sans-serif;background:#f3f4f6;margin:0;padding:12px;color:#111}
  h1{font-size:18px;margin:4px 0 12px}
  .card{background:#fff;border-radius:10px;padding:12px;margin-bottom:10px;
        box-shadow:0 1px 3px rgba(0,0,0,.1)}
  .top{display:flex;justify-content:space-between;font-size:13px;color:#555}
  .src{font-weight:700;color:#b45309}
  .msg{font-size:17px;margin:8px 0;word-break:break-word;user-select:all}
  .meta{font-size:12px;color:#666}
  .empty{text-align:center;color:#777;margin-top:40px}
</style></head><body>
<h1>Messages (%COUNT%) &middot; auto-refresh 10s</h1>
%CARDS%
</body></html>"""


@app.route("/messages")
def messages():
    if not key_ok():
        return "forbidden", 403

    cards = []
    for e in recent:
        d = e.get("data", {}) or {}
        esc = lambda v: html.escape(str(v if v is not None else ""))
        if e.get("event") == "message.received":
            body = esc(d.get("message"))
            meta = (
                f"To: {esc(d.get('number'))} &middot; "
                f"Range: {esc(d.get('range_name'))} &middot; "
                f"{esc(d.get('rate'))} {esc(d.get('currency'))}"
            )
            title = esc(d.get("source") or "Unknown")
        else:
            body = esc(json.dumps(d, ensure_ascii=False))
            meta = ""
            title = esc(e.get("event"))
        cards.append(
            f'<div class="card"><div class="top"><span class="src">{title}</span>'
            f'<span>{esc(e["received_at"][:19].replace("T", " "))} UTC</span></div>'
            f'<div class="msg">{body}</div><div class="meta">{meta}</div></div>'
        )

    if not cards:
        cards = ['<div class="empty">No messages yet</div>']

    page = PAGE.replace("%COUNT%", str(len(recent))).replace("%CARDS%", "".join(cards))
    return page, 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/messages.json")
def messages_json():
    if not key_ok():
        return "forbidden", 403
    return jsonify(list(recent))


@app.route("/")
def health():
    return "IVAS webhook server running", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
