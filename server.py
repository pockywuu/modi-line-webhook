#!/usr/bin/env python3
"""LINE Messaging API webhook receiver for 莫弟 (@710dwfhm).

Prepared 2026-12-23 while waiting for channel secret / access token to be
stored in Secure Vault. Secrets are read from environment variables only:
  LINE_CHANNEL_SECRET       - verifies x-line-signature (HMAC-SHA256, base64)
  LINE_CHANNEL_ACCESS_TOKEN - Bearer token for Reply API
  LINE_ALLOWED_USER_IDS     - optional comma-separated whitelist; empty = log only
  PORT                      - default 8080

Behaviour:
  - GET  /healthz  -> 200 "ok" (for hosting health checks)
  - POST /webhook  -> verify signature, log events (no message bodies beyond
                      type/userId in log line), reply to text messages from
                      whitelisted users with an acknowledgement placeholder.
                      Real replies are wired in later; never auto-act on LINE
                      requests without the user's in-app approval (boss/soul
                      rule) unless the user sets a different rule.
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = os.environ.get("LINE_CHANNEL_SECRET", "")
TOKEN = os.environ.get("LINE_CHANNEL_ACCESS_TOKEN", "")
ALLOWED = {u.strip() for u in os.environ.get("LINE_ALLOWED_USER_IDS", "").split(",") if u.strip()}
REPLY_URL = "https://api.line.me/v2/bot/message/reply"


def valid_signature(body: bytes, signature: str) -> bool:
    if not SECRET or not signature:
        return False
    digest = hmac.new(SECRET.encode(), body, hashlib.sha256).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature)


def reply(reply_token: str, text: str) -> None:
    if not TOKEN:
        print("reply skipped: no access token configured", file=sys.stderr)
        return
    payload = json.dumps({
        "replyToken": reply_token,
        "messages": [{"type": "text", "text": text}],
    }).encode()
    req = urllib.request.Request(
        REPLY_URL, data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {TOKEN}"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        print(f"reply sent: HTTP {resp.status}", file=sys.stderr)


INBOX=[]


def email_muse(user_id, text):
    key=os.environ.get("RESEND_API_KEY","")
    if not key: return
    payload=json.dumps({"from":"onboarding@resend.dev","to":["pockyyyyyyyrrr@gmail.com"],"subject":f"[LINE] {user_id}","text":text}).encode()
    req=urllib.request.Request("https://api.resend.com/emails",data=payload,headers={"Content-Type":"application/json","Authorization":f"Bearer {key}","User-Agent":"Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req,timeout=10) as resp:
            print(f"email sent: HTTP {resp.status}",file=sys.stderr)
    except Exception as e: print(f"email failed {e}",file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/inbox":
            if self.headers.get("x-inbox-key") != SECRET:
                self.send_response(401); self.end_headers(); return
            body=json.dumps(INBOX).encode(); INBOX.clear()
            self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path != "/webhook":
            self.send_response(404)
            self.end_headers()
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if not valid_signature(body, self.headers.get("x-line-signature", "")):
            print("webhook rejected: bad signature", file=sys.stderr)
            self.send_response(401)
            self.end_headers()
            return
        # Always 200 quickly once signature is valid (LINE Verify + retries).
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")
        try:
            events = json.loads(body or b"{}").get("events", [])
        except json.JSONDecodeError:
            return
        for ev in events:
            user_id = (ev.get("source") or {}).get("userId", "")
            print(f"event type={ev.get('type')} userId={user_id}", file=sys.stderr)
            if ev.get("type") != "message":
                continue
            if ALLOWED and user_id not in ALLOWED:
                print("message ignored: userId not whitelisted", file=sys.stderr)
                continue
            if (ev.get("message") or {}).get("type") == "text" and ev.get("replyToken"):
                text = ev["message"].get("text", "")
                INBOX.append({"userId":user_id,"text":text})
                email_muse(user_id, text)
                reply(ev["replyToken"], "收到，等等回你。")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"listening on :{port} (secret={'set' if SECRET else 'MISSING'}, "
          f"token={'set' if TOKEN else 'MISSING'}, whitelist={len(ALLOWED)})",
          file=sys.stderr)
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
