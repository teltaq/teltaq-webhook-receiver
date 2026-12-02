"""Receive Teltaq automation webhooks: verify the signature, drop replays and repeats, then forward.

    TELTAQ_WEBHOOK_SECRET=whsec_... python python/receiver.py          # http://127.0.0.1:8787/teltaq

Settings (environment variables):
* ``TELTAQ_WEBHOOK_SECRET``  required: the automation's signing secret (whsec_..., shown once in Teltaq)
* ``SLACK_WEBHOOK_URL``      optional: forward each delivery to a Slack incoming webhook
* ``TEAMS_WEBHOOK_URL``      optional: forward to a Microsoft Teams incoming webhook / workflow URL
* ``DELIVERIES_FILE``        where deliveries are appended as JSON lines (default deliveries.jsonl)
* ``TOLERANCE_SECONDS``      how old a delivery may be (default 300)
* ``PORT``                   port (default 8787)

Standard library only. Teltaq signs ``"<X-Teltaq-Timestamp>.<raw body>"`` with HMAC-SHA256 and sends
``X-Teltaq-Signature: sha256=<hex>``. Always verify over the raw bytes, before parsing the JSON.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.request
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

MAX_BODY = 512 * 1024  # Teltaq caps a delivery at 256 KiB


def sign(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return f"sha256={mac.hexdigest()}"


def verify(secret: str, timestamp: str, body: bytes, signature: str, *, now: Optional[float] = None,
           tolerance: int = 300) -> Tuple[bool, str]:
    """``(ok, reason)``: the signature matches and the timestamp is recent (a replayed delivery isn't)."""
    if not timestamp.isdigit():
        return False, "missing or bad X-Teltaq-Timestamp"
    if abs((now if now is not None else time.time()) - int(timestamp)) > tolerance:
        return False, "timestamp outside the tolerance (a replay, or a wrong clock)"
    if not hmac.compare_digest(sign(secret, timestamp, body), signature or ""):
        return False, "signature doesn't match"
    return True, ""


class Seen:
    """The deliveries already handled (run id + event), so a retried delivery is acknowledged but not repeated."""

    def __init__(self, size: int = 10_000) -> None:
        self.size = size
        self._keys: "OrderedDict[str, None]" = OrderedDict()
        self._lock = threading.Lock()

    def first_time(self, key: str) -> bool:
        with self._lock:
            if key in self._keys:
                return False
            self._keys[key] = None
            while len(self._keys) > self.size:
                self._keys.popitem(last=False)
            return True

    def forget(self, key: str) -> None:
        with self._lock:
            self._keys.pop(key, None)


def summary(delivery: Dict[str, Any], style: str = "slack") -> str:
    """One readable message: what ran, how it ended, a link, and the start of its output.
    ``style`` is ``slack`` (``*bold*``, ``<url|text>``) or ``markdown`` (Teams: ``**bold**``, ``[text](url)``)."""
    owner = (delivery.get("suite") or delivery.get("workspace") or {}).get("name") or "Teltaq"
    automation = (delivery.get("automation") or {}).get("name") or "An automation"
    run = delivery.get("run") or {}
    event = delivery.get("event", "")
    status = {"completed": "completed", "failed": "FAILED", "changed": "completed with a changed result",
              "test": "sent a test"}.get(event, event)
    bold = "*" if style == "slack" else "**"
    lines = [f"{bold}{automation}{bold} ({owner}) {status}"]
    if run.get("url"):
        lines.append(f"<{run['url']}|Open in Teltaq>" if style == "slack" else f"[Open in Teltaq]({run['url']})")
    output = run.get("output") or {}
    text = output.get("text") if isinstance(output, dict) else None
    if text:
        preview = text.strip()[:500] + ("…" if len(text.strip()) > 500 else "")
        lines.append("> " + preview.replace("\n", "\n> "))
    elif run.get("output_truncated"):
        lines.append("_The output was too large to send; open it in Teltaq._")
    return "\n".join(lines)


def post_json(url: str, payload: Dict[str, Any]) -> int:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - URLs come from your own settings
        return resp.status


def make_forwarder(env: Dict[str, str]) -> Callable[[Dict[str, Any]], None]:
    """Where a verified delivery goes: Slack, Teams and/or a JSON-lines file."""
    path = env.get("DELIVERIES_FILE", "deliveries.jsonl")
    lock = threading.Lock()

    def forward(delivery: Dict[str, Any]) -> None:
        if env.get("SLACK_WEBHOOK_URL"):
            post_json(env["SLACK_WEBHOOK_URL"], {"text": summary(delivery, "slack")})
        if env.get("TEAMS_WEBHOOK_URL"):
            post_json(env["TEAMS_WEBHOOK_URL"], {"text": summary(delivery, "markdown")})
        with lock, open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"received_at": int(time.time()), **delivery}, ensure_ascii=False) + "\n")

    return forward


def make_handler(secret: str, forward: Callable[[Dict[str, Any]], None], tolerance: int = 300,
                 seen: Optional[Seen] = None) -> type:
    seen = seen or Seen()

    class Handler(BaseHTTPRequestHandler):
        server_version = "TeltaqWebhookReceiver/1.0"

        def _reply(self, status: int, message: str = "") -> None:
            data = json.dumps({"ok": 200 <= status < 300, "message": message}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            self._reply(200 if self.path == "/health" else 404)

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/teltaq":
                return self._reply(404)
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._reply(413, "too large")
            body = self.rfile.read(length)
            ok, reason = verify(secret, self.headers.get("X-Teltaq-Timestamp", ""), body,
                                self.headers.get("X-Teltaq-Signature", ""), tolerance=tolerance)
            if not ok:
                return self._reply(401, reason)
            delivery = json.loads(body)
            run = delivery.get("run") or {}
            key = f"{run.get('id')}:{delivery.get('event')}"
            if not seen.first_time(key) and delivery.get("event") != "test":
                return self._reply(200, "already handled")
            try:
                forward(delivery)
            except Exception as exc:  # noqa: BLE001 - answer 5xx so Teltaq retries later
                seen.forget(key)
                print(f"forwarding failed: {exc}", file=sys.stderr, flush=True)
                return self._reply(502, "forwarding failed; Teltaq will retry")
            return self._reply(200, "ok")

        def log_message(self, fmt: str, *args: Any) -> None:
            print(f"{self.address_string()} {fmt % args}", flush=True)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
    args = parser.parse_args()
    secret = os.environ.get("TELTAQ_WEBHOOK_SECRET")
    if not secret:
        sys.exit("Set TELTAQ_WEBHOOK_SECRET to the automation's signing secret (whsec_...).")
    handler = make_handler(secret, make_forwarder(dict(os.environ)), int(os.environ.get("TOLERANCE_SECONDS", "300")))
    server = ThreadingHTTPServer((args.host, args.port), handler)
    targets = [n for n in ("SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL") if os.environ.get(n)] or ["file only"]
    print(f"Listening on http://{args.host}:{args.port}/teltaq  (forwarding: {', '.join(targets)})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
