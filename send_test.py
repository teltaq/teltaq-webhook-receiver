"""Send a signed delivery to your receiver, exactly as Teltaq would, to try it without an automation.

    TELTAQ_WEBHOOK_SECRET=whsec_... python send_test.py                     # http://127.0.0.1:8787/teltaq
    TELTAQ_WEBHOOK_SECRET=whsec_... python send_test.py https://your-host/teltaq --event failed
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("url", nargs="?", default="http://127.0.0.1:8787/teltaq")
    parser.add_argument("--event", default="completed", choices=["completed", "failed", "changed", "test"])
    parser.add_argument("--stale", action="store_true", help="Send a 10-minute-old timestamp (should be refused)")
    args = parser.parse_args()
    secret = os.environ.get("TELTAQ_WEBHOOK_SECRET")
    if not secret:
        sys.exit("Set TELTAQ_WEBHOOK_SECRET.")
    payload = {
        "event": args.event,
        "automation": {"id": str(uuid.uuid4()), "name": "Weekly scan"},
        "suite": {"id": str(uuid.uuid4()), "name": "Content studio"},
        "run": {"kind": "suite_run", "id": str(uuid.uuid4()), "status": "failed" if args.event == "failed" else "completed",
                "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                "url": "https://teltaq.com/app/suites",
                "output": None if args.event == "failed" else {"type": "markdown", "text": "## This week\n\nA sample result."}},
    }
    body = json.dumps(payload).encode("utf-8")
    timestamp = str(int(time.time()) - (600 if args.stale else 0))
    signature = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(args.url, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-Teltaq-Timestamp": timestamp, "X-Teltaq-Signature": signature})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - your own receiver
            print(resp.status, resp.read().decode())
    except urllib.error.HTTPError as err:
        print(err.code, err.read().decode())


if __name__ == "__main__":
    main()
