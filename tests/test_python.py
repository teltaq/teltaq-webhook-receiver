"""The Python receiver: signature vectors made by Teltaq's own signing code, and the server end to end.

Standard library only:  python -m unittest -v
"""
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "python"))

import receiver  # noqa: E402

with open(os.path.join(ROOT, "tests", "vectors.json"), encoding="utf-8") as fh:
    VECTORS = json.load(fh)
SECRET = VECTORS["secret"]


class Verify(unittest.TestCase):
    def test_teltaq_signatures_verify(self):
        for case in VECTORS["cases"]:
            ok, reason = receiver.verify(SECRET, case["timestamp"], case["body"].encode(), case["signature"],
                                         now=int(case["timestamp"]))
            self.assertTrue(ok, reason)

    def test_a_changed_body_wrong_secret_or_old_timestamp_fails(self):
        case = VECTORS["cases"][0]
        ts, body, sig = case["timestamp"], case["body"].encode(), case["signature"]
        self.assertFalse(receiver.verify(SECRET, ts, body + b" ", sig, now=int(ts))[0])
        self.assertFalse(receiver.verify("whsec_other", ts, body, sig, now=int(ts))[0])
        self.assertFalse(receiver.verify(SECRET, ts, body, sig, now=int(ts) + 301)[0])
        self.assertFalse(receiver.verify(SECRET, "", body, sig, now=int(ts))[0])


class Summary(unittest.TestCase):
    def test_styles(self):
        delivery = json.loads(VECTORS["cases"][0]["body"])
        slack = receiver.summary(delivery, "slack")
        self.assertTrue(slack.startswith("*Weekly scan* (Competitor Intelligence) completed"))
        self.assertIn("|Open in Teltaq>", slack)
        self.assertIn("> ## Weekly report", slack)
        teams = receiver.summary(delivery, "markdown")
        self.assertTrue(teams.startswith("**Weekly scan**"))
        self.assertIn("[Open in Teltaq](https://teltaq.com/app/suites/", teams)

    def test_workspace_automation_and_failure(self):
        self.assertIn("(your personal workspace) sent a test", receiver.summary(json.loads(VECTORS["cases"][2]["body"])))
        self.assertIn("FAILED", receiver.summary(json.loads(VECTORS["cases"][1]["body"])))


class Server(unittest.TestCase):
    def setUp(self):
        self.received = []
        self.fail_next = False

        def forward(delivery):
            if self.fail_next:
                self.fail_next = False
                raise RuntimeError("Slack is down")
            self.received.append(delivery)

        self.server = receiver.ThreadingHTTPServer(("127.0.0.1", 0), receiver.make_handler(SECRET, forward))
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/teltaq"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def post(self, body: bytes, timestamp: str, signature: str):
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "X-Teltaq-Timestamp": timestamp, "X-Teltaq-Signature": signature, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())["message"]
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())["message"]

    def fresh(self, case):
        ts = str(int(time.time()))
        return case["body"].encode(), ts, receiver.sign(SECRET, ts, case["body"].encode())

    def test_accepts_once_then_acknowledges_repeats(self):
        body, ts, sig = self.fresh(VECTORS["cases"][0])
        self.assertEqual(self.post(body, ts, sig), (200, "ok"))
        self.assertEqual(self.post(body, ts, sig), (200, "already handled"))
        self.assertEqual(len(self.received), 1)

    def test_refuses_a_bad_signature_and_a_replay(self):
        body, ts, sig = self.fresh(VECTORS["cases"][0])
        self.assertEqual(self.post(body, ts, "sha256=" + "0" * 64)[0], 401)
        case = VECTORS["cases"][0]  # signed long ago: a replay
        self.assertEqual(self.post(case["body"].encode(), case["timestamp"], case["signature"])[0], 401)
        self.assertEqual(self.received, [])

    def test_a_failed_forward_is_retried(self):
        body, ts, sig = self.fresh(VECTORS["cases"][1])
        self.fail_next = True
        self.assertEqual(self.post(body, ts, sig)[0], 502)
        self.assertEqual(self.post(body, ts, sig), (200, "ok"))
        self.assertEqual(len(self.received), 1)


if __name__ == "__main__":
    unittest.main()
