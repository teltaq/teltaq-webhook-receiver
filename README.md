# Teltaq webhook receiver

[![CI](https://github.com/teltaq/teltaq-webhook-receiver/actions/workflows/ci.yml/badge.svg)](https://github.com/teltaq/teltaq-webhook-receiver/actions/workflows/ci.yml)

Receive [Teltaq](https://teltaq.com) automation results in your own systems. When a scheduled
suite run, a data monitor or a report finishes, Teltaq can POST its result to a **webhook**. This
receiver shows how to take one safely:

1. **Verify the signature** over the raw body (`X-Teltaq-Signature`, HMAC-SHA256 with the
   automation's signing secret), before trusting or even parsing it.
2. **Refuse replays**: a delivery whose `X-Teltaq-Timestamp` is more than five minutes off is rejected.
3. **Handle each delivery once**: Teltaq retries a failed delivery, so a repeat (same run and event) is
   acknowledged without being forwarded again.
4. **Forward it**: to Slack, Microsoft Teams and/or a JSON-lines file, as a short message with a link and
   the start of the output. If forwarding fails it answers `502`, so Teltaq tries again later.

Two versions with the same behaviour and no dependencies: [`python/receiver.py`](python/receiver.py)
(Python 3.10+) and [`node/receiver.mjs`](node/receiver.mjs) (Node 20+). Both are tested against
signatures made by Teltaq's own signing code ([`tests/vectors.json`](tests/vectors.json)).

## What you need

- A Teltaq account on the **Pro** or **Team** plan (automations).
- A public **HTTPS** address for the receiver: Teltaq only delivers to public hosts. Deploy it, or use a
  tunnel while you try it (`cloudflared tunnel --url http://localhost:8787`, `ngrok http 8787`).

## Run it

```bash
git clone https://github.com/teltaq/teltaq-webhook-receiver
cd teltaq-webhook-receiver
export TELTAQ_WEBHOOK_SECRET=whsec_...                 # from Teltaq, see below
export SLACK_WEBHOOK_URL=https://hooks.slack.com/...   # optional
python python/receiver.py          # or: node node/receiver.mjs
# Listening on http://127.0.0.1:8787/teltaq
```

| Variable | Purpose |
|---|---|
| `TELTAQ_WEBHOOK_SECRET` | Required. The automation's signing secret (`whsec_...`) |
| `SLACK_WEBHOOK_URL` | Forward each delivery to a Slack [incoming webhook](https://api.slack.com/messaging/webhooks) |
| `TEAMS_WEBHOOK_URL` | Forward to a Microsoft Teams incoming webhook or workflow URL |
| `DELIVERIES_FILE` | Every delivery is appended here as a JSON line (default `deliveries.jsonl`) |
| `TOLERANCE_SECONDS` | How old a delivery may be (default `300`) |
| `PORT` | Port (default `8787`); add `--host 0.0.0.0` to listen beyond this machine |

With Docker: `docker build -t teltaq-webhooks . && docker run -p 8787:8787 -e TELTAQ_WEBHOOK_SECRET=... teltaq-webhooks`

Try it without Teltaq: `python send_test.py` signs a sample delivery with your secret and sends it, and
`python send_test.py --stale` sends one with an old timestamp, which is refused.

## Connect it in Teltaq

1. Open a suite's **Automations** tab (or Data Intelligence → Automations for a monitor or report) and edit
   an automation.
2. Under **Delivery**, add a **Webhook** with your receiver's address, e.g. `https://hooks.example.com/teltaq`,
   and choose when it fires: completed, failed, or when the result changed.
3. Save. Teltaq shows the **signing secret** once: put it in `TELTAQ_WEBHOOK_SECRET`. **Rotate secret** makes a
   new one if it leaks.
4. **Send a test**: the receiver logs a delivery with `"event": "test"`.

## What Teltaq sends

```http
POST /teltaq
Content-Type: application/json
X-Teltaq-Timestamp: 1764576000
X-Teltaq-Signature: sha256=9c1271941238c…
```

```json
{
  "event": "completed",
  "automation": {"id": "…", "name": "Weekly scan"},
  "suite": {"id": "…", "name": "Competitor Intelligence"},
  "run": {
    "kind": "suite_run",
    "id": "…",
    "status": "completed",
    "finished_at": "2026-12-01T08:03:12+00:00",
    "url": "https://teltaq.com/app/suites/…?tab=outputs",
    "output": {"type": "markdown", "text": "## Weekly report …"}
  }
}
```

- `event` is `completed`, `failed`, `changed` (completed with a result that differs from the last one) or `test`.
- A workspace automation (a data monitor or scheduled report) has `"suite": null` and a `workspace` object.
- An output over 256 KiB is left out and `run.output_truncated` is `true`: follow `run.url`.
- Deliveries are retried three times (after 1, 5 and 30 minutes) when your endpoint doesn't answer `2xx`.

The check, in full:

```python
def verify(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return hmac.compare_digest(f"sha256={mac.hexdigest()}", signature)
```

Compare in constant time, use the raw bytes (not re-serialised JSON), and check the timestamp too.

## Tests

```bash
python -m unittest -v                     # Python receiver
node --test tests/receiver.test.mjs       # Node receiver
```

## Learn more

- [Suites: automations and delivery](https://teltaq.com/docs/suites#suites-automations)
- More samples: [github.com/teltaq](https://github.com/teltaq)

## Licence

MIT. See [LICENSE](LICENSE).
