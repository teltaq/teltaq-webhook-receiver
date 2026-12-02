// Receive Teltaq automation webhooks: verify the signature, drop replays and repeats, then forward.
//
//   TELTAQ_WEBHOOK_SECRET=whsec_... node node/receiver.mjs          # http://127.0.0.1:8787/teltaq
//
// Same settings as python/receiver.py: TELTAQ_WEBHOOK_SECRET (required), SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL,
// DELIVERIES_FILE (default deliveries.jsonl), TOLERANCE_SECONDS (default 300), PORT (default 8787).
// No dependencies: Node 20 or later.
import { createHmac, timingSafeEqual } from "node:crypto"
import { appendFileSync } from "node:fs"
import { createServer } from "node:http"
import { pathToFileURL } from "node:url"

const MAX_BODY = 512 * 1024 // Teltaq caps a delivery at 256 KiB

export function sign(secret, timestamp, body) {
  return "sha256=" + createHmac("sha256", secret).update(Buffer.concat([Buffer.from(`${timestamp}.`), body])).digest("hex")
}

/** { ok, reason }: the signature matches and the timestamp is recent (a replayed delivery isn't). */
export function verify(secret, timestamp, body, signature, { now = Date.now() / 1000, tolerance = 300 } = {}) {
  if (!/^\d+$/.test(timestamp ?? "")) return { ok: false, reason: "missing or bad X-Teltaq-Timestamp" }
  if (Math.abs(now - Number(timestamp)) > tolerance) {
    return { ok: false, reason: "timestamp outside the tolerance (a replay, or a wrong clock)" }
  }
  const expected = Buffer.from(sign(secret, timestamp, body))
  const given = Buffer.from(signature ?? "")
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return { ok: false, reason: "signature doesn't match" }
  return { ok: true, reason: "" }
}

/** One readable message. style "slack" (*bold*, <url|text>) or "markdown" (Teams: **bold**, [text](url)). */
export function summary(delivery, style = "slack") {
  const owner = (delivery.suite ?? delivery.workspace ?? {}).name ?? "Teltaq"
  const automation = delivery.automation?.name ?? "An automation"
  const run = delivery.run ?? {}
  const status = { completed: "completed", failed: "FAILED", changed: "completed with a changed result", test: "sent a test" }[delivery.event] ?? delivery.event
  const bold = style === "slack" ? "*" : "**"
  const lines = [`${bold}${automation}${bold} (${owner}) ${status}`]
  if (run.url) lines.push(style === "slack" ? `<${run.url}|Open in Teltaq>` : `[Open in Teltaq](${run.url})`)
  const text = typeof run.output?.text === "string" ? run.output.text.trim() : ""
  if (text) lines.push("> " + (text.slice(0, 500) + (text.length > 500 ? "…" : "")).replaceAll("\n", "\n> "))
  else if (run.output_truncated) lines.push("_The output was too large to send; open it in Teltaq._")
  return lines.join("\n")
}

async function postJson(url, payload) {
  const response = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10_000) })
  if (!response.ok) throw new Error(`${url} answered ${response.status}`)
}

export function makeForwarder(env) {
  const path = env.DELIVERIES_FILE || "deliveries.jsonl"
  return async (delivery) => {
    if (env.SLACK_WEBHOOK_URL) await postJson(env.SLACK_WEBHOOK_URL, { text: summary(delivery, "slack") })
    if (env.TEAMS_WEBHOOK_URL) await postJson(env.TEAMS_WEBHOOK_URL, { text: summary(delivery, "markdown") })
    appendFileSync(path, JSON.stringify({ received_at: Math.floor(Date.now() / 1000), ...delivery }) + "\n")
  }
}

export function makeServer(secret, forward, { tolerance = 300, seenSize = 10_000 } = {}) {
  const seen = new Set() // run id + event: a retried delivery is acknowledged but not repeated
  const reply = (res, status, message = "") => {
    res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify({ ok: status < 300, message }))
  }
  return createServer((req, res) => {
    if (req.method === "GET") return reply(res, req.url === "/health" ? 200 : 404)
    if (req.method !== "POST" || req.url.split("?")[0] !== "/teltaq") return reply(res, 404)
    const chunks = []
    let size = 0
    req.on("data", (chunk) => {
      size += chunk.length
      if (size > MAX_BODY) req.destroy()
      else chunks.push(chunk)
    })
    req.on("end", async () => {
      const body = Buffer.concat(chunks) // verify the raw bytes, before parsing
      const check = verify(secret, req.headers["x-teltaq-timestamp"], body, req.headers["x-teltaq-signature"], { tolerance })
      if (!check.ok) return reply(res, 401, check.reason)
      const delivery = JSON.parse(body.toString("utf8"))
      const key = `${delivery.run?.id}:${delivery.event}`
      if (seen.has(key) && delivery.event !== "test") return reply(res, 200, "already handled")
      seen.add(key)
      if (seen.size > seenSize) seen.delete(seen.values().next().value)
      try {
        await forward(delivery)
      } catch (err) {
        seen.delete(key)
        console.error(`forwarding failed: ${err.message}`)
        return reply(res, 502, "forwarding failed; Teltaq will retry")
      }
      reply(res, 200, "ok")
    })
  })
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const secret = process.env.TELTAQ_WEBHOOK_SECRET
  if (!secret) {
    console.error("Set TELTAQ_WEBHOOK_SECRET to the automation's signing secret (whsec_...).")
    process.exit(1)
  }
  const host = process.argv.includes("--host") ? process.argv[process.argv.indexOf("--host") + 1] : "127.0.0.1"
  const port = Number(process.env.PORT || 8787)
  makeServer(secret, makeForwarder(process.env), { tolerance: Number(process.env.TOLERANCE_SECONDS || 300) })
    .listen(port, host, () => {
      const targets = ["SLACK_WEBHOOK_URL", "TEAMS_WEBHOOK_URL"].filter((n) => process.env[n])
      console.log(`Listening on http://${host}:${port}/teltaq  (forwarding: ${targets.join(", ") || "file only"})`)
    })
}
