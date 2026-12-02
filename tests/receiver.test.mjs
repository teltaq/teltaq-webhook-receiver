// The Node receiver: the same signature vectors (made by Teltaq's own signing code) and the server end to end.
//   node --test tests/receiver.test.mjs
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"
import { makeServer, sign, summary, verify } from "../node/receiver.mjs"

const VECTORS = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"))
const SECRET = VECTORS.secret

test("Teltaq signatures verify", () => {
  for (const c of VECTORS.cases) {
    const result = verify(SECRET, c.timestamp, Buffer.from(c.body), c.signature, { now: Number(c.timestamp) })
    assert.equal(result.ok, true, result.reason)
  }
})

test("a changed body, wrong secret or old timestamp fails", () => {
  const c = VECTORS.cases[0]
  const now = Number(c.timestamp)
  assert.equal(verify(SECRET, c.timestamp, Buffer.from(c.body + " "), c.signature, { now }).ok, false)
  assert.equal(verify("whsec_other", c.timestamp, Buffer.from(c.body), c.signature, { now }).ok, false)
  assert.equal(verify(SECRET, c.timestamp, Buffer.from(c.body), c.signature, { now: now + 301 }).ok, false)
  assert.equal(verify(SECRET, undefined, Buffer.from(c.body), c.signature, { now }).ok, false)
})

test("summary styles", () => {
  const delivery = JSON.parse(VECTORS.cases[0].body)
  assert.match(summary(delivery, "slack"), /^\*Weekly scan\* \(Competitor Intelligence\) completed/)
  assert.match(summary(delivery, "markdown"), /\[Open in Teltaq\]\(https:\/\/teltaq\.com\/app\/suites\//)
  assert.match(summary(JSON.parse(VECTORS.cases[2].body)), /\(your personal workspace\) sent a test/)
})

test("server: once, repeats acknowledged, bad signature refused, failed forward retried", async () => {
  const received = []
  let failNext = false
  const server = makeServer(SECRET, async (d) => {
    if (failNext) {
      failNext = false
      throw new Error("Slack is down")
    }
    received.push(d)
  })
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
  const url = `http://127.0.0.1:${server.address().port}/teltaq`
  const post = async (body, ts, sig) => {
    const r = await fetch(url, { method: "POST", body, headers: { "X-Teltaq-Timestamp": ts, "X-Teltaq-Signature": sig } })
    return [r.status, (await r.json()).message]
  }
  try {
    const fresh = (c) => {
      const ts = String(Math.floor(Date.now() / 1000))
      return [c.body, ts, sign(SECRET, ts, Buffer.from(c.body))]
    }
    const first = fresh(VECTORS.cases[0])
    assert.deepEqual(await post(...first), [200, "ok"])
    assert.deepEqual(await post(...first), [200, "already handled"])
    assert.equal((await post(first[0], first[1], "sha256=" + "0".repeat(64)))[0], 401)
    const old = VECTORS.cases[0]
    assert.equal((await post(old.body, old.timestamp, old.signature))[0], 401)
    const failing = fresh(VECTORS.cases[1])
    failNext = true
    assert.equal((await post(...failing))[0], 502)
    assert.deepEqual(await post(...failing), [200, "ok"])
    assert.equal(received.length, 2)
  } finally {
    server.close()
  }
})
