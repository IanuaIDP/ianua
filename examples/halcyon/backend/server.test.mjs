// Tests of the Halcyon backend, through its HTTP interface only.

import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { after, before, beforeEach, describe, test } from "node:test";

import { start } from "./server.mjs";

const signer = generateKeyPairSync("ec", { namedCurve: "P-256" });
const stranger = generateKeyPairSync("ec", { namedCurve: "P-256" });
const AUDIENCE = "6f1c2a9e-3b7d-4c1e-9a55-0d2f7e8b4c11";
const PERSON = "0b6c3f4e-8a21-4f6d-b2e9-5c7a1d3e9f20";
const AGENT = "a7e2d9c4-1f3b-4e8a-9d6c-2b5f8e1a7c30";

let keyServer;
let app;
let bare;

/** The published key set, holding only the signer's public half. */
function keySet() {
  const jwk = signer.publicKey.export({ format: "jwk" });
  return { keys: [{ ...jwk, kid: "assert-1", alg: "ES256", use: "sig" }] };
}

/** `claims` signed as a gateway assertion, with header fields `head` overriding. */
function assertion(claims, head = {}, key = signer.privateKey) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "ianua-assertion+jwt", kid: "assert-1", ...head })).toString("base64url");
  const body = Buffer.from(JSON.stringify({
    iss: "https://id.halcyon.test", aud: AUDIENCE, sub: PERSON, tid: "t1", cid: "c1",
    kind: "user", roles: ["Dispatcher"], permissions: ["orders:read"], iat: now, nbf: now, exp: now + 30, ...claims,
  })).toString("base64url");
  const signature = sign("sha256", Buffer.from(`${header}.${body}`), { key, dsaEncoding: "ieee-p1363" }).toString("base64url");
  return `${header}.${body}.${signature}`;
}

/** The status and JSON answer of `path` on `base`. */
async function call(base, path, { method = "GET", body, headers = {} } = {}) {
  const answer = await fetch(`${base}${path}`, {
    method,
    headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await answer.text();
  return { status: answer.status, body: text ? JSON.parse(text) : undefined };
}

/** The newest arrival on `base`. */
async function lastArrival(base) {
  const { body } = await call(base, "/_demo/arrivals");
  return body.arrivals[0];
}

before(async () => {
  keyServer = createServer((_, response) => {
    response.writeHead(200, { "content-type": "application/jwk-set+json" });
    response.end(JSON.stringify(keySet()));
  });
  await new Promise((resolve) => keyServer.listen(0, "127.0.0.1", resolve));
  const jwksUrl = `http://127.0.0.1:${keyServer.address().port}/keys.json`;
  app = await start({ port: 0, jwksUrl, audience: AUDIENCE });
  bare = await start({ port: 0 });
});

after(() => {
  app.server.close();
  bare.server.close();
  keyServer.close();
});

beforeEach(async () => {
  await call(app.url, "/_demo/reset", { method: "POST" });
});

describe("listing and filtering", () => {
  test("lists 120 orders and filters them by status", async () => {
    const all = await call(app.url, "/api/orders");
    const transit = await call(app.url, "/api/orders?status=in_transit");
    assert.equal(all.body.count, 120);
    assert.ok(transit.body.count > 0);
    assert.ok(transit.body.orders.every((o) => o.status === "in_transit"));
    assert.match(all.body.orders[0].id, /^HF-\d{5}$/);
  });

  test("filters orders by customer id", async () => {
    const { body } = await call(app.url, "/api/orders?customer=C-1003");
    assert.ok(body.count > 0);
    assert.ok(body.orders.every((o) => o.customer_id === "C-1003"));
  });

  test("shows one order and refuses an unknown one", async () => {
    assert.equal((await call(app.url, "/api/orders/HF-24817")).body.id, "HF-24817");
    assert.equal((await call(app.url, "/api/orders/HF-1")).status, 404);
  });

  test("lists 30 customers with contacts and balances", async () => {
    const { body } = await call(app.url, "/api/customers");
    assert.equal(body.count, 30);
    assert.ok(body.customers.every((c) => c.contact_name && c.country && typeof c.open_balance_eur === "number"));
  });

  test("the data is the same on every start", async () => {
    const first = await call(app.url, "/api/orders");
    const second = await call(bare.url, "/api/orders");
    assert.deepEqual(first.body, second.body);
  });

  test("reports on-time rate by lane and six months of revenue", async () => {
    const onTime = await call(app.url, "/reports/on-time");
    const revenue = await call(app.url, "/reports/revenue");
    assert.ok(onTime.body.lanes.length > 5);
    assert.equal(revenue.body.months.length, 6);
  });
});

describe("shipments and notices", () => {
  test("exactly six of forty shipments are delayed, each with a reason and a new ETA", async () => {
    const all = await call(app.url, "/api/shipments");
    const late = await call(app.url, "/api/shipments?status=delayed");
    assert.equal(all.body.count, 40);
    assert.equal(late.body.count, 6);
    const reasons = late.body.shipments.map((s) => s.delay.reason).sort();
    assert.deepEqual(reasons, ["customs_hold", "driver_hours_exceeded", "missing_cmr", "port_congestion", "reefer_unit_fault", "weather_closure"]);
    assert.ok(late.body.shipments.every((s) => s.eta > s.planned_eta && s.delay.detail));
  });

  test("a customer notice on the shipment path is recorded", async () => {
    const late = (await call(app.url, "/api/shipments?status=delayed")).body.shipments[0];
    const sent = await call(app.url, `/api/shipments/${late.id}/notify-customer`, { method: "POST", body: { message: "Your load is held at customs." } });
    const shown = await call(app.url, `/api/shipments/${late.id}`);
    assert.equal(sent.status, 201);
    assert.equal(shown.body.notices[0].message, "Your load is held at customs.");
  });

  test("a notice posted to the notices path is recorded and listed", async () => {
    const sent = await call(app.url, "/api/notices/", { method: "POST", body: { shipment_id: "SH-7302", message: "New ETA tomorrow 14:00." } });
    const listed = await call(app.url, "/api/notices/");
    assert.equal(sent.status, 201);
    assert.equal(listed.body.count, 1);
    assert.equal(listed.body.notices[0].shipment_id, "SH-7302");
  });

  test("a notice for an unknown shipment is not found", async () => {
    const { status } = await call(app.url, "/api/notices", { method: "POST", body: { shipment_id: "SH-1", message: "hello" } });
    assert.equal(status, 404);
  });

  test("an empty or overlong notice is refused", async () => {
    const empty = await call(app.url, "/api/shipments/SH-7301/notify-customer", { method: "POST", body: {} });
    const long = await call(app.url, "/api/notices", { method: "POST", body: { shipment_id: "SH-7301", message: "x".repeat(1001) } });
    assert.equal(empty.status, 422);
    assert.equal(long.status, 422);
  });
});

describe("refunds and invoices", () => {
  test("two past refunds are seeded", async () => {
    assert.equal((await call(app.url, "/api/refunds")).body.count, 2);
  });

  test("a refund over the order total is refused", async () => {
    const order = (await call(app.url, "/api/orders/HF-24800")).body;
    const { status } = await call(app.url, "/api/refunds", { method: "POST", body: { order_id: order.id, amount_eur: order.amount_eur + 1, reason: "test" } });
    assert.equal(status, 422);
  });

  test("a refund for an unknown order is refused", async () => {
    const { status } = await call(app.url, "/api/refunds", { method: "POST", body: { order_id: "HF-1", amount_eur: 10, reason: "test" } });
    assert.equal(status, 422);
  });

  test("a refund within the total is recorded", async () => {
    const { status, body } = await call(app.url, "/api/refunds", { method: "POST", body: { order_id: "HF-24800", amount_eur: 50, reason: "damaged pallet" } });
    assert.equal(status, 201);
    assert.equal((await call(app.url, "/api/refunds")).body.refunds[0].id, body.id);
  });

  test("a delivered order gets a draft invoice with VAT by country", async () => {
    const delivered = (await call(app.url, "/api/orders?status=delivered")).body.orders[0];
    const { status, body } = await call(app.url, "/api/invoices/drafts", { method: "POST", body: { order_id: delivered.id } });
    assert.equal(status, 201);
    assert.equal(body.net_eur, delivered.amount_eur);
    assert.equal(body.total_eur, Math.round((body.net_eur + body.vat_eur) * 100) / 100);
    assert.equal((await call(app.url, "/api/invoices/drafts")).body.count, 1);
  });
});

describe("paths", () => {
  test("every resource answers with a trailing slash", async () => {
    const paths = ["/api/orders/", "/api/shipments/", "/api/customers/", "/api/refunds/", "/api/notices/", "/api/invoices/drafts/", "/reports/on-time/", "/reports/revenue/", "/api/orders/HF-24817/", "/health/"];
    for (const path of paths) {
      assert.equal((await call(app.url, path)).status, 200, path);
    }
  });

  test("an unknown path is not found and a wrong method is refused", async () => {
    assert.equal((await call(app.url, "/api/nothing")).status, 404);
    assert.equal((await call(app.url, "/api/orders", { method: "DELETE" })).status, 405);
  });
});

describe("who reached it", () => {
  test("a signed person assertion verifies and names its caller", async () => {
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({}) } });
    const arrival = await lastArrival(app.url);
    assert.equal(arrival.verdict, "verified");
    assert.equal(arrival.caller.subject, PERSON);
    assert.equal(arrival.caller.kind, "person");
  });

  test("an agent assertion names the agent and whom it acts for", async () => {
    await call(app.url, "/_demo/names", { method: "POST", body: { [AGENT]: "Shipment Tracker" } });
    await call(app.url, "/api/shipments", { headers: { "x-ianua-assertion": assertion({ kind: "agent", act: AGENT, obo: `tenant_user:${PERSON}`, jti: "d1" }) } });
    const arrival = await lastArrival(app.url);
    assert.equal(arrival.caller.kind, "agent");
    assert.equal(arrival.caller.agent, AGENT);
    assert.equal(arrival.caller.acting_for, `tenant_user:${PERSON}`);
    assert.equal(arrival.caller.name, "Shipment Tracker");
  });

  test("a mutation records who asked for it", async () => {
    const { body } = await call(app.url, "/api/refunds", { method: "POST", body: { order_id: "HF-24800", amount_eur: 5, reason: "goodwill" }, headers: { "x-ianua-assertion": assertion({}) } });
    assert.equal(body.requested_by.subject, PERSON);
  });

  test("an assertion signed by another key does not verify", async () => {
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({}, {}, stranger.privateKey) } });
    const arrival = await lastArrival(app.url);
    assert.equal(arrival.verdict, "unverified");
    assert.equal(arrival.reason, "bad signature");
  });

  test("an unsigned assertion with alg none does not verify", async () => {
    const [, body] = assertion({}).split(".");
    const head = Buffer.from(JSON.stringify({ alg: "none", typ: "ianua-assertion+jwt", kid: "assert-1" })).toString("base64url");
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": `${head}.${body}.` } });
    assert.equal((await lastArrival(app.url)).verdict, "unverified");
  });

  test("an expired assertion does not verify", async () => {
    const past = Math.floor(Date.now() / 1000) - 600;
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({ iat: past, nbf: past, exp: past + 30 }) } });
    const arrival = await lastArrival(app.url);
    assert.equal(arrival.verdict, "unverified");
    assert.equal(arrival.reason, "expired");
  });

  test("an assertion for another service does not verify", async () => {
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({ aud: "another-service" }) } });
    assert.equal((await lastArrival(app.url)).verdict, "unverified");
  });

  test("an assertion of another type does not verify", async () => {
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({}, { typ: "at+jwt" }) } });
    assert.equal((await lastArrival(app.url)).verdict, "unverified");
  });

  test("an assertion naming an unknown key does not verify", async () => {
    await call(app.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({}, { kid: "rotated-away" }) } });
    const arrival = await lastArrival(app.url);
    assert.equal(arrival.verdict, "unverified");
    assert.match(arrival.reason, /unknown key/);
  });

  test("a client-sent forwarded user is never believed", async () => {
    await call(app.url, "/api/orders", { headers: { "x-forwarded-user": "ceo@halcyon.test" } });
    const arrival = await lastArrival(app.url);
    assert.equal(arrival.verdict, "none");
    assert.equal(arrival.caller, undefined);
  });

  test("without a key set every call is answered and stays unverified", async () => {
    const { status } = await call(bare.url, "/api/orders", { headers: { "x-ianua-assertion": assertion({}) } });
    const arrival = await lastArrival(bare.url);
    assert.equal(status, 200);
    assert.equal(arrival.verdict, "unverified");
    assert.equal(arrival.reason, "no key set");
  });

  test("arrivals never hold a credential", async () => {
    const token = assertion({});
    await call(app.url, "/api/orders?status=booked&access_token=leak-me", {
      headers: { "x-ianua-assertion": token, authorization: "Bearer bearer-value", cookie: "session=cookie-value" },
    });
    const text = JSON.stringify((await call(app.url, "/_demo/arrivals")).body);
    for (const secret of [token, token.split(".")[2], "bearer-value", "cookie-value", "leak-me"]) {
      assert.ok(!text.includes(secret), `arrivals leaked ${secret.slice(0, 12)}`);
    }
    assert.equal((await lastArrival(app.url)).query, "status=booked");
  });
});

describe("hooks", () => {
  test("a delivery is answered 204 and listed without its signature", async () => {
    const answer = await fetch(`${app.url}/hooks/ianua/production`, {
      method: "POST",
      headers: { "content-type": "application/json", "webhook-id": "msg_1", "webhook-signature": "v1,signature-value", authorization: "Bearer hook-bearer" },
      body: JSON.stringify({ type: "agents.run_held_at_spend", data: { run: "r1", api_key: "key-value" } }),
    });
    const { body } = await call(app.url, "/_demo/hooks");
    const text = JSON.stringify(body);
    assert.equal(answer.status, 204);
    assert.equal(body.hooks[0].event_type, "agents.run_held_at_spend");
    assert.equal(body.hooks[0].signature_present, true);
    assert.ok(!text.includes("signature-value") && !text.includes("hook-bearer") && !text.includes("key-value"));
  });

  test("a delivery that is not JSON is refused", async () => {
    const answer = await fetch(`${app.url}/hooks/ianua/notifications/`, { method: "POST", body: "not json" });
    assert.equal(answer.status, 400);
  });
});

describe("reset", () => {
  test("reset restores the data and clears arrivals and hooks", async () => {
    await call(app.url, "/api/refunds", { method: "POST", body: { order_id: "HF-24800", amount_eur: 5, reason: "goodwill" } });
    await call(app.url, "/api/notices", { method: "POST", body: { shipment_id: "SH-7301", message: "hello" } });
    await call(app.url, "/hooks/ianua/production", { method: "POST", body: { type: "x" } });
    await call(app.url, "/_demo/reset", { method: "POST" });
    assert.equal((await call(app.url, "/api/refunds")).body.count, 2);
    assert.equal((await call(app.url, "/api/notices")).body.count, 0);
    assert.equal((await call(app.url, "/_demo/arrivals")).body.count, 2);
    assert.equal((await call(app.url, "/_demo/hooks")).body.count, 0);
  });
});
