// Halcyon Freight's internal API: orders, shipments, customers, refunds,
// invoice drafts and reports, served behind the ianua gateway. Every
// request is checked for the gateway's signed assertion and kept in a
// short arrivals list the presenter's app reads from `/_demo/arrivals`.
// Webhooks and notification posts from ianua land at `/hooks/ianua/{name}`
// and are listed at `/_demo/hooks`.
//
// Settings: PORT (57100), HOST (127.0.0.1), HALCYON_JWKS_URL (the tenant's
// published assertion keys), HALCYON_ASSERTION_AUDIENCE and
// HALCYON_ASSERTION_ISSUER (held to when set).

import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

import { KeySet, checkAssertion } from "./assertion.mjs";
import { hourOf, startingData } from "./data.mjs";
import * as handlers from "./handlers.mjs";
import { hookDelivery } from "./hooks.mjs";

/** How many arrivals and hook deliveries are kept. */
const KEPT = 100;

/** The largest API request body read, in bytes. */
const BODY_LIMIT = 64 * 1024;

/** The largest hook delivery read, in bytes. */
const HOOK_BODY_LIMIT = 256 * 1024;

/** The query parameters an arrival shows; anything else is left out. */
const SHOWN_QUERY = new Set(["status", "customer"]);

/** The header the gateway sends its signed identity in. */
const ASSERTION_HEADER = "x-ianua-assertion";

/** The header carrying the gateway's reference for the request. */
const CORRELATION_HEADER = "x-ianua-correlation-id";

/** Where ianua's webhooks and notification posts are delivered. */
const HOOK_PATH = /^\/hooks\/ianua\/(?<name>[A-Za-z0-9_-]{1,64})$/;

const ROUTES = [
  ["GET", "/api/orders", handlers.listOrders],
  ["GET", "/api/orders/:id", handlers.showOrder],
  ["GET", "/api/shipments", handlers.listShipments],
  ["GET", "/api/shipments/:id", handlers.showShipment],
  ["POST", "/api/shipments/:id/notify-customer", handlers.notifyCustomer],
  ["GET", "/api/notices", handlers.listNotices],
  ["POST", "/api/notices", handlers.createNotice],
  ["GET", "/api/customers", handlers.listCustomers],
  ["GET", "/api/customers/:id", handlers.showCustomer],
  ["GET", "/api/refunds", handlers.listRefunds],
  ["POST", "/api/refunds", handlers.createRefund],
  ["GET", "/api/invoices/drafts", handlers.listDrafts],
  ["POST", "/api/invoices/drafts", handlers.createDraft],
  ["GET", "/reports/on-time", handlers.onTimeReport],
  ["GET", "/reports/revenue", handlers.revenueReport],
].map(([method, pattern, handle]) => ({ method, pattern: compiled(pattern), handle }));

/** `pattern` with `:name` segments as a regular expression. */
function compiled(pattern) {
  const source = pattern.replace(/:([a-z]+)/g, "(?<$1>[A-Za-z0-9-]+)");
  return new RegExp(`^${source}$`);
}

/** `path` without a trailing slash, so `/api/orders/` reads as `/api/orders`. */
function normalized(path) {
  return path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path;
}

/** The query of `url` keeping only the parameters an arrival may show. */
function shownQuery(url) {
  const shown = [...url.searchParams].filter(([key]) => SHOWN_QUERY.has(key));
  return shown.length ? new URLSearchParams(shown).toString() : null;
}

/** `list` with `entry` first, cut to the newest [`KEPT`]. */
function kept(list, entry) {
  list.unshift(entry);
  list.length = Math.min(list.length, KEPT);
}

/** The demo's mutable state, and what restores it. */
class Demo {
  arrivals = [];
  hooks = [];
  names = new Map();

  /** A demo whose data counts back from `today`. */
  constructor(today) {
    this.today = today;
    this.reset();
  }

  /** Restores the starting data and clears arrivals and hooks. Names stay. */
  reset() {
    this.state = startingData(this.today);
    this.arrivals = [];
    this.hooks = [];
  }
}

/** A request refused before it reaches a handler. */
class RequestError extends Error {
  /** A refusal with `status` and `message`. */
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** The JSON body of `request` up to `limit` bytes, `undefined` when empty. */
async function bodyOf(request, limit = BODY_LIMIT) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) throw new RequestError(413, "body too large");
    chunks.push(chunk);
  }
  if (size === 0) return undefined;
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new RequestError(400, "body is not JSON");
  }
}

/** Writes `body` as JSON with `status`, plus `extra` headers. */
function send(response, status, body, extra = {}) {
  const text = body === undefined ? "" : JSON.stringify(body);
  response.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...extra });
  response.end(text);
}

/** The `{status, body}` of a refusal `error`. */
function refused(error) {
  if (error instanceof RequestError) return { status: error.status, body: { error: error.message } };
  console.error(`internal error: ${error?.message ?? "unknown"}`);
  return { status: 500, body: { error: "internal error" } };
}

/** The route `method` and `path` reach, with its parameters, or why none does. */
function routed(method, path) {
  const matches = ROUTES.map((route) => ({ route, found: route.pattern.exec(path) })).filter((m) => m.found);
  if (matches.length === 0) return { status: 404 };
  const match = matches.find((m) => m.route.method === method);
  if (!match) return { status: 405 };
  return { handle: match.route.handle, params: match.found.groups ?? {} };
}

/** The answer to an API request, as `{status, body}`. */
async function apiAnswer(request, url, demo, identity) {
  const route = routed(request.method, normalized(url.pathname));
  if (!route.handle) return { status: route.status, body: { error: route.status === 404 ? "not found" : "method not allowed" } };
  const body = request.method === "POST" ? await bodyOf(request) : undefined;
  return route.handle({ state: demo.state, params: route.params, query: url.searchParams, body, identity });
}

/** The arrival kept for a request that reached the API. */
function arrivalOf(request, url, status, identity, startedAt) {
  const correlation = request.headers[CORRELATION_HEADER];
  return {
    at: new Date(startedAt).toISOString(),
    method: request.method,
    path: url.pathname,
    query: shownQuery(url),
    status,
    duration_ms: Date.now() - startedAt,
    correlation_id: typeof correlation === "string" ? correlation.slice(0, 64) : null,
    ...identity,
  };
}

/** How a verdict reads in a log line. */
function verdictText(arrival) {
  if (arrival.verdict === "verified") return `verified ${arrival.caller.kind} ${arrival.caller.subject}`;
  if (arrival.verdict === "unverified") return `unverified (${arrival.reason})`;
  return "none";
}

/** Serves one API request, keeping and logging its arrival. Never logs a credential. */
async function serveApi(request, response, url, context) {
  const startedAt = Date.now();
  const identity = await checkAssertion(request.headers[ASSERTION_HEADER], context.keys, context.expected, context.demo.names);
  const result = await apiAnswer(request, url, context.demo, identity).catch(refused);
  send(response, result.status, result.body);
  const arrival = arrivalOf(request, url, result.status, identity, startedAt);
  kept(context.demo.arrivals, arrival);
  console.log(`${arrival.method} ${arrival.path} ${arrival.status} ${verdictText(arrival)}`);
}

/** Receives one webhook or notification post from ianua and records it. */
async function serveHook(request, response, name, demo) {
  if (request.method !== "POST") return send(response, 405, { error: "method not allowed" });
  const result = await bodyOf(request, HOOK_BODY_LIMIT).then((body) => ({ body }), refused);
  if (result.status) return send(response, result.status, result.body);
  const delivery = hookDelivery(name, request.headers, result.body);
  kept(demo.hooks, delivery);
  console.log(`POST /hooks/ianua/${name} 204 ${delivery.event_type ?? "no event type"} signature ${delivery.signature_present ? "present" : "absent"}`);
  return send(response, 204);
}

/** Headers that let the presenter's app on another local port read the demo endpoints. */
const DEMO_CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type",
};

/** Sets the display names shown for known subject ids, from `{id: name}`. */
async function setNames(request, demo) {
  const body = await bodyOf(request);
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new RequestError(422, "send an object of id to name");
  for (const [id, name] of Object.entries(body)) {
    if (typeof name === "string" && name.length <= 120) demo.names.set(id, name);
  }
  return { status: 200, body: { names: Object.fromEntries(demo.names) } };
}

/** The answer to a request for a demo endpoint. */
async function demoAnswer(request, path, demo) {
  const call = `${request.method} ${path}`;
  if (request.method === "OPTIONS") return { status: 204 };
  if (call === "GET /_demo/arrivals") return { status: 200, body: { count: demo.arrivals.length, arrivals: demo.arrivals } };
  if (call === "GET /_demo/hooks") return { status: 200, body: { count: demo.hooks.length, hooks: demo.hooks } };
  if (call === "GET /_demo/names") return { status: 200, body: { names: Object.fromEntries(demo.names) } };
  if (call === "POST /_demo/names") return setNames(request, demo);
  if (call !== "POST /_demo/reset") return { status: 404, body: { error: "not found" } };
  demo.reset();
  return { status: 200, body: { reset: true } };
}

/** Serves a demo endpoint: never kept as an arrival. */
async function serveDemo(request, response, path, demo) {
  const result = await demoAnswer(request, path, demo).catch(refused);
  send(response, result.status, result.body, DEMO_CORS);
}

/** The request listener of the app. */
function listener(context) {
  return async (request, response) => {
    const url = new URL(request.url, "http://halcyon.internal");
    const path = normalized(url.pathname);
    if (path === "/health" || path === "/healthz") return send(response, 200, { status: "ok", service: "halcyon-freight" });
    if (path.startsWith("/_demo/")) return serveDemo(request, response, path, context.demo);
    const hook = HOOK_PATH.exec(path);
    if (hook) return serveHook(request, response, hook.groups.name, context.demo);
    return serveApi(request, response, url, context);
  };
}

/**
 * Starts the app on `port` and resolves to `{server, url, demo}`. `jwksUrl`
 * is the tenant's published assertion key set; `audience` and `issuer`
 * are held to when given.
 */
export function start({ port = 57100, host = "127.0.0.1", jwksUrl, audience, issuer, now = Date.now() } = {}) {
  const context = {
    keys: new KeySet(jwksUrl),
    expected: { audience: audience || null, issuer: issuer || null },
    demo: new Demo(hourOf(now)),
  };
  const server = createServer(listener(context));
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const { port: bound } = server.address();
      resolve({ server, url: `http://127.0.0.1:${bound}`, demo: context.demo });
    });
  });
}

/** Starts the app from its environment and stops it cleanly on a signal. */
async function main() {
  const { server, url } = await start({
    port: Number(process.env.PORT ?? 57100),
    host: process.env.HOST ?? "127.0.0.1",
    jwksUrl: process.env.HALCYON_JWKS_URL,
    audience: process.env.HALCYON_ASSERTION_AUDIENCE,
    issuer: process.env.HALCYON_ASSERTION_ISSUER,
  });
  const keys = process.env.HALCYON_JWKS_URL ? "checking assertions" : "no key set configured, assertions stay unverified";
  console.log(`Halcyon Freight API on ${url}, ${keys}`);
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => server.close(() => process.exit(0)));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) await main();
