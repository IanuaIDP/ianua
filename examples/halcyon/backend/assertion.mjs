// The check Halcyon makes of `x-ianua-assertion`, the signed identity the
// ianua gateway sends with every request it lets through. It mirrors the
// check the docs ask of any app behind the gateway: a compact JWT typed
// `ianua-assertion+jwt`, signed ES256 by a key in the tenant's published
// assertion key set, its times holding. Only then is the caller believed.

import { createPublicKey, verify } from "node:crypto";

/** The type an assertion carries, so no access token passes for one. */
const ASSERTION_TYPE = "ianua-assertion+jwt";

/** The one algorithm the gateway signs assertions with. */
const ALGORITHM = "ES256";

/** How far this app's clock may be from the gateway's, in seconds. */
const SKEW_SECONDS = 30;

/** How long a fetched key set is kept before it is asked again. */
const KEPT_MS = 60_000;

/** The shortest gap between two refetches caused by an unknown key. */
const REFETCH_GAP_MS = 5_000;

/** How long a key set fetch may take. */
const FETCH_TIMEOUT_MS = 3_000;

/** A failed check, with the reason shown in the arrivals list. */
class Unverified extends Error {}

/**
 * The tenant's published key set at `url`, fetched at most once a minute,
 * and once more when an assertion names a key the kept set lacks.
 */
export class KeySet {
  #url;
  #kept = null;
  #keptAt = 0;
  #pending = null;

  /** A key set read from `url`, or none when `url` is empty. */
  constructor(url) {
    this.#url = url || null;
  }

  /** Whether a key set is configured at all. */
  get configured() {
    return this.#url !== null;
  }

  /** The key named `kid`, refetching once if the kept set lacks it. */
  async key(kid) {
    const set = await this.#current(false);
    const found = set.get(kid);
    if (found) return found;
    if (Date.now() - this.#keptAt < REFETCH_GAP_MS) throw new Unverified(`unknown key ${kid}`);
    const fresh = await this.#current(true);
    const again = fresh.get(kid);
    if (!again) throw new Unverified(`unknown key ${kid}`);
    return again;
  }

  /** The kept set, fetched when stale or when `force` asks. */
  async #current(force) {
    if (!force && this.#kept && Date.now() - this.#keptAt < KEPT_MS) return this.#kept;
    this.#pending ??= this.#fetch().finally(() => {
      this.#pending = null;
    });
    return this.#pending;
  }

  /** The key set fetched afresh, as ES256 public keys by id. */
  async #fetch() {
    let answer;
    try {
      answer = await fetch(this.#url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    } catch {
      throw new Unverified("key set unreachable");
    }
    if (!answer.ok) throw new Unverified(`key set answered ${answer.status}`);
    const body = await answer.json().catch(() => null);
    if (!Array.isArray(body?.keys)) throw new Unverified("key set lists no keys");
    this.#kept = keysById(body.keys);
    this.#keptAt = Date.now();
    return this.#kept;
  }
}

/** The P-256 signing keys of `jwks`, by key id. Other keys are skipped. */
function keysById(jwks) {
  const keys = new Map();
  for (const jwk of jwks) {
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.kid !== "string") continue;
    if (jwk.alg && jwk.alg !== ALGORITHM) continue;
    try {
      keys.set(jwk.kid, createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" }));
    } catch {
      continue;
    }
  }
  return keys;
}

/** `part`, base64url, read as JSON. */
function decoded(part) {
  try {
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    throw new Unverified("a part does not read");
  }
}

/** The header of `head`, refused unless it is an ES256 assertion naming a key. */
function checkedHeader(head) {
  const header = decoded(head);
  if (header.alg !== ALGORITHM) throw new Unverified(`signed with ${header.alg ?? "nothing"}, not ${ALGORITHM}`);
  if (header.typ !== ASSERTION_TYPE) throw new Unverified(`typed ${header.typ ?? "nothing"}, not ${ASSERTION_TYPE}`);
  if (typeof header.kid !== "string") throw new Unverified("names no key");
  return header;
}

/** Refuses claims whose times, issuer or audience do not hold. */
function checkClaims(claims, expected, nowSeconds) {
  if (typeof claims.exp !== "number") throw new Unverified("carries no expiry");
  if (claims.exp + SKEW_SECONDS < nowSeconds) throw new Unverified("expired");
  if (typeof claims.nbf === "number" && claims.nbf - SKEW_SECONDS > nowSeconds) throw new Unverified("not valid yet");
  if (typeof claims.iat === "number" && claims.iat - SKEW_SECONDS > nowSeconds) throw new Unverified("issued in the future");
  if (expected.issuer && claims.iss !== expected.issuer) throw new Unverified("issued by another issuer");
  if (expected.audience && claims.aud !== expected.audience) throw new Unverified("meant for another service");
}

/** Who verified `claims` name, as an arrival shows it. */
function callerOf(claims, names) {
  const caller = {
    subject: claims.sub,
    kind: claims.kind === "agent" ? "agent" : claims.kind === "user" ? "person" : claims.kind,
    tenant: claims.tid,
    correlation_id: claims.cid,
    roles: claims.roles ?? [],
    permissions: claims.permissions ?? [],
  };
  if (claims.kind === "agent") {
    caller.agent = claims.act;
    caller.acting_for = claims.obo;
    caller.delegation = claims.jti;
  }
  const name = names.get(claims.kind === "agent" ? claims.act : claims.sub);
  if (name) caller.name = name;
  const onBehalf = claims.kind === "agent" ? names.get(claims.sub) : undefined;
  if (onBehalf) caller.acting_for_name = onBehalf;
  return caller;
}

/**
 * What the app makes of the assertion `token`: `{verdict: "none"}`,
 * `{verdict: "unverified", reason}` or `{verdict: "verified", caller}`.
 * `expected` holds the optional issuer and audience to hold it to, and
 * `names` maps known subject ids to display names.
 */
export async function checkAssertion(token, keys, expected, names) {
  if (!token) return { verdict: "none" };
  if (!keys.configured) return { verdict: "unverified", reason: "no key set" };
  try {
    const claims = await verified(token, keys, expected);
    return { verdict: "verified", caller: callerOf(claims, names) };
  } catch (error) {
    if (error instanceof Unverified) return { verdict: "unverified", reason: error.message };
    return { verdict: "unverified", reason: "could not be checked" };
  }
}

/** The claims of `token` once its type, key, signature and times hold. */
async function verified(token, keys, expected) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Unverified("not a compact JWT");
  const [head, body, signature] = parts;
  const header = checkedHeader(head);
  const key = await keys.key(header.kid);
  if (!signatureHolds(`${head}.${body}`, signature, key)) throw new Unverified("bad signature");
  const claims = decoded(body);
  checkClaims(claims, expected, Math.floor(Date.now() / 1000));
  return claims;
}

/** Whether `signature`, base64url in the JOSE shape, signs `signed` with `key`. */
function signatureHolds(signed, signature, key) {
  try {
    return verify("sha256", Buffer.from(signed), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}
