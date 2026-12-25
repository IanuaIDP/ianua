// What a webhook or notification post from ianua is kept as: when it came,
// the hook's name, the event type the body names, and a short summary.
// Header values are never kept, except the delivery id; for a signature
// only its presence is noted. Fields whose names look secret are redacted.

/** Header names that carry a delivery signature. */
const SIGNATURE_HEADERS = ["webhook-signature", "x-ianua-signature", "x-signature"];

/** Field names whose values never reach the summary. */
const SECRET_FIELD = /token|secret|password|signature|authorization|cookie|api[_-]?key/i;

/** How long a summary's preview may be. */
const PREVIEW_LENGTH = 240;

/** How deep the redaction walks into a body. */
const DEPTH = 6;

/** The event type `body` names, if any. */
function eventTypeOf(body) {
  if (!body || typeof body !== "object") return null;
  const named = body.type ?? body.event_type ?? body.event ?? body.data?.type;
  return typeof named === "string" ? named.slice(0, 120) : null;
}

/** `value` with every secret-looking field replaced by `[redacted]`. */
function redacted(value, depth = 0) {
  if (depth > DEPTH || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => redacted(item, depth + 1));
  return Object.fromEntries(
    Object.entries(value).map(([key, inner]) => [key, SECRET_FIELD.test(key) ? "[redacted]" : redacted(inner, depth + 1)]),
  );
}

/** A short summary of `body`: its top-level fields and a cut preview. */
function summaryOf(body) {
  if (body === undefined) return { fields: [], preview: "" };
  const fields = body && typeof body === "object" && !Array.isArray(body) ? Object.keys(body).slice(0, 20) : [];
  const text = JSON.stringify(redacted(body));
  const preview = text.length > PREVIEW_LENGTH ? `${text.slice(0, PREVIEW_LENGTH)}...` : text;
  return { fields, preview };
}

/** The record of one delivery to the hook `name`. */
export function hookDelivery(name, headers, body) {
  const id = headers["webhook-id"];
  return {
    at: new Date().toISOString(),
    name,
    event_type: eventTypeOf(body),
    delivery_id: typeof id === "string" ? id.slice(0, 120) : null,
    signature_present: SIGNATURE_HEADERS.some((header) => header in headers),
    summary: summaryOf(body),
  };
}
