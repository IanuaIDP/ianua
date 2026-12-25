// What each Halcyon endpoint answers. A handler takes the request's
// context and gives back `{status, body}`; it never sees a header, so it
// cannot leak one. Who asked comes only from the checked assertion.

import { VAT_RATES, cents } from "./data.mjs";

/** An answer with `status` and a JSON `body`. */
function answer(status, body) {
  return { status, body };
}

/** A refusal with `status` and a plain message. */
function refusal(status, message) {
  return answer(status, { error: message });
}

/** Who asked, as a mutation records it: never more than the assertion said. */
function requester(identity) {
  if (identity.verdict !== "verified") return { verdict: identity.verdict };
  const { subject, kind, name, agent, acting_for, acting_for_name } = identity.caller;
  return { verdict: "verified", subject, kind, name, agent, acting_for, acting_for_name };
}

/** Whether `customer` (an id or part of a name) matches `record`. */
function customerMatches(record, customer) {
  if (!customer) return true;
  const wanted = customer.toLowerCase();
  return record.customer_id.toLowerCase() === wanted || (record.customer_name ?? "").toLowerCase().includes(wanted);
}

/** The orders, filtered by `?status=` and `?customer=`. */
export function listOrders({ state, query }) {
  const status = query.get("status");
  const orders = state.orders.filter((o) => (!status || o.status === status) && customerMatches(o, query.get("customer")));
  return answer(200, { count: orders.length, orders });
}

/** One order with its shipment and refunds. */
export function showOrder({ state, params }) {
  const order = state.orders.find((o) => o.id === params.id);
  if (!order) return refusal(404, `no order ${params.id}`);
  const shipment = state.shipments.find((s) => s.order_id === order.id);
  const refunds = state.refunds.filter((r) => r.order_id === order.id);
  return answer(200, { ...order, shipment_id: shipment?.id ?? null, refunds });
}

/** The shipments, filtered by `?status=` and `?customer=`. */
export function listShipments({ state, query }) {
  const status = query.get("status");
  const named = state.shipments.map((s) => ({ ...s, customer_name: customerName(state, s.customer_id) }));
  const shipments = named.filter((s) => (!status || s.status === status) && customerMatches(s, query.get("customer")));
  return answer(200, { count: shipments.length, shipments });
}

/** The name of customer `id`. */
function customerName(state, id) {
  return state.customers.find((c) => c.id === id)?.name ?? null;
}

/** One shipment. */
export function showShipment({ state, params }) {
  const shipment = state.shipments.find((s) => s.id === params.id);
  if (!shipment) return refusal(404, `no shipment ${params.id}`);
  return answer(200, { ...shipment, customer_name: customerName(state, shipment.customer_id) });
}

/** Records a notice to the customer of the shipment in the path. */
export function notifyCustomer({ state, params, body, identity }) {
  return recordNotice(state, params.id, body, identity);
}

/** Records a notice to the customer of the shipment `body.shipment_id`. */
export function createNotice({ state, body, identity }) {
  return recordNotice(state, typeof body?.shipment_id === "string" ? body.shipment_id : "", body, identity);
}

/** Every customer notice, newest first. */
export function listNotices({ state }) {
  const notices = state.shipments.flatMap((s) => s.notices).sort((a, b) => b.sent_at.localeCompare(a.sent_at));
  return answer(200, { count: notices.length, notices });
}

/** Records a notice to the customer of shipment `id` and returns it. */
function recordNotice(state, id, body, identity) {
  const shipment = state.shipments.find((s) => s.id === id);
  if (!shipment) return refusal(404, `no shipment ${id || "named"}`);
  const message = typeof body?.message === "string" ? body.message.trim() : "";
  if (!message) return refusal(422, "message must be a non-empty string");
  if (message.length > 1000) return refusal(422, "message must be at most 1000 characters");
  const customer = state.customers.find((c) => c.id === shipment.customer_id);
  const notice = {
    id: `NT-${shipment.id.slice(3)}-${shipment.notices.length + 1}`,
    shipment_id: shipment.id,
    order_id: shipment.order_id,
    to: { customer: customer.name, contact: customer.contact_name, email: customer.contact_email },
    message,
    sent_at: new Date().toISOString(),
    sent_by: requester(identity),
  };
  shipment.notices.push(notice);
  return answer(201, notice);
}

/** The customers. */
export function listCustomers({ state }) {
  return answer(200, { count: state.customers.length, customers: state.customers });
}

/** One customer with a summary of their orders. */
export function showCustomer({ state, params }) {
  const customer = state.customers.find((c) => c.id === params.id);
  if (!customer) return refusal(404, `no customer ${params.id}`);
  const orders = state.orders.filter((o) => o.customer_id === customer.id);
  const byStatus = Object.fromEntries(["booked", "in_transit", "delivered", "invoiced"].map((s) => [s, orders.filter((o) => o.status === s).length]));
  return answer(200, { ...customer, orders: { total: orders.length, by_status: byStatus, recent: orders.slice(0, 5).map((o) => o.id) } });
}

/** The refunds, newest first. */
export function listRefunds({ state }) {
  const refunds = [...state.refunds].reverse();
  return answer(200, { count: refunds.length, refunds });
}

/** How much of `order` has been refunded so far. */
function refundedOf(state, order) {
  return state.refunds.filter((r) => r.order_id === order.id).reduce((sum, r) => sum + r.amount_eur, 0);
}

/** Records a refund, refused for an unknown order or past what is left to refund. */
export function createRefund({ state, body, identity }) {
  const order = state.orders.find((o) => o.id === body?.order_id);
  if (!order) return refusal(422, `no order ${body?.order_id ?? "named"}`);
  const amount = body.amount_eur;
  if (typeof amount !== "number" || !Number.isFinite(amount) || amount <= 0) return refusal(422, "amount_eur must be a positive number");
  const reason = typeof body.reason === "string" ? body.reason.trim() : "";
  if (!reason) return refusal(422, "reason must be a non-empty string");
  const left = cents(order.amount_eur - refundedOf(state, order));
  if (cents(amount) > left) return refusal(422, `amount_eur ${cents(amount)} exceeds what is left to refund on ${order.id} (${left} of ${order.amount_eur})`);
  const refund = {
    id: `RF-${String(state.counters.refund++).padStart(4, "0")}`,
    order_id: order.id,
    amount_eur: cents(amount),
    reason,
    requested_by: requester(identity),
    created_at: new Date().toISOString(),
  };
  state.refunds.push(refund);
  return answer(201, refund);
}

/** The drafted invoices, newest first. */
export function listDrafts({ state }) {
  const drafts = [...state.drafts].reverse();
  return answer(200, { count: drafts.length, drafts });
}

/** The lines of an invoice for `order`: line haul and fuel surcharge. */
function invoiceLines(order) {
  const lineHaul = cents(order.amount_eur / 1.085);
  return [
    { description: `Line haul ${order.lane} (${order.mode}, ${order.pallets} pallets)`, amount_eur: lineHaul },
    { description: "Fuel surcharge 8.5%", amount_eur: cents(order.amount_eur - lineHaul) },
  ];
}

/** Drafts an invoice for a delivered order; one draft per order. */
export function createDraft({ state, body, identity }) {
  const order = state.orders.find((o) => o.id === body?.order_id);
  if (!order) return refusal(422, `no order ${body?.order_id ?? "named"}`);
  if (order.status === "invoiced") return refusal(409, `${order.id} is already invoiced`);
  if (order.status !== "delivered") return refusal(422, `${order.id} is ${order.status} and cannot be invoiced before delivery`);
  const existing = state.drafts.find((d) => d.order_id === order.id);
  if (existing) return answer(200, existing);
  const draft = draftFor(state, order, identity);
  state.drafts.push(draft);
  return answer(201, draft);
}

/** A new draft invoice for `order`, VAT at the customer's country's rate. */
function draftFor(state, order, identity) {
  const customer = state.customers.find((c) => c.id === order.customer_id);
  const lines = invoiceLines(order);
  const net = cents(lines.reduce((sum, l) => sum + l.amount_eur, 0));
  const rate = VAT_RATES[customer.country] ?? 0;
  const vat = cents((net * rate) / 100);
  return {
    id: `INV-D-${state.counters.draft++}`,
    order_id: order.id,
    customer: { id: customer.id, name: customer.name, country: customer.country },
    lines,
    net_eur: net,
    vat_rate_percent: rate,
    vat_eur: vat,
    total_eur: cents(net + vat),
    currency: "EUR",
    status: "draft",
    drafted_at: new Date().toISOString(),
    drafted_by: requester(identity),
  };
}

/** The on-time delivery rate of each lane, worst first. */
export function onTimeReport({ state }) {
  const lanes = new Map();
  for (const order of state.orders.filter((o) => o.delivered_on_time !== null)) {
    const lane = lanes.get(order.lane) ?? { lane: order.lane, deliveries: 0, on_time: 0 };
    lane.deliveries += 1;
    lane.on_time += order.delivered_on_time ? 1 : 0;
    lanes.set(order.lane, lane);
  }
  const rows = [...lanes.values()].map((l) => ({ ...l, on_time_rate_percent: cents((l.on_time / l.deliveries) * 100) }));
  rows.sort((a, b) => a.on_time_rate_percent - b.on_time_rate_percent);
  const deliveries = rows.reduce((sum, r) => sum + r.deliveries, 0);
  const onTime = rows.reduce((sum, r) => sum + r.on_time, 0);
  return answer(200, { overall_rate_percent: cents((onTime / deliveries) * 100), deliveries, lanes: rows });
}

/** The months `YYYY-MM` of the last six, oldest first, ending with `today`'s. */
function lastSixMonths(today) {
  return Array.from({ length: 6 }, (_, back) => {
    const month = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - (5 - back), 1));
    return month.toISOString().slice(0, 7);
  });
}

/**
 * Revenue by month over the last six months: delivered and invoiced orders,
 * recognised when delivered, less refunds. Orders still moving are not yet
 * revenue.
 */
export function revenueReport({ state }) {
  const months = lastSixMonths(state.today);
  const earned = state.orders.filter((o) => o.status === "delivered" || o.status === "invoiced");
  const rows = months.map((month) => {
    const orders = earned.filter((o) => o.booked_at.startsWith(month));
    const refunds = state.refunds.filter((r) => r.created_at.startsWith(month));
    const gross = cents(orders.reduce((sum, o) => sum + o.amount_eur, 0));
    const refunded = cents(refunds.reduce((sum, r) => sum + r.amount_eur, 0));
    return { month, orders: orders.length, gross_eur: gross, refunds_eur: refunded, net_eur: cents(gross - refunded) };
  });
  return answer(200, { currency: "EUR", months: rows });
}
