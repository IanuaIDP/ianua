// The starting data of Halcyon Freight: customers, orders, shipments and
// past refunds. Everything is built from literals and one fixed seed, so
// every start in the same hour shows the same numbers. Dates count back from
// the hour the app starts, so the data always looks current.

const SEED = 24817;
const DAY_MS = 86_400_000;

const CUSTOMERS = [
  ["Vandermeer Bloemen BV", "Sanne de Vries", "NL", "Aalsmeer"],
  ["Lombardi Ceramiche SpA", "Giulia Ferraro", "IT", "Sassuolo"],
  ["Kessler Maschinenbau GmbH", "Jonas Weber", "DE", "Stuttgart"],
  ["Moreau & Fils Brasserie NV", "Lotte Peeters", "BE", "Ghent"],
  ["Atelier Duval SARL", "Camille Rousseau", "FR", "Lyon"],
  ["Nordvik Seafood AS", "Ingrid Solberg", "NO", "Bergen"],
  ["Kowalski Meble Sp. z o.o.", "Marta Nowak", "PL", "Poznan"],
  ["Alpenmilch Tirol GmbH", "Lukas Gruber", "AT", "Innsbruck"],
  ["Herrera Aceites SL", "Lucia Martin", "ES", "Jaen"],
  ["Svensson Papper AB", "Erik Lindqvist", "SE", "Gavle"],
  ["Bohemia Sklo s.r.o.", "Tereza Dvorakova", "CZ", "Liberec"],
  ["Hansen Windparts ApS", "Mette Kristensen", "DK", "Esbjerg"],
  ["Officine Brenta Srl", "Marco Bianchi", "IT", "Padua"],
  ["Rheinfeld Pharma GmbH", "Anna Schneider", "DE", "Mannheim"],
  ["Van Dijk Agrifood BV", "Pieter Bakker", "NL", "Venlo"],
  ["Lusitano Cortica Lda", "Ines Carvalho", "PT", "Porto"],
  ["Helvetia Prazision AG", "Nina Keller", "CH", "Basel"],
  ["Galway Bay Organics Ltd", "Aoife Byrne", "IE", "Galway"],
  ["Danubia Textil Kft", "Peter Nagy", "HU", "Gyor"],
  ["Laakso Puutuote Oy", "Aino Virtanen", "FI", "Tampere"],
  ["Ardennes Chocolaterie SRL", "Julien Lambert", "BE", "Namur"],
  ["Garonne Vins SAS", "Hugo Lefevre", "FR", "Bordeaux"],
  ["Schwarzwald Uhren KG", "Sophie Fischer", "DE", "Freiburg"],
  ["Adriatica Pesca Srl", "Francesca Greco", "IT", "Ancona"],
  ["Povazie Komponenty s.r.o.", "Martin Horvath", "SK", "Zilina"],
  ["Baltic Amber Works UAB", "Ruta Kazlauskiene", "LT", "Klaipeda"],
  ["Iberia Solar Componentes SA", "Pablo Ruiz", "ES", "Zaragoza"],
  ["Elbe Kaffee Rosterei GmbH", "Leon Hoffmann", "DE", "Hamburg"],
  ["Zeeland Mosselen BV", "Femke Jansen", "NL", "Yerseke"],
  ["Provence Herbes SAS", "Chloe Girard", "FR", "Avignon"],
];

const TIERS = ["platinum", "gold", "silver", "silver", "bronze"];

/** Standard VAT rates in percent, by the customer's country. */
export const VAT_RATES = {
  AT: 20, BE: 21, CH: 8.1, CZ: 21, DE: 19, DK: 25, ES: 21, FI: 25.5, FR: 20,
  HU: 27, IE: 23, IT: 22, LT: 21, NL: 21, NO: 25, PL: 23, PT: 23, SE: 25, SK: 23,
};

const LANES = [
  { from: "Rotterdam", to: "Milan", base: 2650, days: 3, via: "Gotthard" },
  { from: "Antwerp", to: "Munich", base: 1890, days: 2, via: "A3" },
  { from: "Hamburg", to: "Vienna", base: 2240, days: 2, via: "A9" },
  { from: "Rotterdam", to: "Lyon", base: 1980, days: 2, via: "A31" },
  { from: "Venlo", to: "Warsaw", base: 2120, days: 3, via: "A2" },
  { from: "Genoa", to: "Zurich", base: 1460, days: 1, via: "Gotthard" },
  { from: "Rotterdam", to: "Barcelona", base: 3180, days: 4, via: "A7" },
  { from: "Duisburg", to: "Prague", base: 1720, days: 2, via: "A17" },
  { from: "Antwerp", to: "Madrid", base: 3420, days: 4, via: "AP-1" },
  { from: "Hamburg", to: "Copenhagen", base: 1350, days: 1, via: "E45" },
  { from: "Verona", to: "Rotterdam", base: 2710, days: 3, via: "Brenner" },
  { from: "Le Havre", to: "Basel", base: 1640, days: 2, via: "A36" },
];

const MODES = [
  { mode: "FTL", factor: 1 },
  { mode: "LTL", factor: 0.45 },
  { mode: "Reefer", factor: 1.25 },
];

const CARRIERS = ["Halcyon fleet", "Polder Trucking", "Alpentrans", "Vistula Haulage"];

const DELAYS = [
  {
    lane: 0, mode: "FTL", hours: 30, location: "Rotterdam, Maasvlakte customs",
    reason: "customs_hold",
    detail: "Customs hold at Rotterdam: the export declaration is under a documentary check.",
  },
  {
    lane: 10, mode: "FTL", hours: 11, location: "Brenner pass, A22 rest area",
    reason: "driver_hours_exceeded",
    detail: "Driver hours exceeded at Brenner: the driver must take an 11 hour rest before going on.",
  },
  {
    lane: 4, mode: "LTL", hours: 20, location: "Venlo hub",
    reason: "missing_cmr",
    detail: "Missing CMR document: the consignment note was not signed at loading and must be reissued.",
  },
  {
    lane: 8, mode: "FTL", hours: 36, location: "Antwerp, Deurganck terminal",
    reason: "port_congestion",
    detail: "Port congestion Antwerp: container pickup is queued behind two late vessels.",
  },
  {
    lane: 2, mode: "Reefer", hours: 16, location: "Nuremberg service point",
    reason: "reefer_unit_fault",
    detail: "Reefer unit fault: the cooling unit raised an alarm and the load is moving to a spare trailer.",
  },
  {
    lane: 5, mode: "Reefer", hours: 22, location: "Airolo, Gotthard south portal",
    reason: "weather_closure",
    detail: "Weather closure Gotthard: the tunnel is closed to trucks after heavy snowfall.",
  },
];

/** A seeded random number source, the same sequence on every start. */
function seeded(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Rounds `amount` to whole cents. */
export function cents(amount) {
  return Math.round(amount * 100) / 100;
}

/** The ISO time `days` (may be fractional) before `today`. */
function daysBefore(today, days) {
  return new Date(today.getTime() - days * DAY_MS).toISOString();
}

/** The customers, without their balances. */
function customers() {
  return CUSTOMERS.map(([name, contact, country, city], index) => ({
    id: `C-${1001 + index}`,
    name,
    contact_name: contact,
    contact_email: `${contact.split(" ")[0].toLowerCase()}@${slug(name)}.example`,
    country,
    city,
    account_tier: TIERS[index % TIERS.length],
    open_balance_eur: 0,
  }));
}

/** A mail domain made of a company's name. */
function slug(name) {
  return name.toLowerCase().split(" ")[0].replace(/[^a-z]/g, "");
}

/** The status an order has, by its place in the newest-first list. */
function statusAt(index) {
  if (index < 8) return "booked";
  if (index < 36) return "in_transit";
  if (index < 58) return "delivered";
  return "invoiced";
}

/**
 * How many days ago the order at `index` on `lane` was booked. An order in
 * transit was booked recently enough that its planned arrival is still ahead.
 */
function ageAt(index, lane, random) {
  if (index < 8) return random() * 1.5;
  if (index < 36) return 0.3 + random() * lane.days * 0.85;
  return 6 + (index - 36) * 2.07 + random();
}

/** The lane and mode of the order at `index`, fixed for delayed ones. */
function routeAt(index, random) {
  const delay = DELAYS[index - 8];
  if (delay) return { lane: LANES[delay.lane], mode: MODES.find((m) => m.mode === delay.mode) };
  return {
    lane: LANES[Math.floor(random() * LANES.length)],
    mode: MODES[Math.floor(random() * MODES.length)],
  };
}

/** One order, newest first at index 0. */
function orderAt(index, random, today, customerList) {
  const customer = customerList[Math.floor(random() * customerList.length)];
  const { lane, mode } = routeAt(index, random);
  const booked = daysBefore(today, ageAt(index, lane, random));
  const amount = cents(lane.base * mode.factor * (0.82 + random() * 0.46));
  const status = statusAt(index);
  const lateChance = lane.via === "Gotthard" || lane.via === "Brenner" ? 0.24 : 0.08;
  const delivered = status === "delivered" || status === "invoiced";
  return {
    id: `HF-${24817 - index}`,
    customer_id: customer.id,
    customer_name: customer.name,
    lane: `${lane.from} -> ${lane.to}`,
    origin: lane.from,
    destination: lane.to,
    mode: mode.mode,
    pallets: mode.mode === "LTL" ? 4 + Math.floor(random() * 10) : 33,
    weight_kg: Math.round((mode.mode === "LTL" ? 2400 : 14000) + random() * 9000),
    amount_eur: amount,
    currency: "EUR",
    status,
    booked_at: booked,
    delivered_on_time: delivered ? random() > lateChance : null,
  };
}

/** The shipment for the in-transit or recently delivered order `order`. */
function shipmentFor(order, number, random, today) {
  const lane = LANES.find((l) => `${l.from} -> ${l.to}` === order.lane);
  const departed = new Date(order.booked_at).getTime() + 0.2 * DAY_MS;
  const eta = new Date(departed + lane.days * DAY_MS).toISOString();
  const delivered = order.status === "delivered";
  return {
    id: `SH-${7301 + number}`,
    order_id: order.id,
    customer_id: order.customer_id,
    lane: order.lane,
    route_via: lane.via,
    mode: order.mode,
    carrier: CARRIERS[Math.floor(random() * CARRIERS.length)],
    trailer: `HF-TR-${String(210 + number).padStart(3, "0")}`,
    status: delivered ? "delivered" : "on_schedule",
    current_location: delivered ? order.destination : `En route via ${lane.via}`,
    departed_at: new Date(Math.min(departed, today.getTime())).toISOString(),
    planned_eta: eta,
    eta,
    delay: null,
    notices: [],
  };
}

/** Marks `shipment` delayed as `delay` says. */
function delayed(shipment, delay, today) {
  const planned = new Date(shipment.planned_eta).getTime();
  const departed = new Date(shipment.departed_at).getTime();
  const since = Math.max(departed + 3_600_000, today.getTime() - 6 * 3_600_000);
  return {
    ...shipment,
    status: "delayed",
    current_location: delay.location,
    eta: new Date(Math.max(planned, today.getTime()) + delay.hours * 3_600_000).toISOString(),
    delay: {
      reason: delay.reason,
      detail: delay.detail,
      location: delay.location,
      since: new Date(since).toISOString(),
      added_hours: delay.hours,
    },
  };
}

/** The 40 shipments: 28 in transit (6 delayed) and the 12 latest delivered. */
function shipments(orders, random, today) {
  const moving = orders.filter((o) => o.status === "in_transit");
  const arrived = orders.filter((o) => o.status === "delivered").slice(0, 12);
  return [...moving, ...arrived].map((order, number) => {
    const shipment = shipmentFor(order, number, random, today);
    const delay = DELAYS[number];
    return delay ? delayed(shipment, delay, today) : shipment;
  });
}

/** The two refunds already paid before the demo. */
function pastRefunds(orders, today) {
  const invoiced = orders.filter((o) => o.status === "invoiced");
  return [
    {
      id: "RF-0412",
      order_id: invoiced[3].id,
      amount_eur: cents(invoiced[3].amount_eur * 0.15),
      reason: "Late delivery credit under the service level agreement.",
      requested_by: { verdict: "none", note: "recorded before the gateway was in place" },
      created_at: daysBefore(today, 24),
    },
    {
      id: "RF-0413",
      order_id: invoiced[9].id,
      amount_eur: 180,
      reason: "Two pallets damaged in handling at the Venlo hub.",
      requested_by: { verdict: "none", note: "recorded before the gateway was in place" },
      created_at: daysBefore(today, 11),
    },
  ];
}

/** Sets each customer's open balance: their three newest invoices, less refunds. */
function withBalances(customerList, orders, refunds) {
  const refunded = new Map();
  for (const refund of refunds) {
    refunded.set(refund.order_id, (refunded.get(refund.order_id) ?? 0) + refund.amount_eur);
  }
  return customerList.map((customer) => {
    const owed = orders
      .filter((o) => o.customer_id === customer.id && o.status === "invoiced")
      .slice(0, 3)
      .reduce((sum, o) => sum + o.amount_eur - (refunded.get(o.id) ?? 0), 0);
    return { ...customer, open_balance_eur: cents(owed) };
  });
}

/** The start of the hour of `now`, the clock the data counts back from. */
export function hourOf(now) {
  return new Date(Math.floor(now / 3_600_000) * 3_600_000);
}

/**
 * The full starting data for a demo that runs on the day `today`. Mutable
 * collections (notices, refunds, drafts) start from here on every reset.
 */
export function startingData(today) {
  const random = seeded(SEED);
  const customerList = customers();
  const orders = Array.from({ length: 120 }, (_, index) =>
    orderAt(index, random, today, customerList),
  );
  const refunds = pastRefunds(orders, today);
  return {
    today,
    customers: withBalances(customerList, orders, refunds),
    orders,
    shipments: shipments(orders, random, today),
    refunds,
    drafts: [],
    counters: { refund: 414, draft: 9001 },
  };
}
