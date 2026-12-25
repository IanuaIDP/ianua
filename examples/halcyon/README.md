# Halcyon Freight

A whole ianua deployment on one machine, with a company in it. Halcyon
Freight is a made-up European freight forwarder. Its people sign in, its
internal apps sit behind the gateway, and its two agents think with a model
on this machine and act on those apps under the same rules as the people.

Everything listens on loopback, on ports in the 5xxxx range, so it runs
beside other projects. After the first start it needs no network.

## What you need

- Docker (Docker Desktop or OrbStack), Node 22 or later, and the Rust
  toolchain of this repository.
- `mkcert`, with its authority trusted once: `brew install mkcert`, then
  `mkcert -install`. The gateway serves `*.apps.localhost` with a
  certificate from it.
- Ollama with a model that calls tools: `brew install ollama`,
  `ollama serve`, then `ollama pull qwen2.5:14b`. Another model is chosen
  with `DEMO_MODEL_NAME`, such as `qwen2.5:7b` on a smaller machine.

## Start

```sh
just demo-up        # or: examples/halcyon/demo.sh up
```

The first start builds the platform and the dashboard, migrates the
database and seeds Halcyon. It prints the owner's authenticator link once:
add it to an authenticator app, since the owner signs in with a second
factor. Every person's password is printed too.

| What | Where |
| --- | --- |
| Dashboard | https://app.localhost:57300 |
| API | http://127.0.0.1:57000/api/v1 |
| Halcyon's apps | `https://<label>.apps.localhost:57443`, the label printed by the seeder |
| Caught mail | http://127.0.0.1:58025 |
| What reached the backend | http://127.0.0.1:57100/_demo/arrivals |

## Who is there

The owner is Olivia Hart (`olivia.hart@halcyon.example.com`). The
`production` tenant holds ten people in four teams. Liam Becker leads
Operations and may issue refunds. Mateo Rossi is in Customer Support and may
not. Sofia Jansen is an engineer and Aisha Rahman works in Compliance.

Halcyon's apps are Orders, Shipments, Customers, Customer Notices, Invoices,
Refunds and Reports, each behind its own route. Refunds need the
`refunds:issue` permission. Notices are declared as communication and
refunds as financial, so an agent run can be told to ask a person before
either.

The agents are Shipment Tracker, which finds late shipments and tells each
customer why, and Invoice Assistant, which drafts invoices and proposes
refunds. Their tools are registered in `production`. A person grants an
agent the tools for a task before it runs.

## The backend

`backend/` is Halcyon's own service, with no dependencies beyond Node. It
answers with fixed data that looks current, keeps what agents and people
change in memory, and checks the identity the gateway signs on every
request against the tenant's published assertion keys. It never sees a
password, a token or a cookie. `GET /_demo/arrivals` shows who reached it,
and `POST /_demo/reset` puts its data back. Its tests run with
`node --test examples/halcyon/backend/server.test.mjs`.

## Stop and start again

```sh
just demo-stop      # stop the platform, gateway, backend and dashboard
just demo-down      # also stop Docker's part, keeping the data
just demo-reset     # delete every record and seed Halcyon again
just demo-status
just demo-logs
```

Keys, certificates, logs and data are kept in `examples/halcyon/.state`,
which is never committed. Deleting it, after `demo-down`, starts from
nothing.
