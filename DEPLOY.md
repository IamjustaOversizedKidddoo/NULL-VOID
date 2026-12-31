# Deploying NULL//VOID

> **This app is intentionally vulnerable.** It exists to be attacked. Never put it
> on the public internet *un-gated*. Every option below keeps the **access gate**
> in front so only you (and anyone you give the password to) can reach it.

## The safety gate

An outer password wall sits in front of the whole app, completely separate from
the lab's own (deliberately broken) logins. It turns on from environment variables:

| Variable | Effect |
|----------|--------|
| `GATE_PASSWORD` | Shared password required at the wall before anything loads. |
| `ALLOW_IPS` | Comma-separated client IPs allowed through (e.g. your office IP). |
| `ACCESS_GATE=true` | Force the gate on even with no password (IP-only). |
| `TRUST_PROXY=1` | Honor `X-Forwarded-For` when behind a load balancer / proxy. |

With none set, the gate is **off** — so `npm start` on localhost is unchanged.
The Docker image sets `ACCESS_GATE=true` by default and **requires** `GATE_PASSWORD`.

## Option A — one command, locally or on any VPS (Docker)

```bash
cp .env.example .env            # then edit .env and set GATE_PASSWORD
docker compose up -d --build    # builds + runs, gate ON
# open http://localhost:8080  ->  enter the gate password
```

Data (the sqlite DB and uploads) persists in named volumes across restarts.
To run a different mode: set `HARD_MODE=true` or `SECURE_MODE=true` in `.env`.

Stop / update:

```bash
docker compose down             # stop
docker compose up -d --build    # rebuild after a code change
```

## Option B — AWS

The image is a single stateless container on port 8080 with one small volume for
`/app/data`. Any of these work; all keep the gate in front.

**AWS Lightsail Containers (simplest).**
1. `docker build -t null-void .`
2. Push to Lightsail's container registry, or point Lightsail at this repo.
3. Set the env vars (`GATE_PASSWORD`, optionally `ALLOW_IPS`, `HARD_MODE`).
4. Open port 8080. Lightsail gives you an HTTPS URL. Done.

**AWS App Runner.** Point it at this repo (it reads the `Dockerfile`), set the
same env vars, deploy. App Runner terminates TLS and sets `X-Forwarded-For`, which
`TRUST_PROXY=1` already honors. Note: App Runner's filesystem is ephemeral, so the
sqlite DB resets on each deploy — fine for a lab (it re-seeds on boot).

**EC2 (full control, persistent disk).** Launch a small instance, install Docker,
`git clone`, then Option A. Put it behind an Application Load Balancer or Caddy /
nginx for TLS, and restrict the security group to your IP as a second layer.

### Recommended for a résumé-style demo
Lightsail or App Runner with a strong `GATE_PASSWORD` **and** `ALLOW_IPS` set to the
IPs you'll demo from. You get a clean HTTPS URL, the gate blocks everyone else, and
the vulnerable surface is only ever reached by you.

## Secrets

In a real deploy, override the deliberately-weak signing keys with
`CORP_SECRET` and `CORP_JWT_SECRET` (long random strings). Leaving them blank keeps
the known lab defaults — fine for a closed environment, but then findings #215 and
#217 use guessable keys by design.

## What is NOT included
- **Postgres.** The lab uses embedded sqlite (zero-config, persists on a volume).
  A Postgres backend would be a larger change; sqlite is the supported store.
- **Auto-scaling / multi-instance.** It's a single-instance training lab; the
  sqlite scoreboard is per-container.
