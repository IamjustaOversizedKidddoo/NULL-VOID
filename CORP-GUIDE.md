# NULL//VOID Corp — pentest guide (Phases 1-4: all four portals)

The lab now has a realistic company front at **`/company`** with **four separate login
portals**, each its own form, session cookie and role scope:

| Portal | URL | Session cookie | Who signs in |
|---|---|---|---|
| Employee intranet | `/employee/login` | `nvc_emp` | staff |
| People & Payroll (HR) | `/hr/login` | `nvc_hr` | HR, managers, execs |
| Customer portal | `/clients/login` | `nvc_cli` | clients |
| Platform console | `/console/login` | `nvc_con` | administrators |

Vulnerabilities are **embedded inside normal features** — there are no "challenge" URLs.
You find them the way you would on a real target: log in, explore, and test every input,
id and API. All of them are **fixed under `SECURE_MODE=true`** so you can diff vulnerable
vs. fixed.

## Starter credentials (your foothold)
On a real engagement you'd phish or crack these. For practice, start here:

| Account | User | Password | Portal |
|---|---|---|---|
| Summer intern (low-priv) | `guest.intern` | `intern` | employee |
| Head of People | `h.okafor` | `People!First9` | hr |
| Client (Acme) | `acme` | `acme-portal-1` | clients |
| Platform admin | `root.admin` | `C0ns0le-r00t-2077` | console |

The full staff list (24 people across 6 departments) is in `corp/data.js` — but finding
accounts and creds *through the app* is part of the exercise.

## Phase 1 findings to hunt (Employee portal)
Each is a real NEON flag; capturing shows the poem + flag + taunt as usual.

1. **Staff directory — UNION SQL injection.** `/employee/directory?q=` builds a query by
   string concatenation. An offboarded employee is hidden (`active=0`); a UNION dumps their
   record and an exit note.
2. **Payslips — IDOR.** `/employee/payslips?emp=` trusts the id with no ownership check.
   Yours is the default; change it and read anyone's — including a certain executive bonus memo.
3. **HR-sync API — excessive data exposure.** `/employee/api/directory` returns full records
   (salary, national id, password) the UI never shows. One service account's national id is a flag.

## Phase 2 findings (HR / Payroll portal + public careers)
Sign in at `/hr/login` (e.g. `h.okafor` / `People!First9` or `b.kelly` / `onboarding1`).
A public job-application form lives at `/careers` (no login) — the attacker's entry point.

4. **Resume upload — malicious file.** `/careers` blocks obvious script extensions but not
   `.svg`/`.html`; the reviewer opens it at `/hr/applicants/:id/resume`, served inline, and it
   executes. Upload an `<svg onload=...>` resume.
5. **Resume XML import — XXE.** `/hr/applicants/import` parses pasted XML and resolves external
   entities. A `SYSTEM` entity reads a file off disk (an executive-comp memo).
6. **Employee edit — mass assignment.** `POST /hr/employees/:id` applies **every** submitted
   field, not just the form's title/dept/salary. Send `can_see_comp=1` for your own account,
   then open `/hr/payroll` to unlock the executive compensation packet.
7. **Cover letter — stored XSS (applicant → HR).** A cover letter submitted at `/careers` is
   rendered unescaped when HR reviews the candidate at `/hr/applicants/:id`.

## Phase 3 findings (Customer portal)
Sign in at `/clients/login` — e.g. `acme` / `acme-portal-1` (also `globex` / `globex2025`,
`initech` / `initech!pass`). The `umbrella` premium org has no password; it only surfaces
through the API-key IDOR below.

8.  **Support tickets — BOLA / IDOR.** `/clients/tickets/:id` fetches by id with no owner
    check. Bump the id past your own tickets to read another org's — including the internal
    NULL//VOID ops ticket that holds the flag.
9.  **Support tickets — stored XSS.** A ticket description is rendered unescaped at
    `/clients/tickets/:id`. Open a ticket whose body is `<svg onload=...>` and it executes.
10. **Invoices — business logic.** `POST /clients/invoices/:id/pay` trusts the posted
    `amount`. Pay `0` or a negative amount: the invoice still clears and the difference is
    booked as account credit.
11. **License downloads — path traversal / LFI.** `/clients/downloads?file=` joins the name
    onto the license folder without sanitizing. `file=../license_secret.txt` escapes it and
    reads the signing secret.
12. **Account API — IDOR.** `GET /clients/api/account?org=<id>` returns any org's record —
    API key and secret included. Enumerate ids to reach the premium org's master secret.

## Phase 4 findings (Platform console + API)
Sign in at `/console/login`. Two operator accounts: `root.admin` / `C0ns0le-r00t-2077`
(level **root**) and `ops.viewer` / `ReadOnly!2077` (level **viewer**, read-only by intent).

13. **User management — privilege escalation.** `POST /console/users/:id/role` checks only that
    you're logged in, not your level. Sign in as the read-only `ops.viewer` and promote any
    user to a privileged role (`root`/`admin`/`exec`/`manager`).
14. **Service health — SSRF to metadata.** `GET /console/health?url=` fetches a URL server-side
    with no egress filtering. Point it at `http://169.254.169.254/...` (or
    `metadata.nullvoid.internal`) to pull cloud-role credentials.
15. **Console API — JWT `alg:none`.** `GET /console/api/secrets` takes a `Bearer` JWT and
    accepts `"alg":"none"`. Forge an unsigned token with `{"role":"root"}` to read the vault.
16. **Settings — debug info disclosure.** `GET /console/api/config?debug=1` dumps internal
    config (build token, cookie names, DB path) while `verbose_debug` is on.
17. **Weak signing secret — cookie forgery.** Session cookies are `base64url(json).HMAC` with a
    guessable secret (`nullvoid-corp-sso-2077`). Forge an `nvc_con` cookie carrying
    `super:true` to unlock `/console/secrets`. SECURE mode uses a random key, so forgery fails.

## Deployment (Phase 5)
Packaging and the **safety access gate** are done — see [`DEPLOY.md`](DEPLOY.md).
- One command: `cp .env.example .env` (set `GATE_PASSWORD`), then `docker compose up -d --build`.
- The gate (`GATE_PASSWORD` / `ALLOW_IPS` / `ACCESS_GATE`) is an outer password/IP wall in front
  of the whole app, separate from the lab's own broken logins. Off by default on localhost.
- AWS options (Lightsail, App Runner, EC2) are in `DEPLOY.md`; all keep the gate in front.

> Reminder: this app is intentionally vulnerable. Run it on localhost or a locked-down lab
> only — never expose it to the public internet without the access gate enabled.
