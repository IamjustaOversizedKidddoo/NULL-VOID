# NULL//VOID Corp — pentest guide (Phase 1)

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

## Roadmap (next phases)
- **Phase 3 — Customer portal:** tickets (stored XSS, BOLA), invoices (business logic),
  license downloads (traversal/LFI), API keys (broken auth).
- **Phase 4 — Platform console + API:** user/role management (privilege escalation), feature
  flags, JWT/`kid`/`alg` attacks on the SSO cookie, SSRF to cloud metadata.
- **Phase 5 — AWS packaging:** Postgres option, env-based secrets, an IP/login access gate so
  the deliberately-vulnerable site is never open to strangers, one-command deploy notes.

> Reminder: this app is intentionally vulnerable. Run it on localhost or a locked-down lab
> only — never expose it to the public internet without an access gate.
