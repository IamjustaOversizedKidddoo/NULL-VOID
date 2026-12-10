# Web Application Penetration Test Report

**Target:** Null & Void Labs Operative Portal — `http://127.0.0.1:8080`
**Assessment type:** Grey-box web application penetration test
**Tester:** <your name>
**Date:** <date>
**Status:** CONFIDENTIAL — training exercise (NULL//VOID lab)

> This is a worked example you can reuse as a template. Replace the placeholders and screenshots
> with your own evidence. It documents the NULL//VOID findings in professional report format.

---

## 1. Executive summary

Null & Void Labs engaged <tester> to assess the security of its operative portal. The application
was found to be **critically vulnerable**: an unauthenticated attacker can achieve **remote code
execution** on the server and **full administrative access** through multiple independent paths.
In total **14 vulnerabilities** were identified, including 2 Critical and 6 High severity issues.

The portal should be considered compromised. Immediate remediation of the Critical findings
(command injection and authentication bypass) is required before any production use.

| Severity | Count |
|----------|-------|
| Critical | 2 |
| High | 6 |
| Medium | 5 |
| Low | 1 |

## 2. Scope & methodology

- **In scope:** `http://127.0.0.1:8080` only.
- **Method:** OWASP Web Security Testing Guide — reconnaissance, mapping, and manual exploitation,
  supported by `nmap`, `ffuf`, `sqlmap`, `hydra`, `hashcat`, Burp Suite and `curl`.
- **Limitations:** grey-box (test accounts provided); no DoS testing performed.

## 3. Findings summary

| # | Finding | Severity | CVSS | Location |
|---|---------|----------|------|----------|
| 1 | OS command injection (RCE) | Critical | 9.8 | `/tools/net?host=` |
| 2 | Authentication bypass via SQL injection | Critical | 9.8 | `/login` |
| 3 | Broken auth — forgeable/ crackable JWT | High | 8.1 | `session` cookie |
| 4 | Server-Side Request Forgery (SSRF) | High | 8.6 | `/import?url=` |
| 5 | Mass assignment → privilege escalation | High | 8.1 | `/register` |
| 6 | Blind SQL injection (data exfiltration) | High | 7.5 | `/api/lookup?handle=` |
| 7 | Stored XSS | High | 7.4 | blog comments |
| 8 | Unrestricted file upload → stored XSS | High | 7.1 | `/upload` |
| 9 | IDOR — read other users' private data | Medium | 6.5 | `/profile?id=` |
| 10 | Path traversal (arbitrary file read) | Medium | 6.5 | `/download?file=` |
| 11 | Reflected XSS / weak input filter | Medium | 6.1 | `/search?q=` |
| 12 | Weak / default credentials, no lockout | Medium | 5.9 | `/login` |
| 13 | Sensitive info disclosure (recon) | Medium | 5.3 | `/.env`, `/api/v2/debug` |
| 14 | Username enumeration | Low | 3.7 | `/login`, `/register` |

---

## 4. Detailed findings

### Finding 1 — OS Command Injection (RCE) — CRITICAL (CVSS 9.8)
**Location:** `GET /tools/net?host=`
**Description:** The network tool passes the `host` parameter into a shell command without
sanitisation, allowing arbitrary OS commands to be executed as the web-application user.
**Steps to reproduce:**
```bash
curl -s -G "http://127.0.0.1:8080/tools/net" --data-urlencode "host=127.0.0.1; id"
```
**Result (evidence):**
```
uid=1000(operator) gid=1000(operator) groups=...,27(sudo),...
```
**Impact:** Full remote code execution. The account is a member of `sudo`, enabling likely
privilege escalation to root, installation of backdoors, and pivoting to internal systems.
**Remediation:** Never pass user input to a shell. Use `execFile('ping', ['-c','1', host])`
with an argument array (no shell), validate `host` against a strict hostname/IP allow-list,
and run the service as an unprivileged user.

### Finding 2 — Authentication Bypass via SQL Injection — CRITICAL (CVSS 9.8)
**Location:** `POST /login` (`username` field)
**Description:** The login query concatenates user input directly into SQL, letting an attacker
alter the query logic and authenticate without valid credentials.
**Steps to reproduce:**
```bash
curl -s --data-urlencode "username=admin' -- " -d "password=anything" http://127.0.0.1:8080/login
```
**Impact:** Authentication bypass as any user, including `admin`; combined with the admin panel,
full disclosure of all users' (plaintext) passwords.
**Remediation:** Use parameterised queries (`WHERE username = ? AND password = ?`), hash
passwords (bcrypt/argon2), and never return raw SQL errors to the client.

### Finding 3 — Broken Authentication: Forgeable JWT — HIGH (CVSS 8.1)
**Location:** `session` cookie (HS256 JWT)
**Description:** The session token's `role` claim is trusted without server-side verification, and
the signing secret is weak (recoverable from `/.env` in some configs, or crackable offline — it
was `butterfly`, found in rockyou.txt via `hashcat -m 16500`). An attacker can forge an
`role:admin` token.
**Impact:** Privilege escalation to administrator.
**Remediation:** Use a long random secret from a secrets manager; load the user's role from the
database every request rather than trusting the token; set `HttpOnly` on the cookie.

### Finding 4 — Server-Side Request Forgery — HIGH (CVSS 8.6)
**Location:** `GET /import?url=`
**Description:** The import feature fetches any attacker-supplied URL server-side, including
internal services unreachable from outside.
**Steps to reproduce:**
```bash
curl -s "http://127.0.0.1:8080/api/import?url=http://127.0.0.1:9099/metrics"
```
**Impact:** Access to internal-only services; in a cloud environment, theft of credentials from
the metadata endpoint (`169.254.169.254`); internal port scanning.
**Remediation:** Allow-list destinations; block private/loopback/link-local ranges after DNS
resolution; disable redirects; do not return raw responses.

*(Findings 5–14: document each in the same structure — description, steps to reproduce, impact,
remediation, evidence. See `SOLUTIONS.md` for the reproduction steps and fixes for every one.)*

---

## 5. Remediation roadmap (prioritised)
1. **Now (Critical):** fix command injection (#1) and SQL injection (#2).
2. **This sprint (High):** JWT handling (#3), SSRF (#4), mass assignment (#5), blind SQLi (#6),
   stored XSS (#7), file upload (#8).
3. **Next (Medium/Low):** access control (#9), path traversal (#10), output encoding (#11),
   credential policy + lockout (#12), remove exposed config (#13), generic auth errors (#14).

Cross-cutting: input validation, output encoding, parameterised queries, least privilege,
a Content-Security-Policy, and security headers.

## 6. Conclusion
The application contains systemic input-handling and access-control weaknesses leading to full
server and data compromise. After remediation, a retest is recommended to confirm fixes
(the lab's `SECURE_MODE` demonstrates the patched behaviour for comparison).

---
*Prepared as a NULL//VOID training deliverable. Methodology mirrors a real engagement; findings
are from an intentionally vulnerable lab.*
