# NULL//VOID

> **Break // Enter.** A deliberately broken, cyberpunk-themed web app with **100 flags** to capture, built so you can practice pentesting on your own machine without a lawyer on retainer.

![NULL//VOID home](screenshots/01-home.png)

NULL//VOID is a training lab that is insecure *on purpose*. It is a website that was handed to you with the words "see if you can get in" — which, as any pentester will tell you, is the entire job interview. There are 100 ways in. We built every single one, then wrote down how we did it, because we have no survival instinct and excellent documentation habits.

> ⚠️ **WARNING — read this or regret it:** This app is intentionally, enthusiastically insecure. It has real SQL injection, real command execution, and the self-preservation of a moth near a bug zapper. Run it on **localhost only**. Never deploy it, never port-forward it, never put a real password into it. Every account inside is fake. The admin table gossips. You have been warned, and the warning rhymed, so you have no excuse.

---

## What's inside (a.k.a. "why is there a crime scene in my browser")

Two difficulties:

- **Easy mode** — 10 hand-holding flags. The front door is unlocked and there's a welcome mat that says "the password is `guest`."
- **HARD / NIGHTMARE mode** — **100 flags.** The front door is still unlocked, but now it's also on fire, the welcome mat is a trap, and flag #78 wants roughly 6,247 requests and a quiet moment to reflect on your choices.

98 of the 100 are multi-step **NIGHTMARE chains**: no single request hands you anything. You recon it, exploit it, grind a proof-of-work, redeem a sealed flag, and decode it. It is exactly as satisfying as it sounds and exactly as annoying as it needs to be.

### The field manual starts from absolute zero

![Field manual](screenshots/02-manual.png)

Never pentested anything? Perfect — neither had our developers, and look how far they got. The in-app field manual walks you from "what is a port" to "here is my report" without assuming you have ever done this, or slept well.

### The staff blog about their own security flaws. For fun.

![The blog](screenshots/03-blog.png)

Recon tip: read the company blog like it's a crime scene, because here it absolutely is. "In defense of the humble semicolon." "Why we store your password in plain text." "The intern found the P12 key." These people are not okay, and that is your opportunity.

---

## Run it

### Option A — Node.js (needs Node 22.5+)
```bash
npm install
npm run hard          # http://127.0.0.1:8080   ← all 100 flags (NIGHTMARE)
npm start             # http://127.0.0.1:8080   ← gentle 10-flag warm-up
```

### Option B — Docker (ships in HARD mode, all 100)
```bash
docker compose up --build    # http://127.0.0.1:8080
```
The container is the blast radius. The app has genuine RCE; keeping it in a box is the entire point. Do **not** remove the `127.0.0.1` binding in `docker-compose.yml` unless you enjoy explaining things to your network admin.

### Reset / secure mode
```bash
npm run reset-hard    # wipe captured flags, users, comments (HARD db)
npm run secure        # the core (easy-mode) bugs switch to their patched versions — attack them and watch them fail
```
> Note: `secure` mode is for the **base vulnerabilities** — it shows the fixed code beside the vulnerable version. The HARD / NIGHTMARE challenges (#11–#104) only load in hard mode; secure mode simply doesn't mount them, so don't go looking for a "patched" padding oracle in there.

---

## The 100 flags, across 13 domains

Submit flags (`NEON{...}`) on `/scoreboard`. They fan out across pretty much everything a working web pentester actually meets:

| Domain | Flags | The gist |
|---|---|---|
| **Recon & info disclosure** | 5 | robots.txt that lists the secret rooms, exposed `.env`, a whole `.git` directory shipped to prod |
| **SQL & NoSQL injection** | 7 | classic, blind, second-order, UNION, error-based, time-based, and `$ne` |
| **Other injection** | 8 | command exec, SSTI, XXE, LDAP, XPath, CRLF, SSI, and a spreadsheet that fights back |
| **XSS & client-side** | 13 | reflected, stored, DOM, mXSS, CSP bypass, postMessage, websocket hijack, DOM clobbering, prototype pollution |
| **Auth / JWT / OAuth / SAML** | 16 | default creds, alg:none, alg-confusion, kid-traversal, jku-SSRF, SAML sig-stripping, 2FA that no-shows |
| **Access control** | 6 | IDOR, BOLA, mass assignment, hidden admin methods, parameter pollution |
| **Business logic & API** | 9 | race conditions, negative-quantity riches, GraphQL brute, workflow skips, integer prices that wrap to free |
| **Cryptography** | 10 | ECB, padding oracle, bit-flipping, length-extension, predictable PRNG, timing leaks, textbook-RSA forgery |
| **SSRF / cloud / container** | 10 | DNS rebinding, gopher, Spring actuator, zip-slip, Docker socket, IMDSv2 key theft |
| **File & path** | 3 | path traversal, LFI, the sanitizer that strips `../` exactly once |
| **HTTP / caching / DoS** | 8 | CSRF, CORS, clickjacking, request smuggling, cache poisoning, host-header, cache deception, ReDoS |
| **Deserialization** | 2 | prototype pollution and node-serialize → RCE |
| **Simulated (binary/mobile/AD)** | 5 | steganography, keygen reversing, Kerberoasting, a stack buffer overflow, a hardcoded mobile secret |

Finish all 100 and you've rehearsed, hands-on, roughly a full web-app-pentest curriculum **plus** a crypto module **plus** an intro to cloud, container, and binary/AD attacks — every technique exploited for real against a live target, not just read about.

---

## The NIGHTMARE ritual (learn once, repeat 98 times)

```
1. RECON    GET /vault?id=N        → base64 brief names the hardened bug
2. EXPLOIT  attack it              → recover a 24-hex "shard"
3. POW      grind sha256(shard:X)  → until it starts "0000"
4. REDEEM   POST /vault {id,shard,proof} → XOR-sealed flag
5. DECODE   XOR with sha256(shard) → NEON{...}
```

Every capture comes with a four-line rhyme, in red above the flag, that teaches the bug, mocks you a little, and shoves you at the next one. They live in `poems.js`. Reading them early is a spoiler, and the poems will know.

The one-request flags take 40 milliseconds. The padding oracle takes a minute and ~6,247 requests. Both count exactly the same on the scoreboard. Life is unfair; so is this.

---

## The paperwork (the part that actually gets you hired)

- Every vulnerable line in the code is tagged `// VULN #n` — so once you've broken it, the repo doubles as a code-review exercise.
- Guides in the repo: `NIGHTMARE-GUIDE.md` and `DOMAIN-WALKTHROUGH.md` (per-flag field notes), `LEARNING-REPORT.md` (what you'll actually learn), and a sample write-up to copy the shape from.
- **Spoiler warning:** this repo contains the flag values and full solutions. Black-box first — don't read the source until you've genuinely tried. Reading the guide is not cheating. Needing it is not failing. Pretending you didn't is, however, a personality.

---

## Résumé / interview line

> **Built and exploited a deliberately vulnerable web app (Node/Express/SQLite) with 100 chained challenges across the OWASP Top 10, OWASP API Top 10, cryptography, SSRF/cloud/container, and simulated binary/mobile/AD attacks** — implementing each vulnerability and then its fix, from SQL injection and XSS to JWT algorithm confusion, CBC padding oracles, textbook-RSA forgery, IMDSv2 credential theft, and Docker-socket host takeover. A `SECURE_MODE` toggle shows the patched code beside the vulnerable version.

"I built the lab myself and can walk you through both the exploit and the fix" is the strong signal. Everything else is decoration — admittedly very nice, very cyberpunk decoration.

---

*MIT licensed. Localhost-only training software. Be good. Or at least be authorized.*
