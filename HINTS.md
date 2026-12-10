# Hints (reveal one at a time)

### #1: Recon
1. What do search engines get told *not* to look at?
2. `/robots.txt`
3. One of those disallowed paths is a folder. Guess a filename inside it, e.g. `notes.txt`.

### #2: Default credentials
1. Developers leave notes in places users never see.
2. View the source of the login page.
3. Log in with what the comment says, then read your private note.

### #3: SQL injection
1. What happens if your username contains a single quote `'`?
2. The error shows you the exact query. Make the `WHERE` clause always true.
3. Comment out the rest of the query with `--`.

### #4: Reflected XSS
1. Search for something, then look at how your search term appears on the page.
2. Is it HTML-escaped? Try `<b>hi</b>`.
3. Make the page run `alert(1)`.

### #5: Stored XSS
1. Comments are saved and shown to every visitor.
2. Are comments escaped? Try some HTML.
3. A comment that triggers `alert()` when the post loads gets you the flag.

### #6: IDOR
1. Look at the URL of your own profile.
2. What happens if you change the number?
3. Who is usually user #1?

### #7: Path traversal
1. Look at how files are requested on the downloads page.
2. Can you climb out of the folder with `../`?
3. The backup notes tell you the exact filename.

### #8: Forged JWT
1. Your session cookie has three dot-separated parts. Decode the middle one (base64url).
2. The server signs tokens with a secret. Is it a strong one? (Check flag #10's location, or crack it.)
3. Change `"role":"user"` to `"role":"admin"`, re-sign it with the secret, and visit `/admin`.

### #9: Enumeration + brute force
1. Try logging in with a username that exists and one that doesn't. Compare the messages.
2. A blog post introduces an employee and leaks their handle and a personal detail.
3. Brute-force that one user with `wordlists/passwords.txt`.

### #10: Exposed secrets
1. Modern apps keep config in a dotfile.
2. Is it being served from the web root?
3. `/.env`

---

# HARD MODE hints

### #11 Recon (hidden API)
1. No robots.txt to help you now. Content-discovery is on you.
2. Fuzz paths: `ffuf -u http://127.0.0.1:8080/FUZZ -w wordlists/paths.txt`
3. Think API versioning. Something under `/api/...` returns JSON config.

### #12 Blind SQL injection
1. `/api/lookup?handle=` only tells you true/false (does the user exist?). That's still enough.
2. Inject a boolean: `handle=x' OR '1'='1` vs `x' AND '1'='2`. Different answers?
3. Extract data one char at a time with `substr()`, or let `sqlmap --technique=B` do it. Dump the users table — a hidden `svc.metrics` account's note holds the flag.

### #13 Command injection
1. The net tool runs a real `ping`. What if you append your own command?
2. Linux: `host=127.0.0.1; cat cmdi_flag.txt`  Windows: `127.0.0.1 & type cmdi_flag.txt`
3. URL-encode it in the browser, or use Burp Repeater.

### #14 SSRF
1. `/import` makes the *server* fetch a URL. Where can the server reach that you can't?
2. There's an internal service on a loopback port the outside world can't hit.
3. Point it at `http://127.0.0.1:9099/metrics`.

### #15 Mass assignment
1. Registration sets your role to "user". Where does that value come from?
2. What if you send an extra field the form never showed you?
3. Add `role=admin` to the POST body (Burp, or curl `--data role=admin`).

### #16 JWT crack
1. The secret isn't in `/.env` anymore. You'll have to crack it.
2. Grab your token, then: `hashcat -m 16500 token.txt /usr/share/wordlists/rockyou.txt`
3. It's a common dictionary word. Once you have it, forge `role:admin` and hit `/admin`.

### #17 XSS filter bypass
1. `<script>alert(1)</script>` gets stripped now. The filter is naive.
2. You don't need `<script>`. Think event handlers.
3. `<svg onload=alert(1)>` or `<img src=x onerror=alert(1)>` sail right through.

### #18 Malicious upload
1. The avatar upload accepts SVG. SVG is XML — and XML can hold script.
2. Upload an `.svg` with an `onload` handler, then open the uploaded file's URL directly.
3. It's served as `image/svg+xml`, so the browser runs it.
