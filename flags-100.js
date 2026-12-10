// Flags #37-#104 — the NIGHTMARE-100 expansion. Active only in HARD mode.
// Every one is a multi-step nightmare chain (exploit -> shard -> PoW -> vault -> decode).
// Grouped by the domain batch that implements it. Localhost-only training lab.
module.exports = [
  // --- Batch 7: Injection deep -------------------------------------------------------
  { id: 37, name: 'The payload that waited',        category: 'Second-order SQL injection',   flag: 'NEON{s3c0nd_0rd3r_sql1}' },
  { id: 38, name: 'Union of all tables',            category: 'UNION-based SQL injection',     flag: 'NEON{un10n_s3l3ct_dump3d}' },
  { id: 39, name: 'Errors that talk too much',      category: 'Error-based SQL injection',     flag: 'NEON{3rr0r_b4s3d_l34k}' },
  { id: 40, name: 'Counting the seconds',           category: 'Time-based blind SQLi',         flag: 'NEON{t1m3_bl1nd_sql1}' },
  { id: 41, name: 'Objects over queries',           category: 'NoSQL injection',               flag: 'NEON{n0sql_0p3r4t0r_1nj}' },
  { id: 42, name: 'The directory lied',             category: 'LDAP injection',                flag: 'NEON{ld4p_f1lt3r_byp4ss}' },
  { id: 43, name: 'Pathing through XML',            category: 'XPath injection',               flag: 'NEON{xp4th_1nj3ct10n}' },
  { id: 44, name: 'A newline too far',              category: 'CRLF / header injection',       flag: 'NEON{crlf_h34d3r_spl1t}' },
  { id: 45, name: 'Includes that execute',          category: 'SSI injection',                 flag: 'NEON{ss1_3x3c_cmd}' },
  { id: 46, name: 'The spreadsheet struck back',    category: 'CSV formula injection',         flag: 'NEON{csv_f0rmul4_1nj}' },

  // --- Batch 8: Auth / session / JWT / OAuth / SAML ----------------------------------
  { id: 47, name: 'Point the key elsewhere',        category: 'JWT kid path traversal',        flag: 'NEON{jwt_k1d_p4th_tr4v}' },
  { id: 48, name: 'Bring your own keyset',          category: 'JWT jku/jwks SSRF',             flag: 'NEON{jwt_jku_ssrf_f0rg3}' },
  { id: 49, name: 'Public key, private lie',        category: 'JWT RS256->HS256 confusion',    flag: 'NEON{jwt_4lg_c0nfus10n}' },
  { id: 50, name: 'Redirect my token home',         category: 'OAuth redirect_uri abuse',      flag: 'NEON{04uth_r3d1r_t0k3n_th3ft}' },
  { id: 51, name: 'A state of no state',            category: 'OAuth missing state (CSRF)',    flag: 'NEON{04uth_st4t3_m1ss1ng}' },
  { id: 52, name: 'The signature nobody read',      category: 'SAML signature exclusion',      flag: 'NEON{s4ml_s1g_str1pp3d}' },
  { id: 53, name: 'Your seat was saved',            category: 'Session fixation',              flag: 'NEON{s3ss10n_f1x4t10n}' },
  { id: 54, name: 'Reset to my inbox',              category: 'Password reset host poisoning', flag: 'NEON{r3s3t_h0st_p01s0n}' },
  { id: 55, name: 'The second factor that wasn\'t', category: '2FA bypass',                    flag: 'NEON{2f4_byp4ss3d}' },
  { id: 56, name: 'Remember me forever',            category: 'Predictable remember-me token', flag: 'NEON{r3m3mb3r_t0k3n_pr3d}' },

  // --- Batch 9: Access control / API / business logic --------------------------------
  { id: 57, name: 'Not your object',                category: 'BOLA (API object-level auth)',  flag: 'NEON{b0l4_0bj3ct_l3v3l}' },
  { id: 58, name: 'The method they hid',            category: 'Broken function-level auth',    flag: 'NEON{h1dd3n_4dm1n_m3th0d}' },
  { id: 59, name: 'Say it twice',                   category: 'HTTP parameter pollution',      flag: 'NEON{p4r4m_p0llut10n_byp4ss}' },
  { id: 60, name: 'More than you asked for',        category: 'Excessive data exposure',       flag: 'NEON{4p1_l34ks_t00_much}' },
  { id: 61, name: 'Override the verb',              category: 'HTTP method override',          flag: 'NEON{m3th0d_0v3rr1d3_pwn}' },
  { id: 62, name: 'A thousand aliases',             category: 'GraphQL batching/alias abuse',  flag: 'NEON{gr4phql_b4tch_brut3}' },
  { id: 63, name: 'Forwarded for nobody',           category: 'Rate-limit bypass (XFF)',       flag: 'NEON{r4t3_l1m1t_xff_byp4ss}' },
  { id: 64, name: 'Checkout without paying',        category: 'Workflow/step bypass',          flag: 'NEON{sk1pp3d_th3_p4ym3nt}' },
  { id: 65, name: 'The price wrapped around',       category: 'Integer overflow / rounding',   flag: 'NEON{1nt_0v3rfl0w_pr1c3}' },
  { id: 66, name: 'Send it again',                  category: 'Replay attack (nonce reuse)',   flag: 'NEON{r3pl4y3d_th3_n0nc3}' },

  // --- Batch 10: Client-side deep ----------------------------------------------------
  { id: 67, name: 'The hash that ran',              category: 'DOM-based XSS',                 flag: 'NEON{d0m_xss_h4sh_s1nk}' },
  { id: 68, name: 'Sanitized, then mutated',        category: 'Mutation XSS (mXSS)',           flag: 'NEON{mut4t10n_xss_mxss}' },
  { id: 69, name: 'Policy, politely ignored',       category: 'CSP bypass',                    flag: 'NEON{csp_byp4ss_j50np}' },
  { id: 70, name: 'Any window will do',             category: 'postMessage origin bypass',     flag: 'NEON{p0stm3ss4g3_0r1g1n}' },
  { id: 71, name: 'Socket to me',                   category: 'Cross-site WebSocket hijack',   flag: 'NEON{w3bs0ck3t_h1j4ck3d}' },
  { id: 72, name: 'Named and dangerous',            category: 'DOM clobbering',                flag: 'NEON{d0m_cl0bb3r1ng}' },
  { id: 73, name: 'Opener, meet exploit',           category: 'Reverse tabnabbing',            flag: 'NEON{r3v3rs3_t4bn4bb1ng}' },
  { id: 74, name: 'Left the tag open',              category: 'Dangling markup injection',     flag: 'NEON{d4ngl1ng_m4rkup}' },
  { id: 75, name: 'Poison the base object',         category: 'Client-side prototype pollution', flag: 'NEON{cl13nt_pr0t0_g4dg3t}' },
  { id: 76, name: 'Redirected by script',           category: 'Client-side open redirect',     flag: 'NEON{cl13nt_s1d3_r3d1r}' },

  // --- Batch 11: Crypto --------------------------------------------------------------
  { id: 77, name: 'Blocks that repeat',             category: 'ECB mode weakness',             flag: 'NEON{3cb_bl0ck_shuffl3}' },
  { id: 78, name: 'The oracle of padding',          category: 'CBC padding oracle',            flag: 'NEON{p4dd1ng_0r4cl3_d3cr}' },
  { id: 79, name: 'Flip one bit',                   category: 'CBC bit-flipping',              flag: 'NEON{cbc_b1t_fl1pp3d}' },
  { id: 80, name: 'Extend the digest',              category: 'Hash length extension',         flag: 'NEON{h4sh_l3ngth_3xt}' },
  { id: 81, name: 'Predictably random',             category: 'Predictable PRNG token',        flag: 'NEON{pr3d1ct4bl3_prng}' },
  { id: 82, name: 'Measured in microseconds',       category: 'Timing side-channel',           flag: 'NEON{t1m1ng_s1d3_ch4nn3l}' },
  { id: 83, name: 'Salt not included',              category: 'Weak password hashing',         flag: 'NEON{uns4lt3d_md5_cr4ck3d}' },
  { id: 84, name: 'Keystream, encore',              category: 'Nonce/keystream reuse',         flag: 'NEON{n0nc3_r3us3_x0r}' },
  { id: 85, name: 'Trim the signature',             category: 'Signature stripping',           flag: 'NEON{s1g_str1pp1ng_hmac}' },
  { id: 86, name: 'Math without padding',           category: 'Textbook RSA malleability',     flag: 'NEON{t3xtb00k_rs4_m4ll3}' },

  // --- Batch 12: SSRF / infra / cloud / container ------------------------------------
  { id: 87, name: 'The name that changed',          category: 'SSRF via DNS rebinding',        flag: 'NEON{dns_r3b1nd_ssrf}' },
  { id: 88, name: 'Chase the redirect inward',      category: 'SSRF via redirect',             flag: 'NEON{ssrf_v14_r3d1r3ct}' },
  { id: 89, name: 'Speak another protocol',         category: 'SSRF via gopher/dict scheme',   flag: 'NEON{g0ph3r_sch3m3_ssrf}' },
  { id: 90, name: 'Health check overshare',         category: 'Actuator/debug env exposure',   flag: 'NEON{4ctu4t0r_3nv_l34k}' },
  { id: 91, name: 'The repo you left behind',       category: 'Exposed .git directory',        flag: 'NEON{d0t_g1t_3xp0s3d}' },
  { id: 92, name: 'Maps back to the source',        category: 'Source-map/backup exposure',    flag: 'NEON{s0urc3m4p_s3cr3t}' },
  { id: 93, name: 'Unzip me anywhere',              category: 'Zip-slip arbitrary write',      flag: 'NEON{z1p_sl1p_wr1t3}' },
  { id: 94, name: 'Normalize your way in',          category: 'Path normalization bypass',     flag: 'NEON{p4th_n0rm_byp4ss}' },
  { id: 95, name: 'The socket that owns the host',  category: 'Docker socket escape',          flag: 'NEON{d0ck3r_s0ck_3sc4p3}' },
  { id: 96, name: 'Token in the metadata',          category: 'Cloud IMDSv2 token theft',      flag: 'NEON{1mdsv2_t0k3n_th3ft}' },

  // --- Batch 13: Web misc + simulated other-domains ----------------------------------
  { id: 97,  name: 'Whose host is it anyway',       category: 'Host header injection',          flag: 'NEON{h0st_h34d3r_1nj}' },
  { id: 98,  name: 'Cache the private page',        category: 'Web cache deception',            flag: 'NEON{c4ch3_d3c3pt10n}' },
  { id: 99,  name: 'The regex that never ends',     category: 'ReDoS',                          flag: 'NEON{r3d0s_c4t4str0ph1c}' },
  { id: 100, name: 'Hidden in the pixels',          category: 'Steganography (simulated)',      flag: 'NEON{st3g0_h1dd3n_d4t4}' },
  { id: 101, name: 'Reverse the keygen',            category: 'Reverse engineering (simulated)', flag: 'NEON{r3v3rs3d_th3_k3yg3n}' },
  { id: 102, name: 'Roast the service ticket',      category: 'Kerberoasting (simulated AD)',   flag: 'NEON{k3rb3r04st3d_spn}' },
  { id: 103, name: 'Mind the return address',       category: 'Buffer overflow (simulated)',    flag: 'NEON{st4ck_sm4sh3d_r3t}' },
  { id: 104, name: 'Baked into the binary',         category: 'Mobile hardcoded secret (sim)',  flag: 'NEON{m0b1l3_h4rdc0d3d_s3cr3t}' },
];
