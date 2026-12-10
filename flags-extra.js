// Level-3 flags: extra web-attack classes + container privilege escalation.
// Active only in HARD mode (appended after the hard flags). Localhost-only training lab.
module.exports = [
  { id: 19, name: 'The form nobody signed',       category: 'CSRF',                              flag: 'NEON{csrf_n0_t0k3n_n0_pr0bl3m}' },
  { id: 20, name: 'Follow me anywhere',            category: 'Open redirect',                    flag: 'NEON{0p3n_r3d1r3ct_t0_3v1l}' },
  { id: 21, name: 'The template ate my input',     category: 'Server-side template injection',   flag: 'NEON{ss71_1s_rc3_1n_d1sgu1s3}' },
  { id: 22, name: 'Entities of mass destruction',  category: 'XXE',                              flag: 'NEON{xx3_r34d_my_f1l3s}' },
  { id: 23, name: 'Any origin welcome',            category: 'CORS misconfiguration',            flag: 'NEON{c0rs_l3ts_3v1l_r34d}' },
  { id: 24, name: 'Polluted to the top',           category: 'Insecure deserialization (proto)', flag: 'NEON{pr0t0_p0llut10n_4dm1n}' },
  { id: 25, name: 'Root on the box',               category: 'Privilege escalation (container)', flag: 'NEON{r00t_0n_th3_b0x_v14_sud0}' },
  { id: 26, name: 'Include me out',                category: 'Local file inclusion',             flag: 'NEON{lf1_1nclud3d_th3_s3cr3t}' },
  { id: 27, name: 'Guess my reset link',           category: 'Weak password reset',              flag: 'NEON{w34k_r3s3t_t0k3n_gu3ss3d}' },
  { id: 28, name: 'Twice in a row',                category: 'Race condition (TOCTOU)',          flag: 'NEON{r4c3_d0ubl3_sp3nd_c0up0n}' },
  { id: 29, name: 'Negative shopping',             category: 'Business logic',                   flag: 'NEON{l0g1c_g035_n3g4t1v3}' },
  { id: 30, name: 'Ask the schema nicely',         category: 'GraphQL introspection',            flag: 'NEON{gr4phql_1ntr0sp3ct_l34k}' },
  { id: 31, name: 'Death by iframe',               category: 'Clickjacking',                     flag: 'NEON{cl1ckj4ck3d_n0_x_fr4m3}' },
  { id: 32, name: 'Steal the keys to the cloud',   category: 'SSRF to cloud metadata (IMDS)',    flag: 'NEON{ssrf_t0_1md5_cr3d_th3ft}' },
  { id: 33, name: 'Two requests, one socket',      category: 'HTTP request smuggling (CL.TE)',   flag: 'NEON{d3sync_cl_t3_smuggl3d}' },
  { id: 34, name: 'Poison the well',               category: 'Web cache poisoning',              flag: 'NEON{c4ch3_p01s0n3d_x_fwd_h0st}' },
  { id: 35, name: 'Objects that bite back',        category: 'Insecure deserialization (RCE)',   flag: 'NEON{n0d3_d3s3r14l1z3_t0_rc3}' },
  { id: 36, name: 'The signature that wasn\'t',    category: 'JWT alg:none confusion',           flag: 'NEON{jwt_4lg_n0n3_byp4ss}' },
];
