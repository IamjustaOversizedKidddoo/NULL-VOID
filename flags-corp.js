// Corporate-site flags. These live INSIDE realistic company features (not challenge
// URLs): you find them by exploiting the Employee / HR / Customer / Admin portals the
// way you would a real app. Active in every mode; fixed (uncapturable) under SECURE_MODE.
// Phase 1 ships the Employee portal's three; later phases append HR/customer/admin ids.
module.exports = [
  { id: 201, name: 'Staff directory talks too much', category: 'SQL injection (UNION, staff directory)', flag: 'NEON{c0rp_d1r_un10n_l34k}' },
  { id: 202, name: 'Payslips with no name check',      category: 'IDOR (payroll)',                      flag: 'NEON{c0rp_p4ysl1p_1d0r}' },
  { id: 203, name: 'The HR API overshares',            category: 'Excessive data exposure (API)',       flag: 'NEON{c0rp_4p1_0v3rsh4r3}' },
  // --- Phase 2: HR / Payroll portal ---
  { id: 204, name: 'The resume that runs',             category: 'Malicious file upload (stored XSS)',   flag: 'NEON{c0rp_r3sum3_up10ad_xss}' },
  { id: 205, name: 'Resume import reads the disk',     category: 'XXE (XML import)',                     flag: 'NEON{c0rp_hr_xx3_f1l3_r34d}' },
  { id: 206, name: 'Promote yourself to payroll',      category: 'Mass assignment -> privilege',         flag: 'NEON{c0rp_m4ss_4ss1gn_c0mp}' },
  { id: 207, name: 'Cover letter runs in HR',          category: 'Stored XSS (applicant -> reviewer)',   flag: 'NEON{c0rp_st0r3d_xss_1n_hr}' },
  // --- Phase 3: Customer portal ---
  { id: 208, name: 'Read any ticket you like',          category: 'BOLA / IDOR (support tickets)',        flag: 'NEON{c0rp_t1ck3t_b0l4_r34d}' },
  { id: 209, name: 'A ticket that runs on open',        category: 'Stored XSS (support ticket)',          flag: 'NEON{c0rp_t1ck3t_st0r3d_xss}' },
  { id: 210, name: 'Pay nothing, owe nothing',          category: 'Business logic (invoice tampering)',   flag: 'NEON{c0rp_1nv01c3_l0g1c_byp4ss}' },
  { id: 211, name: 'Downloads that wander off',         category: 'Path traversal / LFI (license files)', flag: 'NEON{c0rp_l1c3ns3_tr4v3rs4l}' },
  { id: 212, name: "Someone else's API keys",           category: 'IDOR (broken object auth, API keys)',  flag: 'NEON{c0rp_4p1k3y_1d0r_l34k}' },
  // --- Phase 4: Platform console + API ---
  { id: 213, name: 'Read-only, write-everything',        category: 'Broken access control (privilege escalation)', flag: 'NEON{c0rp_c0ns0l3_r0l3_pr1v3sc}' },
  { id: 214, name: 'The console fetches for you',         category: 'SSRF (to cloud metadata)',             flag: 'NEON{c0rp_ssrf_m3t4d4t4_cr3ds}' },
  { id: 215, name: 'A token that signs itself',          category: 'JWT alg:none (API auth bypass)',       flag: 'NEON{c0rp_jwt_4lg_n0n3_byp4ss}' },
  { id: 216, name: 'Debug spills the beans',             category: 'Info disclosure (debug / verbose)',    flag: 'NEON{c0rp_d3bug_c0nf1g_l34k}' },
  { id: 217, name: 'Forge your own badge',               category: 'Weak signing secret (cookie forgery)', flag: 'NEON{c0rp_w34k_s3cr3t_f0rg3ry}' },
];
