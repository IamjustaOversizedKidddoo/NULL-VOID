// Level-2 flags, only active when HARD_MODE=true. Harder, interview-grade bugs.
module.exports = [
  { id: 11, name: 'Fuzz the hidden API',          category: 'Recon / forced browsing',   flag: 'NEON{fuzz_th3_h1dd3n_4p1}' },
  { id: 12, name: 'Blind, but not safe',          category: 'Blind SQL injection',       flag: 'NEON{bl1nd_but_n0t_s4f3}' },
  { id: 13, name: 'Shell in the machine',         category: 'OS command injection',      flag: 'NEON{rc3_v14_c0mm4nd_1nj}' },
  { id: 14, name: 'Ask the server to fetch',      category: 'SSRF',                      flag: 'NEON{ssrf_t0_1nt3rn4l_s3rv1c3}' },
  { id: 15, name: 'Sign up as root',              category: 'Mass assignment',           flag: 'NEON{m4ss_4ss1gn_t0_4dm1n}' },
  { id: 16, name: 'Crack the signing key',        category: 'Broken auth (JWT crack)',   flag: 'NEON{cr4ck3d_th3_jwt_s3cr3t}' },
  { id: 17, name: 'Slip past the filter',         category: 'WAF / XSS filter bypass',   flag: 'NEON{f1lt3r_byp4ss3d_svg}' },
  { id: 18, name: 'Upload something nasty',        category: 'Malicious file upload',     flag: 'NEON{up10ad3d_svg_pwn3d}' },
];
