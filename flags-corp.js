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
];
