// Corporate-site flags. These live INSIDE realistic company features (not challenge
// URLs): you find them by exploiting the Employee / HR / Customer / Admin portals the
// way you would a real app. Active in every mode; fixed (uncapturable) under SECURE_MODE.
// Phase 1 ships the Employee portal's three; later phases append HR/customer/admin ids.
module.exports = [
  { id: 201, name: 'Staff directory talks too much', category: 'SQL injection (UNION, staff directory)', flag: 'NEON{c0rp_d1r_un10n_l34k}' },
  { id: 202, name: 'Payslips with no name check',      category: 'IDOR (payroll)',                      flag: 'NEON{c0rp_p4ysl1p_1d0r}' },
  { id: 203, name: 'The HR API overshares',            category: 'Excessive data exposure (API)',       flag: 'NEON{c0rp_4p1_0v3rsh4r3}' },
];
