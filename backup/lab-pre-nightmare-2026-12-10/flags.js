// The 10 flags. No peeking. Reading this file is not hacking.
module.exports = [
  { id: 1,  name: 'Recon: things robots should not see', category: 'Info disclosure',      flag: 'NEON{r0b0ts_t3ll_s3cr3ts}' },
  { id: 2,  name: 'The door was never locked',          category: 'Default credentials',   flag: 'NEON{d3fault_cr3ds_ftw}' },
  { id: 3,  name: "' OR the system breaks",              category: 'SQL injection',         flag: 'NEON{sql_1nj3ct10n_byp4ss}' },
  { id: 4,  name: 'Echo chamber',                        category: 'Reflected XSS',         flag: 'NEON{r3fl3ct3d_n30n_xss}' },
  { id: 5,  name: 'Graffiti on the wall',                category: 'Stored XSS',            flag: 'NEON{st0r3d_xss_gr4ff1t1}' },
  { id: 6,  name: "Someone else's diary",                category: 'IDOR',                  flag: 'NEON{1d0r_r00t_d14ry}' },
  { id: 7,  name: 'Down the rabbit hole',                category: 'Path traversal',        flag: 'NEON{d0t_d0t_sl4sh_w1n}' },
  { id: 8,  name: 'Forge your way to root',              category: 'Broken auth (JWT)',     flag: 'NEON{jwt_f0rg3d_r00t_4cc3ss}' },
  { id: 9,  name: 'Who goes there?',                     category: 'User enum + brute force', flag: 'NEON{us3r_3num_and_spr4y}' },
  { id: 10, name: 'Config in plain sight',               category: 'Exposed secrets',       flag: 'NEON{d0tenv_3xp0s3d}' },
];
