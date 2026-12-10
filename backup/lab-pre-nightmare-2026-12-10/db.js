const path = require('path');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');
const FLAGS = require('./flags');

const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data', 'neon.db');
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });

const db = new DatabaseSync(DB_FILE);

function seedIfEmpty() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,            -- VULN: plaintext passwords, intentional
      role TEXT NOT NULL DEFAULT 'user',
      bio TEXT DEFAULT '',
      private_note TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT, author TEXT, date TEXT, excerpt TEXT, body TEXT
    );
    CREATE TABLE IF NOT EXISTS comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      post_id INTEGER, author TEXT, body TEXT,
      created TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS solves (
      flag_id INTEGER PRIMARY KEY,
      solved_at TEXT DEFAULT (datetime('now'))
    );
  `);

  if (db.prepare('SELECT COUNT(*) AS n FROM users').get().n > 0) return;

  const f = (id) => FLAGS.find((x) => x.id === id).flag;
  const addUser = db.prepare(
    'INSERT INTO users (username, password, role, bio, private_note) VALUES (?, ?, ?, ?, ?)'
  );
  // All fake. Passwords are deliberately weak (except admin).
  addUser.run('admin', 'N30nC0rp!r00t#2077', 'admin', 'Root operator. Do not disturb. Already disturbed.',
    `Root ops log: remember to rotate the JWT signing secret, it is still the default. Will do it tomorrow. (Written 412 tomorrows ago.) ${f(6)}`);
  addUser.run('guest', 'guest', 'user', 'Temporary test account. Created 2071. Very temporary. Extremely permanent.',
    `Welcome, guest. You walked right in. Wipe your feet next time. ${f(2)}`);
  addUser.run('j.doe', 'password1', 'user', 'Frontend dev. 60% coffee, 40% CSS regret.',
    'Note to self: stop reusing passwords everywhere. Note to self 2: changed password1 to password1. Nailed it.');
  addUser.run('k.tanaka', 'sunshine', 'user', 'Network engineer. Morning person. Sun enthusiast. Has a sun tattoo. Ask him about the sun.',
    `If you are reading this, you guessed my password. Was it obvious? Please do not say it was obvious. ${f(9)}`);
  addUser.run('m.reyes', 'letmein', 'user', 'Marketing. Turned "we got hacked" into a product launch once.', 'Q4 campaign: NEON NIGHTS. Q5 campaign: apologizing.');
  addUser.run('v.okafor', 'dragon', 'user', 'QA lead. Finds bugs. Reports bugs. Watches bugs get marked "wontfix". Cries.', 'Bug #2077: login error messages too chatty? Status: wontfix, the devs said the messages "have personality".');
  addUser.run('s.lindqvist', 'monkey123', 'user', 'HR. Professional sender of mandatory trainings nobody opens.', 'Reminder: security awareness training is mandatory. Attendance so far: me.');
  addUser.run('r.chen', 'qwerty', 'user', 'Intern. Unpaid. Somehow has the most access.', 'Day 1: they gave me the admin password on a sticky note. (Kidding.) (Mostly.) (It was a napkin.)');

  const addPost = db.prepare('INSERT INTO posts (title, author, date, excerpt, body) VALUES (?, ?, ?, ?, ?)');
  addPost.run('Welcome to Null & Void Labs', 'admin', '2077-01-04',
    'We build unbreakable systems. We have never tested this claim. Please do not test this claim.',
    'Null & Void Labs is the most secure security company in the sprawl, according to a survey we wrote, answered, and framed. Our portal is protected by state-of-the-art authentication that has never been breached, mostly because nobody has tried, mostly because nobody knows we exist. Feel free to look around! Our blog is open to everyone and comments are welcome. All comments. Any comments. Whatever you type, we will lovingly display. What could a comment possibly do?');
  addPost.run('Introducing our zero-trust login portal', 'j.doe', '2077-02-11',
    'We trust zero things. Except the database. And your typing. So, two things.',
    'The new portal checks your username and password directly against our database in a single fast query, built by gluing your input straight into the SQL like a ransom note. Fast! Efficient! Slightly terrifying! We also give helpful error messages so operatives know exactly what went wrong, in loving detail. Sessions are handled with industry-standard JSON Web Tokens, which we put on a slide in the board meeting and everyone clapped.');
  addPost.run('Meet the team: Kenji Tanaka', 'm.reyes', '2077-03-02',
    'Our network engineer keeps the grid alive. He is also very easy to guess. As a person. Spiritually.',
    'Kenji keeps our network humming. He is first in every morning and his whole personality is bright days, sunlight and coffee. His mug says "Good Morning Sunshine". His desktop wallpaper is the sun. We suspect every password he has ever made is also about the sun, but that would be crazy, right? Ha. Need help with the VPN? Ping him on the portal, his handle is k.tanaka. Please do not try logging in as him. (Please do.)');
  addPost.run('Patch notes 2.0.77', 'v.okafor', '2077-03-19',
    'Search, profiles and downloads are live! QA signed off. QA was asleep at the time.',
    'New: blog search, which repeats your words back to you like an emotionally supportive parrot. New: operative profiles, just change the id in the URL to view a colleague! We do not check whose profile it is, because we believe in community. New: whitepaper downloads served straight from our file store, any filename you like, no questions asked. Known issue: our crawler config still lists a few internal paths we told the robots not to look at. Robots respect that. Humans, we are learning, do not.');
  addPost.run('Securing the Night City grid', 'admin', '2077-04-01',
    'Five rules we live by. "Live by" is a strong phrase. "Have heard of" is more accurate.',
    '1. Never trust user input. (We trust it completely.) 2. Never ship secrets to the web root. (There may be a file with a dot in front of its name sitting right in it. Unrelated.) 3. Rotate keys. (Our key has not rotated since it was born. It is very dizzy-averse.) 4. Lock accounts after failed logins. (Guess all you like, no limit, we are not your mother.) 5. Escape all output. (Our output has never escaped anything, including responsibility.) We are working on all five. By working, we mean we printed this list and stuck it on a fridge.');
  addPost.run('Download our 2077 whitepaper', 'admin', '2077-04-20',
    'Everything you wanted to know about neon-grade security, by people who should not be writing about it.',
    'Grab the PDF-ish text version from the downloads page. It is served from our internal file store, which is so secure we let you type the file path yourself. Want a file that is not on the list? Add some dots and slashes and go exploring! The handler will fetch anything. It has never said no. It cannot say no. Someone should check on it.');

  // --- humorous teaching posts (Null & Void cheerfully documenting its own doom) ---
  addPost.run('Why we store your password in plain text', 'admin', '2077-05-02',
    'Hashing is hard, we are extremely busy, and also we like reading them.',
    'Some so-called experts insist you should "hash" passwords so that even we cannot read them. But then how would we read them at the office party? Exactly. At Null & Void every password is stored precisely as you typed it, in a tidy table any admin can browse, sorted, with a little search box. We call it radical transparency. Legal calls it "please stop". LEARNER NOTE: in a real app a password is never stored, only a salted hash of it. If you can read passwords from a table, that is a finding, and a gorgeous one. Frame it.');
  addPost.run('The intern found the F12 key', 'v.okafor', '2077-05-09',
    'He will not stop saying "view source". He says it to the coffee machine. He says it to his mom.',
    'Our intern pressed F12, found a comment we left in the login page, changed one number in a URL, and read a colleague\'s private diary. He then did a little dance. We have asked him to calm down. He has not calmed down. He is now inspecting the vending machine. LEARNER NOTE: everything the browser renders, you can read. HTML comments, hidden fields, the JavaScript, the cookies. The client is not your friend. It is a very honest witness who will spill everything the moment you open the dev tools and look at it meaningfully.');
  addPost.run('We made our error messages more helpful', 'j.doe', '2077-05-15',
    'Now they tell you exactly what went wrong. Exactly. Uncomfortably exactly.',
    'Feedback is a gift. Type a username that does not exist and we say "no such operative". Type a real username with the wrong password and we say "wrong passphrase". It is basically a game of Guess Who where we answer every question honestly and also hand you the cards. Security people call this "user enumeration" and make a face like they smelled milk. We call it customer service. LEARNER NOTE: two different errors for "no such user" versus "wrong password" gives an attacker a free list of real usernames. Then they only have to guess passwords. Which, around here, are things like the weather.');
  addPost.run('In defense of the humble semicolon', 'k.tanaka', '2077-05-21',
    'One character. Infinite possibilities. Zero adult supervision.',
    'Our network tools let you ping any host you type in. Someone pointed out that if you add a semicolon and a second command, the server runs that one too, as us, on our box. We think the shell is just being a team player. It runs whatever it is handed, like an intern on their first day who really wants a full-time offer. LEARNER NOTE: that is command injection, which is the polite term for "a stranger now types commands on your server". "Team player" is doing an Olympic amount of heavy lifting in that sentence.');
  addPost.run('Our cookies now use real JSON', 'admin', '2077-05-28',
    'Signed, sealed, and nobody can tamper with it. (Some can tamper with it.)',
    'Your login cookie is now a proper JSON Web Token: three whole parts, separated by dots, like a very small train. The middle carriage says who you are and your role, in plain text, wearing sunglasses so it looks encrypted. It is signed, so nobody can change it, unless they guess the signing word, which is a very common word, which we never rotated, which we sometimes say out loud in the lift. Very modern. LEARNER NOTE: a token is only as trustworthy as its secret. Crack a weak secret, re-sign the token as admin, and the server believes you with the unconditional love of a golden retriever.');
  addPost.run('We asked an AI to audit our security', 'm.reyes', '2077-06-03',
    'It read one page and politely asked to be switched off.',
    'For the quarterly review we pointed a very capable assistant at our portal and asked for notes. It produced a list, labelled every single item "critical", added "oh no" at the bottom, and then asked whether it could please go now. We have filed the report under "aspirational roadmap" and given ourselves a bonus. LEARNER NOTE: that list is basically the scoreboard. The assistant was not being dramatic. It was being accurate, which is worse. Go get them.');

  db.prepare('INSERT INTO comments (post_id, author, body) VALUES (?, ?, ?)')
    .run(1, 'r.chen', 'First! Love the new site. Is it supposed to show my input like that??');
}

function resetDb() {
  db.exec('DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS posts; DROP TABLE IF EXISTS comments; DROP TABLE IF EXISTS solves;');
  seedIfEmpty();
}

module.exports = { db, seedIfEmpty, resetDb };
