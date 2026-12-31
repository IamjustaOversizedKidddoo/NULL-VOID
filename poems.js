// One four-line rhyme per flag, shown in red above the flag when it is captured.
// Metre borrowed from William Blake's "The Tyger" (1794). House style, all in four lines:
// teach the bug, crack a joke, taunt the player, then push them on to the next flag.
// Spoilers, so only send one AFTER a capture.
const POEMS = {
  // --- Base flags --------------------------------------------------------------------
  1: `Robots.txt said "don't look here",
So you looked. Well done, my dear.
A sign's no lock, a child could tell:
Now go and ring a harder bell.`,
  2: `Guest and guest! You cracked the code!
So did a passing, sleepy toad.
Defaults unchanged will sink a ship:
Now earn a flag with sweat on your lip.`,
  3: `Tyger, Tyger, quote mark bright,
One small tick and you're in, all right!
Bound inputs would have shut you out:
Go find a door that's worth a shout.`,
  4: `The page repeats each word you say,
A parrot with a job. Hooray.
Unescaped echoes run your script:
Cute. Now go get properly equipped.`,
  5: `You scrawled a script upon the wall,
And now it bites them, one and all.
Stored and unescaped, it stays:
Vandal! Go and earn real praise.`,
  6: `You changed a one, you read a diary,
Calm down, spy, it's not that fiery.
They checked your login, not your right:
Bigger secrets wait tonight.`,
  7: `Dot dot slash, up the stairs you crept,
While the single-pass filter slept.
Resolve the path, then check the base:
Keep climbing, snail, pick up the pace.`,
  8: `"I'm the admin," wrote your crayon,
A weak-signed badge to get your way on.
Guessable secrets sign for all:
Nice forgery, kid. Now stand up tall.`,
  9: `"Wrong password" told you Kenji's real,
And sunshine sealed the poor man's deal.
Chatty errors, lazy keys:
You knocked on doors. Now learn to squeeze.`,
  10: `Dot env, served up on a plate,
You found it, what, an hour late?
Keep secrets out of public roots:
Now go and fill some bigger boots.`,

  // --- Level 2 -----------------------------------------------------------------------
  11: `A hidden path, a magic header,
Security by "hope". No better.
You proved them wrong, so take a bow,
Then fuzz the next one. Faster now.`,
  12: `Yes or no, and yes or no,
Did you do this by hand? Oh no.
One bit at a time still spills the jar:
Script it, champ, and you'll go far.`,
  13: `It only pings, the devs all swore,
You tacked one "and" on, and got more.
User text in a shell is doom:
Not bad, for someone in their room.`,
  14: `You made the server run your chores,
And fetch from its own inside doors.
They banned one name, you used another:
Go on, then, impress your mother.`,
  15: `You typed "admin" on your own name tag,
And HR cheered. Enjoy your flag.
Bind only fields you mean to take:
Promotion's fake, the skill's not fake.`,
  16: `Butterfly, butterfly, secret so weak,
Rockyou squashed it, so to speak.
Short keys crack while you make tea:
One flag's a start. Go make it three.`,
  17: `They banned one tag. Just one! How sweet.
You brought its cousin off the street.
Blocklists lose to those who try:
So keep on trying. Aim more high.`,
  18: `Evil dot svg dot jpg,
A kitten with a felony.
Trust the bytes and not the name:
Cute trick. Now bring your proper game.`,

  // --- Level 3 -----------------------------------------------------------------------
  19: `You forged a form in someone's name,
Their cookies took up all the blame.
No token asked, no how or why:
You're trouble now. Go aim for the sky.`,
  20: `Two slashes sent them who knows where,
The filter stood and fixed its hair.
Allow known places, nothing more:
You've left the porch. Now find the door.`,
  21: `You split a word to fool a guard
Who, frankly, wasn't trying hard.
Input as template runs as code:
You own the car. Go own the road.`,
  22: `One extra space, and XML sang
Its diary out to you, the gang.
Switch external entities off:
Fine, that was good. Now don't go soft.`,
  23: `"Contains our name? Then come on in!"
That bouncer's regex was paper-thin.
Match origins whole, from end to end:
You'll go far, my shady friend.`,
  24: `They blocked the proto, locked it tight,
You used constructor. Out of spite.
Poison one, and all turn green:
Top pest! Now hunt what's still unseen.`,
  25: `Tyger, Tyger, root tonight,
Your hook was sourced without a fight!
What root will run, let root alone own:
Don't get comfy on the throne.`,
  26: `They stripped your dots, but only once,
And left the rest. Who hired that dunce?
Allow known pages, name by name:
You're warming up. Now fan the flame.`,
  27: `The token was the name, but hashed.
You did one sum, and in you crashed.
Hashing isn't random, dear:
Math class paid off. Shift up a gear.`,
  28: `You cloned yourself and rushed the till,
One coupon, spent by twenty, still.
Check and act in one swift go:
You're quick, for someone who reads slow.`,
  29: `You stacked up coupons till they paid
You to shop. A thrifty raid!
Cap the discount, floor the price:
Cheapskate! Genius! Do it twice.`,
  30: `You asked the schema for its tricks,
It drew a map in crayon sticks.
Hidden fields still need a guard:
Asking's easy. Now try hard.`,
  31: `They thought they clicked to win a phone,
They clicked your frame. You should atone.
Frame-ancestors stops the show:
Sneaky. Good. Now onward, go!`,
  32: `The cloud kept keys beneath the mat,
You asked politely. That was that.
Guard every fetch, each address form:
Light drizzle, kid. Go be a storm.`,
  33: `Two servers argued where it ends,
You smuggled in your guilty friends.
One length, one rule, or chaos reigns:
You do have brains! Go break more chains.`,
  34: `You spiked the cache, and every guest
Now drinks your brew. I'm quite impressed.
If headers shape it, key on those:
One well down. Keep them on their toes.`,
  35: `You mailed a function, freeze-dried, neat,
The server thawed it on its seat.
Parse plain data, run no guest:
Dangerous! Now go beat the rest.`,
  36: `"Signed by: no one." "Seems all right!"
That guard should not work nights. Or light.
Let servers choose the alg, not you:
Too easy? Good. There's more to do.`,

  // --- Injection deep ----------------------------------------------------------------
  37: `You hid a bomb inside your name,
They stored it safe, then lit the flame.
Bind it every time it's read:
You waited? Wow. Now charge ahead.`,
  38: `Two columns there, two columns here,
You joined the tables. Grab a beer.
Bind your inputs, or lose the lot:
One sip. Back to work. You're hot.`,
  39: `You made it trip, it yelled in pain
And shouted secrets down the drain.
Log your errors, show a blank:
Cruel, and clever. Climb a rank.`,
  40: `It said no word, it only paused,
And you read all the leaks that caused.
Even silence has a tell:
You sat still! You! Now ring the bell.`,
  41: `"Is my password not equal to x?"
The database nodded, then signed the cheques.
Check for strings, let objects wait:
Dumbest question. Worked out great.`,
  42: `You typed a star for name and pass,
And went straight to the top of class.
Escape wildcards, or all will match:
Lazy genius! Go find the catch.`,
  43: `The same old quote, a brand new host,
XPath fell like buttered toast.
New language, same old glue-it sin:
One trick, you pony? Make it win.`,
  44: `You pressed Return inside a link
And wrote a header, quick as a wink.
Strip newlines out, or guests will write:
All that, with Enter! Type on, knight.`,
  45: `"It's just a comment," someone said,
It ran your shell and went to bed.
Turn includes off, or pay the bill:
You read the comments! Now climb the hill.`,
  46: `Equals one plus one, you wrote,
And Excel grabbed you by the coat.
Quote the cell that starts with signs:
You hacked with sums! Now cross more lines.`,

  // --- Auth / JWT / OAuth / SAML -----------------------------------------------------
  47: `"Which key?" "That public file right there."
"Seems legit," said the guard. I swear.
Never let a kid be a path:
You've earned one smirk. Now do the math.`,
  48: `It asked you where your keys were kept,
You said "my house", and in it stepped.
Pin the keyset, trust no link:
Less daft than you look! Now swim, don't sink.`,
  49: `You signed it with the public key,
The one they hand out, gladly, free!
Fix the alg, don't let guests pick:
Cheeky. Brilliant. Next one. Quick.`,
  50: `"Starts with our name, so it's okay!"
Your evil dot com said good day.
Match redirects in full, or cry:
Token thief! Give the next a try.`,
  51: `No state was sent, and no one cared,
The login shrugged, the session shared.
Tie each callback to who began:
You won by forgetting! Now sprint, if you can.`,
  52: `They only check a seal that's there,
So you sent none, and did not care.
Missing proof should mean "get lost":
You won by slacking. Now fight the boss.`,
  53: `You saved a chair, they took the seat,
You shared the session. Oh, how sweet.
New login needs a new ID:
Stop sitting there! Go hack with glee.`,
  54: `The reset link went to your place,
Because a header named the space.
Set your own host, trust no guest:
Mail thief! On to your next quest.`,
  55: `The secret code came with the mail,
Taped to the header. Epic fail.
Strip debug out before you ship:
You can read! Now let it rip.`,
  56: `Remember me? Oh yes, we do,
A sha of "admin" lets in you.
Tokens need a random heart:
A goldfish could! Now show some art.`,

  // --- Access control / API / logic --------------------------------------------------
  57: `Doc number one was not for you,
You asked, it came. So rude. So true.
Check the owner on each call:
You counted to one! Now have them all.`,
  58: `They hid the button, not the door,
You said "I'm admin", and got more.
Headers lie, and so do you:
Keep it up, there's much to do.`,
  59: `You said it once, then said it twice,
One guard was blind and one was nice.
Read it once, and use that same:
Say "winner" twice, go earn the name.`,
  60: `You asked for "name", it told you all,
Like Uncle Bob at the wedding ball.
Send only what the page will show:
You just listened! Good. Now go.`,
  61: `The proxy saw a POST go by,
"DELETE," you whispered. Sly, so sly.
Check the verb that runs, not sent:
That's one for you. Go make a dent.`,
  62: `"One request!" the counter cheered,
While fifty logins disappeared.
Count the work and not the post:
Bulk buyer! Now go hack the most.`,
  63: `A brand new IP every try,
A thousand hats on one small guy.
Never count by what guests claim:
Nice hats. Now go and make your name.`,
  64: `You skipped the part where people pay,
And wheeled the trolley clean away.
Check each step was truly done:
Shoplifter! Don't you stop at one.`,
  65: `Four billion wrapped around to one,
The maths gave up. You'd just begun.
Check the number that you'll use:
You broke counting! Now break loose.`,
  66: `It worked, so you just sent it twice,
A copy-paste, and at what price?
Burn each nonce once it's been spent:
Encore, you pest! Go pay your rent.`,

  // --- Client-side deep --------------------------------------------------------------
  67: `Beyond the hash the server's blind,
You hid a script there. How refined.
textContent would have stopped you cold:
Not bad! Now try one twice as bold.`,
  68: `They washed it clean, they hung it out,
The browser turned it inside out.
Sanitize how browsers parse:
You mutant! Go and kick some class.`,
  69: `"Self is safe," the policy said,
So you used self to shoot it dead.
JSONP at home undoes the wall:
Ha! Use their rules and beat them all.`,
  70: `A message came. From whom? Who knows!
The page obeyed it, I suppose.
Check the origin, every time:
Prank caller! Keep up the (legal) crime.`,
  71: `The socket knew the cookie's face
And never asked you for your place.
Check Origin on each handshake:
Sock it to them, for pity's sake!`,
  72: `You named a tag, the script fell flat,
Defeated by an anchor. That!
Declare your vars, don't trust the page:
HTML bully! Take the stage.`,
  73: `They opened you, you turned around
And swapped the tab that they had found.
"Noopener" cuts the puppet string:
Rude houseguest! Go and do your thing.`,
  74: `You never closed the quote you made,
And ate the page. A messy raid!
One open tag can drink a token:
Messy eater! Get more things broken.`,
  75: `You poisoned Grandpa Object's tea,
And sickened the whole family tree.
Block proto keys when you merge:
Monster! Follow up that urge.`,
  76: `"Next stop?" "My place." "All aboard!"
The page drove off a cliff. It's floored.
Check where "next" is meant to lead:
You drive like that? Then floor it. Speed!`,

  // --- Crypto ------------------------------------------------------------------------
  77: `Same block in, same block comes out,
ECB's a blabbermouth, no doubt.
Byte by byte you dragged it free:
Slow, but so's a tree. Be a tree.`,
  78: `Six thousand times you asked, "Like this?"
Each time it told you hit or miss.
Verify first, then check the pad:
That's stubborn. Best trait you ever had.`,
  79: `You flipped one bit in block before,
Zero turned one, and so did the door.
Encrypted isn't tamper-proof:
One bit! Now go and raise the roof.`,
  80: `You never saw the secret part,
Yet stretched the hash. You sneaky heart.
HMAC would have made you weep:
It didn't. Go on, take the leap.`,
  81: `"It's random!" No, it's times and plus,
You read its mind without much fuss.
Use crypto random, or be read:
Lucky guess? Go on, knock 'em dead.`,
  82: `You brought a stopwatch to a lock,
And beat it, tick by guilty tock.
Compare in constant time, or leak:
Took long enough! New record next week.`,
  83: `The password, sir, was just a word,
MD5'd and saltless. How absurd.
Salt it, slow it, make them sweat:
Cracked it? Good. You're not done yet.`,
  84: `They used the same pad twice. Oh dear.
You XORed once, and all was clear.
Nonces are for one night only:
Solve one more, this flag looks lonely.`,
  85: `You left the signature line blank,
"Looks fine to me," replied the bank.
No signature must mean no deal:
Laziest win! Now show some zeal.`,
  86: `You masked the note, they signed it blind,
You peeled the mask. How unrefined.
Pad RSA, or it multiplies:
Schoolyard maths! Go claim your prize.`,

  // --- SSRF / infra / cloud / container ----------------------------------------------
  87: `The name was good when first they checked,
Then home it went. What did they expect?
Resolve it once and pin it there:
Two-faced! I love it. Strike elsewhere.`,
  88: `They let in only one nice host,
Who led you in to steal the roast.
Check every hop, not just the first:
You've had a bite. Now build a thirst.`,
  89: `You spoke in gopher, ninety-one's best,
And Redis did as you'd request.
Allow just HTTP, no more:
Okay, grandpa. Now go to war.`,
  90: `"How are you?" "Fine! And here's my key,
My env, my secrets, all for thee!"
Lock the actuators down:
You said hello and won the town.`,
  91: `They shipped the site, and shipped the past,
A git folder, for you, at last.
Leaked keys need changing, not deleting:
Bin-diver! Go on, keep on cheating.`,
  92: `They squashed the code so none could read,
Then shipped the map. How kind indeed!
Front-end secrets aren't, you see:
X marks the spot, so back to sea!`,
  93: `You packed a box with dots inside,
It climbed out, and went for a ride.
Check each path before you write:
Worst gift ever. Wrap more tonight.`,
  94: `They cut the dots and left the dots,
A filter built by tiny tots.
Resolve the path, then judge it whole:
You beat a toddler. Raise your goal.`,
  95: `Tyger, Tyger, socket bright,
You own the whole host now. Goodnight!
Never mount it in the box:
Small cage, big cat. Go pick more locks.`,
  96: `First a PUT and then a GET,
Two whole steps! Did you break a sweat?
No token saves a box that will fetch:
On to the next cloud, you clever wretch.`,

  // --- Web misc + simulated domains --------------------------------------------------
  97: `"Who am I?" the server cried,
"You're evil dot com," you replied.
Set your host, don't ask the crowd:
You gaslit a server. Mum'd be proud.`,
  98: `You called their bank page "style dot css",
The cache said "Public!" What a mess.
Cache by type and not by name:
Silly hat, but it won the game.`,
  99: `You typed some a's, the regex wept,
It's counting still, it hasn't slept.
Nested pluses double the pain:
You screamed "aaaah" and won. Again!`,
  100: `You squinted at a picture's dust
And found the note. Well, colour me fussed.
Hidden data isn't locked:
Sharp eyes! Go on, leave me shocked.`,
  101: `They shipped the lock, and shipped the smith,
You read the code and forged forthwith.
Client checks are merely hints:
Forger! Now go win more sprints.`,
  102: `You asked for a ticket, they said "Sure!"
You roasted it offline, slow and pure.
Long service passwords never burn:
Chef's kiss! Now give the next a turn.`,
  103: `Sixteen seats, and you brought twenty,
The stack fell over. That was plenty.
Check your bounds or lose the wheel:
You rude, rude guest. Now bend more steel.`,
  104: `They baked the key inside the app,
You ran on strings and took a nap.
What ships to phones is never hid:
Is that your best? Go prove it, kid.`,

  // --- NULL//VOID Corp portals (embedded in real features) ---------------------------
  201: `The staff list showed you polished lies,
Till UNION opened offboarded eyes.
Glue your inputs, bind them tight,
Or ghosts walk out into the night.`,
  202: `Your payslip? Fine. But change the id,
And read what the boss's bonus did.
Check who's asking, not just who's known:
An inbox number is not a throne.`,
  203: `The sync API, so keen to please,
Hands out salaries, names and keys.
Send what the screen shows, nothing more,
Or the whole of HR walks out the door.`,
  204: `A resume in, a script came too,
It waved at HR, said "howdy-do".
Check the bytes, not just the name,
Or every reviewer plays your game.`,
  205: `"Import my CV," said the file,
Then read the server's disk a while.
Kill the entities, close the door,
Or XML reads your files for more.`,
  206: `The edit form showed three mild fields,
You sent a fourth, and watched the yields.
Bind what you accept, not all,
Or interns run the payroll hall.`,
  207: `You applied with a poisoned pen,
It fired when HR looked again.
Escape your output, every time,
Or a cover letter turns to crime.`,
  208: `Your ticket? Yours. But bump the id,
And read whatever the next firm hid.
Check who owns the thing you seek,
Or every inbox starts to leak.`,
  209: `You raised a ticket, calm and neat,
With a script tucked in the seat.
The agent opened, down they went:
Escape the help, or help is spent.`,
  210: `The invoice asked for what you'd pay,
You answered "minus one" that day.
Price it server-side, not here,
Or customers checkout into the clear.`,
  211: `A download link, a wandering dot,
It left the folder, read the lot.
Resolve the path, then serve the file,
Or every secret's yours a while.`,
  212: `One key was yours, the rest were too,
The org id was all it knew.
Bind the owner to the call,
Or hand your tenants' keys to all.`,
  213: `They gave you "read", you read the lock,
Then wrote yourself the master key stock.
Check the rank on every write,
Or viewers rule the console tonight.`,
  214: `You asked the server, "fetch this friend,"
It dialled the metadata end.
Pin your egress, block the local,
Or your cloud keys turn rather vocal.`,
  215: `The header whispered "alg: none,"
And lo, the guard was quite undone.
Verify the sign, reject the bare,
Or any claim will walk in there.`,
  216: `You flipped on debug just to peek,
It dumped the secrets you did seek.
Keep verbose out of the prod,
Or every config greets the squad.`,
  217: `The secret was a guessable rhyme,
So you forged a badge in record time.
Sign with entropy, long and deep,
Or the keys you cut are yours to keep.`,
};

// Flag id -> array of four lines (null if there is no poem for it).
const poemFor = (id) => (POEMS[id] ? POEMS[id].split('\n') : null);

module.exports = { POEMS, poemFor };
