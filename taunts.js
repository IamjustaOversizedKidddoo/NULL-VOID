// The red line under a captured flag: mocks the player, then pushes them onward.
// Never mention the next flag here: no name, no number, no hint, no file to read.
const TAUNTS = [
  "One flag and you're already smiling? The next one just laughed at you. Go wipe that grin off it.",
  "Put the victory snack down, champ. The next one says you won't last five minutes. Make it six.",
  "Even a broken clock is right twice a day. Go and prove you're not a clock.",
  "Your chair is warm and your ego is warmer. Get back to work before either one cools.",
  "The next flag bet its lunch that you quit here. Go eat its lunch.",
  "That was luck, and we both know it. Go on, shut me up.",
  "Don't call your mum a hacker's mum just yet. One more, and she can tell the neighbours.",
  "The next one has seen scarier things in a kindergarten. Go and ruin its day.",
  "Legends stop for coffee, quitters stop for good. So, how do you take your coffee?",
  "Nice work. I said it once and I'll deny it later. Now do it again.",
  "You came this far on stubbornness and snacks. Why stop now? You still have snacks.",
  "Somewhere a firewall is telling its friends you got lucky. Go and embarrass it.",
  "Is that sweat? Already? The warm-up ends when you say so, and you'd better not say so.",
  "I had money on you giving up. You owe me. Pay me back with another flag.",
  "Stretch your fingers, hero. The last one was polite. The next one bites.",
  "You could stop here and be average. The door is right there. Thought so. Keep typing.",
  "My toaster was impressed, and it's only a toaster. Now go and impress something with standards.",
  "Screenshot it, frame it, kiss it goodnight. Then get up, because you're not finished.",
  "Sleep is for people with all the flags. You, my friend, look wide awake.",
  "The server is crying, but only a little. You can do better than a little.",
  "Every expert was once this bad. Most of them kept going. Your move.",
  "Look at you, dangerous for nearly a whole minute. Let's see if you can make it two.",
  "Don't celebrate yet, the next one is watching, and it's eating popcorn.",
];
const DONE = 'No flags left. You broke everything, you magnificent menace. Go outside, the sun has missed you.';

// id = the flag just captured, so going in order never repeats a taunt back to back
module.exports = { taunt: (id, allDone) => (allDone ? DONE : TAUNTS[id % TAUNTS.length]) };
