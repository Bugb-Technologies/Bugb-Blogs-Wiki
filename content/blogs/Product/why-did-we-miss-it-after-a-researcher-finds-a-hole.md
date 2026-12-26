---
title: "A researcher found a hole. Why did we miss it?"
slug: "why-did-we-miss-it-after-a-researcher-finds-a-hole"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "The threat model said zero open. A researcher sent five holes. Each was missed for a different reason, and the repository knew which one. A small script to ask it, and the one change each kind of miss needs."
category: "company"
---

The fix is out. The researcher has been thanked. Now somebody with a calendar invite asks the question that makes a room go quiet. We have a threat model, we have security tests, we have Bravos. How did we miss this?

There are only five honest answers. Nobody wrote the threat down. It was written but never attacked. It was attacked, but in other words. It was attacked, held, and then the code changed. Or somebody said yes to it. You do not have to guess which. If threats and test results live in the repository, it can tell you, and each answer asks for a different repair.

That last part is why the question is worth an hour. "We will be more careful" repairs none of the five.

![On the left, the report said zero open threats. On the right, the researcher found five holes. Below, the five reasons, never written, never attacked, attacked in other words, attacked and then changed, accepted and then it grew.](https://www.bugb.io/images/blog/why-did-we-miss-it-after-a-researcher-finds-a-hole-zero-five.png "Both numbers are from the same afternoon and the same app.")

## Zero open, five holes

Folio is a file sharing app for accountants. We wrote it for this post and gave it a respectable security life. Threats sit beside the code in GuardLink format. In October two of them were attacked with small tests, and one risk was accepted by a named person. In November two ordinary features went in.

Then we played the researcher and sent five reports. All five worked. This is what the threat model said that same day.

```
$ guardlink ci

Unmitigated exposures: 0
Confirmed exploits: 0
Stale claims: 6 (mitigates 1, accepts 1, exposes 2, audit 2) of 10 recorded claim(s)
```

Two proud zeros on top. The third line is the one that mattered, and we will come back to it.

So we wrote a script of 14 lines that asks the repository four plain questions about a file and a threat. Is there a claim? Did somebody accept it? Did an attack on it fail? Has the code changed since?

```
$ node why.mjs src/hooks.js ssrf
NEVER WRITTEN  no claim about this threat in this file

$ node why.mjs src/shares.js old-link
WRITTEN, NOT TESTED  nobody has attacked this claim

$ node why.mjs src/login.js sent-away
TESTED, IN OTHER WORDS  GET /back?next=https://evil.example/ answered 302 to /, security/sent-away.js

$ node why.mjs src/files.js foreign-file
TESTED, THEN CHANGED  the attack failed once, but the code is different now

$ node why.mjs src/signup.js who-is-here
ACCEPTED  by Ines Marchetti until 2027-06-30: A silent signup confused real people. The form only says the address is taken, nothing else about the account.
          and the code has changed since
```

Five reports, five different answers. Let us take them in turn.

### The script, for any repository with GuardLink claims in it

```js
// node why.mjs src/files.js foreign-file
import { execFileSync } from 'node:child_process';
const [file, threat] = process.argv.slice(2);
const ask = (...a) => JSON.parse(execFileSync('guardlink', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }));

const claim = ask('hypothesis', 'list', '--json').records.find((r) => r.file === file && r.threat === `#${threat}`);
const yes = ask('lookup', 'acceptances').results.find((r) => r.file === file && r.threat === `#${threat}`);
const moved = ask('ci', '--format', 'json').stale.some((c) => c.file === file && c.verb === 'accepts');

if (!claim) console.log('NEVER WRITTEN  no claim about this threat in this file');
else if (yes) console.log(`ACCEPTED  by ${yes.accepted_by} until ${yes.expires}: ${yes.description}${moved ? '\n          and the code has changed since' : ''}`);
else if (claim.state === 'refuted') console.log(`TESTED, IN OTHER WORDS  ${claim.outcome.evidence}`);
else if (claim.previous) console.log(`TESTED, THEN CHANGED  the attack failed once, but the code is different now`);
else console.log('WRITTEN, NOT TESTED  nobody has attacked this claim');
```

## 1. Nobody wrote it down

Customers can test a webhook, which means Folio calls an address the customer types in. The researcher typed an address inside our own network, and Folio read the page back to them.

```
{"status":200,"body":"internal admin page, key=INTERNAL-5521"}
```

This trick is called server side request forgery. Our model had never heard of it. A lookup for its class said `"declared": false`, and `guardlink unannotated` had `src/hooks.js` on its short list of files that say nothing about security.

**The repair.** Write the threat, even before the fix, on a private branch if your code is public. Then read that list of silent files and ask of each one whether a stranger can reach it. We wrote the claim and left it open on purpose. The next report said `1 unmitigated exposure`. It was the first honest number that week.

## 2. Written, never attacked

A shared payslip link should stop working when its time is up. The source said so, in a comment with a control attached. We made a link that should end after one second, waited three, and the payslip still opened.

```diff
-  const now = Math.floor(Date.now() / 1000);
-  if (!share || share.ends < now) return res.status(410).send('This link has ended');
+  if (!share || share.ends < Date.now()) return res.status(410).send('This link has ended');
```

The end time was in milliseconds and "now" was in seconds. No link could ever end. Everybody who read that line saw a check, and there was one. It compared a date with a number a thousand times too small.

**The repair.** A claim that something is protected is a hope until somebody attacks it. `guardlink hypothesis list` shows each claim with its state, and this one said `untested`. Start there, with the high ones.

## 3. Attacked in other words

After signing in, Folio sends you back to the page you came from. In October a test tried to send people to another site with `https://evil.example/`. It failed, as it should. The researcher left out six characters.

```
/back?next=https://evil.example/   Location: /
/back?next=//evil.example/         Location: //evil.example/
```

A browser reads `//evil.example/` as "that site, same protocol". The old test still passes today. It was never wrong. It just asked about one sentence and we remembered it as the whole subject.

**The repair.** Record the exact words of the attack next to the result, so that nobody reads more into it. Then let one test try many wordings. Ours tries five, and before the fix two of them left the site.

We then fixed it, felt good, and ran the test again. One wording still got out. It was `/.//evil.example/`. Our fix checked the address properly and then sent people to only a part of it, and that part began with two slashes. The second fix held. Without the list we would have shipped the first one and written "fixed" to the researcher.

## 4. Attacked, held, then changed

This is the one that hurts, because everything was done right once.

![A timeline in six frames. In October the download asks for your firm and the attack fails. In November a change asks only whether you are signed in, and the claim list says code changed since. In December a researcher gets a payslip of another firm, and the old test finds the hole in under a second.](https://www.bugb.io/images/blog/why-did-we-miss-it-after-a-researcher-finds-a-hole-moved.gif "The alarm was ringing in a room nobody was in.")

In October a test proved that one accounting firm could not download the files of another. In November a change made downloads keep their file name. The check for the firm disappeared in the same edit. We ran the October test over both versions. Refuted on the first, which means the attack failed. Confirmed on the second. It took 0.78 seconds.

Nobody ran it in November. And remember the third line of that report. Among the six stale claims was this one.

```
src/files.js:5  @mitigates #files against #foreign-file using #owner-check
```

Stale means that the code under a claim is no longer the code that was checked. The repository knew.

**The repair.** Run kept tests on every change, and do not merge over a stale claim. `guardlink ci` only prints them. With `--strict` it ends with an error, and the build stops. On this version it did.

## 5. Accepted, then it grew

Our signup says when an address already has an account. That tells a stranger who our customers are. Ines Marchetti knew, and accepted it, because a silent signup confused real people. Her reason ends with a promise. "The form only says the address is taken, nothing else about the account."

In November somebody added a friendly hint.

```
{"error":"This address already has an account",
 "hint":"We can text a code to the phone ending in 0112"}
```

Now a stranger gets four digits of a phone number too. Nobody accepted that. The yes was for one sentence, and the sentence grew.

**The repair.** Turn the reason into a test. Ours compares the whole answer with the one sentence that was accepted. Anything more is a new decision for a person, never for the coding agent.

## The page to keep

| What the repository says | Why you missed it | The change that lasts |
| --- | --- | --- |
| No claim in that file | Never written | Write it, then read the list of silent files |
| `untested` | Written, never attacked | Attack the high claims first |
| `refuted`, with other words | One wording | One test, many wordings |
| `code changed since` | The code moved | Kept tests on every change, stale claims stop the build |
| Accepted, and stale | The risk grew | A test that pins what was accepted |

At the end we had four small tests. All four confirmed the holes on the old version. All four were refuted on the new one. The fifth hole stays open in the report until its fix is built, where everybody can see it.

This is not only our habit. The American standards body NIST asks for the same thing in its [framework for secure software](https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-218/ver1/json/NIST_SP800-218_ver1_catalog.json). "Analyze identified vulnerabilities to determine their root causes." One of its examples is a mechanism that detects future cases of the same cause. The table above is that sentence with the work filled in.

## What this cannot tell you

The script says which step was missing, not who was careless, and please keep it that way. It also infers one answer. If a test failed to break in, the code is unchanged and a stranger still got in, the words must have been different. It depends on people recording what they did. A test somebody ran and never wrote down looks like no test at all. And answer one will never go away. No tool, ours included, lists the threats nobody has thought of. A researcher who sends you one has done you a favour.

## Ten minutes, today

Take the last hole somebody else found. Pick one of the five rows for it, and write down the fact that made you pick it. If you cannot find a fact, that is your finding.

If row four is your row, look at [Bravos autopilot](https://www.bugb.io/bravos/autopilot), part of the Team plan. When Claude Code or Codex changes code under a claim, it is sent back once to check that claim at the end of its turn. The alarm then rings in the room where the change is made.
