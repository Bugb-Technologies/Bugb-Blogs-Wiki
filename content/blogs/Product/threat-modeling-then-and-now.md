---
title: "Threat modeling, then and now: same questions, a different home"
slug: "threat-modeling-then-and-now"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We modelled one password reset twice, once the way teams did it in 2005 and once as notes beside the code. Then we changed a single line. One of the two models noticed."
category: "research"
---

On Monday the threat model says that nobody can guess a password reset link. It is true. On Thursday support asks for something shorter, because links open in the wrong browser, and the coding agent swaps the long link for a six digit code. The app works, the tests pass, the customers are happy.

The threat model still says that nobody can guess it.

People have been good at threat modeling for a long time. The questions from 1999 are still the right ones, and we will use them below. What stopped working is the place where the answers live. An answer in a document cannot notice that the code under it has changed. An answer beside the code can.

## Why each step made sense

It is easy to laugh at old methods. We went back to the original papers, and each one fixed something real.

**1999, six letters.** Two Microsoft engineers, Loren Kohnfelder and Praerit Garg, wrote [The Threats to our Products](https://shostack.org/blog/20-years-of-stride-looking-back-looking-forward/) for an internal journal. It gave the world STRIDE, six ways things go wrong. Before that, finding threats depended on who was in the room. A list of letters can be handed to anybody.

**2005, a process.** Microsoft published [Threat Modeling Web Applications](https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648006(v=pandp.10)), five steps from security objectives to vulnerabilities. Software shipped on a date, so a document with a date made sense. People forget that the text already said to keep going "through the application lifetime", even after release.

**2006, a drawing with rules.** [STRIDE per element](https://learn.microsoft.com/en-us/archive/msdn-magazine/2006/november/uncover-security-design-flaws-using-the-stride-approach) says which letters fit which shape. A person can be faked, so ask about spoofing. A data flow cannot be faked, but it can be read or changed. Now two teams could draw the same thing and get the same questions.

**2015, the attacker and the business.** The book on [PASTA](https://www.oreilly.com/library/view/risk-centric-threat/9780470500965/c06.xhtml) puts seven stages around risk, so that a team starts from what would hurt the company and not from a list of technical worries.

**2020, less ceremony.** Fifteen practitioners wrote the [Threat Modeling Manifesto](https://threatmodelingmanifesto.org/), [published on 17 November](https://shostack.org/blog/threat-modeling-manifesto/). One of its five values is "continuous refinement" over "a single delivery".

![A timeline. 1999 STRIDE, 2005 five steps and a document, 2006 STRIDE per element, 2015 PASTA, 2020 the Manifesto, and now, beside the code, where the claim notices when its code changes.](https://www.bugb.io/images/blog/threat-modeling-then-and-now-timeline.png "Every step kept the questions and changed the work around them.")

The people doing it knew the weak spots. In a [2008 talk](https://adam.shostack.org/files/microsoft/shostack-toorcon-2008-SDL-tm-past-present-future.pdf) about Microsoft's own experience, Adam Shostack listed the pains: eleven steps, a process that "only works with an expert in the room", and a habit to "throw it over the wall to security". A [paper from the same year](https://adam.shostack.org/files/papers/modsec08/Shostack-ModSec08-Experiences-Threat-Modeling-At-Microsoft.pdf) puts the deeper problem in six words: "The model is not the code". It recommends checking that the final drawing matches the final code, and hopes that tools will one day do it.

That was eighteen years ago. The gap was known. It was only slow enough to live with.

## One small feature, the 2005 way

So let us do it properly. A password reset, 33 lines of Python. The customer types an email address, gets a message with a secret, and sends the secret back with a new password.

Draw it. Rectangles for people and outside services, circles for our code, two lines for a place where data rests, arrows for data that moves. A dashed line shows where trust changes. Then take the table from 2006 and count.

![A data flow diagram of a password reset with a customer, a mail service, two processes, two stores and eight numbered flows, and the count of questions below it, 4, 12, 6 and 24, together 46.](https://www.bugb.io/images/blog/threat-modeling-then-and-now-diagram.png "Two questions for each person or service, six for each process, three for each store and flow.")

Forty six questions for 33 lines. Can somebody pretend to be the mail service? Can the message be read on its way? Can the customer deny the request? Can a stranger guess the secret?

It took patience, and it is a good exercise. Several questions would never have come to us in a code review. Number 24 or so is where you understand why nobody does this every week.

The answers go into a table.

| Threat | Element | Status |
| --- | --- | --- |
| A stranger guesses the secret | Confirm reset | Solved. The secret has 256 random bits |
| An old message still works | Confirm reset | Solved. Works once, for 30 minutes |
| A stranger learns who is a customer | Start reset | Solved. The same reply for every address |

The document gets a version number and a folder. In 2005 that was enough, because the next release was months away.

## The same feature, beside the code

Same questions, same three answers. This time each answer sits on the function that makes it true, as a comment that [GuardLink](https://github.com/Bugb-Technologies/guardlink) can read. It is our free, open source tool for this.

```python
# @mitigates #reset against #guess-reset using #long-secret -- "start() makes the secret with secrets.token_urlsafe(32), 256 random bits"
# @mitigates #reset against #who-is-customer using #same-answer -- "start() returns one sentence for every address"
@app.post("/reset")
def start():
```

Then a person reads the code and signs for it. We call her Dana.

```text
$ guardlink verify . --all --by Dana
Locked 7 claim(s), re-locked 0, pruned 0 orphan(s) as human:Dana → .guardlink/verified.json
```

Seven, because the notes about how data moves count as well. That command stores a fingerprint of the code beneath each claim. It does not say the claim is right. It says Dana looked at exactly this code on this day.

## Thursday

```diff
-        token = secrets.token_urlsafe(32)
+        token = f"{secrets.randbelow(1_000_000):06d}"
```

Nothing happens to the document. Nobody opened it, and nobody did anything wrong.

What happens beside the code surprised us a little, because the first two commands were quiet.

```text
$ guardlink diff HEAD~1
No threat model changes detected.

$ guardlink validate .
✓ All annotations valid, no unmitigated exposures.
```

Both are correct. No note was edited, so the threat model has not changed. That is exactly the 2005 problem in a new place: the words are the same and the world moved. The third command compares the code with the fingerprint.

```text
$ guardlink ci . --strict
Stale claims: 4 (mitigates 2, flows 2) of 7 recorded claim(s); unverified 0; orphans 0

⚠  4 stale claim(s) — the code beneath them changed since verification:
   reset.py:17  @mitigates #reset against #guess-reset using #long-secret  (start, verified 2026-12-26 by human:Dana)
   …
```

It exits with an error, so a pull request can stop there. It names the function, the claim and the person who checked it. Dana reads "256 random bits" above a line that makes six digits, and the conversation starts before the merge.

![Two boxes side by side. On Monday both say that guessing is solved. After one changed line the document still says solved, while the note beside the code turns red and asks to be read again. Later the code is broken in under seven minutes.](https://www.bugb.io/images/blog/threat-modeling-then-and-now-one-change.gif "The same change, seen by a document and by a claim that knows its code.")

Was the worry real? We ran the changed app on our own machine and tried codes in a random order. After 773,104 guesses and 404 seconds, the password belonged to us. The code was valid for 30 minutes. A real service on a real network would be slower to guess, and a real one should also have a limit.

That limit was the fix. Five wrong codes now end the reset. The old claim went out, a new one came in, and this time the diff had something to say.

```text
── Mitigations ──
  - #reset ← #long-secret against #guess-reset
  + #reset ← #five-tries against #guess-reset
```

A reviewer can argue with that line. Is five the right number? What if the attacker asks for a hundred new codes? Good questions, and now somebody asks them.

## Why it matters more this year

The old rhythm was one model for one release. If your agents open ten pull requests a day, a yearly workshop describes a product that no longer exists by the time the coffee is cold.

This is easy to see in public. We [measured 135 threat models](https://www.bugb.io/blogs/how-old-are-open-source-threat-models) in popular open source projects. The median one was edited 37 days ago, which is fresh by any old standard. The median distance to today's code was already 215 commits.

There is also a second reader now. An agent that is asked to shorten a code will read the function it changes. It will not go looking for a PDF in a shared folder. If the reason for the long secret stands directly above it, the agent has a chance to say "this breaks a security claim" while it works.

## What the old way still does better

Count again. The drawing gave us 46 questions. The code holds three answers. The other 43 went through our heads and left no trace. Notes beside the code keep what somebody has already thought of. They do not think for you.

A drawing also shows what has no code yet. And a fingerprint is blunt. It marked four claims as stale for that one line, and only one of them had become false. Renaming a variable would set it off too. We think that is the right side to err on, but somebody has to look each time.

So keep the workshop for new things. Four people, a wall, the six letters. Use the drawing to find the questions, and put the answers where they can go stale loudly.

## Ten minutes, today

Take the last security document your team wrote and pick one line that says "solved" or "mitigated". Find the function that makes it true. Then ask git when that function last changed.

```bash
git log -L :start:reset.py --format="%ad %s" --date=short
```

Put your own function name and file there. If git finds no match, give it line numbers, like `-L 17,30:reset.py`. If the function is younger than the document, read both. If you cannot find the function at all, that is worth more than the ten minutes.

To see what a finished model looks like in a real repository, open our [threat model example](https://www.bugb.io/learn/threat-model-example).
