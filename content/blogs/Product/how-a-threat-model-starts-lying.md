---
title: "Five ways a threat model starts lying, and who notices"
slug: "how-a-threat-model-starts-lying"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A note that says this page is protected is most dangerous after it stops being true. We made one lie in five ways on a small shop, ran every check after each, and wrote down which ones stayed green while Ben read Asha's order."
category: "research"
---

There is a sign on a door in many old buildings: "This door is alarmed". Somebody took the alarm away in 2011. The sign is still very convincing, and everybody who reads it walks past the door without trying the handle.

A threat model is a set of signs like that. "Orders are protected by the owner check." On the day it is written, somebody looked. Then the code moves on and the sentence stays. A wrong sentence is worse than an empty page, because an empty page makes you look.

So how does it start, and what catches it? We took a small photo print shop with two customers, Asha and Ben, wrote four security notes beside the code, and then let the truth slip away in five ways. Each time we ran the checks in [GuardLink](https://github.com/Bugb-Technologies/guardlink), the free tool that keeps such notes, and then we simply asked the app for Asha's order while signed in as Ben.

The short answer: checking the notes against each other caught none of the five. We made six changes in all, because the second lie comes in two versions. The strict build, with the notes locked to the code, stopped two, left a hint on three and missed one. Asking the running app caught every lie that did harm, as long as we knew which door to try.

## One. The code moved

Some teams keep their notes in a separate file that says "line 10 of `checks.py`". Add a small function at the top and line 10 is now something else.

```
$ guardlink validate . --strict
✓ All annotations valid, no unmitigated exposures ...
$ guardlink ci . --strict
⚠  2 drifted @source block(s):
   [moved] ... anchors to `owned_order` at `shop/checks.py:10`, but `owned_order` is now at line 14.
```

This is the friendliest lie. The protection still works and only the arrow points to the wrong shelf. `guardlink reanchor . --apply` moved both arrows for us. If your notes are comments right above the function, they travel with it and this one never happens.

## Two. The check went away

This is what most people picture. A pull request called "Support staff can open orders" removes the comparison:

```diff
 def owned_order(order_id):
     order = ORDERS.get(order_id)
-    if order is None or order["customer"] != SESSIONS.get(request.cookies.get("sid")):
+    if order is None:
         abort(404)
```

The comment right above it still says "compares order.customer with the signed in customer". Ben asks for order 7 and gets `{"customer":"asha","total":40}`.

`validate`, `lint` and `diff` are happy, because no note changed. `ci` is not, because before the change Asha had read the claims and locked them with `guardlink verify`. That stores a fingerprint of the function under each note. The function changed, so the build stopped with one stale claim, by file and line.

Then we did the thing that happens at five on a Friday. We ran `guardlink verify . --stale --by "In a hurry"`, which means "yes, I looked, it still holds". The build went green. Ben still had the order. The lock knows that somebody said yes. It cannot know whether they read the code.

**The same lie, better hidden.** Next we left the check alone and stopped calling it. "Faster order page" reads the order directly. The protection is still in the file, correct and unused, like a guard dog in the wrong house. This time `ci` passed. It printed a note that the code under the *risk* had changed, but not the code under the *protection*, because that function really was untouched. The note scrolled by in a green build.

## Three. The sign hangs on the wrong door

Somebody adds a receipt page. It does not use the owner check, and the author even says so in the note: "reads ORDERS without owned_order()". You cannot ask for more honesty than that. Here is what the build says:

```
✓ No unmitigated exposures, no confirmed exploits, no anchor drift, every acceptance accounted for. No stale claims.
```

Ben gets `Paid 40 by asha`.

Our sign, "orders are protected by the owner check", hung beside the check itself in `checks.py`. GuardLink lets a protection in one file answer for the same risk in another, and [its specification](https://github.com/Bugb-Technologies/guardlink/blob/main/docs/SPEC.md) says so, because a filter at the front of an app really does defend pages in other files. So one sign near the check was read as covering every page that touches orders, including the page that never asks.

We moved the sign. Same words, now above the order page, where the check is *used*. Then we added the same receipt page again. `validate --strict`, `lint`, `diff --fail-on-new` and `ci --strict` all stopped it.

![Two drawings of the same shop. In the first, one sign beside the shared check says orders are protected, the receipt page never asks the check, and all four commands pass. In the second, the sign hangs on the order page, the receipt page has no sign, and all four commands stop it.](https://www.bugb.io/images/blog/how-a-threat-model-starts-lying-wrong-door.png "Nothing about the hole changed. Only where the sentence was written.")

If you take one habit from this post, take this one: write "protected by" on the door, not on the alarm factory.

The habit has a price. The lock watches the function under each note, so with the signs on the pages, nobody watches the inside of the shared check. We deleted the comparison in `owned_order()` again, and this time the build stayed green. Give the shared check a test of its own that asks as Ben.

## Four. The claim was copied

Now a receipt page written the way most code is written, by copying the block above. The two comment lines came along, by hand or by a coding agent, and they say that the page reads orders through `owned_order()`. It does not.

```
$ guardlink lint . --since main
2 claims added since main: 0 errors, 0 warnings
```

Everything passed. The notes are well written, they name a real function, and they are false. No check that reads only the notes can see this, because there is nothing wrong with the notes. One number moved: `ci` went from "unverified 1" to "unverified 3", which means two claims that nobody has read yet. It is one word in a long green output, so make it somebody's job to look at it.

## Five. It was never true

The shop shows photos by file name, and a note says that `clean_name()` removes `../`, so nobody can climb out of the folder. It was there on day one. Asha read it, nodded and locked it.

```python
def clean_name(name):
    return name.replace("../", "")
```

We asked for `../secret.txt` and got 404. We asked for `....//secret.txt`. Take the `../` out of the middle of that and what is left is `../`. The answer was 200 and a line from a file that no customer should see.

Nothing had gone stale. The code did not move, the note did not move, a person had checked. It was a reasonable sentence that nobody had tried to break. The only hint was in a different command:

```
$ guardlink hypothesis list
2 untested · 0 confirmed · 0 refuted · 0 retest
```

*Untested* is an honest word. It says that these are opinions. After we recorded the request that got through, the build failed with `1 CONFIRMED exploit(s) — reproduced, not theoretical`.

## The scoreboard

![A table of six changes. Validate, lint and diff pass on all six. The build with locked claims fails on code moved and check deleted, passes with a note on check no longer called, passes with a changed count on sign on the wrong door and copied claim, and passes on never true. Asking the app sees every one except the harmless move.](https://www.bugb.io/images/blog/how-a-threat-model-starts-lying-who-notices.png "The left column reads sentences. The right column tries the handle.")

The first column is all "pass", and that is not a fault in those commands. They answer other questions: is this note well formed, is anything open, what did this branch add. They compare what people wrote. To find out whether it is true, something has to leave the notes and touch the app.

The right column has a hole too. It knows only the doors you list. Our little script tried the receipt page because we had just built it. In your app, the page that somebody adds next Tuesday is not on the list yet. That is why you want both. The notes tell you which doors exist and what each one promises. The request tells you whether the promise holds.

## Keep yours honest

1. **Put the claim where the check is used.** One note per page beats one proud note beside the shared function.
2. **Lock claims only after reading the code.** If you catch yourself locking everything in a hurry, stop. That green build is now a lie with your name on it.
3. **Watch two small numbers.** "Unverified" is what nobody read. "Untested" is what nobody attacked.
4. **Turn each promise into a request.** For every "only the owner can see this", keep one test that asks as somebody else. Run it on each change, because a test result gets old in the same way a sentence does.

You can start without any tool. Search your code for a comment that promises safety. This is a good start:

```
grep -rniE "only (the )?(owner|admin)|already (checked|validated)|sanitized|safe because" src/
```

Pick one, open the app as the wrong person and try the handle. Ten minutes. Either the comment earns its place or you found something today.

If you want to see this done for a whole app, holes included, read [our worked threat model of a small invoice app](https://www.bugb.io/learn/threat-model-example).
