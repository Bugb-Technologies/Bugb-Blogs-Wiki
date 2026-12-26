---
title: "Put the threat model in the pull request and see what gets asked"
slug: "a-threat-model-in-a-pull-request"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We opened four small pull requests on an app that keeps its threat model beside the code. One diff asked the right question, one was rightly silent, and two were silent while guests' phone numbers leaked. What a reviewer should read into each."
category: "research"
---

The pull request is called "Guest list for the caterer". Six lines of code, tests green, a photo of a smiling caterer in the description. You read it on the train. It looks up an event, loops over the guests and prints a small file. You type "nice" and press approve.

What you just approved is a web address with every guest's phone number behind it, open to anybody who can count.

The code was easy to read. The hard part was seeing what was missing, because a missing check is not a red line or a green line. It is no line at all. A threat model that lives in the repository can put that missing thing on the page. When somebody adds a new way in, they also add a few comment lines that say so, and the pull request then shows two changes: what the code does now, and what could go wrong now. The second one is short, and it is written as something you can ask about.

We built a small app to see how well that works. It keeps guest lists for weddings and reunions. Then we opened four pull requests against it and read only what the tools printed.

## The change that asks

The notes in the app are [GuardLink](https://github.com/Bugb-Technologies/guardlink) annotations, which are ordinary comments with a fixed shape. The existing page already had one that says who keeps strangers out: `event_for_host()` compares the owner of the event with the person signed in. The caterer page did not use it, and its author said so:

```diff
+# @exposes #guest-list to #guest-leak [high] cwe:CWE-862 -- "Anybody with the
+#   address of the caterer file could read every guest's phone number. ..."
+# @audit #guest-list -- "... Is a guessable event number enough?"
+# @flows #outsider -> #guest-list via GET./events/<event_id>/guests.csv
+@guests.get("/events/<int:event_id>/guests.csv")
+def caterer_file(event_id):
```

(The long lines are cut here. In the file each note is one line.)

`@exposes` says what could go wrong. `@audit` leaves a question for a person. `@flows` draws the new road into the data. Now ask for the difference between this branch and main:

```
$ guardlink diff main
Threat Model Diff: 2 change(s)
  +2 added  -0 removed  ~0 modified

⚠  1 NEW unmitigated exposure(s) — risk increased

── New Unmitigated Exposures ──
  + #guest-list → #guest-leak [high] (app/guests.py:28)

── Flows ──
  + #outsider → #guest-list via GET./events/<event_id>/guests.csv
```

Read that as a reviewer with no security training. There is an outsider. There is a new road from the outsider to the guest list. Nothing stands on it. You do not need to know what CWE-862 is to type the obvious reply: *who is this outsider, and what stops them from asking for event 2?*

Nothing did. We asked for event 1 and event 2 without signing in and got both lists, phone numbers included.

The author's second push replaced the event number with a signed link that dies after two days, and dropped the phone numbers, because a caterer needs allergies and not phones. Compared with the first push, the diff said `1 exposure(s) resolved`. The old address now answers 404. So does the link with one letter changed.

![A pull request in two pushes. The first adds an exposure and a road from an outsider to the guest list. The reviewer asks who the outsider is. The second push resolves the exposure, and the reviewer notes that the outsider stays, now by choice.](https://www.bugb.io/images/blog/a-threat-model-in-a-pull-request-review.gif "The outsider is still in the final diff. That is the honest part.")

Look at the last frame. The outsider did not go away. Whoever holds the link can still read names and allergies for two days, and a host cannot take it back sooner. The final diff still shows that road, so the approval now means "we know a stranger can read this for two days" and not "nice".

## A note that says nothing gets sent back

The easy way to cheat is to write a note that is true and useless. We tried it: one line, `-- "no auth"`, and nothing else.

```
$ guardlink lint . --since main
app/guests.py:28  error  exposes-no-code-reference  "no auth" names no entry point, input, sink or absent control from the code
app/guests.py:28  warn   exposes-no-title  #guest-list → #guest-leak has no title for this place before " Technical: "
app/guests.py:28  error  exposes-unpaired  #guest-list → #guest-leak has no @mitigates, @audit, @accepts or @transfers beside it

1 claim added since main: 2 errors, 1 warning
```

`--since main` matters. It reads only the notes this branch added, so a team with three hundred old, sloppy ones does not have to repair them before lunch. It asks two things of a new note: name something real in the code, and say what happens next, a protection, a question or a decision.

## The change where silence is right

The third pull request sorts guests by name. It touches the same function, in the same file, on the same private data.

```
$ guardlink diff main
No threat model changes detected.
```

This is the answer we wanted most. The same people can reach the same data past the same check. A tool that shouted here would be muted by Friday, and it would still be muted when the caterer page came along. We have all worked beside that smoke alarm.

The strict build passed too. It printed two stale notes about data flows, because the code under them had moved, and that is a reason to read the function once more and not a reason to stop.

![Four pull requests and what the threat model diff said. A file for the caterer shows one new exposure. Guests sorted by name is silent and right. Co-hosts get in is silent and wrong, but a lock caught it. The same caterer file without a note is silent and nothing caught it.](https://www.bugb.io/images/blog/a-threat-model-in-a-pull-request-four-changes.png "Silence came three times. It was earned once.")

## The two silences that are wrong

The diff compares notes with notes. It does not read your code and judge it. So there are two ways to get a quiet screen and a hole.

**The code changes under a note.** The next pull request was called "Fix 404 for co-hosts". It fixed that by dropping half a line:

```diff
-    if event is None or event["host"] != current_host():
+    if event is None:
         abort(404)
```

The note above still says that this function compares the host with the person signed in. The words did not change, so the diff has nothing to report, and Ben can read Asha's wedding list.

A different command did see it. Earlier, Asha had read the notes and locked them with `guardlink verify --all --by "Asha Rao"`, which stores a fingerprint of the code under each one. In the build:

```
$ guardlink ci . --strict
⚠  1 stale claim(s) — the code beneath them changed since verification:
   app/guests.py:10  @mitigates #guest-list against #guest-leak using #host-check
```

Exit code 1. Without that lock, nothing would have said a word.

**Nobody writes the note.** The last pull request is the caterer page again, the first version, with no comments at all. The diff is silent. `lint` is silent. The strict build is green. The phone numbers are out. A comparison of notes cannot see a note that was never written, and that is the honest limit of the whole idea. Forgetting looks exactly like safety.

You can narrow that gap with something dumb. A new page with no new road is suspicious, so count both:

```
$ git diff main -- app | grep -cE '^\+ *@\w+\.(route|get|post|put|patch|delete)\('
1
$ git diff main -- app | grep -cE '^\+ *# @flows '
0
```

One new page, zero new roads. Ask why. This pattern fits a Flask app and you will need your own for yours. It also caught us. The *fixed* caterer branch answers 2 and 1, because the page where a host creates the link had no road written down. It turned out to be fine. It was still a fair question.

## What the reviewer still has to do

Google's public guide for reviewers says to [look at every line, and to bring in somebody qualified](https://google.github.io/eng-practices/review/reviewer/looking-for.html) when a change touches things like privacy or security. The trouble is knowing which change that is. Here a threat model diff earns its place. It sorts the pile:

| The diff says | What you do |
|---|---|
| New exposure | Ask who and what stops them. Do not approve until there is a protection or a named person's decision |
| New road, no new exposure | Ask what stands on it, and open that line |
| Nothing, and a check was touched | Read the check by hand |
| Nothing, and a new page appeared | Ask for the missing note |
| Nothing, and neither | Review it like any other change |

It does not tell you that a protection works. "Resolved" means that somebody wrote a protection down. We believed the signed link only after changing a letter in it and getting a 404.

## Try it on your next pull request

This takes about ten minutes and costs nothing. Pick one page in your app that shows private data. Install GuardLink with `npm install -g guardlink` and run `guardlink init --mode inline`. Give the data and the threat a name in the definitions file it creates, then write three notes above the page: what could go wrong, what stops it, who gets in. Commit. Now make a branch, add a second way to the same data, and run `guardlink diff main`. Give the output to somebody who did not write the code and see what they ask.

If the question is a good one, make it automatic. Bravos runs these checks [before a pull request opens](https://www.bugb.io/bravos/pre-pr-gate), so your reviewer starts with the question and not with the word "nice".
