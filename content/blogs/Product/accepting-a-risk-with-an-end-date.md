---
title: "Accepting a risk is fine. Forgetting it is not"
slug: "accepting-a-risk-with-an-end-date"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A yes to a security risk needs a name, a reason and an end date. We compared a closed ticket, a code comment and a signed acceptance, then moved the calendar to the day after it ended to see what each of them did."
category: "company"
---

Every company has a drawer of yeses. Yes, we know the front desk tablet stays logged in. Yes, we will fix it when the new ones arrive. The person who said it was right at the time. Then the new tablets came, the person changed jobs, and the yes stayed in the drawer. It is still working. It is still switching off an alarm that nobody remembers.

Living with a risk is a normal decision. You cannot fix everything this week, and a team that says it can is hiding something. A good yes needs three things: the **name** of a person you can ask, a **reason** somebody could argue with, and an **end date**, so that the question comes back by itself. Most places where we write such decisions ask for the first, invite the second and never mention the third.

## The tablet at the front desk

Our sample is a visitor desk. A tablet in the hall shows who is coming today. It proves itself with a key that never expires and cannot be taken back. If somebody walks out with the tablet, they can keep reading the visitor list from home.

The real fix is new tablets with their own login. They are ordered for March. It is December. Nadia Costa, who runs the office in our story, has to decide if the company can live with it until then.

She can write that yes in three places.

**A ticket, closed as "wontfix".** The tracker keeps her name and the day. It does not ask when to look again. Security alerts work the same way in many tools. When you dismiss a code scanning alert on GitHub, [the documentation says](https://docs.github.com/en/code-security/how-tos/manage-security-alerts/manage-code-scanning-alerts/resolve-alerts) that a reason is recorded, that a comment is optional, that it is dismissed in all branches, and that the same code will not raise an alert next time. That is what the button is for. We found no field for an end date on that page.

**A comment in the code.** It sits in the right place, beside the risk, where the next developer will see it. It also asks for nothing at all.

**A signed acceptance.** This is a comment too, but one with rules, and a program reads it on every build.

![A comparison of a wontfix ticket, a comment in code and a signed acceptance. The ticket records who, the comment sits beside the code, and only the signed acceptance requires a reason and an end date and comes back by itself.](https://www.bugb.io/images/blog/accepting-a-risk-with-an-end-date-three-ways.png "The first two are not bad habits. They are missing the alarm clock.")

## How often do we write down until when?

We wanted a number. Security scanners for Python let a developer silence a warning with a short comment such as `# nosec`. So we counted those comments in the product code of five well run open source projects: Keystone, Nova, Salt, Superset and Zulip, as they stood in December 2026.

![A grid of 295 small squares, one for each silenced security warning. 41 of them give a reason, 4 give a name and none say until when.](https://www.bugb.io/images/blog/accepting-a-risk-with-an-end-date-count.png "Two words or more counted as a reason, on the same line or just above it.")

There were 295 silenced warnings. 41 had a reason of two words or more. 4 had a name. None had a date.

Be fair to those projects. Many of these silence a false alarm, and a false alarm needs a reason, not an end date. Git also remembers who typed the line. But from the comment alone you cannot tell which of the 295 mean "this is not a problem" and which mean "this is a problem and we chose to wait". Those are very different sentences, and they look the same.

## Nadia tries to say yes

The risk is written beside the code with [GuardLink](https://github.com/Bugb-Technologies/guardlink), which is free. We played Nadia at the keyboard. First she did what everybody does on a busy day, and typed a reason that is not one. (Long lines are folded here.)

```
✗ ... A justification must be at least 24 characters — got 12. Say what makes this risk
  acceptable here, not that it is: what compensates for it, who is exposed, and what
  would change the answer.
```

She had written "Fine for now". Next she gave a real reason and left out the date:

```
✗ ... An acceptance must carry a horizon: --until <YYYY-MM-DD>. An acceptance with no end
  date is a permanent deletion, and this repository asked for decisions. ...
```

Then she tried March 2029.

```
✗ ... --until 2029-03-31 is 826 days out; this project's ceiling is 365. ...
```

It feels fussy for about a minute. Then you notice what it did. It made her think about what is true today and what will change. This one went through:

```
# @accepts #lost-tablet on #visitor-book by "Nadia Costa" until 2027-03-31
#   -- "New tablets with their own login arrive in March. Until then all four stay
#   at the staffed desk and the list holds one day of visitors"
```

Read the reason again. It has a promise in it: four tablets, a staffed desk, one day of visitors. If any of those stops being true, so does the yes.

The tool also told her that a second page, for printing badges, had the same risk, and that her signature did **not** cover it. One yes covers one file. She had never thought about the badge page, so she had it switched off until March.

## The day after

Now the part that a ticket cannot do. We left the code alone, moved the date that the tool sees, and ran the build check each time, `guardlink ci . --strict`.

![Four dates in a row while the code stays the same. On 26 December Nadia signs and the check passes. On 20 March it passes with a warning of 11 days left. On 31 March it passes on the last day. On 1 April it fails and somebody has to decide again.](https://www.bugb.io/images/blog/accepting-a-risk-with-an-end-date-calendar.gif "Nobody had to remember anything.")

On 20 March the build was green, with a tap on the shoulder:

```
⚠  1 acceptance(s) lapsing within 14 days — covering today, uncovered after:
   desk/kiosk.py:11  #lost-tablet on #visitor-book — 11 day(s) left, until 2027-03-31 by Nadia Costa
```

On 31 March it said "last day" and still passed. On 1 April:

```
⚠  1 unmitigated exposure(s):
   #visitor-book → #lost-tablet [medium] (desk/kiosk.py:9)

⚠  1 acceptance(s) that do not count — the exposures they name are listed above as unmitigated:
   desk/kiosk.py:11  @accepts #lost-tablet on #visitor-book: expired — the horizon its author set
   has passed; re-decide it or fix the risk
```

Exit code 1. The risk came back on its own, with the name of the person to ask.

Some teams will not want an old risk to stop today's release, and that is reasonable. Run it as a warning for the first month. What matters is that something speaks.

Say the tablets are late and will come on 20 April. Nadia can say yes again, until 30 April, but she has to write a new reason, and it had changed: one tablet was now locked away, so three were left. Then she deletes the old line, because the check keeps complaining about an expired one until somebody removes it. Git keeps the old yes for anybody who asks.

## Where a date does not help

**The reason can break first.** In January we made the page show the whole month and not one day. Half of Nadia's reason was gone, and the check stayed green, because the date was fine. It turned red only after we had locked the note to the code with `guardlink verify`, which marks a decision as stale when the function under it changes. If somebody carries a tablet to the side door, no program will notice. That part is still about people.

**A name is only text.** The tool prints this itself: the signer "is free text and is not verified". Anybody can type Nadia. Send these lines through a pull request that the right person has to approve. And never let a coding agent write one. An agent may describe the risk and ask the question. The answer belongs to a person who can be asked about it later.

**"Resolved" is a big word.** After Nadia signed, the comparison between branches said `1 exposure(s) resolved — risk decreased`. Nothing decreased. The tablet can still walk out of the door. Somebody signed for it, and that is all.

## Dates are coming anyway

Other tools already have the idea. Trivy, a popular scanner, lets you [ignore a finding until a date](https://trivy.dev/docs/dev/configuration/filtering/), and says plainly that without one it is ignored for good. In the United States, FedRAMP's [rules for cloud services](https://github.com/FedRAMP/rules) go at it from the other side: a weakness that will not be fully handled within 192 days of being evaluated must be listed as an accepted one, with an explanation. Waiting quietly is no longer the same as deciding.

## Open the drawer

Ten minutes, no new tools. Search your tickets for "wontfix" and "accepted", and your code for silenced warnings:

```
git grep -nE "nosec|nosemgrep|noqa: *S[0-9]|NOSONAR|eslint-disable.*security" | wc -l
```

Pick the five that scare you most. For each one, write who said yes, why it was all right then, and a date to look again. If you cannot find out who, that is your answer for that one: nobody has accepted it.

Decisions that last longer than a year need a different home, with rules and tests of their own. That is what [security decision records](https://www.bugb.io/bravos/security-decision-records) are for. The tablet only needed an end date.
