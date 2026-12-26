---
title: "GuardLink downloads more than doubled in December. Was it the attacks?"
slug: "guardlink-downloads-doubled-in-the-autumn-of-artex"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Our free threat modeling tool went from 980 downloads in November to 2,629 by 25 December, while the FBI warned twice about ARTEX. We checked whether one explains the other, and what to do when an attacker needs three hours."
category: "research"
---

On 5 December the FBI warned, for the second time in about three weeks, about people using AI to break into companies. The same day GuardLink, our free tool that keeps a threat model beside your code, was downloaded 273 times. In November an average day brought 33.

By 25 December the month stood at 2,629 downloads, against 980 in all of November. It would be easy to draw a line from the attacks to the chart. We went looking for that line, and most of what we found leads back to our own release calendar. The attacks are still the reason you should care, so here are both halves.

![Daily GuardLink downloads from 1 October to 25 December. October has 1,290, November 980 and the first 25 days of December 2,629. Most of the tall bars fall on days when a new version was published.](https://www.bugb.io/images/blog/guardlink-downloads-doubled-in-the-autumn-of-artex-days.png "Green bars are days we published a version. They are nearly all the peaks until mid December.")

## What the chart really says

The numbers come from npm, the public library where JavaScript tools are shared. Anybody can ask it.

```bash
curl https://api.npmjs.org/downloads/point/2026-12-01:2026-12-25/guardlink
```

```json
{"downloads":2629,"start":"2026-12-01","end":"2026-12-25","package":"guardlink"}
```

A download is not a person. npm says so itself. It [counts files handed out](https://blog.npmjs.org/post/92574016600/numeric-precision-matters-how-npm-download-counts-work.html), and that includes build machines, mirrors and robots that fetch every package to study it. You can see the robots in our own data. In the seven days up to 25 December, every one of the 22 GuardLink versions ever published was downloaded at least once, back to 1.0.0. No human being wanted all 22.

Then there is us. In October and November, seven days passed 100 downloads. Six of them were days on which we published a new version.

And there is the likeliest reason of all. The npm registry shows that Bravos 1.29.0, published on 30 November, was the first version to bring GuardLink along as a part of itself. Since that day a fresh install of Bravos can fetch GuardLink too, without anybody asking for it by name. In those same seven days, 91% of GuardLink downloads were of versions 2.8.0 and 2.9.0, the two that Bravos releases since 15 December ask for by exact number. (Install GuardLink on its own today and you also get 2.9.0, so this is a strong hint and not proof.)

So, was it the attacks? We cannot show it. A download carries no reason with it.

One thing did change that is not a release day. Take the middle day of each month, the one with as many quieter days as busier ones. It had 13 downloads in November and 52 in December. In that same old post, npm says only a package with more than 50 a day can be sure it is seeing signal and not noise. By that rule our November was noise, and December has just put its head above the water. We are glad, and we will not call it a movement.

## What happened in the same weeks

ARTEX is a free tool that lets AI models test a web app by themselves. It was built for people with permission. Then other people picked it up.

![A timeline. July, ARTEX appears on GitHub. August, attackers use it. 8 October, its author takes it down and copies stay. 21 October, Microsoft reports 2,250 cloud accounts tried. 13 November, the FBI says under three hours. 1 December, CISA. 5 December, the FBI again.](https://www.bugb.io/images/blog/guardlink-downloads-doubled-in-the-autumn-of-artex-timeline.png "From a free download to a second FBI warning in five months.")

The reports are worth reading in the original, because the headlines rounded them up. Three details matter.

**2,250 is attempts.** [Microsoft wrote on 21 October](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) that a group aligned with the Chinese state had taken over cloud app identities of ConnectWise, a software supplier, and tried to sign in to more than 2,250 of its customers' company accounts. Across the whole campaign most of the targeting did not succeed, Microsoft says. It still found the attackers active inside multiple customers' systems.

**Three hours is some cases.** The [FBI alert of 13 November](https://www.ic3.gov/csa/2026/261113.pdf) says some intrusions went from initial targeting to privileged access in under three hours. Privileged access means the attacker holds the kind of keys an administrator has. It is not an average, and it is still less time than many teams need to agree on a meeting.

**The holes are old.** The same alert lists how attackers got in. Web APIs that never ask who is calling. Records you can read by changing a number. Administrator passwords left in the JavaScript that every visitor downloads. The US cyber agency CISA [put it plainly on 1 December](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/434989d). These tools do not change the techniques or the vulnerabilities they target. They change the speed.

That last one is good news in a bad coat. You do not need a new kind of defence. You need the ordinary one to be finished before somebody runs through your building trying every handle.

## The attacker keeps a map. Do you?

One line in [Microsoft's later study of ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) stayed with us. A planner agent "continuously reviews a knowledge graph containing discovered assets and findings". In normal words, the tool draws a map of your app while it works, and picks the next door from the map.

Many teams have no such map of their own app. They have a diagram from last year and one person who remembers. When the other side needs days, that person can be woken up. When it needs three hours, three habits have to change.

* **Look for open doors on every change.** A yearly test tells you about one day.
* **Decide tonight who may turn a key off.** In the 5 December notice the [FBI says](https://www.ic3.gov/PSA/2026/PSA261205) core containment actions "should be configured to execute automatically", with people reviewing afterwards.
* **Write down what each door is for.** Otherwise nobody can tell an open door from a mistake.

## Ten minutes tonight

Try the first habit on a copy of your app on your own machine. Put every address you know into a file called `pages.txt`, one on each line. Then ask for each one without signing in.

```bash
BASE=http://127.0.0.1:5000
while read -r p; do
  printf '%s  %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$BASE$p")" "$p"
done < pages.txt
```

We ran it on a small support desk we wrote for this, with eight pages. Two were meant to be public. This came back.

```text
200  /
200  /health
401  /tickets
401  /tickets/1
200  /tickets/1/print
401  /customers
401  /reports/monthly
200  /internal/backup
```

401 means "sign in first". 200 means "here you are". The list of tickets is locked. The print view of a ticket is not, and the backup hands a stranger all 40 tickets. It took a third of a second.

![Seven addresses of the sample app asked one by one without signing in. The list, a ticket, the customers and the report refuse. The backup and the print page answer.](https://www.bugb.io/images/blog/guardlink-downloads-doubled-in-the-autumn-of-artex-doors.gif "The same round an attacker's tool makes first.")

For every 200, say out loud why a stranger may see it. If nobody in the room can, close it. Watch for one trap. Some apps answer 200 with a login page, so open the surprising ones in a private window.

## Then make it remember

That loop knows only the pages you typed in, and tomorrow somebody adds one. This is the part a threat model is for. In GuardLink it is a comment directly above the code.

```python
# @exposes #backup to #stranger-reads [high] cwe:CWE-306 -- "Anyone who opens the backup address could download every ticket. Technical: backup() has no staff_only"
```

Now `guardlink validate .` keeps bringing it up.

```text
⚠  2 unmitigated exposure(s):
   #backup → #stranger-reads [high] (app.py:54)
   #print-page → #stranger-reads [high] (app.py:60)
```

In a build, `guardlink ci . --strict` stops with an error until each one is fixed or a named person accepts the risk. We added the missing check to both pages, changed the two comments, and ran `guardlink diff HEAD`.

```text
✓  2 exposure(s) resolved — risk decreased
```

The loop agreed. Both pages now answer 401.

Be clear about what this does not do. GuardLink reads the comments and believes them. If nobody writes the line, it says nothing, and if somebody writes that a page is protected when it is not, it will repeat the mistake. The loop is the half that checks. Neither would have stopped a key stolen from a supplier, which is how the ConnectWise customers were reached. For that you need to know which outside apps hold rights in your cloud, and take away the ones they do not use.

GuardLink is [open source](https://github.com/Bugb-Technologies/guardlink), and your coding agent can write the first set of comments with you. [See how a threat model lives beside your code in Bravos](https://www.bugb.io/bravos/threat-model). And if you add one to the download count tonight, we will know exactly as much about you as we do about the other 2,629. Nothing.
