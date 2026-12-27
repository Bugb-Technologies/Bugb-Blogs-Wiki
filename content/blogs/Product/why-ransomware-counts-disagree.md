---
title: "Why ransomware counts disagree, and how to read one before you quote it"
slug: "why-ransomware-counts-disagree"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Three publishers counted November 2026 at 1,122, 1,123 and 1,319. Set one gang aside and they nearly agree. Three questions to ask before you put a ransomware number on a slide."
category: "research"
---

How many organisations were hit by ransomware in November 2026? Somebody building a slide this week can find 1,122, 1,123 and 1,319. None of them is the number of organisations hit. All three are mostly counts of names posted on leak sites, the web pages where extortion gangs list who they claim to have robbed.

Most of the gap between them comes down to one gang. Take it out of each count and the three land within seven of each other.

![A bar chart of November 2026 counts: Comparitech 1,122, Check Point 1,123, NCC Group 1,319. Of Comparitech's 1,122, only 74 are confirmed.](https://www.bugb.io/images/blog/why-ransomware-counts-disagree-three.png "Three counts of one month, and how few claims are confirmed.")

| Who | November figure | What the page says it is | Published |
| --- | --- | --- | --- |
| [Comparitech](https://comparitech.com/news/ransomware-roundup-november-2026) | 1,122 | claimed attacks that name a victim, 74 of them confirmed | 2 December |
| [Check Point Research](https://itwire.com/guest-articles/guest-research/attacks-dip-again-but-stay-16-above-2025-as-ai-driven-extortion-group-n0n-climbs-to-no-1) | 1,123 | victims claimed on the leak sites of gangs that steal data and encrypt it | 9 December |
| [NCC Group](https://www.nccgroup.com/newsroom/global-ransomware-attacks-hit-all-time-high-in-november-2026-according-to-ncc-group/) | 1,319 | ransomware attacks, with no method on the release | 17 December |

The line to remember is the first. Comparitech marks a claim as confirmed when the victim publicly acknowledges the attack, and it had 74 of 1,122, under 7%. That does not make the other 1,048 false. Many victims never say anything, and some say it months later. It means that for most of the bar you are looking at, the witness is the burglar.

## One gang, three sizes

A gang called n0n appeared in September and posts in large numbers. Each publisher gives it a different size for November. NCC says 319 attacks, close to a quarter of its total. Comparitech counts 124 named victims, and says the gang made more than 180 claims, some of which named nobody. Check Point gives it 10.5% of the month, which is about 118.

So we did the subtraction.

![For each of the three publishers, the November total split into the gang n0n and everyone else. Without n0n the totals are 998, about 1,005 and 1,000.](https://www.bugb.io/images/blog/why-ransomware-counts-disagree-n0n.png "Without n0n: 998, about 1,005 and 1,000.")

The three totals differ by 197. Without n0n they differ by about seven. This does not show that the three lists hold the same names. Matching totals can still hide different victims, and each publisher may treat other gangs differently too. It does show where the headline gap sits: in how much of one gang's output each collector decided to count.

Comparitech states its rule. It leaves out claims that do not name a victim, to keep duplicates and unsupported entries out. The NCC release states no rule, so we cannot tell you why its n0n figure is so much larger. Do not quote any of the three as the number for that gang.

## The month is not finished when the month ends

![A table of October 2026 figures that changed on a later publication. Comparitech went from 1,020 to 1,040 and NCC Group from 1,049 to 1,148.](https://www.bugb.io/images/blog/why-ransomware-counts-disagree-restated.png "The same month, published twice.")

Comparitech first put October at [1,020](https://www.comparitech.com/news/ransomware-roundup-october-2026/). Its November report gives 1,040. It explains why numbers like this move: claims often arrive a month or more after the attack, and a confirmed attack can be dated back to an earlier month.

NCC's October went from [1,049](https://www.nccgroup.com/newsroom/ncc-group-monthly-threat-pulse-review-of-october/) to [1,148](https://www.nccgroup.com/newsroom/global-ransomware-attacks-hit-all-time-high-in-november-2026-according-to-ncc-group/), a change of 99. The later release does not explain it.

Both moved up. A figure you copied in early November was already out of date by Christmas, and a trend line that joins a first reading of one month to a revised reading of another is comparing two different things.

## Three questions before it goes on a slide

**What exactly was counted?** A claim on a leak site, a confirmation by the victim, or a rate of attacks per organisation. These are three different things. Check Point publishes a rate and a leak site count in the same [October report](https://blog.checkpoint.com/research/october-2026-cyber-threat-landscape-record-ransomware-rising-genai-risk-and-an-ai-powered-newcomer/), and they point to different places. By attacks of all kinds per organisation, the hardest hit regions were Africa and Latin America. Of the claimed ransomware victims, 44.3% were in the United States. We took that split apart in [two maps of the same quarter](https://www.bugb.io/blogs/cyber-attacks-october-to-december-2026-by-region).

**Which date, and read when?** Ask whether the month means when the claim appeared or when the attack happened. Then write down the publication date of the page you read, because the figure may move.

**Who can be seen?** Gangs that post. Victims who pay quietly may never appear. Claims can be false or recycled, and a single new group can be a large part of a month.

If you can answer all three, write the sentence like this:

> Ransomware gangs **claimed** 1,122 named victims in November 2026 (Comparitech, 2 December), of which 74 were confirmed.

It is longer than "attacks hit a record", and it survives the question from the person at the back.

## What this does not tell you

It does not tell you your own odds. These are raw counts, not a share of all companies, and a public leak site shows only what a gang chose to show. These pages give totals and not matched lists, so they cannot show which names the publishers share.

It does not tell you how anyone got in either. For that, one confirmed case can teach more than a thousand claims. In [the IDC Frontier case](https://www.bugb.io/resources/case-studies/idc-frontier-idcf-cloud-ransomware), the company says the way in was a flaw in open source software behind the sign in of its cloud portal. The [Osaka university case](https://www.bugb.io/resources/case-studies/osaka-university-ransomware-contractor) starts at a supplier, with real accounts. In the [Warlock intrusion](https://www.bugb.io/resources/case-studies/warlock-ransomware-sharepoint), the researchers say the first way in was likely a SharePoint server.

## Ten minutes well spent

Take the ransomware figure in your current deck. Find the page it came from and answer the three questions in the speaker notes. If the page does not let you answer one of them, say so on the slide or take the figure off.

Then spend the next meeting on the part you control: what an intruder could reach from one stolen password in your systems. If you want that asked of your code, [Bravos pentests](https://www.bugb.io/bravos/pentests) try attacks against your own test copy of the app.
