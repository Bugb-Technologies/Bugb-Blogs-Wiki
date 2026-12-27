---
title: "Which region was attacked most in late 2026? Two maps, two answers"
slug: "cyber-attacks-october-to-december-2026-by-region"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Africa had the highest rate of attacks per organisation in October 2026. North America had the most claimed ransomware victims. Both maps are true, and they measure different things."
category: "research"
---

Ask which part of the world was attacked most this quarter and you can answer "Africa" or "North America" and be right both times. It depends on whether you count how often one organisation is attacked, or how many organisations a ransomware gang says it has hit.

The quarter is not over in the figures. December is not in yet, so everything here is October and November 2026.

## The two maps

Both maps below come from one publisher, [Check Point Research](https://blog.checkpoint.com/research/october-2026-cyber-threat-landscape-record-ransomware-rising-genai-risk-and-an-ai-powered-newcomer/), and one month, October.

![Two tile maps for October 2026: attack rate is highest in Africa and Latin America, claimed ransomware share is highest in North America](https://www.bugb.io/images/blog/cyber-attacks-october-to-december-2026-by-region-maps.png "Left: attacks per organisation. Right: share of claimed ransomware victims.")

**Attacks per organisation, weekly average, October 2026.**

| Region | Attacks a week | Change on October 2025 |
|---|---|---|
| Africa | 3,834 | up 38% |
| Latin America | 3,483 | up 17% |
| Asia Pacific | 3,436 | up 27% |
| Europe | 2,248 | up 39% |
| North America | 1,950 | up 33% |

This is a rate of attacks, not of break-ins, and it covers attacks of all kinds. The page does not say how they were gathered or what counts as one, so read it as one vendor's measure.

**Claimed ransomware victims, October 2026.** Check Point counted 1,063 victims claimed on leak sites, 35% more than a year earlier. North America had 48% of them, Europe 22% and Asia Pacific 18%. The page does not break out Africa or Latin America, so those two tiles stay empty. The United States alone had 44.3%, Germany 5.2% and Canada 4.0%.

A leak site is a page where a ransomware gang names victims to pressure them into paying. Every number taken from one is a claim by a criminal. Some are old, some are exaggerated, and victims who pay quietly may never appear.

## Why the region at the top flips

A rate has a denominator. A share of a list does not.

![A made-up example where one region has a higher attack rate and another has more names on leak sites](https://www.bugb.io/images/blog/cyber-attacks-october-to-december-2026-by-region-why.png "An invented example with round numbers, to show the arithmetic only.")

Three things pull the two maps apart.

**How many targets there are.** A region with many more companies can fill a list even if each company is attacked less often.

**Who is worth naming.** Gangs choose victims they expect to pay. A leak site share follows their choice as much as it follows weak defences. That is our reading, not a finding of the report.

**What is being counted.** One measure is attacks of every kind, as one vendor records them. The other is one kind of crime, at its final stage, as announced by the criminal. A third thing can sit under both: a security company usually sees its own customers best, and no company's customers are spread evenly over the world.

## November says the same, with other numbers

Check Point's November figures, in [a company article on iTWire](https://itwire.com/guest-articles/guest-research/attacks-dip-again-but-stay-16-above-2025-as-ai-driven-extortion-group-n0n-climbs-to-no-1) dated 9 December, keep the same order for attack rates: Africa 3,801, Latin America 3,296, Asia Pacific 3,155, Europe 2,053 and North America 1,733 a week. Of 1,123 claimed ransomware victims, North America had 54%, Europe 20% and Asia Pacific 17%.

A second publisher agrees on the claims side. [NCC Group](https://www.nccgroup.com/newsroom/global-ransomware-attacks-hit-all-time-high-in-november-2026-according-to-ncc-group/) reported on 17 December that North America had 55% of the November victims it counted, and Europe 19%. For October it had put [North America at 46% and Europe at 23%](https://www.nccgroup.com/newsroom/ncc-group-monthly-threat-pulse-review-of-october/).

The shares are close. The totals are not. For November, Check Point counted 1,123 claimed victims and NCC counted 1,319. NCC also first published 1,049 for October and later gave 1,148. Its release does not explain the change or describe the method. It also counted 319 claims in November for a single gang, n0n, which is close to a quarter of its total. Treat any single total as one collector's count.

## Do not pick a safest region from this

North America's tile is darkest on the left map and brightest on the right. It has the lowest attack rate of the five regions and the largest share of claimed ransomware victims. A reader who sees only the left map would call it the quietest place to be. A reader who sees only the right map would call it the most dangerous.

## Which map should you use?

Use the rate map to ask how much hostile traffic a system in your region should expect. Use the claims map to ask where extortion gangs are announcing victims. Use neither to decide whether your own company is a target. That depends on what you run and what you left open.

Before you put a regional figure in a slide, take ten minutes and check it for four things.

1. **Unit.** Is it attempts, incidents, confirmed breaches or claims?
2. **Denominator.** Per organisation, or a share of a total? A share can rise while the number falls.
3. **Window.** One month, a quarter or a year? A report can be published long after the period it describes ended, so read the dates of the data and not the date on the cover.
4. **Collector.** Who counted, from what sensors or which sites, and do they sell something in that region?

If a slide cannot answer all four, say what it can answer and nothing more.

For the other two questions about the same quarter, see [who was attacked and what the attackers wanted](https://www.bugb.io/blogs/who-was-attacked-and-what-the-attackers-wanted-q4-2026) and [how attackers got in](https://www.bugb.io/blogs/how-attackers-got-in-q4-2026).

## What these numbers cannot do

They cannot rank countries by risk, and they cannot tell you the chance that your company is hit next quarter. They come from companies that see part of the world, and December is missing.

Your next step: find where your own work sits closest to one of the [published case studies](https://www.bugb.io/resources/case-studies) and run its check. What you left open matters more than the colour of your tile.
