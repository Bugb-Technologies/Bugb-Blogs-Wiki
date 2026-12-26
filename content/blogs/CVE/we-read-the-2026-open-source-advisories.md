---
title: "We counted 12,858 open source advisories: permission holes beat XSS"
slug: "we-read-the-2026-open-source-advisories"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "GitHub reviewed 12,858 open source advisories this year, more than three times as many as in 2025. The biggest change is what they say: a missing or wrong permission check is now twice as common as cross site scripting."
category: "research"
---

If your dependency alerts felt endless this year, you did not imagine it. GitHub's database holds **12,858** reviewed security advisories published in 2026, against 3,570 for 2025. That is 3.6 times as many, and the year has a few days left.

The bigger news is what they are about. For years the usual open source hole was cross site scripting, or XSS: text from a stranger runs as code in your browser. In 2026 something duller went past it. The code never asks whether this user may do this, or asks and gets it wrong. Those permission holes were 10 of every 100 advisories last year. This year they were 15, while XSS fell from 14 to 7.

![Line chart from 2021 to 2026. The share of reviewed advisories about a missing or wrong permission check climbs from 4.0 to 15.2 percent, while the share about XSS falls from a peak of 19.5 to 7.3 percent, and the lines cross in 2026](https://www.bugb.io/images/blog/we-read-the-2026-open-source-advisories-permission-passes-xss.gif "Permission holes passed XSS for the first time in the six years we counted.")

## What we counted

The [GitHub Advisory Database](https://github.com/github/advisory-database) is a public git repository with one JSON file per advisory. We cloned it on 26 December 2026, at commit `6802471`, and used only the reviewed folder, which is the part that Dependabot alerts come from. We left out 754 entries of 2026 that were later withdrawn.

Each advisory carries one or more CWE numbers. A CWE is a class of mistake: CWE-79 is XSS, CWE-89 is SQL injection. By "permission hole" we mean any advisory tagged with one of these five:

- CWE-862, no permission check at all
- CWE-863, a check that gives the wrong answer
- CWE-639, change the id in the request and get somebody else's record
- CWE-285 and CWE-284, the two broad classes above them

We counted once in Python and once with `jq`, written separately. The totals matched exactly. This is the short version, and it runs in under two seconds once you have the files:

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database
cd advisory-database
git sparse-checkout set advisories/github-reviewed/2025 advisories/github-reviewed/2026
cd advisories/github-reviewed

for y in 2025 2026; do
  find $y -name '*.json' -print0 | xargs -0 cat | jq -rs --arg y $y '
    map(select(.withdrawn|not) | .database_specific.cwe_ids) as $a
    | def n(f): $a | map(select(any(.[]; f))) | length;
    [$y, ($a|length),
     n(IN("CWE-862","CWE-863","CWE-639","CWE-285","CWE-284")),
     n(. == "CWE-79")] | @tsv'
done
```

```text
2025    3570    360     489
2026    12858   1959    936
```

The columns are year, advisories, permission holes, XSS.

## The year in one table

| Kind of hole | 2025 | 2026 | Share of 2026 |
|---|---|---|---|
| All reviewed advisories | 3,570 | 12,858 | 100% |
| Permission check missing or wrong | 360 | 1,959 | 15.2% |
| Path traversal, reading files outside the folder (CWE-22) | 190 | 954 | 7.4% |
| XSS (CWE-79) | 489 | 936 | 7.3% |
| Server made to call an address of the attacker's choice (CWE-918) | 96 | 709 | 5.5% |
| Critical or high severity | 1,464 | 6,446 | 50.1% |
| No fixed version listed | 569 | 957 | 7.4% |

An advisory can carry more than one CWE, so the rows overlap.

Notice that XSS did not go away. It nearly doubled in number, while the total more than tripled. Holes that need somebody to know *who should be allowed to do what* grew more than five times. The fastest climber in the table is the server that can be told which address to call, up seven times.

One row is good news. In 2025, 16 of every 100 advisories listed no fixed version. In 2026 it was 7. When you get an alert now, there is nearly always something to update to.

## Is it one noisy project?

That was our first worry. One project, an AI assistant called OpenClaw, has 606 of this year's advisories, and 223 of them are permission holes. So we tried to make the result go away:

- **Without that project**, permission holes are still 14.2% and XSS 7.6%.
- **Without the 40 projects with the most advisories**, 12.5% against 8.0%.
- **One vote per project**, however many advisories it has: 18.9% of projects had at least one permission hole, against 13.8% with XSS. In 2025 it was the other way round, 12.2% and 16.4%.
- **Month by month**, XSS led in January and February. Permission holes led in every month from March on.

It survives all four. It also shows up almost everywhere you install from.

![Dot chart of permission holes as a share of advisories by registry, 2025 to 2026. Go rises from 16.5 to 24.0 percent, Packagist from 15.0 to 19.1, npm from 5.8 to 14.9, PyPI from 4.0 to 12.1 and crates.io from 4.5 to 8.2, while Maven slips from 11.9 to 11.2](https://www.bugb.io/images/blog/we-read-the-2026-open-source-advisories-by-registry.png "Five of the six large registries moved the same way. Maven stayed where it was.")

Go sits at the top, with almost one in four. Many Go advisories are about whole servers, not small libraries, and a server has users to tell apart. The npm share more than doubled.

## What these holes look like

Numbers hide how plain most of them are. Five from this year, in one line each:

- A music server let any signed in user [delete anyone's playlist](https://github.com/advisories/GHSA-hmgp-w9jm-vp95) by sending its id.
- A backend checked who may download a file, but [not when the file was streamed in pieces](https://github.com/advisories/GHSA-hpm8-9qx6-jvwv).
- A web framework sent a stranger to the login page and [left their WebSocket open](https://github.com/advisories/GHSA-xx4j-w367-7247), still taking commands.
- A tool let the admin of one organisation [change another organisation's webhooks](https://github.com/advisories/GHSA-gxhm-8569-26mq).
- A tool server for AI agents hid the forbidden tools from the list, but [ran them anyway if you knew the name](https://github.com/advisories/GHSA-cr22-wjx7-2w6m).

There is no strange input in any of these. Each request is well formed. A filter that looks for bad characters has nothing to find. In three of the five the rule existed, and one door did not know about it: the streaming door, the socket door, the direct call.

This is also why such a bug is easy to miss in review. A reviewer sees the lines that are there. The bug is a line that is not.

## Why so many, all at once

The count alone cannot tell you, and we would rather say that than guess. GitHub has published its own view. In [a post from June](https://github.blog/security/supply-chain-security/inside-the-advisory-database-and-what-happens-when-vulnerability-volume-breaks-records) it said private vulnerability reports to maintainers went from about 550 a week in January to more than 3,000 a week in May, and that review times had stretched to weeks for many entries.

![Column chart of reviewed advisories per year: 2,547 in 2021, 8,656 in 2022 of which 5,701 carry an older CVE number, 3,269 in 2023, 3,545 in 2024, 3,570 in 2025 and 12,858 in 2026](https://www.bugb.io/images/blog/we-read-the-2026-open-source-advisories-per-year.png "2022 looks tall because old records were added that year. 2026 is new work.")

More people are looking, and they look at more places. This year 4,846 packages had a reviewed advisory, and about 3,300 of those had never had one before. That does not show that the packages got worse. It may only mean that nobody had looked before.

## What to do with this

**Look at your own list by class, not by severity.** In a Node project with a lockfile, this groups what `npm audit` finds by kind of mistake:

```bash
npm audit --json | jq -r '[.vulnerabilities[].via[] | objects | {url, cwe: .cwe[]}]
  | unique | group_by(.cwe) | map([length, .[0].cwe]) | sort | reverse[] | @tsv'
```

If 862, 863, 639, 284 or 285 is near the top, some of your dependencies are parts that decide who may do what. Those deserve an update before a high score in a build tool.

**Then try your own app, with two accounts.** This takes ten minutes. Sign in as Ana and open one of her records. Copy the request from the browser's network tab. Sign in as Ben and send the same request with Ben's session. You want a refusal. Now do it for the second doors: the export, the file download, the search, the live update, the webhook settings. Export, download, search, websocket and webhook each appear in the title of at least a dozen of this year's permission advisories.

**When you fix one, count the doors.** Ask which other route reaches the same record. The fix belongs where the record is loaded, so that a new door gets the check for free.

## Where this count can mislead you

- We compare a family of five classes with one. Taken one number at a time, path traversal leads with 954, XSS has 936 and the largest permission class, CWE-863, has 761. We used the same five for every year, so the shift is real, but the size of the lead depends on the grouping.
- It counts advisories, not holes. A project that reports carefully looks worse than one that stays silent.
- The CWE is chosen by people, and habits change. This year's entries carry slightly more CWE numbers each, 1.36 against 1.20. When we split each advisory's vote between its classes, permission holes still led, 12.8% to 6.3%.
- These are open source packages in the registries GitHub covers. Your own closed code is not in here. We have no reason to think it is better.
- The database changes every day. Run the script next week and the numbers will be a little higher.

If the two account test turned up something, or you would like it to run on every change and not only today, here is [how we test that one customer cannot read another's data](https://www.bugb.io/solutions/tenant-isolation-testing), with the commands and what they printed.
