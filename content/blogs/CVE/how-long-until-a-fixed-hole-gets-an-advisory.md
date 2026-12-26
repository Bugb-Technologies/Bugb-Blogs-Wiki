---
title: "The fix ships, then your alert comes weeks later. We measured the gap"
slug: "how-long-until-a-fixed-hole-gets-an-advisory"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We took 5,893 npm and Python advisories of 2026 and measured the days between the fixed release and the entry your alerts run on. In January the middle value was a day and a half. Since July it has mostly been over a month."
category: "research"
---

On 9 November 2026 the Vite team released version 8.3.7. The only fix listed in its changelog was "update Rolldown to v1.2.18". Nothing about security. On 16 December the entry that `npm audit` and Dependabot read was published, marked critical: a stranger could run code on a Vite development server that was open to the network. Between those dates, on 11 December, [CISA](https://github.com/cisagov/kev-data), the United States cyber agency, had already put it on its list of holes used in real attacks.

So how long does it take, normally? For npm and Python packages in 2026 the middle value was **12 days** from the fixed release to the reviewed advisory. But that number hides the year. In January it was a day and a half. From July on it was over a month, every month but October.

![Timeline of one Vite hole. 9 November: 8.3.7 and four older lines released, and the 8.3.7 notes mention only a Rolldown update. 10 November: Vite publishes its own advisory. 30 November: the CVE becomes public. 11 December: CISA lists it as used in attacks. 16 December: the reviewed entry appears and alerts can fire](https://www.bugb.io/images/blog/how-long-until-a-fixed-hole-gets-an-advisory-vite.gif "The maintainers told the public on day 1. The tools heard on day 37.")

Look at the second row. Vite's maintainers did their part. They [published an advisory](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) on their own repository page one day after the fix. It then took five weeks to reach the place your tools look.

## The clock we used

The start is the moment the first fixed version appeared in the registry, npm or PyPI. The end is the `published` time of the reviewed entry in the [GitHub Advisory Database](https://github.com/github/advisory-database), which we cloned on 26 December 2026 at commit `6802471`.

There were 6,470 live npm and Python advisories of 2026. We dropped 22 about packages that were malware from the start, 388 that list no fixed version, and 167 whose fixed version is not in the registry. That leaves 5,893, so this is nearly the whole set and not a sample.

| Time from fixed release to reviewed advisory | Share |
|---|---|
| Advisory came first | 2.1% |
| Under a day | 9.0% |
| One day to a week | 27.7% |
| A week to a month | 30.3% |
| One to three months | 22.4% |
| Longer | 8.5% |

The same method gives 2.3 days for 2025. Critical holes were not faster. Their middle value was 12.2 days, and 36 of every 100 waited a month or more.

![Column chart of the middle number of days from fix to advisory by month of 2026. January 1.5, then about 3 until April, 8 in May, 14.3 in June, about 35 in July, 42.9 in August, 40 in September, 20 in October, 42 in November and 38 in December](https://www.bugb.io/images/blog/how-long-until-a-fixed-hole-gets-an-advisory-by-month.png "The wait grew over the year. Green marks July onwards.")

## The second count: from the commit

A release date is only one way to start the clock. In open source the fix is public earlier, when the commit lands. So we drew 300 advisories at random, one per repository, from the 936 repositories whose advisories link to the fixing commit, and read the commit dates with git. 299 could be read.

From commit to release took less than a day in two of every three cases. **From commit to advisory the middle value was 24.6 days.** For the last four months of the year it was 57.

This number is higher partly because every project gets one vote. A few large projects with many quick advisories pull the first count down. With one vote per repository the first count rises too, from 12 days to 18.

## Whose fault is the wait?

We cannot say for all of them. The database has no field for the day a maintainer published on their own page. We opened two by hand, and in both the maintainers were early. Vite is one. Another we know from close by, because we were among the people who reported it. Portainer published [a request forgery hole](https://github.com/portainer/portainer/security/advisories/GHSA-wqqf-pwjh-2hm6) on 8 October 2026, and its CVE number came 45 days later, on 22 November.

GitHub has been open about the queue. In June it [wrote](https://github.blog/security/supply-chain-security/inside-the-advisory-database-and-what-happens-when-vulnerability-volume-breaks-records) that processing had stretched first to about a week, then to several weeks for a meaningful share of entries, while private reports to maintainers grew more than five times between January and May. People read these entries before they go out. That is what makes them worth having, and it is also why they queue.

Some of the gap is on purpose. A project may ship the fix and stay quiet for a week so that users can update first. Our numbers cannot tell a kind pause from a queue.

## What the gap means if you only watch advisories

The code is public the whole time. Anybody can download two versions and compare them. We wrote about doing that as [a weekend exercise](https://www.bugb.io/blogs/read-the-patch-a-weekend-exercise-for-security-researchers), and it does not take a specialist.

So a green `npm audit` says something narrower than it seems to. It says *no reviewed entry matches your lockfile today*. In the autumn of 2026 that was often a picture of last month.

It mattered in practice. Of this year's reviewed advisories, 27 are on CISA's list of holes known to be used in attacks. Four were on that list before the reviewed entry existed.

## The release itself gives it away

Here is the useful part. Look at the Vite release again. Versions 8.3.7, 8.2.6, 7.3.8, 8.1.7 and 6.4.6 came out within 42 minutes. The notes for 7.3.8 and 6.4.6 said only "escape ids in resolve virtual modules". Nobody goes back to version 6 on a Monday morning to tidy up. Teams patch old lines together when they must.

We checked that hunch. We took every npm and Python package with a fixed hole this year and every day it released something, January to September. Then we asked how often that day's release turned out to be a security fix.

![Bar chart. When a package released one major line in a day, 9 percent of those days carried a security fix. With exactly two major lines the same day it was 26 percent, and with three or more it was 63 percent](https://www.bugb.io/images/blog/how-long-until-a-fixed-hole-gets-an-advisory-same-day-releases.png "Three or more major lines patched on one day is a strong hint.")

One line released: 9%. Three or more major lines on the same day: 63%, over 133 such days. This is a hint, not proof. It is measured on packages that had at least one hole this year, and after more than a third of those days no advisory followed. But it costs nothing and arrives on day zero.

This script reads your `package.json` and prints those days. Save it as `together.mjs` next to the file and run `node together.mjs 60` for the last 60 days:

```js
import { readFileSync } from "node:fs";
const days = Number(process.argv[2] ?? 60);
const pkg = JSON.parse(readFileSync("package.json", "utf8"));
for (const name of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies })) {
  const { time = {} } = await (await fetch(`https://registry.npmjs.org/${name}`)).json();
  const byDay = {};
  for (const [v, at] of Object.entries(time)) {
    if (!/^\d+\.\d+\.\d+$/.test(v) || Date.now() - new Date(at) > days * 864e5) continue;
    (byDay[at.slice(0, 10)] ??= []).push(v);
  }
  for (const [day, vs] of Object.entries(byDay)) {
    if (new Set(vs.map((v) => v.split(".")[0])).size > 1) console.log(day, name.padEnd(14), vs.join(" "));
  }
}
```

For a project that uses axios and Vite it took about a second and printed this. Both holes have public advisories:

```text
2026-12-02 axios          1.22.0 0.36.0
2026-11-09 vite           8.3.7 8.2.6 7.3.8 8.1.7 6.4.6
```

The reviewed entries came 2 and 37 days after the release. If one of your lines has no advisory yet, update, and keep the guess out of public issue trackers. The maintainers may be giving everybody else time to do the same.

## A routine that does not wait for the alert

1. **Take small updates every week**, whether or not anything is red. A patch you already have needs no alert.
2. **Keep a short pause, not a long one.** Waiting a few days before taking a brand new version protects you from a poisoned release. Waiting until somebody files an advisory is a different thing, and since July it has mostly cost over a month.
3. **Run the script above** in the same weekly job. When a line appears for something that faces the internet, read the release that day.
4. **Pick your ten most exposed packages** and look at the Security tab of each repository now and then. That is where Vite's notice stood on day 1.
5. **Keep the alerts.** They are late, but they are checked by people, and they catch what you forgot.

## Limits

The `published` date is kind to the database. We compared it with the repository's own history from 14 to 26 December. Of 263 entries added in that time, 160 had been public for a while as unreviewed records, which alerts do not use, and were moved over later. Measured to the review date, the middle value for the year is 13.9 days and not 12.3. We covered npm and Python only. For Go, Maven and the rest we did not look up release dates, so we claim nothing about them.

An update that fixes a hole you cannot be reached through can wait for the weekly job. One that a request can reach cannot. Telling those two apart is what [the reach view in Bravos SAST](https://www.bugb.io/bravos/sast) is for. It puts what outside input can reach first, and says so when it cannot tell.
