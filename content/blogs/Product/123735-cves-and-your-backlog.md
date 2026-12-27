---
title: "123,735 CVEs this year: how many of them are your problem?"
slug: "123735-cves-and-your-backlog"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "CVE records nearly tripled in 2026. We counted who added them, then took a small app with 82 advisories on its lockfile and read our way down to the two that needed action."
category: "research"
---

A CVE is the public id of a flaw, and 2026 has 123,735 of them so far. The same count for 2025 is 43,813. If your backlog feels like it tripled, the source of it very nearly did.

Your software did not become three times worse in a year. A CVE record says somebody published a flaw. It does not say the flaw is in anything you run, or that anyone is using it. The way out is to stop sorting the whole pile and cut it down to what touches you.

We counted the [CVE project's records](https://github.com/CVEProject/cvelistV5) on 27 December, by publication date. We read only ids numbered 2024 to 2026, so both totals are a little low.

## What grew

The growth is 79,922 records. Half of it comes from four organisations that hand out CVE ids: VulnCheck, GitHub, the Linux kernel team and Microsoft.

![A bar chart of who added the extra CVE records in 2026. VulnCheck 13,357, GitHub 11,483, Linux 9,234, Microsoft 5,652, Google Chrome 4,733, Oracle 4,580 and everyone else 30,883.](https://www.bugb.io/images/blog/123735-cves-and-your-backlog-growth.png "Publishing grew. Look at who is publishing.")

VulnCheck is the clearest case. It went from 478 records to 13,835, spread over about 3,500 vendor names, many of them open source projects. Flaws that might have lived in a release note now have a number. That is good for defenders and hard on their queues.

Compare that with what was seen under attack. CISA's [list of exploited flaws](https://github.com/cisagov/kev-data) gained 383 entries this year, to 23 December, against 245 in 2025. That grew too, by about a half. Records grew by 180%. These count different things over different pools, so do not divide one by the other and call it risk. But it is a good reason not to treat every new number as an emergency.

## Why you cannot just search the list

The obvious idea is to take your lockfile, the file that pins every package and version you install, and match it against the records. We checked how many 2026 records say, in a field a program can read, that the affected thing is an npm package. It is 2,106 of 123,735, or 1.7%.

So use a source that does list packages and version ranges. For JavaScript that is the command you already have, `npm audit`, which reads GitHub's advisory database.

## One small app, read to the end

We wrote a tiny invoice service. It has six dependencies, two test tools, and this code:

```js
const express = require('express')
const jwt = require('jsonwebtoken')
const _ = require('lodash')

const app = express()
app.use(express.json())

const invoices = [{ id: 1, owner: 'asha', total: 120 }, { id: 2, owner: 'ben', total: 40 }]

app.get('/invoices', (req, res) => {
  const user = jwt.verify(req.headers.authorization || '', process.env.KEY, { algorithms: ['HS256'] })
  res.json(_.filter(invoices, { owner: user.sub }))
})

app.listen(3000, '127.0.0.1')
```

The versions are old on purpose. Installed, that is 251 packages.

```
$ npm audit --json         # 82 advisories, 25 packages flagged
$ npm audit --omit=dev     # 63 advisories, 14 packages flagged
```

Eighty two is the number that gets pasted into a ticket. Here is how we cut it.

![An animation that cuts 82 advisories to 63 without test tools, then 24 in code the app loads, then 2 left after reading them. None of the 80 advisories with a CVE id is on the exploited list.](https://www.bugb.io/images/blog/123735-cves-and-your-backlog-funnel.gif "Each step is cheap. The order is what saves time.")

**First, drop what does not ship.** Test tools are not running in front of customers. That removes 19. Keep them on a slower list, because they do run on your laptop and your build server.

**Second, look for what you never load.** `package.json` lists axios, multer and moment. No line of the code requires them. They, with one package multer pulls in, carry 39 of the 63. You do not patch these. You delete them.

That leaves 24 in express, lodash, jsonwebtoken and what they bring along.

**Third, read what each one needs.** An advisory usually says which function or setting opens the hole. Here is what we found:

* The five lodash advisories name functions such as `template` and `set`. We call only `filter`.
* The three jsonwebtoken ones need verification without a list of algorithms, a custom key function or certain key types. We name one algorithm and pass a secret string.
* The rest need something else we do not have, such as a redirect, a cookie, a route with two parameters in one segment, a form parser or an option we never set.

Two were left. One says [a single request can crash an app](https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2026/10/GHSA-27r3-jxmh-p828/GHSA-27r3-jxmh-p828.json) that uses the JSON body parser with default options. That is our `express.json()` line. The other is in the [query string parser](https://github.com/advisories/GHSA-hrpp-h998-j3pp) that express runs on requests.

We tried to trigger both against our own copy on 127.0.0.1, and in a few attempts the app stayed up. That does not clear either one. A test that fails to break something is evidence only when you know it was aimed right. Our versions are in the affected ranges and the upgrade is cheap, so they get fixed.

**Fourth, ask what is being used.** 80 of the 82 advisories have a CVE id. None of those is on CISA's list. That changes the order, not the answer for a crash anybody can send.

## The fix was small

```
$ npm uninstall axios multer moment
$ npm install express@4
$ npm audit --omit=dev     # 2 packages left: jsonwebtoken, lodash
$ npm install lodash@4.18.1 jsonwebtoken@9
$ npm audit --omit=dev
found 0 vulnerabilities
```

Express moved from 4.17.1 to 4.22.3 and brought the fixed parsers with it. A signed request still gets that user's invoices. We upgraded lodash and jsonwebtoken anyway, although nothing in them touched us, because the next developer may call `template` without knowing this history. The test tools still report advisories, and they sit on the slower list.

## What this method misses

Reading advisories does not scale to thousands. It scales to the two dozen that are left after the cheap cuts, which is why the cuts come first. Our "loaded" step is rough too: it counts everything under a required package. And an import that is built from a variable will fool a search for `require`.

A CVE count also says nothing about a good package with a bad release. The [pymilvus](https://www.bugb.io/resources/case-studies/pymilvus-pypi-bot-account-release) and [pyxcp](https://www.bugb.io/resources/case-studies/pyxcp-pypi-signed-release-dropper) cases are that other problem: the code you installed was itself the attack.

And your own mistakes have no CVE at all until somebody finds them.

## Ten minutes on your own repository

Run these two and write the numbers down.

```
npm audit
npm audit --omit=dev
```

Then open `package.json` and search your code for each name under `dependencies`. Anything you cannot find, check and then remove. It is often the largest cut you will get for the least thought.

If you want one run across your code, dependencies, secrets and infrastructure files, [Bravos SAST](https://www.bugb.io/bravos/sast), part of the Team plan, puts what outside input can reach near the top, so you start there.
