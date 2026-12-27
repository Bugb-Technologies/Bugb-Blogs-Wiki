---
title: "The supplier of your supplier: map your second ring in one hour"
slug: "the-supplier-of-your-supplier"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "One supplier breach reached 754 client companies. A one hour exercise to find the suppliers you never chose, with a script for the scripts on your checkout page and one for app rights."
category: "research"
---
Your checkout page has two outside script tags. In a browser it may run code from five companies, or fifteen. The ones you did not write down are your second ring: the suppliers of your suppliers. You can draw it in an hour, and the hour is worth it, because this autumn one supplier's bad day kept becoming a bad day for hundreds of others.

![Four supplier incidents with the number of customers or organisations each source counted](https://www.bugb.io/images/blog/the-supplier-of-your-supplier-counts.png "Numbers from each company or researcher named.")

## What one supplier can hand over

* **Keys you gave them.** PLAID, which runs the Japanese analytics service KARTE, [reported on 20 November](https://plaid.co.jp/news/20261120/) that secret keys and access tokens of 754 client companies were affected. It also found data of former clients that should already have been deleted. More in [our case note](https://www.bugb.io/resources/case-studies/plaid-karte-supplier-breach).
* **Code that runs in your page.** An attacker edited Optimizely project scripts on 16 November, and [Optimizely reports](https://www.optimizely.com/field-notes/articles/web-experimentation-security-incident-update) the malicious code also copied card fields. In Brazil, [Sansec found a card stealer](https://sansec.io/research/convertr-plausible-supply-chain-attack) inside an analytics script that the checkout platform Convertr hosted for itself. Shops using Convertr's payment pages got it without changing a line. ([Convertr case note](https://www.bugb.io/resources/case-studies/convertr-checkout-skimmer).)
* **Rights inside your accounts.** An attacker used ConnectWise's app identities to sign in to customers' Microsoft 365. [Huntress](https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access) had confirmed it in 162 customer spaces by 16 October. In AWS, [Wiz reports](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild) that keys from the data platform Qubole's account were used to step into roles customers had created for it, most of them otherwise idle ([case note](https://www.bugb.io/resources/case-studies/qubole-aws-role-trust)).
* **The machines you run on.** IDC Frontier says [ransomware on its cloud](https://www.idcf.jp/news/topics/20261027001) affected 495 companies and local governments, after an attacker used a flaw in open source software behind the portal sign in.

The US [Identity Theft Resource Center counted](https://www.idtheftcenter.org/podcast/weekly-breach-breakdown-q3-2026-data-breaches/) 29 supply chain attacks between July and September that produced nearly half of all breach notices to people. That is United States data, publicly reported only.

## The one hour

### Minutes 0 to 15: write ring one

Four lists, no tools. Scripts and tags on your login and payment pages. Apps installed in your code host, your email and your chat. Outside accounts your cloud roles trust. Companies that hold a key or password of yours. For each, one name of a person here who would answer for it. An empty name is a finding.

### Minutes 15 to 30: watch your page load

Reading your HTML shows the scripts you wrote. A script can add more scripts, and those can add more. Only a browser shows that.

We made a sample checkout with a card field on one machine: our page, a tag manager, a chat widget, and three more made up hosts behind them. This script opens the page in a headless Chromium and records which script asked for which:

```js
// usage: node second-ring.mjs http://shop.test:8000/checkout
import {createRequire} from 'module';
const {chromium} = createRequire(import.meta.url)('playwright');
const url = process.argv[2], own = new URL(url).hostname;
const local = own.endsWith('.test') ? ['--host-resolver-rules=MAP *.test 127.0.0.1'] : [];
const browser = await chromium.launch({args: local});
const page = await browser.newPage();
const cdp = await page.context().newCDPSession(page);
await cdp.send('Network.enable');
await cdp.send('Debugger.enable');
await cdp.send('Debugger.setAsyncCallStackDepth', {maxDepth: 8});
const loadedBy = new Map();
cdp.on('Network.requestWillBeSent', e => {
  if (e.type !== 'Script') return;
  let stack = e.initiator.stack, by;
  while (stack && !by) {            // timers and callbacks keep the caller one level up
    by = stack.callFrames.find(f => f.url)?.url;
    stack = stack.parent;
  }
  // a script written inline in your page counts as your page
  loadedBy.set(e.request.url, by && by !== e.documentURL ? by : 'the page');
});
page.on('console', m => console.log('page console: ' + m.text()));
await page.goto(url, {waitUntil: 'networkidle'});
await browser.close();
const host = u => new URL(u).hostname;
const depth = u => loadedBy.has(loadedBy.get(u)) ? 1 + depth(loadedBy.get(u)) : 1;
for (const [u, by] of [...loadedBy].sort((a, b) => depth(a[0]) - depth(b[0]))) {
  if (host(u) === own) continue;
  console.log(`ring ${depth(u)}  ${host(u).padEnd(13)} loaded by ${by === 'the page' ? 'your HTML' : host(by)}`);
}
```

First the outside hosts in the HTML source, then what the browser loaded:

```text
--- in the HTML source
tags.test
chat.test
--- what a browser loaded
page console: partner.test can read the card field: true
ring 1  tags.test     loaded by your HTML
ring 1  chat.test     loaded by your HTML
ring 2  stats.test    loaded by tags.test
ring 2  ads.test      loaded by tags.test
ring 3  partner.test  loaded by ads.test
```

![Animation of a checkout page gaining outside scripts ring by ring until one three steps away can read the card field](https://www.bugb.io/images/blog/the-supplier-of-your-supplier-rings.gif "Two tags in the source, five outside hosts in the browser.")

Three of the five hosts appear nowhere in our HTML, and one of them, three steps away, can read the card field. A tag manager exists so that people can add tags without a code release, which also means your repository cannot tell you what is in it.

Run it on a staging copy of your own pages. It needs Node and Playwright. It sees one visit: a tag that loads only after a cookie click, in one country or on one day in ten will be missed. It does not look inside frames from other sites, which also cannot read your fields.

### Minutes 30 to 45: read what your apps may do

A GitHub organisation owner can [list every installed app](https://docs.github.com/en/rest/orgs/orgs#list-app-installations-for-an-organization) with `gh api "/orgs/YOUR_ORG/installations?per_page=100" > installations.json`. The permissions are all there and hard to read in bulk. This prints the ones that can change code, change who gets in, or touch secrets:

```python
import json, sys
HEAVY = {("contents", "write"), ("workflows", "write"), ("administration", "write"),
         ("members", "write"), ("secrets", "read"), ("secrets", "write"),
         ("organization_secrets", "read"), ("organization_secrets", "write")}
for app in json.load(open(sys.argv[1]))["installations"]:
    heavy = [f"{k}:{v}" for k, v in app["permissions"].items() if (k, v) in HEAVY]
    print(f"{app['app_slug']:18} repos={app['repository_selection']:8} "
          + (", ".join(heavy) or "no code, access or secret rights"))
```

We ran it on a sample file we wrote in that format, not on a live organisation:

```text
preview-deploys    repos=all      contents:write, workflows:write, secrets:read
coverage-badge     repos=all      no code, access or secret rights
old-trial-scanner  repos=selected administration:write
```

A preview tool that can rewrite workflows in every repository is, on its worst day, as powerful as your most trusted developer. Do the same reading in Microsoft Entra (which apps hold application permissions) and in AWS (which outside accounts your roles trust).

### Minutes 45 to 60: ask the two questions

For each name in ring one, ask: **who do they depend on that would reach us?** Look for their public list of subprocessors, the companies they pass your data to. Then ask: **if they told us tonight they were breached, what do we switch off, and who is allowed to?** Write the key to rotate, the tag to remove, the app to disable. Delete on the spot whatever nobody uses. In the AWS and GitHub lists that is a quick win.

## What this does not do

It does not tell you whether a supplier is secure, and nothing here would tell you that they have been broken into. It covers what you can see from your side: pages, permissions, keys. The second ring behind a supplier's servers is visible only in what they publish and what you ask.

It also goes stale. Tags change without a release and apps get installed on a busy afternoon. Put the script run and the app listing in a monthly reminder, and keep the last output so you can compare.

A part of this belongs beside your code: where each outside script is written, which of your services holds which key, what data flows out. [Bravos](https://www.bugb.io/bravos) works inside your coding agent and helps a team keep that in a threat model in the repository. It does not watch your suppliers.

One next step: start with what your own code hands to others, using [a threat model in a pull request](https://www.bugb.io/blogs/a-threat-model-in-a-pull-request) so that a new outside call is seen before it ships.
