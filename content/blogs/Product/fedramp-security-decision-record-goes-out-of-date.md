---
title: "Your security plan was true on the day you wrote it"
slug: "fedramp-security-decision-record-goes-out-of-date"
date: "2026-12-30"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "From 1 January, new FedRAMP Rev5 certifications need a Security Decision Record, and a statement that has gone out of date counts as a vulnerability. We wrote one entry, let the code change for three weeks and watched it become false."
category: "company"
---

If you sell software to the US government, you know the System Security Plan. It is long, it took months, and there is a good chance that nobody has opened it since the assessor did.

FedRAMP is replacing it. The new document is called a Security Decision Record. New certifications on the Rev5 path need one from 1 January 2027. The newer 20x path has asked for it since 4 July 2026. Rev5 services that are already certified are expected to follow from 1 August 2027.

A new name for a document is not worth an article. One line in the rules is.

## The line that changes the work

The rules describe the record as "a persistently maintained, verified, and validated record of the security decisions made by a provider".

Then, in the part about finding weaknesses, they say what happens if it is not maintained. If something in your record is no longer true, that is a vulnerability. You have to find it, track it and fix it like any other.

Read that again as an engineer. Until now a wrong sentence in a security plan was untidy. From now on it is a finding, against you, on a clock.

So the question is no longer how to write the record. It is how you would even know that a sentence in it stopped being true.

## We tried it with one sentence

Here is an entry that could be in any record.

> An agency can only open its own reports.

We wrote a small app where that was true. It checks that you are signed in. It finds the report. It checks that the report belongs to your agency.

```js
const report = reports[id]
if (report.agency !== user.agency)
  return send(res, 404, "not found")
send(res, 200, report)
```

We asked it three questions. Nobody signed in, refused. Another agency, refused. The agency that owns the report, opened. The sentence is true and you could show an assessor why.

Three weeks later somebody asks the coding agent for a page that prints nicely. The agent adds two lines, and it adds them just above the check.

```js
const report = reports[id]
if (query.print)
  return send(res, 200, printable(report))
if (report.agency !== user.agency)
  return send(res, 404, "not found")
```

The page prints. The tests pass, because nobody had a test for printing as the wrong agency. We asked again. Another agency, with `?print=1` at the end of the address, got the report.

Nobody touched the record. The sentence is the same as on the first day. Only now it is false, and it is false because of a change that nobody would call a security change.

![Two paths through the same code. The report page finds the report, asks whether it is your agency's and refuses another agency. The print path answers before that question is asked.](https://www.bugb.io/images/blog/print-page-skips-the-check.png "The check is still there. The new path never reaches it.")

## How a record goes stale

There are four ways, and only the first one is obvious.

**The control was removed.** Rare, and somebody usually notices.

**A new way around it appeared.** This is the print page. The control still works, which makes it harder to see. Any review that asks "is the check still there?" gets a yes.

**The thing it describes moved.** The entry talks about one service and the work has moved to another. The sentence is true about code that no longer matters.

**The proof got old.** The test ran in June against a version you no longer run. You believe the sentence, and you cannot show it.

If agents write part of your code, all four happen faster. The Rev5 plan was built for a world with a yearly assessment. The code now changes many times between lunch and dinner.

## What each entry has to carry

In plain words, FedRAMP asks four things about each rule.

1. **What did you decide?** How you meet the rule, or why you do not and what risk that leaves.
2. **Is it the right answer?** Proof that what you built fits the rule.
3. **Does it work today?** Proof that it is in place and doing its job.
4. **Who else checked?** Your assessor answers the last two questions as well.

Point three has the word that hurts. Today. For class C under 20x the record also has to include a year of daily results for each indicator, where you have them. You will not produce that by hand.

There are also 46 Key Security Indicators in the December 2026 rules, short statements about what a secure service does. One of them, KSI-CMT-VTD, asks for automated testing of changes all the way to going live. If your security tests run once a quarter, that is a hard conversation.

## Measure your own distance

Two commands tell you how far you are from true. Both need only your repository.

How many changes has the code had since anybody touched the plan? Put the path of your plan in place of ours.

```bash
git rev-list --count $(git log -1 --format=%H -- docs/ssp.md)..HEAD
```

Which files about access changed most in the last month? Those entries are the likeliest to be wrong.

```bash
git log --since="30 days ago" --name-only --format= \
 | grep -Ei 'auth|login|session|permission|role' \
 | sort | uniq -c | sort -rn | head -5
```

Then take one sentence from your plan that says somebody cannot do something. Sign in as that person on a test copy and do it. If it works, you have found your first out of date statement, and you found it before your assessor did.

## A way to keep it true

What helps is to keep the part of the record that is about code next to that code, and to tie three things together.

**The sentence.** Written as a result, approved by a person. "An agency can only open its own reports, by any route."

**The place.** Which files it covers. When one of them changes, the sentence is in question until somebody or something checks it.

**The test.** It signs in as the wrong agency and tries every way in. It names the version of the code it ran against, so nobody has to guess how old the proof is.

In our example, the print page would have set off the second one within minutes. The test would then have settled it.

This is the part Bravos does. The record sits beside the code, your coding agent has to read it before its first edit there, a pull request that breaks an approved rule is held, and the test can run again after every change. Your developers keep working with their own coding agents, and the Bravos app shows the state of every record. For networks without internet there is Bravos Enterprise.

It is only fair to say what it does not do. Bravos does not certify you, and it is not FedRAMP certified itself. It does not write FedRAMP's own JSON file. That file covers your whole service, including people, suppliers and backups. Bravos keeps the part that your code can break, with proof you can put in the entry. Ask your assessor early what they will accept.

The dates, all the entry parts and five free checks are in [our guide to the Security Decision Record](https://www.bugb.io/compliance/fedramp-security-decision-record). FedRAMP keeps [its rules in a public file](https://github.com/FedRAMP/rules), and we recommend reading the source.

You have a week of quiet. Try one sentence.
