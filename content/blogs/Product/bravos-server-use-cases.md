---
title: "Do you need a Bravos server? Often the answer is not yet"
slug: "bravos-server-use-cases"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "What one laptop can already tell you about your repositories, where that stops working, and what the self-hosted Bravos server in Enterprise adds."
category: "company"
---
Your security lead asks on Friday how many open risks there are. There are thirty repositories. The honest answer is that somebody would have to clone thirty repositories to know.

That is the moment a server is for. Before it, you most likely do not need one. [Bravos](https://www.bugb.io/bravos) keeps its notes and decision records in your Git repositories, and the tool runs on the developer's machine with no server behind it.

![Which situations need no Bravos server and which start to](https://www.bugb.io/images/blog/bravos-server-use-cases-need.png "The dividing line is who has to see how much.")

## What the server is, as sold today

The [pricing page](https://www.bugb.io/pricing) puts it in Bravos Enterprise. It gives one weekly review queue for all your repositories, with trends, ownership and an audit log. It runs in your own infrastructure and reads your threat models and decision records through a read-only GitHub App that you own. We set it up with you.

A threat model here means the short notes beside the code that say what can go wrong and what stops it. A decision record is a page that says who may do what.

Enterprise is more than the server. The same page lists seats and term on your contract, a licence for networks with no internet, your security review and a data processing agreement, and single sign on with SAML.

## One repository: you have it already

On the free plan, a repository's threat model becomes a single web page you can send to somebody, with no server to host it. Ask your coding agent to build it. From a terminal, the command is `bravos dashboard --out page.html --no-blame`. It writes one self contained file that you can send, and `--no-blame` turns authors' names into person 1 and person 2. The page shows your threat model, decision records and recorded tests. Tickets, attribution, code scan results, the code graph and each rule's status on that page are Team.

## Several repositories: a loop goes a long way

I made four small repositories and ran this over them. It uses GuardLink, the open source tool that reads the notes.

```sh
#!/bin/sh
# one line per repository: open, confirmed, files with notes
printf '%-10s %6s %10s %7s\n' repo open confirmed notes
for repo in */; do
  (cd "$repo" && guardlink ci -f json 2>/dev/null) | jq -r --arg r "${repo%/}" \
    '[$r, .summary.exposures, .summary.confirmed,
      "\(.summary.coverage.annotated_files)/\(.summary.coverage.source_files)"] | @tsv' |
    awk -F'\t' '{printf "%-10s %6s %10s %7s\n", $1, $2, $3, $4}'
done
```

![Table of four repositories where one shows zero risks and zero notes](https://www.bugb.io/images/blog/bravos-server-use-cases-loop.png "Read the last column before the first two.")

The `marketing` repository looks like the safest of the four. It has no notes at all. Any count across many repositories, from a script or from a server, is only as true as the notes underneath. Put the coverage column beside every risk number you show a manager.

Team adds workspaces, which treat several repositories on one machine as one application and link the calls between them. That serves a developer whose product is split across a few repositories. It is not a shared place for a company to look.

So the loop stops being enough when the numbers must be there every week without somebody remembering to run it, when teams need to own their lines, and when you want to see whether a number went up or down. That is what the server's queue, ownership and trends are for. Tickets, attribution and trend pages for a repository are already in Team, so try those first.

## A network with no internet

This one is often mixed up. You do not need the server to work without internet. Bravos analyses code on the developer's machine, and [air-gapped installs](https://www.bugb.io/bravos) are part of Enterprise: a licence file you import, signed analysis bundles from your own internal mirror, and a model for the coding agent that your organisation hosts or approves.

## Evidence for an auditor

An auditor asks what was checked, what was found, who decided and when. Part of that is free and local. The report command gathers facts from the repository, and it also says what it could not find. On my sample it listed, among other things:

```text
Not available:
  - no readable bravos-cxg run results under .guardlink/pentest-findings
  - no SAST run in .bravos/sast
  - code graph unavailable: reach not established from entry points
```

Keep that list in what you hand over. An auditor who finds a gap you left out stops believing the rest.

Be careful with names too. An acceptance written in code is a line in a commit, and the signer's name in it is free text that nobody verified. Your Git history and your review rules carry that weight.

Your Git host keeps its own log too, and it does not keep it for ever. GitHub's [organisation audit log](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization) covers the last 180 days, so export what you need before it ages out.

The Bravos server comes with an audit log. Ask us which events it records, and compare the list with what your auditor wants. None of this certifies anything or stands in for an assessment. It is material an assessor can read.

## When not to buy it

Do not buy a server if you have one repository, or a handful that one or two people know well. Do not buy it to fix missing notes, because it reads what your repositories hold and an empty repository stays empty. And do not buy it for the pull request checks, which run in your CI without it.

If you do want it, bring three things to the first talk: how many repositories you have, who will read the queue each week, and who in your organisation can approve a read-only GitHub App. If you cannot name the reader, wait. A queue that nobody opens is one more page that goes stale.

Ten minutes, free: run the loop above over your checkouts. Count the rows with zero notes. If there are many, write notes first. If the table is full and nobody has time to read it each week, [talk to us about Enterprise](https://www.bugb.io/pricing).
