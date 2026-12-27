---
title: "From idea to production: which security check goes where"
slug: "a-security-pipeline-around-bravos"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "One question for each stop, what Bravos answers there, what is free, what is Team, and the list of things you still have to get from somewhere else."
category: "infrastructure-security"
---
A team adds a scanner to the build and calls it a security pipeline. Then a password reaches the repository before the build ever runs, or an old key is still alive a year after it leaked. The scanner did its job. It was asked at one stop to answer every question.

A pipeline is better read as a line of stops, each with one question it can answer cheaply. Here is the whole line for a team that uses [Bravos](https://www.bugb.io/bravos) with a coding agent, with the stops where Bravos has nothing to say marked as plainly as the rest.

![Seven stops from idea to running system with what Bravos does at each](https://www.bugb.io/images/blog/a-security-pipeline-around-bravos-line.png "Dashed boxes are stops you cover with something else.")

"Team" below means the paid Team bundle, sold as Bravos Solo for one developer and Bravos Team from two seats, with a 30 day trial. "Free" means a developer can do it on their own machine today. The Bravos server is a separate thing, in Enterprise, and nothing on this line needs it.

## Idea and editor: cheapest place to be wrong

Before the first line of code, write down who may do what. Bravos calls this a security decision record: a short page the coding agent reads before it edits. The record for the whole application is on every plan. Writing and approving a record for each module, and seeing each rule's status, are Team.

In the editor, the agent gets a briefing when a session starts. This is from my sample app, a small room booking service with one hole left in it on purpose:

```text
Open exposures: 1 (critical 0, high 1, ...) · coverage 50% (2/4 files)
FIX NOW — confirmed exploitable (1):
  - high #bookings / #booking-leak — app/bookings.py:27
```

An exposure is a note in the code that says this can go wrong here. Confirmed means somebody reproduced it. The agent sees both before it writes anything. On Team, in Claude Code and Codex, autopilot also looks at what changed at the end of a turn and sends the agent back once if a note needs writing or checking. A test runs only if your team chose that.

## Commit: not ours

Bravos installs no Git commit hook, so nothing of ours runs when you type `git commit`. The thing to stop here is a password entering history, because deleting the file later does not take it out. GitHub has [push protection](https://docs.github.com/en/code-security/concepts/secret-security/push-protection), which blocks a push that contains a recognised secret. Turn it on if your plan includes it, or run a secret scanner in your own commit hook.

Bravos's code scan, on Team, also looks for secrets in code and history. By then the key has already been written down, so treat a find as a leak: revoke first, clean up second. LiteLLM's own account of [an old admin key that was deleted and never revoked](https://www.bugb.io/resources/case-studies/litellm-release-exposed-admin-key) shows what that gap can cost.

## Pull request: where a gate belongs

A pull request is the first point where one change can be judged as a whole, and where a second person is already looking.

Bravos has two layers here. The free [GitHub Action](https://github.com/marketplace/actions/bravos-security-gate) checks the threat model, which is the set of notes about risks and controls kept beside the code. It fails a change that adds an open risk and does not mention it. It reads no code for bugs. A route added with no note passes it, and I watched that happen.

Team adds the gate before the pull request is opened, and a CI scan that reads the code, the packages, the secrets and the workflow files. In CI, a new high finding that nobody has tested is a warning unless your team chooses otherwise. The local gate is stricter and holds a new, reachable, critical or high finding until it has been tested. Watch one thing: without the licence secret the code scan lets the pull request pass, and the check says nothing was scanned. Read the words, not only the colour. [Setting this up in GitHub](https://www.bugb.io/blogs/bravos-in-github-from-first-pull-request-to-gate) is a walk of its own.

## Nightly: does the attack still work?

A gate judges the change in front of it. It will not notice that last month's fix was undone by a refactor. A replay will.

A replay is a small test a person can read. Mine signs in as one user as a control, then asks for that user's calendar feed with no session at all. I ran it with `bravos-cxg`, the test runner Bravos uses, against my own app on my own machine, three times.

![One test run three times gave confirmed, then refuted, then errored](https://www.bugb.io/images/blog/a-security-pipeline-around-bravos-replay.png "Open hole, fixed hole, and a server that was not there.")

The third result is the one to design for. A nightly job that goes green because the app never started is worse than no job. `--fail-on confirmed,errored` makes both cases red. Without `--fail-on`, a finding does not change the exit code. And read "refuted" for what it is. The runner marks it inferred, which means the test reported no finding. The login control inside the test shows that the app was up and letting people in.

Running tests by hand is free. Putting them on a schedule is Team.

## Release: say only what you can show

A customer asks what was tested. `bravos report data` gathers the facts for a report and is free. On my sample it answered:

```text
1 exposure: 0 reproduced at runtime, 0 control held, 0 code review, 1 suspected
```

The code carries a confirmed note that I typed after trying the request with `curl`. The report still says suspected, because it calls something reproduced only when a recorded test run shows it. Have your agent prove the claim with the `bravos-prove` skill, which records the run, before you promise a customer anything.

A release job can also run `guardlink ci . --strict`, which exits with an error while an open exposure is left. On the sample it returned 1. Without `--strict` it prints the same list and returns 0.

## The running system, and everything else

Bravos can test a running system that you own and have written into its scope. It does not watch one. Nothing in it will wake somebody at three in the morning.

![Six things a team needs from other tools or people](https://www.bugb.io/images/blog/a-security-pipeline-around-bravos-outside.png "Buy, build or assign each of these separately.")

**Dependency updates.** The Team scan reports broken and malicious packages your code uses. Advisories keep arriving after you merge, so keep something watching the main branch. [Dependabot alerts](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts) fire when a new advisory is added or your dependency graph changes. Your package manager has a free check too: `npm audit` on an old `lodash` listed four advisories for me.

**Runtime monitoring and backups.** A code check cannot see a sign in that should not have happened, or bring back a disk. IDC Frontier's report of [ransomware reached through its cloud portal](https://www.bugb.io/resources/case-studies/idc-frontier-idcf-cloud-ransomware) is a reminder to plan for the day the earlier stops were not enough.

**Secrets and test data.** Keys need a home, an owner and an end date. Test systems need invented people. Rakuten Securities said [customer data may have left from a test environment](https://www.bugb.io/resources/case-studies/rakuten-securities-test-environment).

**A decision.** Somebody has to say "we accept this until March". Bravos leaves that to a person.

## Ten minutes, no purchase

Draw your own line on paper. Under each of the seven stops write the check you have today and the date it last went red. A stop with nothing under it is a gap you now know about. A check that has never gone red has not yet shown you that it can.

Start with the earliest empty stop. If it is the editor or the pull request, [install Bravos](https://www.bugb.io/download) and read what the first briefing says about your own repository.
