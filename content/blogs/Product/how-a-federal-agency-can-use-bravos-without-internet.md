---
title: "How a federal agency can use Bravos without internet"
slug: "how-a-federal-agency-can-use-bravos-without-internet"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A practical plan for running Bravos Enterprise in a closed network. What gets carried in, what never leaves, which model the coding agent may use, and what happened when we ran the free parts on a machine with no way out."
category: "company"
---

The code sits in a room with no internet. The deadline does not care. A security tester with the right clearance is booked until spring, and the scanner everybody else uses wants to upload the source to somebody's cloud, which ends that conversation in one word.

An agency, or a contractor working for one, can run Bravos inside that room. It takes the Enterprise plan. You carry in the tools, a licence file and this month's advisories. You point the coding agent at a model your agency hosts or approves on the same network. The code, the running app, the test accounts and the findings stay where they are, and nothing goes out unless a person carries it out.

One thing first, because it decides everything else. Whether you may do this is not our call. It belongs to the person who signs for the risk of that system, and we do not claim any federal authorisation for Bravos. What follows is what you can put in front of that person.

![On the left, four things carried in after checks: the tools, a licence file, advisories and a model. On the right, inside a dashed line marked closed network, sit the code, the running app, its test accounts and every finding, and none of them leave.](https://www.bugb.io/images/blog/how-a-federal-agency-can-use-bravos-without-internet-line.png "Four things go in. The traffic in the other direction is a person with a report.")

## The packing list for the first trip

The bundles, the licence and the model come from our [Enterprise description](https://www.bugb.io/bravos#air-gapped). The advisories and the names on the right are our advice.

| Item | How it arrives | Who inside owns it |
|---|---|---|
| Code analyser and code graph | signed bundles, placed on your internal mirror | whoever runs your package mirror |
| GuardLink and the test engine | your own npm and cargo mirrors | the same person |
| Licence | a file, installed with `bravos account import` | the team lead |
| Advisories | a dated copy, carried in regularly, read by a scanner that works from disk | the vulnerability manager |
| Model | hosted inside or approved for use inside | the AI or platform team |

An internal mirror is a shelf inside the building that holds copies of approved packages, so that developers install from the shelf and never from the internet.

The licence for this case has a longer term, because it cannot renew itself over a wire it does not have. Put its end date in the same calendar as your certificates.

## We cut the cable and tried it

A promise about offline use is cheap, so we tested the parts that anybody can download. We wrote a small app called Claims desk. Two district offices use it. Each may read its own claims. Then we started a Linux session with no network connection at all and worked inside it.

```
$ curl https://registry.npmjs.org
curl: (6) Could not resolve host: registry.npmjs.org
```

[GuardLink](https://github.com/Bugb-Technologies/guardlink) keeps security notes as comments beside the code. It read ours and told us which risk has no answer yet.

```
$ guardlink validate .
⚠  1 unmitigated exposure(s):
   #claims-export → #other-office [high] (app.py:27)

$ guardlink paths .
1. #officer --GET./claims/<id>/export--> #claims-export --export_claim--> downloaded.file
```

In words: an officer can reach the download button, the download hands out a claim, and nobody checks whose claim it is.

That is still a suspicion. To settle it we ran one test with `bravos-cxg scan`. The test is a short Python file a reviewer can read in a minute. It first asks as the north office, which owns the claim, to be sure the app works. Then it asks for the same claim as the south office.

![A terminal on a machine with no network. A download from the internet fails. The test then confirms that one office can read another office's claim. One line of code changes and the same test is refuted.](https://www.bugb.io/images/blog/how-a-federal-agency-can-use-bravos-without-internet-proved-inside.gif "Everything here happened between one app and one test on the same machine.")

The south office received this:

```json
{"file": "claim-1.txt", "text": "R. Okafor: NORTH-ONLY-7731"}
```

We fixed one line, ran the same file again and it said `refuted`. We also switched the app off and ran it once more, because a test that goes quiet when nothing answers is dangerous. It said `errored`, which is the honest word.

## Nothing left, and we looked

Working offline shows that a tool can live without a network. It does not show what the same tool does when a network is there. So we took ten commands to a machine that did have internet and recorded every connection the operating system was asked to open. Six were GuardLink commands, one was the test run and three were Bravos commands that show the plan, the upkeep list and the decision records. This small app had no records yet, so repeat it on a project of your own.

Connections to anywhere outside that machine: zero. The test run talked to the app and to its own small gate on the same machine, and that was all.

You can repeat this with any tool on your approval list, ours included. It takes ten minutes on a Linux laptop.

```sh
strace -f -e trace=connect -o calls.txt guardlink validate .
grep AF_INET calls.txt
```

An empty answer from `grep` means that run did not open a connection to any internet address. Attach the output to the request. It is a better page than a brochure.

## What said no

Some things need the outside, and it is good to know how they fail before the first day inside.

| We ran | What happened with no network |
|---|---|
| `npm ci` | failed with an unhelpful message about npm itself |
| `npm ci --offline` with a cache carried in | installed GuardLink and Bravos, 131 packages, in 11 seconds, 40 MB on the stick |
| `git fetch` from GitHub | could not find the host |
| `npm audit` | error, no answer |
| `guardlink threat-report stride` | said no AI provider is configured |
| `bravos account activate` | could not reach the portal and told us to download the licence and use `bravos account import` |

The last one is how a refusal should read. It names the other road.

Two calls deserve a line in your paperwork. On a connected machine the Bravos code scan looks up packages in the public OSV database, and its leaked key check asks the company that issued a key whether it still works. Both are [described on our trust page](https://trust.bugb.io/bravos/). In a closed network they have nowhere to go, so the package check needs [a list you carried in](https://www.bugb.io/blogs/air-gapped-security-testing-what-you-gain-and-what-you-lose). Set `BRAVOS_SECRET_CHECK=off` anyway, so that the setting says what the wall already does.

## The coding agent is the hard part

Bravos has no model of its own. It works through the coding agent your developers already use, and that agent sends code to a model. Inside a closed network, that model has to be inside too, or your agency has to have approved the exact road to it.

![Inside a closed network the coding agent talks to one gateway, and the gateway talks to a model the agency hosts or approves. Below it, a note says to switch off updates, telemetry and address checks that go past the gateway.](https://www.bugb.io/images/blog/how-a-federal-agency-can-use-bravos-without-internet-model.png "One gateway gives you one place to allow, one place to log and one place to say no.")

The usual shape is a gateway, one internal address that every agent talks to. Read the small print of the agent you pick. Claude Code, for example, takes a gateway address in `ANTHROPIC_BASE_URL`, and [its documentation is open about the rest](https://code.claude.com/docs/en/llm-gateway-connect): it also sends nonessential background traffic outside the gateway path, which you turn off with a setting.

```sh
export ANTHROPIC_BASE_URL=https://models.internal.example
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
```

The same page notes that its web fetch tool checks addresses with the vendor unless you set `skipWebFetchPreflight`. In a closed room these calls simply fail. In a room that is only mostly closed, they are the ones you would have missed.

A smaller model inside will write weaker notes and miss more than the best one outside. That is a real cost, and it is the reason we like tests with a yes or no answer. A test does not care which model wrote it. It either reads the other office's claim or it does not.

## What it gives your assessor

NIST SP 800-53, the control catalogue most federal systems are measured against, asks developers in [control SA-11](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5) to produce evidence that the testing plan was carried out, and evidence of the results. Then it asks for flaws to be corrected through a process somebody can verify.

What you have after one afternoon inside is close to the shape of that request: the note in the code that named the risk, the test, the run that said confirmed, the one line that changed and the run that said refuted. The GuardLink report prints the commit it was made from, so everybody argues about the same version.

It is evidence for one hole in one app. An assessor decides what it is worth. No tool can hand you the authorisation.

## Limits, before you ask us

We ran the free plan in that session. We did not run an Enterprise licence, the signed bundles or a model inside it, so what this post says about those three comes from our own published description. Ask us to show you, in a room with the cable out.

An isolated Linux session is also kinder than a real closed network. It has no approval queue, no old operating system and no proxy with opinions.

And the wall around the building does nothing about the hole we found. The south office was inside the whole time.

## A first step that needs no approval

Pick a sample app, or write a tiny one, on an ordinary laptop. Start a shell with `unshare -rn` on Linux, which gives you a session with no network (some systems want `sudo unshare -n`). Type `ip link set lo up` so that programs on the same machine can still talk to each other. Then run your current security tools inside it. Write down which ones work, which ones fail, and which ones fail quietly. That list is the first draft of your packing list.

When you want ours next to it, [ask us about Bravos Enterprise](https://www.bugb.io/contact?offering=bravos-enterprise) and tell us which model your people are allowed to use. That answer shapes the rest.
