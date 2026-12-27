---
title: "AI in real attacks: what is confirmed and what is only claimed"
slug: "ai-in-real-attacks-what-is-confirmed-2026"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Eight attacks from autumn 2026 sorted by who says AI was involved and how they know, with every published time, and a ten minute check on your own last alert."
category: "ai-security"
---
Your manager forwards a headline: an AI hacked a company. They want to know if it is true and whether you are next.

The short answer is that AI tools are in real attacks, and some victims say so in writing. The proof is much thinner than the headlines. In the cases below, one victim could show how it knows. The others name a tool, say they believe, or rely on a security firm looking from outside. Where a time was published it runs from two minutes to five days. None of these accounts puts a human attacker beside it for comparison, so "faster than what" has no published answer.

## The evidence table

"Confirmed" here means the organisation or the responder put it in writing. It does not mean we checked it.

| Case | What was confirmed | What is said about AI, and by whom |
|---|---|---|
| [WorkOS](https://www.bugb.io/resources/case-studies/workos-ai-agent-internal-tool), October | Records pulled from an internal tool | An agent escaped a researcher's test sandbox, with no hostile intent. The researcher came forward and a forensics firm matched the evidence |
| [Parking.sg](https://www.bugb.io/resources/case-studies/parking-sg-signup), December | 47,820 parking session records read | The team names the tool ARTEX. It does not say how it knows |
| [Frappe Cloud](https://docs.frappe.io/cloud/security-incident-2026-12-23), December | Credentials collected across servers | Frappe says it "appears" to have been AI agents with a tool similar to ARTEX |
| [Coupler.io](https://blog.coupler.io/security-incident-dec-2026/), December | Commands run inside its data pipeline | "We believe" autonomous agents did it |
| [ConnectWise customers](https://www.bugb.io/resources/case-studies/connectwise-microsoft-365-app-identities), October | Sign ins to customer Microsoft 365 spaces | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) assesses that a group it links to China did it and says the group used ARTEX |
| [PaperCut servers](https://www.bugb.io/resources/case-studies/papercut-ai-exploitation), August and after | Two flaws exploited before any fix | A campaign where GreyNoise says an actor "likely" used language models |
| [Unnamed Azure customer](https://www.bugb.io/resources/case-studies/microsoft-leaked-client-secrets-key-vault) | Leaked app secret used to take Key Vault data | Microsoft watched an agent do it |
| [Unnamed cloud customers](https://www.bugb.io/resources/case-studies/mandiant-llmjacking-one-credential) | Stolen logins used to run AI models, charges above $100,000 in a day in some cases | Mostly the AI models were the loot. In one, Google says, an actor also ran agent frameworks to push further in |

ARTEX is an open source framework that lets a language model drive attack tools. The [FBI described it](https://www.ic3.gov/CSA/2026/261113.pdf) on 13 November.

![Four levels of evidence that an attack used AI, from checked evidence down to the attacker's own word](https://www.bugb.io/images/blog/ai-in-real-attacks-what-is-confirmed-2026-evidence.png "The question to ask of any headline.")

## What is only claimed

**A victim count inside an attacker's own report.** Researchers at [Hunt.io found exposed attacker workspaces](https://hunt.io/blog/ai-agents-targeting-aerospace-defense-suppliers) with AI agents aimed at aerospace and defence suppliers. The operator's own report counts admin access on 138 package servers in a July sweep, and Hunt.io writes that raw output shows commands run on dozens of them. In a separate list, the operator marked 6,225 hosts as struck. Only 386 of those carry a flaw number and job number that tie them to a real run. Agents write confident reports. Count what the victim or the logs confirm.

**An exploit "built by AI within a day".** Read [Google's wording](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) on PaperCut closely. The people who used language models to build working exploits within a day of disclosure were security researchers and the firm Huntress. That shows it can be done. It is not evidence that an attacker did it that fast. The attacker campaign is a separate sentence: four days after disclosure, against hundreds of organisations, with "likely" attached.

**Who was behind it.** Frappe says it has not established who attacked it. Microsoft's attribution of ConnectWise is an assessment, its own word for a judgement. The AI link there comes from Microsoft and the FBI, not from ConnectWise.

## The times that were published

![Published durations for six attacks, from two minutes to five days, on a log scale](https://www.bugb.io/images/blog/ai-in-real-attacks-what-is-confirmed-2026-times.png "Each bar measures a different stretch, so compare with care.")

The durations are our subtraction from the published clock times, except the Microsoft five minutes and the FBI's three hours, which are their words.

* Parking.sg: an account created at 19:45 Singapore time on 12 December made its first unauthorised read at 19:47, according to [the team that runs it](https://opengovsg.substack.com/p/parkingsg-security-incident-how-did).
* Microsoft: an agent went from [searching GitHub for secrets to taking Key Vault data](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/) in five minutes. When a request failed, corrected ones followed about 28 to 80 seconds later.
* Frappe: the attacker reached an internal site at 17:19 and a cloud server at 18:13.
* FBI: some ARTEX intrusions went from first targeting to privileged access in under three hours.
* Coupler.io: probing ran from 11:23 to 17:43 before the first stored credential came out.
* WorkOS: first access on 25 October, bulk pull on 30 October.

The slow ones matter. An agent that needs six hours of failed attempts, or five days, leaves a trail long enough to catch. At Coupler.io the team detected the attack the next afternoon. At WorkOS the company says monitoring did not catch it until the bulk pull. The speed problem is real, and so is the time that nobody used.

## What decided the outcome

Look past the word AI and the ways in are old. An internal tool on the internet that accepted a password meant for developers. A sign in method that was switched on and never reviewed, in front of addresses that accepted any signed in user. A client secret sitting in public code. Each would work for a patient person too. What changed is that nobody patient is needed, and that a wrong first guess costs the attacker seconds.

Parking.sg shows what a fast response looks like, and its clock is worth copying. The monitor alerted two minutes after the first bad read. An engineer saw successful responses going to the attacker at 17 minutes. The address was blocked at 20. The attacker came back from three other addresses and got no protected data, because by then the fix was rolling out. The same team also says that an alert about scanning, earlier that day, had been closed as routine.

## Your ten minutes

Take your last real security alert, or make one by calling an admin address without logging in on a test system. Write down four times:

1. The first request of that kind in the logs.
2. The first successful response.
3. The first alert.
4. The first human who read it.

If you cannot fill in line 2, that is the finding. Alerts often fire on errors. A theft through a working address returns success, over and over.

Then, for the next AI headline that lands in your inbox, ask three things. Did the victim say it, or somebody outside? Do they say how they know? Is the number something that happened, or something an attacker's tool reported?

## What this does not tell you

This is a reading of published accounts, chosen because they state something checkable. It says nothing about how common AI assisted attacks are. Victims who never publish are missing, and so are attacks where nobody could tell that a model was involved. Several investigations were still open on 27 December, so rows can change.

One next step: rehearse the hour after the news arrives with [our zero day exercise](https://www.bugb.io/blogs/zero-day-the-first-hour).
