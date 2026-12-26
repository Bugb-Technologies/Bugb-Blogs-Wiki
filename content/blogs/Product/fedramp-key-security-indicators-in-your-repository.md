---
title: "What can your Git repo prove for FedRAMP? We asked a real one"
slug: "fedramp-key-security-indicators-in-your-repository"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "FedRAMP's 20x path asks for proof of 46 security habits. We read all 46 as developers and ran a command for six of them on the public repository behind Cloud.gov. What Git answers well, and the one thing it always forgets."
category: "company"
---

Somebody in sales says the word FedRAMP, the US government's approval scheme for cloud services. A week later you own a spreadsheet with 46 lines, and you suspect that half of the answers already sit in your Git history. How much of the work is done?

Less than you hope, but more than nothing. By our reading, a repository can carry most of the proof for 10 of the 46 lines, a piece of it for 22, and nothing at all for 14. The surprise is where it fails. Git is excellent at showing that you changed something. It cannot show that you looked and decided to change nothing, and FedRAMP asks about looking all the time.

The 46 lines are called Key Security Indicators. They belong to 20x, the newer of FedRAMP's two paths, and each is one sentence about a habit. You can read them in [the rules file FedRAMP keeps on GitHub](https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json). We used version 33, from 3 December 2026.

![Three rows of squares. Git can carry most of the proof for 10 of 46 indicators, a piece for 22, and nothing for 14, such as training, budget, incident drills and restoring a backup.](https://www.bugb.io/images/blog/fedramp-key-security-indicators-in-your-repository-46.png "Our own sorting. An assessor may sort some of them differently.")

## A repository you can check yourself

We did not want to grade our own homework, so we cloned [cg-provision](https://github.com/cloud-gov/cg-provision). It holds the code that builds the infrastructure of Cloud.gov, a platform run by the US General Services Administration. It is public, so you can run every command below and get the same numbers. We used the commit `a463efb`, from 15 December 2026, and counted back one year from 26 December.

This is a look at what a stranger can learn from a clone. It is no verdict on Cloud.gov. They have records we cannot see, and that is the point.

### Are changes logged?

The indicator is KSI-CMT-LMC: "Modifications to the cloud service offering are logged and monitored." It is one of only three that even the lightest class of certification must meet.

```bash
Y=--since=2025-12-26
git log --first-parent $Y --format=%s | wc -l
# 136
git log --first-parent $Y --format=%s | grep -cE '^Merge pull request #|\(#[0-9]+\)$'
# 136
```

136 changes reached the main branch, and all 136 name their pull request. If your second number is lower than your first, some changes probably went straight to main. Find out why before an assessor asks.

### Can you trust that log?

KSI-SVC-VRI wants "cryptographic methods to validate the integrity" of what you run. Many teams answer with signed commits.

```bash
git log --first-parent $Y --format='%G? %cn %GK' | sort | uniq -c
# 136 E GitHub B5690EEEBB952194
```

Every merge is signed, which looks perfect. Then read the name. All 136 carry one key, and it is GitHub's own. GitHub signs whatever is merged with the button on its website. So this proves that the merge happened on GitHub. It says nothing about who wrote the code or who approved it. (The `E` only means that our machine did not have the key to check it.)

The better proof is somewhere else. Seven lock files, one for each folder that gets deployed, pin the Terraform plugins by fingerprint. There are 191 fingerprints. A plugin that matches none of them is refused.

### Are changes tested on the way out?

KSI-CMT-VTD: "Persistent testing and validation of changes throughout deployment is automated."

Here you read the pipeline file, because it is a promise written as code. In `ci/pipeline.yml`, each pull request gets a format and a syntax check. There are 12 jobs that apply a change to the infrastructure. All 12 wait for a job that first shows the plan, and none of the 12 starts by itself. A person has to press the button. After a change to the web firewall, tests against that firewall start alone.

The same file answers part of KSI-SVC-ACM, which asks you to look for drift. Drift is when the running machine no longer matches the code. Here 11 of the 12 plans also run on a timer.

```yaml
- name: plan-timer
  type: time
  source:
    interval: 24h
```

A plan that shows a difference when nobody changed the code is a drift alarm. That is four lines, and you may already have them.

### Do you hear about holes in other people's code?

KSI-SCR-MON asks that third party software is "automatically monitored for upstream vulnerabilities". Many repositories have Dependabot switched on. Fewer notice when a new folder is left out.

```bash
git ls-files '*.tf' | xargs -n1 dirname | sort -u | wc -l
# 83
grep -c 'directory:' .github/dependabot.yml
# 83
```

83 folders with infrastructure code, 83 watched. The list is made by a script in the repository, so it does not depend on anyone's memory. Try this pair at home. A new folder that nobody added is exactly the kind of gap you never see from the inside.

![The path of one change. In the clone: 136 changes that name a pull request, checks in the pipeline file, a plan before all 12 apply jobs, and a person who starts them. Not in the clone: who said yes, what ran, and what is live.](https://www.bugb.io/images/blog/fedramp-key-security-indicators-in-your-repository-path.png "The top half is a clone. The bottom half needs three other systems.")

## Then we reached the word "persistently"

The next indicator looks like the easiest one. KSI-CMT-RVP: "The effectiveness of documented change management procedures is persistently reviewed."

Such procedures usually live in a handbook, and we did not go looking for Cloud.gov's. In a clone, the nearest thing is the form each author fills in.

```bash
git log -1 --format='%as %s' -- .github/pull_request_template.md
# 2020-02-04 add pr template
```

The template asks for security considerations. That is a good question, and a good question can stay the same for years. So has anybody reviewed it since February 2020?

A clone cannot say, for this file or for any file of yours. Maybe somebody reads it every quarter and finds it still right. Git shows the same thing either way, because a review that changes nothing leaves nothing behind.

And this is the common case. The word "persistently" or "persistent" is in 35 of the 46 indicators. FedRAMP explains it as a steady habit where "the status of persistent activities will always be known". In 27 of them, the thing to repeat is a review.

![A year in twelve squares. Git shows one edit to a procedure in September. The team read it every month, and an assessor sees no trace of that. An empty commit in December leaves the first one.](https://www.bugb.io/images/blog/fedramp-key-security-indicators-in-your-repository-forgets.gif "Twelve reviews, no trace. Then one that counts.")

## Give the quiet reviews a place

There is a small fix, and Git has had it for years. You can make a commit that changes no file.

```bash
git commit --allow-empty \
  -m "Read the change procedure, nothing to change" \
  --trailer "Reviewed: KSI-CMT-RVP"
```

The last line is a trailer, a labelled note at the end of the message. Now the reviews have a list of their own. This is from a practice repository of ours.

```bash
git log --grep '^Reviewed: KSI' \
  --format='%as  %(trailers:key=Reviewed,valueonly,separator=%x2C)  %an, %s'
# 2026-12-26  KSI-CMT-RVP  Release lead, Read the change procedure, nothing to change
```

Be honest about what that is. It is a person saying "I looked". It has a name and a date, it goes through your normal pull request, and it is worth more than a memory. It is still a claim. For something a machine can check, let the machine check it and keep that result instead. Nobody should be typing "I looked at the firewall".

## What you will never find in a clone

Four kinds of answer live elsewhere, and it saves days to know that early.

| Missing | Where it lives | Indicators it touches |
| --- | --- | --- |
| Who approved, and what they wrote | GitHub or GitLab | Change management |
| What ran, and whether it passed | The pipeline server | Testing, drift |
| Who has access this morning | The cloud account and the sign in system | Most of identity and access |
| What people did together | Tickets, calendars, the budget | Training, incident drills, support from the top |

The first two hurt most, because they have a shelf life. Pipeline logs are often deleted after a few weeks or months. If you want to show a year of them, start copying results out today.

A last warning about format. An indicator is not answered by a link to your repository. FedRAMP wants [an entry with a status, the way you do it, the tests, and the evidence](https://github.com/FedRAMP/schemas) for each one. We built one from the numbers above and checked it against their schema. It passed. Without the evidence part it was refused with `'ksiEvidence' is a required property`. The evidence can be a web address, so point at a file in one fixed commit. A link to the main branch shows something else next month.

## Ten minutes, on your own repository

1. Run the two change counts. Write down both numbers.
2. Run the signature line and read whose key it is.
3. Compare your code folders with the folders your dependency tool watches.
4. Open the document that describes how you ship. If you agree with it, make your first empty commit.

You now have real evidence for part of four indicators, and a list of what to fetch from other systems. You also have 42 more lines to go, so please do not frame it.

What we did here has limits. We sorted the 46 by reading them, and we ran commands for six, on one repository that is mostly infrastructure code. A repository full of application code will answer other lines better and these ones worse. None of this makes a service certified. FedRAMP and its assessors decide that.

If the gap you found is step two, checks that should run on each change and leave a result behind, [see how Bravos runs in a pipeline](https://www.bugb.io/bravos/ci).
