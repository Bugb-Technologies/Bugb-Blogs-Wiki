---
title: "How old are open source threat models? We measured 135"
slug: "how-old-are-open-source-threat-models"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We expected dust. We found that 122 of 135 threat models in popular open source projects were born this year, and that nearly half of the code files they name have already changed."
category: "research"
---

Somebody sends your project a security report. It describes something you decided years ago is fine. You know why it is fine. You type the explanation again, for the ninth time, and wonder why it is not written down anywhere.

This year a lot of maintainers wrote it down.

We went looking for threat models in popular open source projects and asked git two questions about each one. When did it last change? How many commits have landed since? We expected old files that nobody remembers. We were wrong about the first half.

The files are young. In the 135 projects we measured, the median threat model last changed 37 days ago, and not one has gone a full year without an edit. In the same projects the median number of commits since that edit is 215. So age is the wrong worry. **The model is a few weeks old and the code is already a few hundred commits further.**

## Almost all of them were born this year

Only 13 of the 135 had a threat model before 2026. Envoy has kept one since 2019, Kata Containers since 2021, Apache APISIX and Backstage since 2022. They deserve a round of applause.

Then something happened.

![A bar chart of when threat models first appeared. 13 before 2026, none in January and February, then small numbers until September, then 43 in October, 25 in November and 13 in December.](https://www.bugb.io/images/blog/how-old-are-open-source-threat-models-born.png "81 of the 135 arrived in the last three months.")

One reason is visible in the file names. At least 60 of these documents are written for [OSS Scanner](https://github.com/anthropics/oss-scanner), a service from Anthropic that looks for vulnerabilities in open source projects. Its instructions call a threat model "optional but strongly recommended", because the scanner wants to know what the project trusts and what it would call serious.

That is a new kind of reader. For twenty years a threat model was written for people in a meeting. Now it is also read by a machine that will send you a report based on what you wrote. The Linux kernel has a [threat model page](https://github.com/torvalds/linux/blob/master/Documentation/process/threat-model.rst) now too, and it opens by saying that assumptions about what the kernel protects against "tend to cause confusion for bug reports".

A year ago the picture was different. [Researchers who interviewed 25 open source developers](https://www.usenix.org/conference/soups2025/presentation/kaur-poster) in 2025 found that nearly all of them did threat modeling informally, as they went. They were thinking about threats the whole time. The thinking simply had no file.

## What happens after the first day

Writing the file is a big step. These projects took it, in public. A threat model that exists beats a perfect one that does not, and nothing below changes that.

Still, 42 of the 135 files have landed once and never been touched again. Half of those are less than two months old, so it is early to call that a habit. The commits do not wait, though.

![A bar chart of commits since the threat model last changed. 10 projects have fewer than 10, 38 have 10 to 99, 51 have 100 to 499, 15 have 500 to 999 and 21 have 1,000 or more.](https://www.bugb.io/images/blog/how-old-are-open-source-threat-models-since.png "87 of 135 projects have landed 100 commits or more since the last edit.")

Here are the 24 projects with the most stars. We picked them by that rule and nothing else.

| Project | First seen | Last change | Changes | Commits since |
| --- | --- | --- | --- | --- |
| AutoGPT | Oct 2026 | 2 Nov | 3 | 1,344 |
| axios | Apr 2026 | 30 Nov | 11 | 35 |
| nvm | Nov 2023 | 15 Jul | 3 | 305 |
| odysseus | Jun 2026 | 17 Dec | 8 | 53 |
| worldmonitor | Oct 2026 | 20 Oct | 2 | 3,130 |
| vaultwarden | Nov 2026 | 18 Dec | 3 | 17 |
| moby | Nov 2026 | 12 Nov | 1 | 241 |
| coolify | Nov 2026 | 30 Nov | 2 | 225 |
| lodash | Oct 2025 | 22 Apr | 3 | 10 |
| etcd | May 2026 | 31 Jul | 2 | 277 |
| 3x-ui | Oct 2026 | 29 Nov | 4 | 487 |
| Homebrew | Oct 2026 | 25 Dec | 2 | 30 |
| LibreChat | Oct 2026 | 30 Oct | 1 | 2,799 |
| moment | Sep 2026 | 8 Oct | 2 | 1 |
| sniffnet | Apr 2026 | 12 Aug | 3 | 257 |
| PostHog | Dec 2026 | 3 Dec | 2 | 1,293 |
| Dubbo | Jun 2026 | 12 Dec | 3 | 39 |
| Nextcloud server | Oct 2026 | 1 Nov | 2 | 1,505 |
| claude-code-templates | Oct 2026 | 8 Nov | 2 | 511 |
| Backstage | Aug 2022 | 30 Jul | 19 | 3,030 |
| OfficeCLI | Oct 2026 | 16 Nov | 2 | 44 |
| Podman | Dec 2026 | 15 Dec | 2 | 42 |
| OpenMausBot | Oct 2026 | 4 Dec | 2 | 2,212 |
| deepagents | Mar 2026 | 26 Dec | 37 | 8 |

Read the last column with care. A high number means a busy project. It does not mean a wrong threat model. Look at lodash and moment, where the file has been quiet and so has the code. An old model of code that stands still is a true model.

## The better question: did the described code change?

Two hundred commits to the documentation would not matter. So we asked something sharper. Many threat models name files. "The check lives in this file." Has that file changed since the sentence was written?

73 of the 135 models give the path of at least one file that is not a document, 649 files in total. **314 of those 649 have changed since the model was last edited.** That is 48 percent, in models whose own median age is under four weeks.

![A field of 649 dots, one for each file that a threat model names. All are green at first. In the second picture 314 have turned white, because the file changed after the model did.](https://www.bugb.io/images/blog/how-old-are-open-source-threat-models-files.gif "Each dot is a file that a threat model points at.")

There is good news in the same numbers. Only 5 of the 649 files are gone. The addresses still work. Somebody has to go and see whether the same people live there.

We did not judge whether any of those 314 changes made a sentence false. Most probably did not. The point is that nobody can tell from the outside, and the file itself cannot tell you either.

## What the well kept ones do

We read many of these documents. The ones that stay close to their code have small habits that cost almost nothing.

**They say when to update, and tie it to a pull request.** Pydantic AI asks for the update "in the PR that adds an input path, transfers authority, changes a trust or disclosure default", and names one more case. Its file has changed 161 times since October.

**They record what was reviewed.** Weblate's model names the exact commit it was last reviewed against, and a date. A reader sees the distance immediately.

**They set a latest date.** The virtualenv project reviews its model after each incident, "and no more than a year after the last review".

You can copy all three this afternoon.

## Measure your own

Four lines, nothing to install. Run them at the top of your repository and put your own file name in the first.

```bash
M=THREAT_MODEL.md
C=$(git log -1 --first-parent --format=%h -- $M)
git rev-list --count --no-merges $C..HEAD
grep -oE '\.?[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_.-]+)+' $M | sort -u | xargs git diff --stat $C -- $M
```

The first number is your commits since. The list below it is every file your model names by its path that has changed, with how much. If the model names a whole folder, you get the changed files inside it too. For axios, which keeps its model in good shape, it prints 35 and a list of 13 files. That is your reading list, and it is short. Read only the paragraphs that name those files. Then change one word, or write "reviewed at" and the commit.

If the list is empty, check whether your model names any paths at all. In 44 of the 135 we found none, and then git has nothing to hold on to. Adding a path to each claim is the cheapest improvement we know. The next step after that is to move the claim itself to the code, so that it can notice the change on its own. We compared both on one small feature in [threat modeling, then and now](https://www.bugb.io/blogs/threat-modeling-then-and-now).

## How we counted, and what it cannot tell you

- **Finding them.** GitHub code search for twelve common file names, such as `THREAT_MODEL.md`. Those searches report about 51,000 matches together and show at most 1,000 each, so we split the common names by size. This is a sample and not a census. Andrew Nesbitt [collected around five hundred](https://nesbitt.io/2026/05/12/not-a-security-issue.html) in May, and ours is a different cut.
- **Choosing.** We kept projects with 5,000 or more stars, 152 of them. We set 17 aside: courses, documentation for other products, documents about one feature, and the Linux kernel, which is too large for our small machine. That left 135. Where a project has several, we took the one that changed last.
- **Counting.** On 26 December 2026 we copied the history of each project and counted from the moment the last edit landed on the main branch, without merge commits. A merge can bring in commits that were written earlier, so a few counts run high.
- **Missing.** A threat model inside `SECURITY.md`, on a website or in a private folder is invisible to us. Many projects have those.
- **Not measured.** Quality. An edit can be a typo, and an untouched page can be perfectly true.

If you maintain one of the 135, thank you. You did the hard part first.

And if your project has no threat model yet, you do not have to start from an empty page. Give us the address of your public repository and [we will send you a first one to argue with](https://www.bugb.io/preview).
