---
title: "Buying a company? Read its code first, in two days"
slug: "buying-a-company-read-its-code-first"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Two days before a deal closes, a repository can answer seven questions the seller's slides cannot. Most have a command, run here on a real open source product, and they fill the one page you take to the meeting on Monday."
category: "company"
---

The price is nearly agreed. Somebody asks if anyone has looked at the code, and everybody looks at you. You get read access on Thursday and a meeting on Monday.

You will not review a codebase in two days, so do not try. Ask it seven questions instead. Who can explain it? Is it theirs to sell? Did a key ever live here? How old are the parts? Do fixes leave a test behind? How many doors are open on purpose? Where are the decisions written? Most have a command, and together they fill one page.

It is worth two days. Marriott bought Starwood in 2016. The [FTC](https://www.ftc.gov/news-events/news/press-releases/2024/10/ftc-takes-action-against-marriott-starwood-over-multiple-data-breaches) says a break in at Starwood had begun around July 2014 and was not found until September 2018. It reached 339 million guest account records. A repository would not have shown that. But the same habit, asking before you sign, is how you find out what else came with the purchase.

We ran all seven on a real open source web product with a company behind it. We do not name it. It is not part of any deal we know of, we chose it because it is well kept, and an article about buying companies is no place to count somebody's colleagues. The commands ran on a copy of its public repository on 26 December 2026, and we rounded the counts. Read each number as a question for a seller, never as a verdict on a team.

## Day one, morning: people and paper

**1. Who can explain it?** Start here, because it changes the contract.

```sh
git shortlog -sn --no-merges --since=1.year HEAD
```

There were about 1,200 changes in the last year. The top two names wrote almost three quarters of them. Over its whole life about 500 names have contributed, and that is the number the slides would show.

Then ask it per file. Of some 1,400 source files, 44% have only ever been changed by one person.

![Bars. Of some 1,400 source files 44 percent were only ever changed by one person, 43 percent by two people and 13 percent by three or more.](https://www.bugb.io/images/blog/buying-a-company-read-its-code-first-hands.png "A file that was moved counts as new here, so treat this as a strong hint and not a census.")

For a small team this is normal, and it often means two people who care. In a deal it means you are partly buying the time of those people. If they may leave the day the money arrives, you get files that nobody can explain.

### The script for people per file

```sh
git log --no-merges --no-renames --name-only --format='@%aN' -- src |
  awk '/^@/{a=$0;next} NF&&!s[$0,a]++{n[$0]++} END{for(f in n)print n[f]"\t"f}' > /tmp/hands
git ls-files src | grep -E '\.(ts|tsx)$' > /tmp/now
awk -F'\t' 'NR==FNR{n[$2]=$1;next} {t++; c=n[$1]; if(c<=1)o++; else if(c==2)w++; else m++}
  END{print t" files, "o" one person, "w" two, "m" three or more"}' /tmp/hands /tmp/now
```

Change `src` and the file endings to fit.

**2. Is it theirs to sell?** There are two halves. The first is the licences of the parts they ship. Of the 60 outside packages this product asks for directly, 57 carry a licence your lawyer has seen a thousand times. One lets you choose between two and is fine. Two need a real look, because one asks for something back and one points to a file of its own terms.

Two out of 60 is a good result, and it is still a question. Which part of the product uses them, and is it the part you want?

The second half is people again. Contractors, former employees and strangers all wrote code. Ask for the paper that says the company owns it. Here the contributing guide says every contribution comes under the project's own open licence. That is common, and it is not the same as the company owning the code. A deal is when the difference starts to matter.

## Day one, afternoon: what the history remembers

**3. Did a key ever live here?** Deleting a file does not remove it from git. This looks for files that were ever added and are named like a secret.

```sh
git log --all --no-renames --diff-filter=A --name-only --format= |
  grep -E '(^|/)(\.env[^/]*|id_rsa|id_ed25519|[^/]*\.(pem|key|p12|pfx|dump))$'
```

Across more than 7,000 commits it printed nothing. That is a clean answer and better than many get. It reads names and not contents, so follow it with a [secret scan over the history](https://www.bugb.io/blogs/git-history-secret-scanning-detection). If you find one, do not ask "did you delete it?" Ask "when was it changed, and who used it before that?"

**4. How old are the parts?** Not "how many known vulnerabilities". That number moves every week and starts an argument. Age tells you whether somebody looks after the house. Read the installed version of each package from the lockfile, and its date from the registry.

Half of the 60 are less than three months old, which is excellent. One is eight years old. Eleven belong to projects with no release in over two years. Some of those are simply finished. For each, ask who would fix it if it broke, because after Monday the answer is you.

**5. Do fixes leave a test behind?** This one tells you more about a team than any policy.

```sh
git log --since=1.year --no-merges --no-renames -i --grep='\bfix' --name-only --format='@%h' |
awk '/^@/{if(c)n[t]++;c=1;t=0;next} /(test|spec)\.|^tests\//{t=1}
  END{n[t]++;print n[0]+n[1]" fixes, "n[1]" came with a test"}'
```

It counts the commits that say "fix", and how many of them touch a test file. Here it was about one in four, of some 400. Many fixes are a colour or a spelling mistake, so it will never be all of them. Ask the seller for their last three serious bugs and look at those three commits. If none has a test, the same bugs can come back in your first month.

## Day two: doors and decisions

**6. How many doors are open on purpose?** Every web product has addresses that answer without a sign in. You want to know whether somebody can list them.

This project makes it easy. There are about 150 files that answer requests, and a route that needs no sign in says so in its own code with one fixed word. Six do, and signing in is one of them, as you would expect. A few others do it another way, so allow an hour of reading and not a minute.

In your target the word will be different. Ask the team for it. If there is no word, and the list lives in somebody's head, write that down. It is one of the most useful findings you can make.

**7. Where are the decisions written?** Look for a folder of decisions, a threat model, a security policy.

```sh
git ls-files | grep -iE 'security\.md|threat|/adrs?/|decision|contributing'
```

Here we found a contributing guide and none of the others. They may well live somewhere else, so the question is "where?" and not "why not?" To see what a full answer looks like, open the [decision records of Formbricks](https://github.com/formbricks/formbricks/tree/main/docs/adr). There were 118 of them next to the code when we looked.

Why does it matter to a buyer? On day one after the deal you will find something odd. A wide permission, a customer with a special rule. Without a record you cannot tell a promise from a mistake, and you will break one trying to fix the other.

## The page

![A one page result with seven rows. Who can explain it is highlighted, two people wrote most of last year. The others show a short answer each, and the last one says ask where.](https://www.bugb.io/images/blog/buying-a-company-read-its-code-first-one-page.png "Seven answers. The green one belongs in the contract, not in the report.")

Put the answer that changes the deal on top. Here it is the first one. Then sort the rest into three piles.

| Pile | What goes in it | Example from this run |
| --- | --- | --- |
| Before signing | Things only the seller can give you | Two people who stay, paper for contributed code |
| First month | Things you can fix with money or time | Two licences, eleven quiet packages |
| Good news | Things you do not need to worry about | No key files, fresh parts, open doors that say so |

Do not skip the third pile. A report with only bad news gets argued with. One that is fair gets used.

Then spend the last two hours of day two talking to one developer, not to a manager. Ask them, "What are you afraid to change?" Open the file they name. Then look up how many people ever changed it.

## What the repository cannot tell you

Quite a lot, and the page should say so.

- Who holds the cloud account, the domain name and the app store login, and whether it is a person's private email.
- What runs in production, and whether it is this code.
- What customers were promised in contracts.
- Whether there has been an incident. Ask in writing.
- Whether the doors that look closed are closed. A route that asks for a sign in can still show one customer another customer's data. Reading suggests, and only trying it tells you.

That last one needs the seller's written permission and a test system. Never try it on their live product because you happen to be buying it.

## Try it on your own company tonight

Run the first command on the product you already own. If two names wrote most of last year, you have learned something no buyer had to tell you, and you have time to do something about it.

When the deal needs somebody to test the doors and not only count them, that is what our [penetration testing](https://www.bugb.io/penetration-testing) is for.
