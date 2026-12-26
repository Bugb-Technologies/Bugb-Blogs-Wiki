---
title: "From SSP to Security Decision Record: what to keep from 400 pages"
slug: "ssp-to-security-decision-record-what-to-do-with-the-old-document"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "FedRAMP wants decisions now, and you own a 400 page System Security Plan. We took three ordinary paragraphs from a public template, turned them into rules with a place in the code and a test, and two of the three were false in our sample app."
category: "company"
---

Your cloud service came through FedRAMP the older way, called Rev5. You have a System Security Plan, or SSP, of 400 pages, and a new rulebook that does not ask for one. It asks for a Security Decision Record. So somebody suggests the obvious thing: put the 400 pages through a converter and send the result.

Please don't. Most of those sentences are not decisions, so the new file would be the old one in brackets. Go through the plan one sentence at a time and ask a single question: could our code break this? If yes, it is a decision, and it needs a rule, a place in the code and a test. The rest is data, a routine for people, or text you can leave behind.

We tried it with three paragraphs and a small app, written with everyday shortcuts. One of the three was true.

## What changed, in one minute

FedRAMP's own [table of changes](https://www.fedramp.gov/2026/providers/updating/changes/) puts the SSP next to its two replacements, a package overview and the Security Decision Record. The reason is short: "their plans are not particularly relevant". They want the outcome of what you decided. The record has to exist in a form people can read and in a form a machine can read.

From 1 January 2027 a new Rev5 certification needs one. If you already hold one, the date in the rules is 1 August 2027, with grace until your next independent assessment. [The deadlines page](https://www.fedramp.gov/2026/providers/updating/deadlines/) explains how to read such dates. On 11 June 2027 FedRAMP [stops taking new Rev5 applications](https://www.fedramp.gov/2026/timeline/) altogether.

For each control, which is one numbered requirement, the [rule](https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json) asks for a "short and simple" summary. It should hold the values you chose, the status, how you do it, and two kinds of proof: how you verify that the solution fits the control, and how you validate that it works. An independent assessor then adds both again.

## Sentence one: four sentences, one decision

We did not want to invent bad paragraphs and then beat them. So we took ours from a [public toolkit for writing SSPs](https://github.com/CivicActions/ssp-toolkit). It is example text that a team is meant to adapt, and it says so. If you own an SSP, the style will feel familiar.

Here is its answer for AC-3, the control about access.

![The four sentences of a typical access control paragraph. The first three are faded. The last one stands out: members of one group cannot access resources defined for other groups unless explicitly permitted.](https://www.bugb.io/images/blog/ssp-to-security-decision-record-what-to-do-with-the-old-document-one-sentence.png "Three sentences say that the right people have the right access. One can be wrong.")

You could not write a test for the first three. "Access is restricted to authorized personnel" is true of every system that has ever leaked, right up to the leak. The fourth sentence can be broken by one careless line of code. That makes it a decision.

Our app is called Permit Desk. Two city offices keep their permit files in it. Ana works for parks, Ben works for roads. The rule in its own words became: staff open files of their own office, or a file shared with them by name. The place is one function, `may_read`. The test signs in as both and asks for the same file.

```
HOLDS  AC-3 other office     Ana 200, Ben 404
```

One down.

## Sentence two: the lock with twelve tries

For AC-7, failed logins, the toolkit says that the system "locks out users after three unsuccessful login attempts" and that the account stays locked until an administrator opens it. That is a proper decision already. It has a number in it.

Our app had the same number in its code, `MAX_TRIES = 3`. A reviewer who compares the two would tick the box. The test tried something people do every day. It typed the address with a capital letter.

```
BROKEN AC-7 three tries      12 wrong guesses taken, then the right password answers 200
```

The app looked up `Ben@city.test` and `ben@city.test` as the same person, and counted them as two. Four spellings gave twelve guesses. An address with ten letters has about a thousand spellings, which makes three thousand guesses. That is a long way from three.

The fix is to bring the address to one spelling before counting, and the rule now says what we meant: after three wrong passwords an account is locked, however the address was typed.

Turning the sentence into a record also showed two things the plan never said. The control has blanks to fill in, and one of them is the period in which the tries are counted. The paragraph skips it. Ours has no period at all, only a right password clears the count, and now that is written down. The other is a price. If three wrong guesses lock an account until an administrator comes, then anybody who knows Ben's address can keep Ben out. In our test his correct password gets the answer 423, locked. Maybe that is fine for a permit office. It would be a bad day for a hospital. Either way it is a choice, and it should carry somebody's name.

## Sentence three: fifteen minutes that never end

The toolkit has this line for maintenance sessions: "sessions are terminated after 15 minutes of inactivity". Most plans say the same about the whole app, and so did we.

The code did it, and it worked when we closed the tab. Then we left the tab open.

```
BROKEN 15 minutes idle       tab closed 401, tab left open 200
```

The page has a small bell with a red dot. To draw it, the page asks the server for news every few seconds. The server saw a request, thought a person was there, and started the 15 minutes again.

![A person leaves for lunch with the page open. The page keeps asking for news, and each question sets the idle clock back to zero, so after 60 minutes they are still signed in. After the fix they are signed out at 15 minutes.](https://www.bugb.io/images/blog/ssp-to-security-decision-record-what-to-do-with-the-old-document-idle.gif "Nobody broke the rule. A later feature did.")

Whoever wrote that sentence was probably right on the day. Then somebody added a bell. No reviewer of a bell opens page 212 of a security plan.

```diff
-    s["seen"] = time.time()
+    if request.path not in BACKGROUND:   # R3: a page asking by itself is not a person
+        s["seen"] = time.time()
```

You do not have to wait 15 minutes to test this. Make the limit a setting, start a copy with four seconds, and let the test ask for the bell once a second.

## The three sentences, as a record

This is the heart of it, in the format Bravos uses. It lives in the repository, next to the code.

```markdown
## Always and never
- R1 enforced: Staff open files of their own office, or a file shared with them by name.
- R2 enforced: After three wrong passwords an account is locked, however the address was typed.
- R3 enforced: A session ends after 15 minutes without a person using it. The bell does not count.

## Allowed on purpose
- NB1: A locked account stays locked until an administrator opens it, even for the right password (desk.py, login).
```

A comment above each piece of code names the rule it keeps. `bravos rules` then lists every rule with its place.

```
follows the rule, not tested SDR-0 R2  After three wrong passwords an account is locked, however the address was typed.  [draft]
                             enforced at desk.py:23
```

Look at the two honest words in there. It says "not tested", because our small script is not a test it knows. And it says "draft", because nobody has approved the record. A person has to do that.

This is your own record, for your developers and their coding agents. The FedRAMP file is a separate thing. You can fill it from here, and you should not confuse them.

## The machine part is easy to pass

FedRAMP publishes [a schema](https://github.com/FedRAMP/schemas), a description of the file that a program can check. For AC-7 we wrote an entry with the three values, the status and a description that names the code, the check and the last result. It was valid.

Then we tried the lazy version: the control number and the old sentence. Also valid. Then we tried `{}`, an entry with nothing in it. Valid too. For Rev5 controls, version 1.1.2 of the schema requires no field and has none for tests or evidence. The rule text still asks how you verify and validate each control. So a green tick from the schema tells you that the brackets are right. An assessor reads the sentences.

## Four piles for the other 399 pages

![Four questions for each old sentence. If the code could break it, it is a decision with a rule, a place and a test. A value, a list or a status is data. Something people do by hand is a routine with dated proof. Anything else is dead text.](https://www.bugb.io/images/blog/ssp-to-security-decision-record-what-to-do-with-the-old-document-piles.png "Go in this order and stop at the first yes.")

| Found in the old plan | Pile |
| --- | --- |
| "Members of one group cannot access resources defined for other groups" | Decision |
| Number of tries, idle time, key lengths | Data, filled from the settings your app really uses |
| List of servers, ports, cloud services | Data, made fresh by a script |
| "The employee's manager approves the access rights" | Routine. Keep the tickets |
| "This Department reviews and updates this policy as necessary" | Dead text, unless there is a date |
| The control's own words, said back to you | Dead text |

Do not delete the old file. It is the record of what you once claimed, and a contract may still point to it. Freeze it, date it, and stop editing it.

## Try three sentences today

Open your plan at access control. Skip everything that starts with "ensures" and find the first sentence with a "cannot", a "never" or a number. Write it again in ten words your newest developer would understand. Find the line of code that keeps it. If you need more than ten minutes to find the line, you have learned something about that sentence.

Then try to break it in the most boring way you can think of: a capital letter, an open tab, a second browser.

Some limits. Our app is a sample of 75 lines that we wrote with ordinary mistakes in it, so two out of three is a story and no statistic. Our test does not cover a file shared by name, which means half of rule one is still only a promise. And no tool, ours included, makes a service certified. If you want to see how a record like this is written, approved and shown to a coding agent before it touches the code, [look at security decision records in Bravos](https://www.bugb.io/bravos/security-decision-records).
