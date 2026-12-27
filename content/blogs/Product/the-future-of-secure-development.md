---
title: "The future of secure development: one morning in 2028"
slug: "the-future-of-secure-development"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A day in a development team in 2028, built only from things that work today. We ran them on a small app, and three green checks sat beside an open door."
category: "research"
---

It is a Tuesday in 2028. Priya has one job before lunch: let team admins invite people in bulk. Her coding agent will write it. What should stand between that code and her customers?

Our answer is five plain things: a rule written beside the code, an agent that has to show proof, a test for every hole you fix, credentials that die quickly, and a person who approves with the facts in front of them. Each one works today. The morning is imagined, but we built a small app and ran the parts, and one result surprised us.

![A timeline of one morning. The rule is read at 09:10, a second way in appears at 09:30, a test proves the hole at 09:35, it is fixed at 09:50 and a person approves at 11:00.](https://www.bugb.io/images/blog/the-future-of-secure-development-day.png "The times are invented. The steps were run.")

## 09:10, the rule is already there

The app has one address for inviting a person to a team. Above it sits a note that a person and a program can both read:

```python
# @mitigates App.Members against #cross-team-invite using #admin-of-this-team -- "Rule: only an admin of THIS team adds to it"
@app.post("/teams/<team>/members")
def add_member(team):
    if ADMINS.get(caller()) != team:
        abort(403)
```

This is a [GuardLink](https://github.com/Bugb-Technologies/guardlink) annotation, a one line security fact kept in a comment. It says what is protected, from what, and how. The agent meets it when it opens the file, so Priya does not have to remember to say it.

A note is only a note. In Portainer, two live terminal addresses [skipped the owner check that the other container routes had](https://www.bugb.io/resources/case-studies/portainer-terminal-missing-owner-check). Keep that in mind for the next half hour.

## 09:30, a second door

The agent adds bulk invite. We wrote its change ourselves, with the mistake an honest person makes on a busy day:

```python
@app.post("/teams/<team>/members/bulk")
def add_many(team):
    if caller() not in ADMINS:      # an admin of any team
        abort(403)
```

The line is planted, so this is no measure of how often agents do it. We wanted to know what would notice.

The first door already had a test. It signs in as the admin of the red team and tries to add someone to the blue team. It also signs in as the blue admin and checks that the honest request still works, because a test that passes when the server is off proves nothing. We ran it with `bravos-cxg`, against the app on our own machine:

```text
refuted    cross-team-invite → 127.0.0.1  (cxg-inferred)
```

Refuted means the attack failed. Green. Then we asked how the threat model had changed:

```text
$ guardlink diff HEAD~1
No threat model changes detected.
```

`guardlink validate` was green too: all annotations valid, no unmitigated exposures. The new door was wide open and three checks were content. None of them was broken. The test knows one address. The diff compares notes, and the new route had none.

![Three checks passed after bulk invite was added: the old test, the threat model diff and the validator. Only a new test for the new address showed that an outsider could add people.](https://www.bugb.io/images/blog/the-future-of-secure-development-green.png "Real results from the sample app.")

This is the surprise we would hang on the wall. A test for a fixed hole guards the door it knocks on. A rule guards what it is written on. Neither one follows your code into a new room by itself. zkLink Nova lost money to a cousin of this: SlowMist says [a check value stayed usable for a second call](https://www.bugb.io/resources/case-studies/zklink-nova-reused-check).

## 09:35, show me

So in our 2028 the agent may not say "I added authorization". It has to attack what it just built and attach the result. We copied the old test and pointed it at the new address:

```text
confirmed  cross-team-bulk-invite → 127.0.0.1  (cxg-inferred)
```

That one line is worth more than a paragraph of reassurance. Priya can read the test in a minute: who signed in, what they asked for, what counts as failure.

The fix is to ask the same question at both doors, in one function, and to write the rule above the new one:

```python
def require_admin_of(team):
    if ADMINS.get(caller()) != team:
        abort(403)
```

Both tests now report refuted, and both stay in the repository. The bulk test is the one that will catch the person who "simplifies" this next spring.

## 10:30, the key that expires

To run those tests something had to sign in. In our app a sign in is a signed ticket with an end time written inside. We set it to three seconds and used one ticket twice:

```text
at once: 200
4 seconds later: 401
```

200 is yes, 401 is "who are you". Real teams would choose minutes. The point is that a ticket copied from a log or an agent's memory is soon worthless. That matters when agents hold keys. Google Cloud's [forecast for 2027](https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-our-security-forecast-2027/) says every autonomous agent should be treated as its own identity, with its own credentials and the least access that will do. A short life does not stop theft while the ticket is fresh, so what the ticket can do still matters.

## 11:00, a person says yes

Sam reviews. He does not get 600 changed lines and a green badge. He gets four things:

1. The rule: only an admin of this team adds to it.
2. What changed in the model: a new flow, `Browser → App.Members via POST./teams/:team/members/bulk`. That line is `guardlink diff` on our fix, word for word.
3. The proof from before the fix, confirmed.
4. The proof after it, refuted, for both addresses.

Then Sam asks what no tool asked: should one admin be able to add 10,000 people at once? Our app has no limit. That is a decision about the product, and the record of it should say who made it.

## What will probably not change

Somebody still has to know what the app is for. No file told the agent that teams are separate customers until a person wrote it down.

Old code will stay half described. Nobody annotates twelve years of it in a week. Start where money, identity and customer data move.

Tests will still only test what they ask. Passwords, tired people, rushed Fridays and a vendor's mistake will all still be here. Attackers will use stolen credentials because they work, as Doist, which makes Todoist, reported when [a stolen code credential led to edited workflows](https://www.bugb.io/resources/case-studies/todoist-stolen-credential-workflows).

And approval can turn back into a rubber stamp. If Sam gets forty of these a day, the four lines become four lines he does not read.

## Ten minutes this week

Pick the last security bug your team fixed. Open its test. Then list every other address, job or command that touches the same data. For each, ask whether the test would have noticed the bug there. If you have no test, write the two requests down: the honest one and the dishonest one. That is most of the test.

## What this does and does not show

It is one tiny app and a mistake we planted. It shows how these parts behave, including where they stay quiet. It does not show how teams will work in 2028.

Bravos is our attempt to make this morning ordinary: it keeps your team's decisions as [security decision records](https://www.bugb.io/bravos/security-decision-records) and shows the record to the coding agent before it edits a file the record covers. Read one example there and write your first rule.
