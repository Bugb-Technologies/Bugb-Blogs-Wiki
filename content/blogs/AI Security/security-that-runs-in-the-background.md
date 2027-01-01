---
title: "Security that runs in the background while you build"
slug: "security-that-runs-in-the-background"
date: "2027-01-01"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "You do not think about balance when you walk. Security for code written by agents has to work the same way. What can honestly run on its own today, what still needs a person, and how to set it up without drowning in comments."
category: "ai-security"
---

You are walking and talking to a friend. You step over a kerb. You did not decide to do that, and if somebody asked, you might not even remember the kerb.

Something in the background was watching the ground so that you did not have to. It only speaks up when there is a problem worth your attention.

Now think about how security works in most teams. It is a meeting. It is a report. It is a bot that leaves forty comments and wants you to look at every one. It takes your full attention, so it gets it once a quarter.

That was already a poor fit for people who ship every day. For a team where agents write most of the code it is no fit at all. If security needs you to stop and think about it, it will lose.

So what would it take to push it into the background? Not to remove people, but to save their attention for the moments that need a person. Here is what works today, and where we think the line should be.

## Four things that can run without you

**Remembering.** An agent starts each session knowing nothing. It does not know what was found last week or what your team agreed on in spring. Something has to tell it, every time, before the first edit. This is pure memory work and no human should be doing it.

**Noticing.** When an agent changes how a file is served, who may call a route, or where data goes, that moment can be noted beside the code. The agent that made the change is the best one to write the note, and the best time is right after the edit, while the reasons are still in view.

**Checking again.** Every note about risk is a claim about some lines of code. When those lines change, the claim is out of date. A machine can see that at once. A person will not see it until somebody asks.

**Holding the door.** At the pull request, a check can compare the change with what was decided. If nothing is wrong, it says nothing. That silence is important. A guard who comments on every visitor soon has nobody listening.

## Three things that should not

This part matters as much, because "fully automatic security" is easy to sell and hard to live with.

**Approving a rule.** An agent may draft what it thinks the rule is. If it can also approve it, it will sooner or later approve what it just built.

**Accepting a risk.** Sometimes the right answer is to live with a risk for three months. A named person should say that, with a reason and an end date.

**Attacking something.** Running a real test against a running app should need a clear yes from you. By default it should only ever reach your own machine. We are strict about this, and you should be with any tool that offers to attack things on its own.

## What it feels like on a normal day

Say a developer asks Claude Code or Codex to add a share link to invoices.

Before the first edit, the agent is shown the page of rules for invoices. It learns that only people from the same company may open one. It did not know that a minute ago.

It writes the share link. At the end of its turn it is asked to note what changed for security. It writes, next to the new code, that a link can now open an invoice without signing in.

It suggests a test and asks to run it. The developer says yes. On the copy of the app on that laptop, a stranger opens the link and gets the invoice. Confirmed.

The agent adds an end date and a company check, and the same test runs again. Refused this time. The test stays in the repository.

Then the pull request opens. The gate looks, finds a named risk that has been dealt with, and lets it through without a word.

Count how often the developer was interrupted. Once, with a question worth answering. That is what we mean by the background.

![Seven steps from asking for a share link to an open pull request. Four of them run in the background. The developer is asked one question, whether the test may run.](https://www.bugb.io/images/blog/one-interruption.png "A normal day, with one question in it.")

## Setting this up without annoying everybody

If you build it yourself or with any tool, the order matters.

**Start silent.** For two weeks, record what would have been stopped and stop nothing. If it would have stopped something wrong twice a day, fix that before anybody meets it.

**Speak once.** If the agent has seen the rule and carries on for a good reason, do not repeat it on every edit. Hold the pull request instead, one time, at the end.

**Bring proof.** In one [survey of 500 leaders](https://thehackernews.com/2026/11/quality-isnt-main-worry-about-ai.html), 44% said that finding out whether a finding is real is their biggest delay. An interruption should come with the request that worked and the answer it got.

**Keep the off switch in plain sight.** People trust a background process they can pause. If they cannot pause it, they will remove it.

**Watch for the wrong kind of quiet.** A system that never speaks may be working perfectly or not at all. Break a rule on purpose once a month and see if it notices.

## How Bravos does it

Bravos has a mode called autopilot, on the Team plan, for Claude Code and Codex. At the end of an agent's turn it looks at what changed. If there is code without a note, a claim that has gone out of date, or a test worth suggesting, it sends the agent back once to deal with it. It never changes your app's code by itself, it does not send a test without asking, and you can pause it with one setting.

Most days you will not look at it at all. When you want to, the Bravos app shows the threat model and the tests behind it. For pro users who like to see the background working, `bravos watch` does that in a second window next to the editor.

At the pull request, the gate holds what nobody has dealt with. On the Team plan, tests you have kept can also run every night.

You can read [exactly what autopilot does and does not do](https://www.bugb.io/bravos/autopilot). The Team plan is free to try for 30 days with no card.

A good result is a week in which you forgot it was there, and then one morning when it stopped something you would have shipped.
