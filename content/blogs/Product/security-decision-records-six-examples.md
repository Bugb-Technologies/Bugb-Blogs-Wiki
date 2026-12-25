---
title: "Six decisions your team made and nobody wrote down"
slug: "security-decision-records-six-examples"
date: "2026-12-25"
author: "BugB Security Team"
authorTitle: "Security Researchers"
excerpt: "What a security decision record looks like in real life. Six examples with the rule, the change that breaks it, and the test that proves it still holds."
category: "company"
---

Ask your team who may export every customer's data, and watch the room.

Somebody says only admins. Somebody else says finance can too, since last spring. A third person remembers that support asked for it and was told no. They are all describing a decision that was really made. It just isn't written anywhere, so it lives in three heads in three versions.

For years that worked, because the person who changed the code was usually the person who remembered. Now an AI agent changes the code, and it was not on that call.

A security decision record is the smallest thing that fixes this. It is one short page for one part of your app. It says what the part does, what must always be true, what must never happen, what is allowed on purpose, and what would hurt most. A named person approves it. That is all.

It is a cousin of the architecture decision record that many teams already keep. The difference is that this one makes promises about security, and a promise can be tested.

Below are six examples. The companies are made up. Where we built the mistake and tested it ourselves, we say so and link to it.

![One approved page leads to three moments. The agent reads it before the edit, the change is compared with it at the pull request, and a test tries the forbidden thing on the running app.](https://www.bugb.io/images/blog/one-page-three-moments.png "You write the page once. It is used at three moments.")

## 1. The export button

**Always.** A person exports records from their own company only.
**Never.** An export runs without a line in the activity log.
**Allowed on purpose.** The finance lead can export all invoices.

**The change that breaks it.** Somebody asks for an export of the filtered list. The filter arrives from the browser, and so does the company number.

**The test.** Sign in as a customer of company two. Ask for the export with company one in the address. It passes when nothing of company one comes back.

Why the third line matters. Without it, every scanner and every new colleague will report the finance export as a hole, again and again, until somebody switches off the warnings. Writing down what is allowed is half the value.

## 2. The support screen

**Always.** Support staff see an invoice only while a ticket for that customer is open.
**Never.** Support staff can download it.

**The change that breaks it.** The screen is rebuilt with a shared component, and the shared component comes with a download button.

**The test.** Sign in as support with an open ticket. The page opens. The file does not. Close the ticket, and the page is gone too.

Nothing here is a bug in the normal sense. The new component is clean code. It only breaks an agreement, and no tool can see a broken agreement that nobody told it about.

## 3. The payment message

**Always.** An order is marked as paid only after a message that is signed by the payment company.
**Never.** The amount is taken from the browser.

**The change that breaks it.** A developer simplifies the code that receives the message and reads its content directly. We [built this one](https://www.bugb.io/compliance/pci-dss-penetration-testing) and sent it a message from a stranger with no signature. The order was marked as paid.

**The test.** Three messages. A real one, one without a signature and one with a false signature. Only the first may change the order.

This hole hides well because everybody tests with a real payment, and with a real payment it works.

## 4. The tool you gave the agent

**Always.** A tool called by an agent acts only for the person the agent works for.
**Never.** A tool that deletes something runs on a read only token.

**The change that breaks it.** A new tool that takes an id. The server checks the token and everybody relaxes. The tool itself never asks whose record the id belongs to.

**The test.** Use Ben's agent to ask for Ana's note. Then read the words of the answer, because a tool that refuses still answers with the number for success. We explain that trap in [our guide to testing MCP servers](https://www.bugb.io/solutions/mcp-server-security-testing).

## 5. The address the customer types

**Always.** Our server fetches from public addresses only.
**Never.** The error text from that fetch is shown to the customer.

**The change that breaks it.** A new integration that also lets people type an address, written by somebody who does not know the old one had a check.

**The test.** Point it at your own machine and at the address where cloud servers keep their keys. Both are refused, and the message says nothing about why.

## 6. The new teammate's laptop

**Always.** Code that touches customer records can be tested with made up data.
**Never.** A real customer file is used in a test.
**What would hurt us most.** A copy of the live database on a laptop, in reach of an agent that can run commands.

**The change that breaks it.** A script that "just loads yesterday's backup" to make a bug easier to repeat.

**The test.** Search the repository and the scripts for the live address. This one is not an attack at all. Records are allowed to be boring.

## What makes a record work

Six habits make the difference between a page people use and a page people forget.

**Keep it to one page.** If the agent has to read twelve pages before a small edit, it will skim, and so will you.

**Write results, not methods.** "A person sees their own company only" survives a rebuild. "We call `checkCompany()` in the controller" does not.

**A person approves it.** Your agent may write a draft. It may not approve its own rules. In Bravos a record becomes binding when a code owner approves the pull request that brings it in, and an agent can never do that step.

**Never invent the rule from the code.** The code shows what happens today. It cannot show what was meant. If an agent reads the export code and writes "anyone can export everything" as the rule, it has just turned a hole into a policy.

**Give exceptions an end date.** Every rule will be broken for a good reason one day. Let a person sign for it, say why and until when. An exception without a date is a new rule that nobody agreed to.

**Attach a test.** A rule without a test is a wish. It does not have to be clever. It has to try the forbidden thing and get refused.

## Where to begin

Do not start with a template and forty modules. Start with the question from the top of this article. Who may export every customer's data? Get the people who know into a room for fifteen minutes and write down what they agree on. If they do not agree, you just had the most useful meeting of the month.

Bravos gives these records a place beside the code. The first time an agent edits a file that a record covers, the edit is refused once and the agent is shown the page. If a pull request breaks an approved rule, it is held until the code is fixed or a person signs an exception. Your team writes the page from the command line and can open it next to the threat model in the Bravos app or the dashboard. The agent reads it inside the editor or terminal where it already works. [See what a record looks like](https://www.bugb.io/bravos/security-decision-records). Writing records for each part of your app is on the Team plan, which you can try for 30 days with no card.
