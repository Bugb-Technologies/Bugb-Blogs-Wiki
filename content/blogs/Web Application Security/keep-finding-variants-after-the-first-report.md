---
title: "One vulnerability report, three holes: keep finding the variants"
slug: "keep-finding-variants-after-the-first-report"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A report names one address. The same mistake sits in two more, and next month somebody will write a fourth. How we turned one report into a test, the test into a rule and the rule into a check on every change, and what each step missed."
category: "web-security"
---

A report says that a person who may only look at a board can rename it. You add one check to the rename page and close the ticket. On Thursday the same finder writes again. "Archive has it too."

Fix the family, not the address. First turn the proof from the report into a test. Then ask the same question of every address in the app, which finds the siblings this week. Then write a rule that makes every new address answer the question before it is merged, which finds next month's.

We did all three on a small app. No step found everything, and each had a blind side of its own. You will want at least two of them.

The habit pays, because attackers look for siblings as well. Google's security team [looked at the holes attackers were caught using in 2022](https://security.googleblog.com/2023/07/the-ups-and-downs-of-0-days-year-in.html) before a fix existed. 17 of the 41 were variants of something already reported.

## The app and the report

Bench is a planning board for workshops, written for this post. Mira is an editor. Theo is a viewer, so he may look and nothing else. There are five ways to change a board.

| Address | What it does |
| --- | --- |
| `POST /boards/:id/rename` | the one in the report |
| `POST /boards/:id/archive` | puts the board away |
| `POST /boards/:id/import` | adds cards from a list |
| `POST /boards/:id/notes` | adds a remark |
| `DELETE /boards/:id` | removes the board |

Two of the other four have the same hole. One looks as if it had it, and does not. Try to guess before you read on.

![Six steps over the same list of routes. The report finds rename. The same question on every route also finds archive and import. A rule that hunts the bad line misses import. After the fix every route says who may use it. A new cover route is stopped by the rule, and a new restore route is found by the route test.](https://www.bugb.io/images/blog/keep-finding-variants-after-the-first-report-steps.gif "No single step sees everything. Two of them together come close.")

## Step 1. The report becomes a test

Before you touch the code, repeat the report. Our test signs in as Theo, renames the board, and then lets Mira look at the name.

```
200, "Spring orders" is now "Theo was here"
```

Confirmed. This test will tell us whether the fix works and whether it stays. It knows about exactly one address, though, and that is where most teams stop.

**Found so far.** Rename.

## Step 2. The same question, for every address

The report is really a sentence. A viewer changes nothing. Rename is only one place where that sentence is false.

So the second test does not name an address at all. It asks the app for its list of routes, calls each one as Theo, and compares the whole database before and after.

```js
for (const { route } of boards.stack.filter((l) => l.route)) {
  for (const method of Object.keys(route.methods)) {
    test(`${method.toUpperCase()} ${route.path}`, async () => {
      const before = everything();
      // ... call the route as Theo ...
      assert.equal(everything(), before);
    });
  }
}
```

The first run marked rename, archive and notes, and passed import. We nearly believed it. Then we saw that the test had sent an empty body. Import had nothing to import, so nothing changed. With a small body in place, import failed as well.

```
✔ GET /boards/:id
✖ POST /boards/:id/rename
✖ POST /boards/:id/archive
✖ POST /boards/:id/import
✖ POST /boards/:id/notes
✔ DELETE /boards/:id
```

A test that walks every door still has to push hard enough to open it.

Now look at notes. A viewer can write one, so by our sentence it is a hole. It is not. A customer who only looks at a board should be able to say what is wrong with it. That is a decision about the product, and no tool can take it. We asked, got the answer, and wrote it as a comment beside the roles, so that nobody has to ask again.

**Found so far.** Rename, archive, import. All three siblings, in under a second. Now look in your logs for viewers who used any of the three, not only the one in the report.

## Step 3. The test becomes a rule, and the first rule is wrong

A test needs a running app. A rule reads the source, so it can speak while the code is being written. We used Semgrep, a free tool that finds code by its shape.

The obvious rule describes the mistake. Find a route that writes to the database and never asks for an editor.

```
src/boards.js:12  boards.post('/boards/:id/rename', ...
src/boards.js:17  boards.post('/boards/:id/archive', ...
src/boards.js:27  boards.post('/boards/:id/notes', ...
```

Two real ones, one that is allowed, and import is missing. Import calls `addCards()`, and that function writes to the database from another file. The rule reads one route at a time, so it never saw the write.

You could follow the call. We asked the Bravos code graph, part of the Team plan, which addresses reach `addCards`, and it answered `POST /boards/:id/import` straight away. For "who ends up in this function" that is the right tool. For next month's code we wanted something simpler, because a rule that hunts for bad lines must know every way to write a bad line.

So we turned it around.

![Two rules compared. The one that hunts the bad line gets rename and archive right, marks notes that are allowed on purpose, and misses import. The one that demands an answer stops all six old routes and none of the fixed ones, but misses a route that says the wrong thing.](https://www.bugb.io/images/blog/keep-finding-variants-after-the-first-report-two-rules.png "The second rule does not need to know what a bad line looks like.")

## Step 4. Make every route answer

The old code had one check for members and another for editors, and forgetting the second looked perfectly normal. The fix is one word that every route has to say.

```diff
-boards.post('/boards/:id/rename', member, (req, res) => {
+boards.post('/boards/:id/rename', may('edit'), (req, res) => {
-boards.post('/boards/:id/import', member, (req, res) => {
+boards.post('/boards/:id/import', may('edit'), (req, res) => {
-boards.post('/boards/:id/notes', member, (req, res) => {
+boards.post('/boards/:id/notes', may('note'), (req, res) => {
```

And the rule asks for that word.

```yaml
rules:
  - id: route-does-not-say-who
    languages: [javascript]
    severity: ERROR
    message: Say who may use this route with may('...')
    patterns:
      - pattern: $R.$VERB($PATH, ..., ($REQ, $RES) => { ... })
      - metavariable-regex: { metavariable: $VERB, regex: ^(get|post|put|patch|delete|all)$ }
      - pattern-not: $R.$VERB($PATH, ..., may("..."), ...)
```

On the old code it stopped all six routes, the harmless read included. On the fixed code it stopped none. It does not know what the mistake looks like, and it does not need to. A route that keeps quiet is the mistake.

The test from step 1 now says refuted, so Theo can no longer rename. The test from step 2 passes on every route it checks. Notes are on its short list of agreed exceptions.

## Next month

Rules earn their place on code that does not exist yet. So we played two colleagues in a hurry.

The first adds a cover picture and forgets to say who may set it.

```js
boards.post('/boards/:id/cover', (req, res) => {
```

The walking test **passed**. It sends a name, a body and a list, and this route wanted a field called `emoji`, so nothing changed. The rule stopped it with one line. "Say who may use this route."

The second adds a way to bring back an archived board, and says the wrong thing.

```js
boards.get('/boards/:id/restore', may('look'), (req, res) => {
```

A route that changes data, marked as looking. The rule was happy, because the word was there. The test passed too. The board in the test was not archived, so restoring it changed nothing. When we started the test from an archived board, it failed as it should.

| | Report's test | Every route | Bad line rule | Must answer rule |
| --- | --- | --- | --- | --- |
| rename | found | found | found | found |
| archive | | found | found | found |
| import | | found, with a body | missed | found |
| cover, later | | missed | not run | found |
| restore, later | | found, with the right data | not run | missed |

No column is full. The last two rows are why we keep two checks and not one. The rule catches the route that says nothing. The test catches the route that lies.

## Put it on every change

Both checks run in seconds and need no secrets, so they belong where every change passes.

```
node --test security/*.test.js
semgrep --metrics=off --error --config rules/ src
```

If a coding agent writes your routes, tell it the sentence in its instructions as well. A viewer changes nothing, and every route says who may use it. When a check goes red, the agent can read the message and fix the route before you open the change.

NIST, the American standards body, has a line for this in its [framework for secure software](https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-218/ver1/json/NIST_SP800-218_ver1_catalog.json). Review the software for similar vulnerabilities, it says, "and proactively fix them rather than waiting for external reports."

## Where this stops

A sentence like "a viewer changes nothing" finds one family. The next report will be about another, and it needs its own sentence. The test only sees routes in this app, not the job that runs at night or the import from a partner. And a rule is only as good as the word it asks for. If `may('look')` is easier to type than to think about, people will type it. That is what the test is for.

If the second report turns out to be the same bug in a new coat, [the fix can tell you that](https://www.bugb.io/blogs/two-vulnerability-reports-one-bug).

## Ten minutes, today

Take your last fixed report and write it as a sentence without an address in it. Then list your routes and read that sentence against each one. You need no tool for that, and it is how we would find the first sibling.

To ask which addresses reach a function without reading every file, [see the Bravos code graph](https://www.bugb.io/bravos/code-graph) on the Team plan. Your coding agent can ask it too, in the middle of a change.
