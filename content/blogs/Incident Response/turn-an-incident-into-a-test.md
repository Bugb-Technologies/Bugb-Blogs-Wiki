---
title: "Turn an incident review into a test that stops you next time"
slug: "turn-an-incident-into-a-test"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Action items from an incident review get closed or forgotten. We took a real, published review of pages shown to the wrong people, made one rule, one record and one test from it, then broke the rule six commits later to see what happened."
category: "digital-forensics"
---

The review went well. Nobody was blamed, the timeline was honest, and everybody left with an action item. Four months later some are done, some were moved to another board, and the rest are one line each that nobody can explain any more.

An action item asks somebody to remember. A test does not. So take one sentence from the review, the one that says what must never happen again, and turn it into three small things in the repository. A rule. A record that says why. A test that fails when the rule is broken. The test and its helper took us 45 lines, and six commits later they stopped a change that looked harmless.

You do not need an incident of your own to try this. Borrow one.

## The 52 minutes we borrowed

On 30 March 2026 the hosting company Railway changed a setting at the network that sits in front of its customers' apps. The change was meant to do something else. It also switched caching on for sites that had it off. Their [report](https://blog.railway.com/p/incident-report-march-30-2026-accidental-cdn-caching) is a good one. It says the window was 52 minutes, about 0.05% of the domains with that network switched off were affected, and that answers made for signed in people were stored and may have been shown to somebody else.

A cache keeps a copy of an answer and hands it to the next person who asks for the same address. For a picture that is wonderful. For "my invoices" it is a disaster, because the address is the same for everybody and only the person is different.

Most readers stop at "the host made a mistake". Look at this sentence in the report.

> Origin `Cache-Control` directives were respected where provided

So an app that said, on each private answer, "this is private, do not store it" was fine that morning, and not by luck. An app that said nothing had trusted a setting in somebody else's control panel.

That is the part you can own. You cannot stop your host from having a bad morning. You can stop your app from depending on it.

## Make it happen on your desk

We wrote an invoice app with two customers, Asha and Ben, and a stand-in for the cache in front of it. The stand-in is 15 lines and follows the report. It stores an answer that says nothing about caching, and leaves alone what is marked private. Then three people asked for `/invoices`, one after the other.

```text
no cache in front
Asha    200       Lighthouse Bakery 4200
Ben     200       North Pier Cafe 310
nobody  401       Please sign in

cache in front switched on
Asha    200 MISS  Lighthouse Bakery 4200
Ben     200 HIT   Lighthouse Bakery 4200
nobody  200 HIT   Lighthouse Bakery 4200
```

Read the last line again. Somebody who never signed in got a customer's invoices with a cheerful 200. The app's own check is correct. It was never asked.

![Animation. Asha asks for her invoices and the cache keeps the page. Ben asks for the same address and gets Asha's invoices, and the app is never asked. When the app says private, the cache keeps nothing and Ben sees his own.](https://www.bugb.io/images/blog/turn-an-incident-into-a-test-cache.gif "The app's sign in check works. In the first half nobody reaches it.")

This step is the one reviews skip. If you cannot make the incident happen again in a small way, you do not yet know what caused it, and your action item is a guess.

## One rule, in words a new colleague can use

The first rule everybody writes is "caching must be off for private pages". It is a wish about a setting, and it is what those customers already had.

Ours says who has to act and when it is done.

> An answer that depends on who is asking says so itself, with Cache-Control private and no-store.

No product name, no address, nothing about March. It covers the page somebody will add next year.

Then the record. We used a security decision record, a short text file that lives beside the code. `bravos records new --app` writes the empty one, and this is the part we filled in.

```markdown
## Always and never
- R1 enforced: An answer that depends on who is asking says so itself, with Cache-Control private and no-store.

Why: on 30 March 2026 a hosting company switched a cache on by mistake for 52 minutes. Answers that said nothing were stored and could be shown to other people. Answers that spoke for themselves were respected.
https://blog.railway.com/p/incident-report-march-30-2026-accidental-cdn-caching
```

The why is not decoration. In a year somebody will find this rule in the way of a faster page. Without the reason they will delete it, and they will be sensible to do so.

## A test that does not trust the setting

The obvious test looks for the header. It would pass on the page you remembered and never look at the one you forgot. Ours plays the incident instead.

```js
test('the cache is really on', async () => {
  await ask('/style.css', '');
  assert.equal((await ask('/style.css', '')).hit, true);
});

for (const [path, route] of Object.entries(routes)) {
  if (route.open) continue;
  test(`${path} is never shown to the next visitor`, async () => {
    const asha = await ask(path, 'token-asha');
    assert.match(asha.body, /Lighthouse Bakery/, 'Asha must see her own data, or this test proves nothing');
    for (const token of ['token-ben', '']) assert.doesNotMatch((await ask(path, token)).body, /Lighthouse Bakery/);
  });
}
```

Three details carry the weight.

**It proves the cache is on.** If the stand-in stopped storing, every other test would pass and mean nothing. So the first test asks for a stylesheet twice and demands a copy.

**It proves Asha sees her own page.** An app that is broken for everybody also never leaks.

**It walks the app's own list of addresses.** Nobody has to remember to add the new one.

On the app as it was, both private pages failed. The fix was one line in the one place where answers leave.

```diff
-  res.writeHead(200).end(route.show(me));
+  res.writeHead(200, route.open ? {} : PRIVATE).end(route.show(me));
```

We also noted the risk above that function with GuardLink and recorded the test result. Now `bravos rules`, which is free and only reads, lists the rule with its state.

```text
proven to hold               SDR-0 R1  An answer that depends on who is asking says so itself, with Cache-Control private and no-store.  [draft]
```

"Draft" is there because no person had approved the record. That is right. A tool should not approve your rules.

## Six commits later

Then we did ordinary work, with the tests set to run before each push. Totals with two decimals. A friendlier greeting. A new page for receipts, which the test picked up by itself and went from three checks to four. Bigger text. A better message for a wrong address. All five went through.

The sixth had a perfectly good reason. The commit message was "Keep the account page for a minute, it is slow".

```diff
-  '/account': { show: (me) => ...
+  '/account': { keep: 'max-age=60', show: (me) => ...
```

A second small edit, in the one place where answers leave, sent that value instead of the private one. The push did not go out.

```text
not ok 4 - /account is never shown to the next visitor
Push stopped. Read SDR-0 R1 before you change the test.
error: failed to push some refs to '../remote.git'
```

![The path from the review to the rule, the record and the test. Below, six squares for six changes. Five are green and were pushed, the sixth is red and was stopped.](https://www.bugb.io/images/blog/turn-an-incident-into-a-test-path.png "Nobody had to remember the incident on the day it mattered.")

At the same moment `bravos rules` changed its mind about the rule. It no longer said "proven to hold". It said "retest due", because the code under it was not the code that had been tested.

The person who wrote that change did nothing silly. They were never at the review. That is the whole point of the exercise.

## The surprise was in our own rule

There is a decent way to do what the sixth commit wanted. `private, max-age=60` lets the visitor's own browser keep the page and tells a shared cache to stay out. We tried it, and the test passed.

But the record says `no-store`, and this change does store something, in the browser. So the test and the sentence disagree. Somebody has to choose. Is a page kept for a minute on a shared computer fine for this product, or not? A test cannot answer that and an agent should not. A person changes the record or refuses the change, and either way the decision is written down this time.

## What this does not do

The stand-in is our reading of one paragraph. It is not Railway's network and it knows nothing about yours, which may have special rules for some paths. After a change at the edge, ask the real address as two people as well.

It covers one cause. A real review also has items no test can hold, like calling customers sooner. Keep those as tasks with a name and a date.

And a local hook can be skipped with one flag. Run the same test on the pull request, where it cannot be skipped quietly.

## Try it with your last one

Open your last incident review, or the Railway one. Find the sentence that starts with "this happened because". Write down the opposite as a rule, one line, with no product name in it. Then write the smallest thing that would have failed that day. If you get stuck on the second part, the review is not finished.

If you want your coding agent to read these rules at the start of every session, that is what [security decision records in Bravos](https://www.bugb.io/bravos/security-decision-records) are for.
