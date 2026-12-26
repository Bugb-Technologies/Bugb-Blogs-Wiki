---
title: "How a new developer, or a new agent, learns your security rules"
slug: "how-new-developers-learn-your-security-rules"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We asked the same five questions of one small app, first with only its code and README, then with its reasons written down. The code explained what it does. It could not say which odd things are on purpose."
category: "company"
---

It is day three for a new developer. She finds a line that lets support staff open the orders of every shop. She has done her security training, so she knows what that is. She fixes it, the review is quick because the change looks right, and on Monday the support team cannot help anybody.

She was careful. She was also never told. Most teams teach their security rules by letting people break one and then explaining. A coding agent joins the same way, except that it is new again every morning.

What a newcomer needs is not more reading. It is a short answer, next to the code, to the questions code cannot answer about itself. We tested which questions those are.

## The same app, twice

We wrote a small parcel app, 58 lines in seven files. Shops book parcels, customers track them with a code, and support helps both. It has the README most projects have, with how to start it, how to test it and a line about small pull requests.

Then we made a second copy with the same code and its reasons written down. That took 47 lines. 17 are notes in comments beside the code, 9 are the names those notes use, and 21 are a one page record.

We put five questions to each copy. They are the ones a newcomer asks in week one, if they dare.

| Question | Code and README only | With the reasons written down |
| --- | --- | --- |
| Support can open any shop's order. Is that a bug? | The line is there. Nothing says if it is meant. | Record, "Allowed on purpose" |
| What may I add to the public tracking page? | Shows three fields today. No reason given. | Record, rule R1 |
| What must `orders.js` never lose? | Found, by reading two files | Note above the function |
| What do we send to another company? | Found, by reading `labels.js` | Note above the function |
| An upload can have any number of rows. Does somebody know? | Silence | Note, with a name and an end date |

![Five questions with two columns. With code only two are answered, one is half answered and two are not. With notes all five are answered.](https://www.bugb.io/images/blog/how-new-developers-learn-your-security-rules-five-questions.png "Code is good at what. It is silent about why, and about who agreed.")

Be fair to the code. It answered two questions completely, and it will always be the better source for those. If your app has 58 lines, you do not need a note to find the one place that calls another company. In 58,000 you might.

The three it could not answer have something in common. The answer was never in the code. It was in a conversation.

## The dangerous one is the half answer

Look at the support line again.

```js
if (user.role !== 'support' && order.shop !== user.shop) return null;
```

A newcomer who sees nothing asks. One who sees this does not ask, because it looks like an answer. Either "somebody forgot", and they remove it, or "so support may see everything here", and they copy it into the next screen, where it was never agreed.

Both people read the code correctly.

Here is what the second copy says to anyone who asks about that file.

```text
$ bravos records for src/orders.js
src/orders.js is covered by SDR-0. Read it before changing this file:
...
  R1 (enforced): The public tracking page shows the status, the city and the day. Never a name, a street or a phone number.
  allowed on purpose: Support may open any shop's order, because they answer the phone for every shop (src/orders.js). Nobody else.
```

"Because they answer the phone" stops the first mistake. "Nobody else" stops the second. It is one line and it took a minute to write.

The rule about the tracking page has a reason too, in the record. Tracking codes are printed on the box, and people photograph boxes. Without that, "Hello Priya, your parcel is close" is a lovely idea for a first pull request.

## The risk somebody already accepted

The fifth question is the one that wastes a newcomer's week. They find that an upload has no limit. They write it up well. Then a tired voice says "yes, we know".

If you know, write it where they will look.

```js
/**
 * @exposes #import to #huge-file [low] cwe:CWE-770 -- "One upload could keep everybody waiting. Technical: importOrders(user, csv) splits any number of rows"
 * @accepts #huge-file on #import by meera until 2027-03-31 -- "Twelve shops, all under contract. We look again before we open sign up"
 * @audit #import -- "Decide on a row limit before more shops join"
 */
```

Now the newcomer reads that Meera from product agreed, why, and that the answer runs out in March. In the sample the middle line is a separate commit under her name, and that matters. An agent or a new developer may describe a risk. Only a person who answers for it may accept it. The name in the file is only text, so the commit and its review are the real signature.

This also gives the newcomer something useful to do. In April they can ask.

## What well known projects tell a newcomer

Then we got curious about real projects. On 26 December we took 24 well known web apps whose code is public and read the files they give to a new contributor or to a coding agent, meaning the contributing guide, `AGENTS.md`, `CLAUDE.md` and the Copilot instructions. We searched them for security words and read every line that came up.

![24 projects as squares. Eight name a security rule about their own code, six give general advice, ten say neither.](https://www.bugb.io/images/blog/how-new-developers-learn-your-security-rules-guides.png "We read the front door only. Some of the ten may keep their rules deeper in the docs.")

Eight name a rule you could break in that codebase and nowhere else. They are short, and they are good to copy in style.

- [Outline](https://github.com/outline/outline/blob/main/AGENTS.md) says "Authorize with policies in `server/policies/` before data access."
- [Cal.com](https://github.com/calcom/cal.com/blob/main/AGENTS.md) says "Put permission checks in `page.tsx`, never in `layout.tsx`".
- [Discourse](https://github.com/discourse/discourse/blob/main/AI-AGENTS.md) names the class that decides who may see what, and the call to use for it.

Six more give advice that is true everywhere, like never committing a secret. Fine, but a newcomer knew that already. The other ten say neither, or only where to send a vulnerability report.

Something else stood out. All eight sit in the file written for agents, not in the guide for people. These teams wrote down for machines what their guide for people leaves out. Point your new people at that file too.

## Write yours in an hour

Do not start with a policy. Start with the last person who joined, while they still remember.

1. Ask them what surprised them, what they nearly "fixed", and what they had to ask twice.
2. For each answer pick the right home. If it is about one function, put it above that function. If it is true for the whole app, put it in the record. If it is a risk you live with, it needs a name and a date.
3. Write the reason with a "because" in it. If nobody can finish that sentence, you have found something better than a note. You have found a rule nobody owns.
4. Next time somebody joins, hand them the five questions from the table with your own names in them. Where they get stuck is your next line.

A good first list has five lines, not fifty. Nobody reads fifty in week one, and the five that matter get lost among them.

## Where this falls short

We knew the answers when we asked the questions, and the app is tiny. So this shows where an answer lives. It does not show how much time a team saves, and we will not guess a number.

A note can also be wrong. Code moves and comments stay. The claims about risks can be checked against the code, and a rule can have a test. "Because they answer the phone" cannot be tested by anything. Somebody has to notice when support gets its own tool and the reason is gone.

And a record is only advice until it is approved. Ours still says "draft: not approved yet, so it binds nobody", because no person in the sample has approved it. Have a code owner approve yours in a normal pull request.

If you would like to see what the notes beside the code turn into, start with the [threat model in Bravos](https://www.bugb.io/bravos/threat-model). The new developer can read it on day one, and so can the agent.
