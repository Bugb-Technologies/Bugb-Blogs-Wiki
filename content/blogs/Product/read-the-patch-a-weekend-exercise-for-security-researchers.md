---
title: "Read the patch: a weekend exercise for security researchers"
slug: "read-the-patch-a-weekend-exercise-for-security-researchers"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Take a small package with an old, fixed CVE. Install the version before and the version after, write the test that tells them apart, then ask what the fix forgot. We did it with minimist, and the answer was a second CVE."
category: "research"
---

On 10 March 2020 the author of minimist, a tiny npm package that reads command line options, sat down to close a security hole. The first fix went out at 18:37 UTC. The second went out at 19:08. Then two quiet years, and in March 2022 a third fix, for the same few lines, with a new CVE.

Nobody was sloppy. Each fix closed the attack it was written for. Then somebody asked a better question.

You can learn to ask that question in a weekend, for free and without touching anybody's server. Take a small package with an old CVE that has been fixed. Install the version before the fix and the version after. Read the difference. Write one test that says yes to the old one and no to the new one. Then ask what the fix did not think of, and check yourself against history.

![Three attacks on minimist by version. In 1.2.0 all three get in. Version 1.2.2 stops the first, 1.2.3 the second, and 1.2.6, two years later, the third.](https://www.bugb.io/images/blog/read-the-patch-a-weekend-exercise-for-security-researchers-three-ways.gif "We ran every attack against every version. Dates are from the npm registry.")

## Friday evening: both versions in one folder

npm can install the same package several times under different names. Make an empty folder and type this.

```sh
npm init -y
npm install old@npm:minimist@1.2.0 one@npm:minimist@1.2.2 \
            mid@npm:minimist@1.2.5 new@npm:minimist@1.2.6
```

npm will complain about known holes. For once, that is what you came for.

Now read [the first advisory](https://github.com/advisories/GHSA-vh95-rmgr-6w4m), and only that one. It says that minimist could be tricked into changing `Object.prototype`. It names 1.2.3 as the fixed version. We start one release earlier, with 1.2.2, because that was the first try.

If that is new to you, think of the notice board in the hall of an apartment house. Every object in JavaScript lives in a flat, and when it does not find something at home it looks at the board. Whoever can write on the board changes what everybody reads. The trouble is called prototype pollution.

So the fear in one sentence is this. A command line option must never write on the shared board.

## Saturday morning: the test before the diff

Write the test before you read the fix. If you read the fix first, you will write a test for the fix.

```js
// try.js
const parse = require(process.argv[2]);
parse([process.argv[3]]);
console.log('{}.x =', {}.x);
```

It gives minimist one option and then looks at a brand new object that has nothing to do with it. That object should know nothing.

```text
$ node try.js old --__proto__.x=1
{}.x = 1
$ node try.js one --__proto__.x=1
{}.x = undefined
```

Yes on the old version, no on the fixed one. That is all a good test is, so enjoy it for a minute.

## Saturday afternoon: one line of patch

Get the code of both versions and compare them. The first fix is a single line in `index.js`.

```diff
         keys.slice(0,-1).forEach(function (key) {
             if (o[key] === undefined) o[key] = {};
+            if (o[key] === {}.__proto__) o[key] = {};
             o = o[key];
         });
```

The code walks down the option name one word at a time. For `--a.b.c=1` it goes to `a`, then to `b`, then writes `c`. The new line says that if a step lands on the shared board, put a fresh empty object there instead.

Now close the laptop and take a walk. "Is this line right" is a dull question. Take these three with you. Does the swap always work? What about the last word of the walk, which the line never looks at? And are there other boards, for lists, for text, for functions?

## Sunday: check yourself against history

The author found the first gap in half an hour. There is a commit called "more failing proto pollution tests", and four minutes later one that begins "even more aggressive checks". Read [the change from 1.2.2 to 1.2.3](https://github.com/minimistjs/minimist/compare/v1.2.2...v1.2.3) and see how much of it you guessed.

There is a second road to the same board, `constructor.prototype`, and on version 1.2.2 it still works.

```text
$ node try.js one --constructor.prototype.x=1
{}.x = 1
$ node try.js mid --constructor.prototype.x=1
{}.x = undefined
```

We first thought that the new line did not know this road. Then we put two prints into a copy of 1.2.2, and got a much better story.

```text
guard fired on prototype
still the shared board: true
{}.x = 1
```

The line recognised the board. It tried to swap it for an empty object. But on that road the slot is read only, and outside strict mode JavaScript ignores such a write without a word. The guard shouted, nobody moved, and the walk went on.

Version 1.2.3 refuses the word `__proto__` anywhere, looks once more just before it writes, and knows four boards, for objects, numbers, texts and lists. Functions have a board as well. It is not among the four.

That was [CVE-2021-44906](https://github.com/advisories/GHSA-xvch-5gv4-984h), closed in version 1.2.6. An option such as `--_.concat.constructor.prototype.x=1` walks from a list to one of its functions, and from there to the board that all functions share.

## The surprise in our own test

We ran that third attack on version 1.2.5, the one that is known to be broken. Our test said this.

```text
$ node try.js mid --_.concat.constructor.prototype.x=1
{}.x = undefined
```

All clear. And wrong. The attack worked, and our test was looking at the other wall. A plain object does not read the functions' board. We saved a copy as `wide.js` that looks at a fresh function too.

```text
$ node wide.js mid --_.concat.constructor.prototype.x=1
{}.x = undefined   function.x = 1
$ node wide.js new --_.concat.constructor.prototype.x=1
{}.x = undefined   function.x = undefined
```

![One attack on minimist 1.2.5 seen from two places. A plain object reads undefined and the test passes. A function reads 1, because every function now has the new value.](https://www.bugb.io/images/blog/read-the-patch-a-weekend-exercise-for-security-researchers-where-you-look.png "A green test tells you about the place it looks at.")

This is the most useful thing the weekend taught us. The fix had a blind spot, and the test we wrote to check it had exactly the same one, because we had learned the problem from the same advisory.

## Four questions that find what a fix missed

They came out of this one package, and they work on most others.

| Ask | In minimist it was |
| --- | --- |
| When the check fires, does the repair really happen? | The swap was silently ignored on one of the two roads |
| Which other kinds of value can take this road? | Objects, numbers, texts and lists were checked, functions were not |
| Which step is not covered? | The first fix looked at every word except the last |
| Does my test look where the harm would land? | Ours did not |

There is a fifth one for apps rather than packages. Who else calls this? A check that sits in one page does nothing for the export button beside it.

## You would be in good company

Fixes that fall short are not rare trivia, and people have started to write them down. We searched the reviewed advisories in the [GitHub Advisory Database](https://github.com/github/advisory-database) on 26 December and counted the ones whose own text says that an earlier fix was incomplete or was bypassed.

![Bars per year. 2020 to 2025 stay between 0.4 and 1.2 percent. In 2026 it is 2.6 percent, 335 of 12,858 advisories.](https://www.bugb.io/images/blog/read-the-patch-a-weekend-exercise-for-security-researchers-incomplete.png "A count of what advisories say about themselves, so the real number is higher.")

In 2025 it was 17. In 2026 it is 335, in 204 different packages. This does not prove that fixes got worse. Advisories are longer now, and longer texts say more about the past. We checked 40 of the 335 by hand, and at least 38 really describe a fix that fell short.

In [another post](https://www.bugb.io/blogs/the-patch-is-in-now-attack-it-again) you will meet the number 307 for the same year. That search used a slightly different list of phrases and kept only advisories that also name the earlier hole. Most of the cases are the same ones.

It does show where a careful reader is useful. The [CVE rules](https://www.cve.org/ResourcesSupport/AllResources/CNARules) allow a new number for what an incomplete fix leaves open.

Three more pairs for other weekends, all old and all fixed. Read the first advisory, guess, then open the second.

| Package | First hole | What the fix missed |
| --- | --- | --- |
| PyYAML | [CVE-2017-18342](https://github.com/advisories/GHSA-rprw-h62v-c2w7) | [CVE-2019-20477](https://github.com/advisories/GHSA-3pqx-4fqf-j49f) |
| PyYAML | [CVE-2020-1747](https://github.com/advisories/GHSA-6757-jp84-gxfx) | [CVE-2020-14343](https://github.com/advisories/GHSA-8q59-q68h-6hv4) |
| set-value | [CVE-2019-10747](https://github.com/advisories/GHSA-4g88-fppr-53pp) | [CVE-2021-23440](https://github.com/advisories/GHSA-4jqc-8m5r-9rpr) |

## What this exercise is not

It is practice on history. You know there was a hole, which is the biggest hint there is, and real code gives you no such hint. A reproduction on your laptop also says nothing about whether an app that uses the package is in danger. Most apps never let a stranger choose their command line.

One rule, please. Stay with old versions, on your own machine. If a guess of yours ever works on a version people should be using today, the exercise is over. Do not post it and do not try it on anybody's app. Write to the maintainer in private, with [a report they can act on](https://www.bugb.io/blogs/a-vulnerability-report-maintainers-thank-you-for).

No weekend free? The first two blocks of this post take ten minutes, and you will have written a test that tells a broken version from a fixed one.

Keep the test, too. Its value starts on the day somebody tidies up that code. That idea, a small readable file that proves a hole is there and later proves that it is gone, is what we built [CERT-X-GEN](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md#installation) around.
