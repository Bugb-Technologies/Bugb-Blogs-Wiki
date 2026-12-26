---
title: "Zero day in the news: what to do in the first hour, rehearsed"
slug: "zero-day-the-first-hour"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A library you use is in the headlines. We rehearsed the first hour on four small services with an old, fixed hole. Every command, every time, and the three times our lockfiles were wrong."
category: "digital-forensics"
---

A message arrives with a link and four words. "Are we affected by this?" It is from your boss, or your biggest customer, and it is about a library you have never installed on purpose.

You can answer in an hour if you ask four questions in this order. Do we have it? Does our code do the thing that hurts? Who can knock on that door? And what does the running copy say when we ask it? Then you hold the door, patch, restart and ask again.

![Four boxes from top to bottom. Do we have it, does our code do the thing that hurts, who can knock, and ask the running copy. From the last one, two answers. It stops, so hold the door, patch, restart and ask again. It answers, so write down why and patch this week.](https://www.bugb.io/images/blog/zero-day-the-first-hour-questions.png "The third question needs a person. The other three have a command.")

The commands are quick. All of ours together took 56 seconds of machine time on four small services. The hour goes into knowing where to point them, and that is why you should rehearse.

## The rehearsal

We picked an old hole that everybody can study. [CVE-2022-24999](https://github.com/advisories/GHSA-hrpp-h998-j3pp) is in `qs`, the small library that turns `?status=paid` into something a Node.js program can read. Most teams never chose it. It comes inside Express.

One strange web address makes `qs` build a fake list that claims to have a hundred million entries. A program that reads such a list is busy until it is done, and a Node.js program that is busy answers nobody.

We made four tiny services, the way a real company has them.

- `orders-api` runs Express 4.17.1.
- `partner-hooks` runs the same, and receives forms from partners.
- `reports` was updated, and also carries an old library called `request`.
- `invoices-old` is one built file that somebody committed long ago. Its package list is empty.

## Minutes 0 to 15. Do we have it?

Do not wait for your scanner to turn red. The repaired `qs` was on npm on 11 January 2022. GitHub's advisory came out on 27 November, 320 days later. A tool that reads advisories had nothing to say in between.

So look in three places, because each one misses something.

**The lockfiles.** The advisory exists as a small JSON file with the bad version ranges in it. We compared it with every lockfile at once, using the short script at the end.

```text
$ node who-has.mjs advisory.json services
AFFECTED orders-api     qs 6.7.0
AFFECTED partner-hooks  qs 6.7.0
fine     reports        body-parser/qs 6.11.0
fine     reports        express/qs 6.11.0
AFFECTED reports        qs 6.5.2
```

Look at `reports`. Three copies, two fine and one not. Somebody who checked only Express would have said no.

**The built files.** `npm ls qs` in `invoices-old` prints `(empty)`. That is true and useless, because the library was baked into the file. Search for a word that survives baking, such as the name of an option.

```text
$ grep -rl --include=*.js strictNullHandling . --exclude-dir=node_modules
./invoices-old/dist/server.js
```

**The running programs.** Ask the machine, not the repository. On Linux, `readlink /proc/<pid>/cwd` tells you which folder a process runs from, and the version is in that folder. Keep the answer, it will matter later.

## Minutes 15 to 25. Does our code do the thing that hurts?

The headline says "one request takes down your server". We sent that request to `/orders` and it answered in two milliseconds. We sent the same thing to `/search` and it was gone for about ten seconds.

The difference is one habit in the code.

```js
o.status === req.query.status                 // answers at once
`${o.id} ${o.city}`.includes(`${req.query.q}`)  // stops the service
```

The fake list does no harm while it lies there. It hurts when something turns it into text. We tried nine ordinary uses of a value from the address.

| What the code does with the value | Time taken |
| --- | --- |
| `value === 'paid'` | 0 ms |
| `value == 'paid'` | 3,728 ms |
| puts it in a sentence or a log line | 3,411 ms |
| `value.includes('a')` | 2,835 ms |
| `value.map(...)` | 1,991 ms |
| uses it as a key, `prices[value]` | 4,042 ms |
| `JSON.stringify(value)` | 0 ms |
| `console.log(value)` | 0 ms |
| `value.toLowerCase()` | an error, at once |

Two equal signs or three. Nobody writes that in an advisory, and it is why "we have it" and "it hurts us" are separate questions. It is also a reason not to feel safe. Your next log line can change the answer.

## Minutes 25 to 30. Who can knock?

This one needs a person who knows the product. `orders-api` faces the whole internet. `partner-hooks` faces a few partners with a contract. `reports` faces your own office, and its bad copy of `qs` only handles addresses for outgoing calls, so no stranger's text ever reaches it.

Write one line for each service. You will paste it into the answer to your boss.

## Minutes 30 to 40. Ask the running copy

Reading gives you a suspicion. One request gives you a fact. We wrote a small test that sends a normal request three times, then the bad one twice, and says "confirmed" only when the bad one is ten times slower both times. It claims ten million entries and not a hundred million, so it hurts the test copy as little as possible.

```text
$ bravos-cxg scan --no-author --scope 127.0.0.1:27611 --templates security/qs-hang.py
  confirmed  qs-hang-cve-2022-24999 → 127.0.0.1
```

Three of our four services said confirmed. `reports` was refuted, as we hoped. All four took ten seconds together.

Run this on a copy, never on the live service, because it works. While the full size attack was running, we asked `orders-api` a harmless question, "are you healthy?". It normally answers in a few milliseconds. The answer took 9.6 seconds.

## Minutes 40 to 60. Hold the door, patch, ask again

![Four services after each step. At first three stop. Holding the first door leaves two, the second door leaves one. With the door off and the files patched but not restarted, three stop again. After a restart one is left, and after rebuilding the old bundle none.](https://www.bugb.io/images/blog/zero-day-the-first-hour-rehearsal.gif "The same test, run after every step. The door was taken off again before the patch, to see what the patch does alone.")

**Holding the door.** Express can read addresses with a simpler parser that never makes lists. That is one line, `app.set('query parser', 'simple')`. We added it to both services and expected to be done. `orders-api` held, and `partner-hooks` still stopped, because forms go through the same library by another way. It needed `express.urlencoded({ extended: false })` as well. The price is that addresses like `?filter[status]=paid` no longer work, so tell the people who use them.

**Patching.** The obvious command does nothing.

```text
$ npm update qs
up to date, audited 51 packages in 1s
```

Express 4.17.1 asks for exactly `qs` 6.7.0, so npm keeps it. In the first hour, the smallest change is to overrule that and move nothing else.

```text
$ npm pkg set overrides.qs=6.7.3 && npm install
changed 1 package, and audited 51 packages in 2s
```

A newer Express is the proper repair, and it can wait for tomorrow's tests.

**Asking again.** Here is where we were caught. Both lockfiles clean. Both folders clean. The version check on the running programs from minute ten now said 6.7.3. And the test said confirmed on the same three services.

A Node.js program loads its libraries when it starts. We had patched the disk, and the program in memory was still the old one. After a restart, two of the three came back as refuted.

The last one was `invoices-old`. Its lockfile never had anything to report and it still stopped, because nobody rebuilds a file they forgot about. We rebuilt it from its source, and then all four said refuted.

So the lockfiles were wrong about us three times. Once about the baked copy, once about the program in memory, and once in the other direction, because `reports` was marked affected and no stranger could reach it.

## Print this

1. **Write down the time** and one name. That person decides, the others look.
2. **Have it?** Lockfiles, built files, running programs. Also container images and that one server nobody owns.
3. **Hurts us?** Find the exact thing in the code that triggers it. Read the fix if there is one, it shows you the trigger.
4. **Who can knock?** One line for each service.
5. **Ask a copy.** An honest request first, then the bad one.
6. **Hold the door** and test it. Look for the second way in.
7. **Patch, restart, rebuild.** Test the running copy, not the file.
8. **Keep the test** in the repository. The next upgrade can bring the old version back.
9. **Answer your boss** with four lines. Where we have it, where it hurt, what is closed, what we do not know yet.

To practise in ten minutes, take steps 2 and 3 with this same old hole. Run `npm ls qs` in your own project, then search it for places that put a value from `req.query` into text.

## What a rehearsal does not give you

We knew the answer before we started. In a true zero day there may be no fixed version, no list of bad ranges and no public example, and then step 6 is all you have for days. [Holding a door while you wait](https://www.bugb.io/blogs/hold-the-door-while-you-wait-for-a-patch) has its own traps. Four services on one machine are also much easier than forty on a cluster. And none of this tells you whether somebody used the hole last week. For that you need your logs, which is a different and longer job.

### who-has.mjs, the lockfile script

```js
// node who-has.mjs advisory.json folder
import fs from 'fs'; import { execSync } from 'child_process';
const [adv, dir] = process.argv.slice(2);
const a = JSON.parse(fs.readFileSync(adv)), name = a.affected[0].package.name;
const n = v => v.split('-')[0].split('.').map(Number);
const lt = (x, y) => { const [p, q] = [n(x), n(y)]; for (let i = 0; i < 3; i++) if ((p[i]||0) !== (q[i]||0)) return (p[i]||0) < (q[i]||0); return false; };
const bad = v => a.affected.some(({ ranges: [{ events: [from, to] }] }) => !lt(v, from.introduced) && lt(v, to.fixed));
const files = execSync(`find ${dir} -name package-lock.json -not -path "*/node_modules/*"`).toString().trim().split('\n').sort();
for (const f of files)
  for (const [where, p] of Object.entries(JSON.parse(fs.readFileSync(f)).packages))
    if (where.endsWith('node_modules/' + name))
      console.log(bad(p.version) ? 'AFFECTED' : 'fine    ', f.replace(dir, '').split('/')[1].padEnd(14), where.replaceAll('node_modules/', ''), p.version);
```

It reads the JSON files in the [GitHub advisory database](https://github.com/github/advisory-database), npm lockfiles from version 7 on, and ranges with a fixed version. It is a rehearsal tool, not a scanner.

The test is one short file you can read before it runs, and that is the whole idea of [bravos-cxg](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md#installation). Write one for the last hole that scared you, and see whether it still says refuted today.
