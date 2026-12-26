---
title: "Air gapped security testing: what you gain and what you lose"
slug: "air-gapped-security-testing-what-you-gain-and-what-you-lose"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We froze a small app for a year and tested it on a machine with no network. The audit said zero problems. The world knew about 194. An honest list of what an air gap buys you, and what goes quiet when you cut the cable."
category: "infrastructure-security"
---

```
$ npm audit --offline
found 0 vulnerabilities
```

That is a green result from a machine with no internet. The app behind it had 194 published security advisories against the packages it uses, 79 of them high or critical. Nobody lied. The tool had nobody to ask, and it wrote down zero.

An air gapped server, one with no connection to the outside, buys you something real. A stranger on the internet cannot knock on it, and stolen data has no easy road home. It costs you the news. Advisories, updates, model access, licence renewals and even the correct time all arrived over the cable you cut, and several of them fail without a sound.

And it does nothing at all about a person who is already inside, or about a page that shows one customer another customer's file.

## One year in a closed room

We wanted to see the cost as a number, so we took fifteen packages that many Node.js apps use, among them express, axios, next and nodemailer. We installed them exactly as they were on the first of January 2026 and changed nothing. With everything they pull in, that is 235 packages.

On that day, GitHub's public [advisory database](https://github.com/github/advisory-database) held no advisory against any of those versions. Then the year happened. Not one byte of the app moved. The first advisory landed on 14 January.

![A bar for each month of 2026 climbs from 6 known holes in January to 194 in December, in 235 packages that never changed. Under the chart, the offline audit command keeps answering that it found 0 vulnerabilities.](https://www.bugb.io/images/blog/air-gapped-security-testing-what-you-gain-and-what-you-lose-quiet-year.gif "The app stood still. What people knew about it did not.")

To be fair to the packages, 194 advisories are not 194 ways into your app. Many need a feature you never use. But you would like to be the one who decides that, and for that you have to know they exist.

## The two ways to hear nothing

Inside the closed session we ran the same check twice, once plainly and once with the flag that people add when they are tired of network errors.

```
$ npm audit
npm error audit endpoint returned an error
exit 1

$ npm audit --offline
found 0 vulnerabilities
exit 0
```

The first one is annoying and correct. The second is polite and wrong. npm's own documentation explains why: the command [sends a description of your dependencies to a registry and asks for a report](https://github.com/npm/cli/blob/latest/docs/lib/content/commands/npm-audit.md). With no registry there is no report, and an empty report looks exactly like a clean one.

This is the most useful thing we can tell you about testing in a closed network. **The danger is rarely the tool that breaks. It is the tool that keeps smiling.** Before you trust a green result in there, feed the tool something you know is bad and see if it turns red.

## Gains and costs, side by side

| You gain | You pay |
|---|---|
| Nobody on the internet can reach the server | Your own people cannot either, so every fix needs a visit |
| Stolen data has no direct way out | The alert that something was stolen has no way out either |
| Source code and test accounts stay in the building | Every hosted scanner and hosted model is off the table |
| A bad package published this morning cannot arrive by itself | Neither can the fix published this afternoon |
| Nothing changes unless somebody changes it | Nobody notices what quietly expired |

Read the last row twice. It is the whole deal in one line.

## What the gap stops, and what it lets through

People often buy the gap to be safe from poisoned packages. We tried that as well. We made a harmless stand in for one, a fake date library whose install script does three things: it reads the secrets file, adds a line to the source code and tries to post what it found to a stranger.

Then we carried it in, the way any package gets carried in, and installed it.

![Three results for a poisoned package installed inside. Reading the secrets file was done. Changing the source code was done. Posting it to a stranger was stopped, because there is no such address inside.](https://www.bugb.io/images/blog/air-gapped-security-testing-what-you-gain-and-what-you-lose-post-office.png "Two out of three steps do not need a network.")

```
read .env: yes
changed src.js: yes
posted it: not sent, EAI_AGAIN
```

`EAI_AGAIN` is the computer saying it could not look up the address. That is the gap doing its job, and it is worth a lot. But the changed source code is still there, and it will be in the next build. We used npm 10 for this. A newer version, npm 12, refused to run the script unless somebody allows it, which is a cheaper wall than the one around the building.

## What does not care about your cable

**A wrong customer hole.** We tested another small app with two district offices in a session cut off the same way. One office could download the other's claim. The gap made no difference, because the person doing it had a login and a chair inside. [That test is written up here](https://www.bugb.io/blogs/how-a-federal-agency-can-use-bravos-without-internet), output included.

**The stick.** Everything inside came through one door in somebody's pocket. If you check only the checksum that travelled with the files, [the door is open](https://www.bugb.io/blogs/carrying-software-updates-across-an-air-gap).

**The clock.** Computers learn the time from other computers. Alone, they drift. We made a certificate that ended on 24 December and asked `openssl` about it twice, once with the time of 26 December and once with a clock three days slow.

```
$ openssl verify -CAfile c.pem -attime $(date -u -d 2026-12-26 +%s) c.pem
error 10 at 0 depth lookup: certificate has expired

$ openssl verify -CAfile c.pem -attime $(date -u -d 2026-12-23 +%s) c.pem
c.pem: OK
```

NIST warns about this in control SC-45 of [SP 800-53](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5): without synchronised clocks, a system may fail to deny expired credentials. A slow clock lets old keys in. A fast one locks good people out on a Sunday.

**The licence.** Software that renews itself over the network stops doing so. Ask every vendor for the end date and whether a file can replace the renewal.

**The model.** An AI coding agent without a model is a text editor. Either you host one inside, or that part of your testing stays outside.

## Carry the news more often than the software

Here is the change we would make first, and it is small. Most closed networks treat updates as one big delivery. New versions, new rules and new advisories all wait for the same quarterly trip, because installing software needs a change window and a brave person.

Advisories do not need any of that. They are text. Nothing gets installed. `npm audit` cannot read a carried list, but [OSV-Scanner can](https://github.com/google/osv-scanner/blob/main/docs/offline-mode.md): with `--offline` it reads a folder you filled earlier, and its documentation says it gives an error when that folder is empty.

We counted what our frozen app would miss with a list of each age.

![Bars show how many known holes an old advisory list misses for the frozen app. A list 7 days old misses 1, 30 days misses 6, 60 days misses 11, 90 days misses 60, 180 days misses 101 and 360 days misses 194.](https://www.bugb.io/images/blog/air-gapped-security-testing-what-you-gain-and-what-you-lose-list-age.png "Between two and three months old, this list went from slightly stale to misleading.")

That jump at ninety days is about this app and this autumn, so yours will bend somewhere else. The shape is the lesson. Every reviewed npm advisory published in 2025 and 2026 fits in 5.7 MB as one compressed file. Carry the news weekly or monthly. Carry the software when you can.

With a fresh list inside, you may still be unable to patch until spring. You can switch off the feature, put a rule in front of it or watch the log. You can do none of that about a hole nobody told you about.

## When the gap is not worth it

If your developers need the internet every day, they will build a road around the wall, with a phone, a second laptop or a shared folder that nobody mentions. Then you pay all the costs in the right hand column and keep few of the gains. A network that lets out only what you listed, and writes down the rest, is often the better buy. You lose the clean story. You keep the news.

Our numbers also have edges. This was one set of popular packages, one language and one year. We used an isolated Linux session, not a real sealed site. We matched advisories by version, the same way `npm audit` does with a network, and we got the same 194.

## Four things to look up this week

Go to one machine that has no internet. This takes ten minutes.

1. When was the advisory or signature list on this machine last updated?
2. What does the clock say, compared with your phone?
3. Which certificate or licence ends first?
4. Which scanner last reported a problem, any problem?

If the answer to the last one is "never", plant a known bad package in a test folder and run it again.

If you want testing that keeps working in there, [this is what Bravos Enterprise brings into a closed network and what it asks from you](https://www.bugb.io/bravos#air-gapped). It needs carried updates and a model inside, like everything else in this post.
