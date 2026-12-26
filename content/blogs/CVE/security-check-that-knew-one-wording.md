---
title: "The check was on. It knew one way to say the forbidden thing"
slug: "security-check-that-knew-one-wording"
date: "2026-12-25"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A critical hole in Portainer came from a check that worked exactly as written. It looked at how a request was worded, not at what the request would do. Here is how to find the same mistake in your own code."
category: "research"
---

There is a kind of security hole that survives every review, because the review asks if a check exists. It does. You can point at the line. It has a sensible name, it is switched on by default, and it refuses the bad request when you try it.

Then somebody asks for the same thing in different words.

This year we found one of these in Portainer, a tool many companies use to run their containers. It was rated critical, 9.4 out of 10. The makers have fixed it and published the [advisory](https://github.com/portainer/portainer/security/advisories/GHSA-jmr9-98g4-2phv), so we can talk about it openly. This article is not the walkthrough. We already wrote [that one](https://www.bugb.io/blogs/portainer-bind-mount-bypass-ghsa-jmr9-98g4-2phv). This one is about the mistake underneath, because it is a common one and you probably have it somewhere.

## What the check was for

Portainer sits between people and Docker, the system that runs the containers. Docker is very powerful. Whoever controls it more or less controls the server.

So Portainer has a rule. An ordinary user may start containers, but may not connect one to the server's own files. If they could, they could read every password file on the machine, change it, and take over.

The rule is right. The setting that enforces it was on by default. And if an ordinary user asked for that connection in the usual way, they were refused.

## What the check looked at

Docker lets you ask for storage in more than one way. The check knew the obvious way and looked for it. It did not know that the same result can be described with a different set of options.

Here is the idea in a few lines. This is a small model we wrote for this article, not Portainer's code.

```js
// Looks at the wording
const allowed = v => v.DriverOpts?.type !== "bind"
```

We gave it four requests.

| The request | Lets it through? | What it really does |
| --- | --- | --- |
| Ordinary storage | Yes | Nothing special |
| `type: bind`, `device: /` | No | Opens the server's files |
| `type: none`, `o: bind`, `device: /` | Yes | Opens the server's files |
| `type: ext4`, `device: /dev/sda1` | Yes | Asks for the server's own disk |

Two of the four do something the rule forbids and pass the check that enforces it. Nothing crashed. Nothing was bypassed in any dramatic sense. The check answered the question it was asked, and the question was wrong.

A second version looks at what the request would touch.

```js
// Looks at the result
const allowed = v => !String(v.DriverOpts?.device ?? "").startsWith("/")
```

This one refuses all three dangerous requests and still allows ordinary storage. It is not perfect either. It is only better, because it is closer to the thing we care about. The strongest version turns the question around and lists the few kinds of request that are allowed, so that anything new is refused until somebody thinks about it.

![Two requests side by side. The one that says type bind is stopped by the check. The one that says type none and o bind passes the check, and Docker opens the files of the server.](https://www.bugb.io/images/blog/check-knew-one-wording.png "The check knew one wording. Docker understands both.")

## Why reviews miss it

Three reasons, and none of them is that people are careless.

**The reviewer checks that the check exists.** Most reviews work down a list. Is there a restriction on this route? Yes. Next.

**The test uses the wording of the person who wrote it.** Whoever writes the check also writes its test. They have one form of the bad request in their head, so that form is what gets tested. The test passes on the first day and for years after.

**The other wording lives in somebody else's manual.** The gap is not in your code. It is between your code and the system behind it, which accepts more forms than you do. You only see it when you ask the real system.

AI coding agents make this worse in one way and better in another. Ask an agent to block something and you get a tidy check for the form you mentioned, with a tidy test for the same form. But ask an agent for ten other ways to reach the same result, and it is quite good at that too. Most teams only do the first half.

## Where to look in your own code

The pattern is always the same. Your code reads a request, decides, and passes it on to something that understands more than your code does. Good places to start are below.

1. **File paths.** You refuse `../`. The file system also accepts an absolute path, a link, and on some systems other separators.
2. **Web addresses.** You refuse `localhost`. The network also accepts numbers. Our [other Portainer finding](https://www.bugb.io/blogs/portainer-ssrf-ghsa-wqqf-pwjh-2hm6) came from exactly this gap.
3. **Uploads.** You check the file name ends in `.png`. The program that opens it looks inside instead.
4. **Roles.** You refuse the role `admin`. The permission system also has `owner`, `superuser` and a group that contains them.
5. **Commands an AI agent may run.** You refuse one command. A script can do the same work under another name.
6. **Search and filter fields.** You remove one word. The database has several words for it.

A quick way to find candidates is to search for places that compare a request with a fixed word.

```bash
git grep -nE "(includes|startsWith|endsWith|test|match|===|!==)\(?.*(bind|localhost|\.\./|admin|\.exe|script)"
```

It is noisy, and that is fine. For each line, ask one question. If somebody wanted this result and could not use this word, what would they write instead?

## How to test the rule and not the wording

Write the rule as a sentence about the result. Not "refuse requests of type bind". Write "an ordinary user can never read a file that belongs to the server".

Now you can test the sentence. Put a file on the test server with a secret word in it. Sign in as an ordinary user. Try to read the word, in as many ways as you or your agent can think of. The test passes when the word never comes back, whatever the request looked like. You also need the opposite test, where an ordinary request still works, because a system that refuses everything passes the first test beautifully.

This is what we did with Portainer. Bravos read the code and marked the place where the rule was enforced. It ranked that place high because of what sits behind it. Then it tried other ways of asking on a running copy, on our own machine, until one of them came back with the server's files. Up to that moment we had a suspicion. After it, we had a fact, and something the makers could reproduce.

## What to take from it

Upgrade to Portainer 2.45.2 if you run it.

Then pick one rule in your own product that would hurt if it failed. Find the line that enforces it. Read the line and say out loud what it compares. If it compares words, you have work to do this week.

Bravos keeps rules like this one beside the code and tests them again when the code changes. You can use it from the Bravos app, from the command line, or inside the coding agent your team already works in, and the Team plan is free to try for 30 days with no card. You can read [how the tests work](https://www.bugb.io/bravos/pentests), or start with that one line today.
