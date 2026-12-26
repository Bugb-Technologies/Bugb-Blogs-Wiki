---
title: "Three holes in Portainer, and one habit that would have closed them"
slug: "three-portainer-advisories-one-lesson"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We reported three different holes in Portainer this year. In all three a check was there, it ran, and it answered correctly. It was asked the wrong question. What the three fixes have in common, and a table to find the same mistake at home."
category: "research"
---

This year we reported three security holes to the makers of Portainer, a tool that many teams use to run their Docker servers. A folder that should not open. A web address that should not be fetched. A terminal that belonged to somebody else.

On paper they have nothing in common, not even the same class of mistake. But if you print the three old checks and lay them side by side, they are the same mistake three times.

**In each case the code asked about the request, when it should have asked about the thing the request leads to.** All three fixes moved the question from the first to the second. That is the habit worth stealing, and this article is about how to spot where you need it.

![Three rows. For a folder of the server, the check asked whether the request says bind, and what mattered is what Docker will open. For a web address it asked whether it is written correctly, and what mattered is where it leads. For a terminal it asked whether you may use the server, and what mattered is whose container it is.](https://www.bugb.io/images/blog/three-portainer-advisories-one-lesson-asked.png "The left column is what the code asked. The right column is what the owner meant.")

## The three, in one breath each

**The folder.** Ordinary users may not mount the server's own folders. The check looked for the word `bind`. Docker does the same thing for other words. Rated critical, 9.4, and fixed in [2.45.2](https://github.com/portainer/portainer/security/advisories/GHSA-jmr9-98g4-2phv). We told [the story of the one word](https://www.bugb.io/blogs/security-check-that-knew-one-wording) separately.

**The address.** Several features fetch something from an address a user types. The check asked if it was a proper web address. `http://127.0.0.1` is one, and it is the server talking to itself. [Medium, 5.3](https://www.vulncheck.com/advisories/portainer-2.39.0-before-2.45.1-ssrf-via-multiple-outbound-request-features), changed in 2.45.1. Here is [the walkthrough](https://www.bugb.io/blogs/portainer-ssrf-ghsa-wqqf-pwjh-2hm6).

**The terminal.** The route that opens a live terminal asked whether you may use this Docker server. It did not ask whose container you were about to type into. Eighteen researchers reported that one, us among them. Fixed in 2.45.4, and we took it apart in [its own article](https://www.bugb.io/blogs/portainer-websocket-exec-cve-2026-134804).

## None of the checks was broken

This is the part that should worry you a little. We ran the old checks from the public source, first with the bad request their authors had in mind, then with one they did not.

| Check | The bad request it knew | The one it did not |
| --- | --- | --- |
| Is it a `bind` mount? | `type: bind` refused | `type: none, o: bind` allowed |
| Is it a proper address? | `not a web address` refused | `http://127.0.0.1:35765` allowed |
| May you use this server? | A user without access refused | A colleague's container allowed |

The middle column is why nobody noticed. Every one of these checks does something when you try it. A reviewer sees it, a test proves it, and the product has a restriction in the list of features.

For the folder we could put a number on it. Portainer's fix came with [14 example mounts](https://github.com/portainer/portainer/blob/b1993042c6c01e3c263a6e04bce5d4b3d7a95d83/api/docker/bindmount_test.go) as tests. Ten are dangerous. We gave the same ten to the old comparison and it refused one.

## Where the fixes put the question

Think of a parcel at an office door. You can read the label, or you can open the parcel. All three old checks read the label. The label is written by the sender.

![An animation with three boxes, the request, the answer and the act. Before, the check sits on the request, for a volume, a web address and a terminal. After, it sits on the answer, for example that the volume is the root folder or that the container is Anna's, and the act is refused.](https://www.bugb.io/images/blog/three-portainer-advisories-one-lesson-later.gif "Between asking and doing there is a moment when you know what the request means.")

Between "somebody asked" and "we did it" there is a short moment when the system knows what the request really means. Look at who gets asked in that moment now.

| | Who knows the real answer | What the new code does |
| --- | --- | --- |
| Folder | Docker | For a volume used by name, asks Docker what that volume is |
| Address | The name lookup | Resolves the name, holds the answer against a list of allowed places, connects to the number it looked up |
| Terminal | Docker, then the owner list | Asks which container the id means, checks its owner, uses that container's full id |

Two details in this table are easy to miss, and both are worth copying.

The first is **using the answer you checked**. The [dialer](https://github.com/portainer/portainer/blob/2.45.4/pkg/libhttp/ssrf/ssrf.go) does not check a name and then connect to the name. A name can lead somewhere else a second later. The terminal route does the same with the container id. If you look something up, decide, and then hand over the original text again, you have checked one thing and used another.

The second is that **the question sits where every feature has to pass**. Git, Helm charts, registries and GitLab all fetched addresses, each with its own form. Four checks in four forms would mean a fifth form some day without one. The fix put one check into the part that opens the connection.

We tried that part with a small local server and a rule that allowed only one outside network.

```text
IsURL http://localhost:35765     true
off      localhost -> 200
enforce  localhost -> ssrf: destination 127.0.0.1 is not in the allowlist
```

The address is still "proper". It just no longer matters. Also read the middle line, because it catches people out. This protection is **off until somebody turns it on**, and the advisory says turning it on is a Business Edition feature. If you run the Community Edition, limit what the Portainer server may reach in your network.

## Moving the check costs something

It would be dishonest to sell this as free.

**You now depend on somebody's answer.** What if Docker does not reply? Portainer's folder check for stacks [refuses](https://github.com/portainer/portainer/blob/2.45.4/api/stacks/stackutils/validation.go) when it has no Docker to ask. Decide this on the first day. When you cannot find out, the answer is no.

**It does not help on the road nobody checks.** The folder rule also had to be applied to stacks that are redeployed from Git on their own, where no person is sending a request at all. That came with 2.45.2. A perfect question on two routes out of three is still an open route.

**Somebody still has to know the right answer.** Asking Docker what a volume is gives you a description. Your code must still know a dangerous one when it sees it, and somebody has to keep that knowledge up to date.

So the habit has two halves. Ask about the thing. Then ask on every road that leads to it.

## Look for it in your own product

These are the forms we meet most. The left column is what you will find in the code, the middle one is what it feels like to the person who wrote it, and the right one is the question to put in its place.

| You find | It feels like | Ask instead |
| --- | --- | --- |
| `file.name` ends with `.pdf` | We only accept PDFs | What does the program that opens it see? |
| Path has no `../` | It stays in the folder | After resolving links, is it still inside? |
| `user.role !== "admin"` | Only admins | Does this person hold this permission, on this object? |
| User is in the workspace | It is their data | Who owns the row we are about to send? |
| Redirect starts with `/` | It stays on our site | Which host would the browser open? |
| Tool name is on the agent's list | The agent is limited | What will this call change, and for whom? |
| Email ends in `@company.com` | A colleague | Did we send a link to that address, and was it opened? |

A quick way in, if you have ten minutes before a meeting. Open the rule in your product that would hurt most if it failed, and fill in one sentence on paper.

> We ask whether **the request** \_\_\_\_\_. We mean that **the thing** \_\_\_\_\_. The one who knows is \_\_\_\_\_.

If the first two blanks say the same, good. Take the next rule. If they differ, you have found the place where a stranger will one day write something you did not think of, and the third blank tells you who to ask instead.

Then write the test for the second blank and not for the first. "Ben cannot read Anna's file" survives every new spelling. "Requests with `type: bind` are refused" survives one.

## Where we stop

Three holes in one product do not prove a law about software, and they do not mean Portainer is careless. Its makers fixed what was reported, wrote tests, and published what went wrong in detail, which is why there is something to learn here at all. And the habit does not find every kind of mistake. In your own product, a route with no check at all gives you no question to improve.

But "what did we ask, and what did we mean" is a cheap question, and it fits three out of three here. A place to write the second half down, next to the code that has to hold it, is what [the threat model in Bravos](https://www.bugb.io/bravos/threat-model) is for.
