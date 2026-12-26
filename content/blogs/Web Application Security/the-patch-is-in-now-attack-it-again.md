---
title: "The patch is in. Now attack it again"
slug: "the-patch-is-in-now-attack-it-again"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "In 2026, 307 reviewed open source advisories say that an earlier fix was not enough, and name it. We ran eight wordings against four fixes for one hole, and found the same mistake in the history of a real package."
category: "web-security"
---

The report came on Monday. The fix went in on Tuesday, somebody ran the reporter's example again, it was refused, and the ticket was closed. In April the same hole came back under a new number.

That is not bad luck. A report shows one way to say a forbidden thing, and a quick fix learns that one way. So before you close the ticket, attack your own fix. Say the same thing in every other wording you can find, and knock on the doors beside the one that was reported. It takes less than an hour, and below is a table you can take with you.

## How often it happens

We searched the text of all 37,506 reviewed advisories in the [GitHub advisory database](https://github.com/github/advisory-database) on 26 December. An advisory counts if it does two things. It calls a fix incomplete, insufficient or bypassed, and it also gives the number of another advisory. That makes 485, and 307 of them were published in 2026, one in 42 of this year's.

It is a word search, so take it as a size and not as an exact figure. We read the matching passage in 60 of the 307, and nearly all describe a real earlier fix that fell short. [Our weekend exercise](https://www.bugb.io/blogs/read-the-patch-a-weekend-exercise-for-security-researchers) leaves out the second condition and searches for slightly different words, so it arrives at 335.

This year's two most common kinds were servers tricked into visiting an address they should not, with 44, and paths that leave their folder, with 35. Both are holes where a check reads some text and guesses what it will do.

We could match 290 of the 2026 cases to the first advisory and count the days in between. Half of them came within 84 days. Seventeen came within a week.

![Bar chart of the time between the first advisory and the one that says its fix was incomplete. 17 within a week, 53 in 8 to 30 days, 78 in 31 to 90 days, 101 in 91 days to a year, 41 after more than a year.](https://www.bugb.io/images/blog/the-patch-is-in-now-attack-it-again-gap.png "A quarter of the second advisories came within a month of the first.")

The famous case took two days. Apache's web server had a path hole, [CVE-2021-41773](https://github.com/CVEProject/cvelistV5/blob/main/cves/2021/41xxx/CVE-2021-41773.json), published on 5 October 2021 and already used in attacks. On 7 October came [CVE-2021-42013](https://github.com/CVEProject/cvelistV5/blob/main/cves/2021/42xxx/CVE-2021-42013.json), with the plain sentence that the first fix "was insufficient".

## One hole, four fixes, eight wordings

We built a download page in Python. You ask for `prices.txt` and get it from the public folder. The hole is that you can also ask for `../private/salaries.txt`. It has one more habit that real apps have. It decodes the name a second time, because an old frontend used to encode it twice.

Then we fixed it four times, the way it usually goes, and tried every wording after each fix.

```python
# fix one: refuse the words in the report
if "../" in name: refuse
open(BASE + unquote(name))

# fix two: decode first, then take the dots out
name = unquote(name).replace("../", "")

# fix three: work out the real place, then compare
path = normpath(join(BASE, unquote(name)))
if not path.startswith(BASE): refuse

# fix four: follow links too, and compare whole folders
path = realpath(join(BASE, unquote(name)))
if commonpath([path, realpath(BASE)]) != realpath(BASE): refuse
```

![Six wordings tried against the hole and four fixes. Fix one still lets three out, fix two lets three out including one that did not work before, fix three lets out the folder next door and the link, fix four holds all six.](https://www.bugb.io/images/blog/the-patch-is-in-now-attack-it-again-four-fixes.gif "Addresses are shortened. Every one of these fixes passes the test from the report.")

Look at the third line in the picture, `....//private`. Before any fix it did nothing. Fix two takes the inner `../` out, and what is left is `../`. The fix built the attack. That is why you run the whole table each time and not only the wordings that worked last time.

The other three that people miss:

- **The full address.** In Python, joining a folder with `/srv/files/private` throws the folder away and keeps the second part. There are no dots to find.
- **The folder next door.** `/srv/files/public-old` begins with the same letters as `/srv/files/public`. Fix three compares letters, and a folder is more than letters.
- **A link in the folder.** Somebody unpacked an archive long ago and it left a shortcut to another place. The request looks innocent, and so does the path.

Two more wordings got nowhere here, a backslash and a name encoded three times. Keep them in the table. A backslash means something on Windows, and we ran this on Linux. The third layer starts to matter on the day somebody adds another decode.

## The same line in a real package

Fix three is a mistake that good people make. We looked for it in the history of `adm-zip`, a popular npm package that unpacks zip files. A zip can hold a file named `../index.html`, which then lands outside the folder you chose. That was [CVE-2018-1002204](https://github.com/advisories/GHSA-3v6h-hqm4-2rg6), fixed in April 2018 with this line.

```js
if (!target.startsWith(targetPath)) { throw ... }
```

We installed the published versions and unpacked two zips with each. One goes a folder up. The other goes to a neighbour folder with a longer name, `pictures-old` beside `pictures`.

![Table of adm-zip versions. 0.4.7 lets both zips out. 0.4.8 holds the first and not the second. 0.4.10 lets both out again. 0.4.11, 71 minutes later, holds the first. 0.5.1 still lets the second out. 0.5.2 from January 2021 holds both.](https://www.bugb.io/images/blog/the-patch-is-in-now-attack-it-again-versions.png "Both wordings, run against the versions on npm.")

Two things happened that no single test would have told you.

**The fix disappeared.** Version 0.4.10 was open again to the original attack. Whatever happened in that release, 0.4.11 followed 71 minutes later and closed it. The advisory still says to update to "0.4.9 or later" in its text, while its list of bad versions ends at 0.4.11. If you followed the text exactly, you could have landed on the one version in between.

**The neighbour stayed open until January 2021.** GitHub's own security researchers [reported it](https://securitylab.github.com/advisories/GHSL-2020-198-zipslip-adm-zip/), with an example that lands in `contents2` beside `contents`, and [the second fix](https://github.com/cthackers/adm-zip/commit/119dcad6599adccc77982feb14a0c7440fa63013) came two years and nine months after the first. It also never got an entry in the database we searched. We ran `npm audit` on version 0.5.1 and it listed seven problems, none of them this one.

All of this is long repaired, and the project deserves credit for repairing it. The lesson is about the line. If you have `startsWith` near a folder in your own code, check today whether there is a slash at the end of the folder name.

## Then try the next door

The second pattern is simpler. The fix was right, and it was put in one place out of two.

A note taking app closed a double encoding hole in its export address in April. In July came [a second advisory](https://github.com/advisories/GHSA-p4m3-mgmm-c664), because the address for pictures and attachments had the identical cause. We gave our own sample a `/preview` page with a copy of the old code, and left fix four on `/download`.

```text
$ curl '127.0.0.1:27629/download?name=../private/salaries.txt'
refused
$ curl '127.0.0.1:27629/preview?name=../private/salaries.txt'
CANARY-7319 salaries
```

So search for the cause and not for the address. Who else joins a name to a folder? Who else decodes twice?

And if your fix has a number in it, try the number plus one. One project decoded names up to eight times to be safe. The report that followed used [nine layers](https://github.com/advisories/GHSA-frvj-c5qp-xj4w).

## The table to take with you

Do this with your last security fix. Ten minutes are enough for the first four rows.

| Try | Path holes | Address holes |
| --- | --- | --- |
| The same thing, encoded | `%2e%2e%2f`, then `%252e%252e%252f` | the number form, or the IPv6 form |
| The thing your filter leaves behind | `....//` | a name that points inside |
| No forbidden words at all | the full address | a harmless page that redirects |
| Almost the right place | `public-old` beside `public` | `good.com.evil.com` |
| A detour through something trusted | a link in the folder | an allowed service that fetches for you |
| The next door | every other route that opens a file | every other place that calls out |
| Your own number plus one | one more layer | one more redirect |

Three rules make it honest. Ask for something normal first, because a server that is off refuses everything. Mark the secret file with a word that appears nowhere else, and look for that word, not for a status code. And run the table against the version before the fix too. If nothing gets out there, your test is broken.

We kept ours as one file in the repository. It asks for three honest files, tries the eight wordings, and reports only when the marked word comes back.

```text
# fix three
$ bravos-cxg scan --no-author --scope 127.0.0.1:27624 --templates security/traversal.py --target-env LAB_FILES=$PWD/files
  confirmed  download-traversal-wordings → 127.0.0.1

# fix four
$ bravos-cxg scan --no-author --scope 127.0.0.1:27625 --templates security/traversal.py --target-env LAB_FILES=$PWD/files
  refuted    download-traversal-wordings → 127.0.0.1
```

## What a green table does not mean

It means these eight wordings, on this route, on Linux, today. Fix four still has a small gap in time. It checks a path and then opens it, and if an attacker can swap a link between those two moments, the check looked at another file. And the wording we counted has become more usual, so do not read the growth from 15 cases in 2025 to 307 in 2026 as proof that fixes got worse.

What stays with you is the file with the wordings in it. The version that lost its fix in one release would have been caught by it before it reached npm. Your coding agent can write the first draft with you, and [Bravos](https://www.bugb.io/bravos/pentests) runs it on your own copy and keeps it beside the code, so that the next fix has to face all eight.
