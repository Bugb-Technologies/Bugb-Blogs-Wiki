---
title: "No patch yet? Four ways to hold the door, and how to test each"
slug: "hold-the-door-while-you-wait-for-a-patch"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Close the route, let fewer people in, filter the upload, or switch the feature off. We put each in front of a real hole and attacked it four ways. All four leaked on the first try. Here are the versions that held."
category: "infrastructure-security"
---

A library you depend on has a hole. People know about it. The fixed version does not exist yet, or it exists and you cannot take it this week. The app has to stay up, so somebody says "just block it in nginx for now".

You have four things you can do. Close the route. Let fewer people reach it. Filter what comes in. Switch the feature off. All four are fine ideas. We tried each one in front of a real hole, the way a tired person writes it on a Friday, and all four let the attack through somewhere. One of them stopped nothing at all while nginx called the file fine.

So the block is half the job. The other half is to run the attack against your block, by more than one road, and then to do one honest request to see what you broke. Below is what we ran, the versions that held, and a small script so that the temporary thing does not live for six years.

## The shop with the picture import

Our sample shop is a small Express app behind nginx. You can send it a zip of product pictures at `/import`, and it unpacks them into a pictures folder. It unpacks with `adm-zip` 0.4.7, which has a published hole, [CVE-2018-1002204](https://github.com/advisories/GHSA-3v6h-hqm4-2rg6). A file inside the zip can be called `../index.html`, and the library writes it there, one folder up. One upload and the shop has a new home page.

This one was fixed years ago. We pretend it was not, because then we can check at the end that the real fix works too.

We sent the same zip by four roads:

1. **As reported.** A post to `/import`.
2. **Another spelling.** A post to `/Import/`, because Express does not care about capitals or a slash at the end unless you tell it to.
3. **Packed.** The same body squeezed with gzip, with the header that says so. Express unpacks it on its own.
4. **Around the front.** Straight to the app's own port, without nginx.

After each one we asked a single question. What does the home page say now?

![Eight frames, one per control, each showing whether the four roads are held or get in. The first versions of closing the route, filtering and switching off all leak. The second versions hold on all four.](https://www.bugb.io/images/blog/hold-the-door-while-you-wait-for-a-patch-ways-in.gif "Green is held. The last line of each frame is the price your honest users pay.")

## First try, the Friday version

Here is what we wrote first.

```nginx
# close the route
location = /import { return 403; }

# or let only the office in
location /import { allow 127.0.0.2; deny all; proxy_pass http://127.0.0.1:27631; }

# or filter the upload
if ($request_body ~ "\.\./") { return 403; }
```

The fourth was a switch. The page asks `/flags` whether importing is on, and hides the button when it is not.

| Control, first try | As reported | `/Import/` | gzip | Around nginx |
| --- | --- | --- | --- | --- |
| Close the route | held | **got in** | held | **got in** |
| Office only | held | **got in** | held | **got in** |
| Filter in nginx | **got in** | **got in** | **got in** | **got in** |
| Switch, hides the button | **got in** | **got in** | **got in** | **got in** |

The first two pass the test that most people do, which is to repeat the request from the advisory once and see a 403. That is why this is dangerous. You get your 403, you write "mitigated" in the ticket, and the door beside it is open.

There are two causes, and you will meet both again. nginx and the app do not agree on what an address is. nginx compares `/import` letter by letter, and Express is more relaxed. And nginx is only one door. Our app listened on every network address of the machine, which is [what Node does](https://nodejs.org/docs/latest-v22.x/api/net.html) when you give it a port and no host. Anybody who could reach that port did not need nginx.

![Map of two doors. The attacker's zip is blocked at nginx, but the app also listens on its own port, which nobody blocked, and both doors lead to the library with the hole.](https://www.bugb.io/images/blog/hold-the-door-while-you-wait-for-a-patch-map.png "A block in nginx protects the road through nginx.")

## The filter that never saw the upload

The third one deserves its own story, because everything about it looks right. The pattern is right. nginx checked the file and was happy:

```bash
$ nginx -t -c 3-filter.conf
test is successful
```

And the home page was replaced four times out of four.

The upload was never compared with anything. nginx fills `$request_body` only when it has read the body, and [its manual](https://github.com/nginx/nginx.org/blob/main/xml/en/docs/http/ngx_http_core_module.xml) says the value is there in locations handled by `proxy_pass` and its siblings. An `if` is judged earlier than that. We checked by asking nginx the opposite question, whether the body was empty, and sending it one that was not:

```nginx
if ($request_body = "") { return 418; }
```

It answered 418. The filter had been comparing our pattern with nothing. `nginx -t` tells you that nginx can read your file. It cannot tell you that the rule does anything.

A filter that does read the upload is better, and still not enough. We put a small one in front that looks for `../` in the bytes. It stopped the first two roads. The gzip one walked through, because squeezed bytes do not contain `../`, and so did the road around the front.

## Second try, the versions that held

Two repairs fixed both of the address controls. Match every spelling the app accepts, and make the app listen only to nginx.

```nginx
location ~* ^/import/?$ { return 403; }
```

```js
app.listen(27631, '127.0.0.1')
```

The switch works when the route reads it, and not only the page. It is one line at the top of the handler:

```js
if (!flags().import) return res.status(403).send('importing is paused\n');
```

And the filter became good when we moved it to the one place where nobody can disagree about what the upload is. In the app, after everything is unpacked, just before the library gets to write:

```js
const home = path.join(pub, 'pictures') + path.sep;
if (zip.getEntries().some(e => !path.resolve(home, e.entryName).startsWith(home)))
  return res.status(400).send('a file in this zip wants to live outside the pictures folder\n');
```

| Control, second try | All four roads | Who can still import |
| --- | --- | --- |
| Close the route, any spelling, app hears only nginx | held | nobody |
| Office only, same two repairs | held | the office |
| Switch, read in the route | held | nobody |
| Our own check of the names | held | everybody |

The last column is the price. Read it before you choose. Our own check cost the honest user nothing, but it needs a person who understands the hole, and a release. Closing the route needs neither. If you have five minutes, close it. If you have an afternoon, write the check and open the route again.

## Your test can lie too

We put the four roads, minus the one around nginx, in a small `bravos-cxg` test so that it can run after every change. Its first version said "open" to everything. It even said so with the repaired library, which was a strange thing to hear.

The mistake was ours. The test wrote a file with a random name and then asked for that name. If the word came back, the door was open. But when a page does not exist, Express answers `Cannot GET /held-...txt`, and there was our word, in the error. We now use two different random words, one for the name and one for what is inside, and look only for the second.

Three answers from the version we kept:

```text
# only the exact address closed
confirmed  import-door-held → 127.0.0.1

# every spelling closed
refuted    import-door-held → 127.0.0.1

# the app was not running
errored    import-door-held → 127.0.0.1  [Execution error: Command failed:
           the site itself is not up, so a refusal proves nothing
```

The third answer matters as much as the others. A site that is down refuses every attack beautifully.

Before you trust any test like this, run it once with no control at all. It must say the door is open. A test that has never seen the attack work cannot tell you that the attack has stopped.

## Do not let it move in

A temporary block has no natural end. The patch arrives, somebody updates the library, and the block stays, because nobody remembers what it was for and nobody dares to touch it. Or the reverse. Somebody tidies the nginx file in March, and the hole is still there.

So write down four things at the moment you put it up. What it is, why, which version makes it useless, and the day somebody looks again.

```json
[{ "what": "location ~* ^/import/?$ is closed in nginx",
   "why": "CVE-2018-1002204, a zip can write outside its folder",
   "package": "adm-zip", "fixed_in": "0.4.11",
   "owner": "Mina", "look_again": "2027-01-09" }]
```

A script of fifteen lines reads this in CI and compares it with `package-lock.json`. These are its three moods:

```text
ok    still needed until 2027-01-09

RED   adm-zip is still 0.4.7 and the date has passed. Mina decides again

RED   adm-zip is 0.6.1. Test the fix with this control off, then remove it
```

### The script, `temporary.mjs`

```js
import fs from 'fs';
const today = process.env.TODAY || new Date().toISOString().slice(0, 10);
const lock = JSON.parse(fs.readFileSync('package-lock.json')).packages;
const n = v => v.split('.').map(Number), atLeast = (a, b) => { const [x, y] = [n(a), n(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return true; };
let red = 0;
for (const t of JSON.parse(fs.readFileSync('temporary.json'))) {
  const have = lock['node_modules/' + t.package]?.version;
  const say = !have || atLeast(have, t.fixed_in) ? `RED   ${t.package} is ${have ?? 'gone'}. Test the fix with this control off, then remove it`
    : today > t.look_again ? `RED   ${t.package} is still ${have} and the date has passed. ${t.owner} decides again`
    : `ok    still needed until ${t.look_again}`;
  red ||= say.startsWith('RED'); console.log(say + '\n      ' + t.what);
}
process.exit(red ? 1 : 0);
```

It reads plain version numbers and the top copy of a package only. A second copy deeper in the tree needs its own look.

Read the last red line again, because the order matters. Take the control down in a test copy first and attack the new version with nothing in front of it. If you test the patch while the block is still up, you are testing the block. We installed 0.6.1, took every control away, and ran the four roads. All held, and honest uploads worked for everybody. Then the block can go. The test stays.

![Six steps in the life of a temporary control: attack with the door open, put the control up, attack again four ways, write the day to look again, attack with the control off when the patch comes, take the control away.](https://www.bugb.io/images/blog/hold-the-door-while-you-wait-for-a-patch-life.png "Step five is the one people skip.")

## What this does not give you

Four roads are the four we thought of. Another app has a mobile address, an old version of the API, or a job that reads the same zips from a mailbox. The hole in your library is open on all of them. A held door also says nothing about last week. If the hole was public before your block went up, look in the logs too. And if the feature is one you cannot close, cannot narrow and cannot check, then taking the app off the internet for a night is also a control, and sometimes the right one.

## Ten minutes, today

Find one block that is already in your nginx file or your firewall, from some old incident. Ask for the same address with a capital letter, then with a slash at the end, then on the app's own port from another machine that you own. Three requests with `curl`. If one of them answers, you have learned something before anybody else did.

If you want the reason for a block to stay beside the code it protects, where the next person and their coding agent will read it, that is what a [security decision record](https://www.bugb.io/bravos/security-decision-records) is for.
