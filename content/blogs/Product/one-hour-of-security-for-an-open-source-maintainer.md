---
title: "One hour of security for a package you maintain alone"
slug: "one-hour-of-security-for-an-open-source-maintainer"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "You maintain a small package in the evenings. Five things worth one hour, tried on a sample npm package: what you really ship, where to report a hole, a threat model of two lines, one honest test and a release with no key to steal."
category: "research"
---

You wrote a small package four years ago. You maintain it in the evenings. This morning a stranger opened a public issue called "URGENT security hole", with the attack in it, and you do not know whether to answer, delete it or cry.

One hour, spent before that morning, changes it. Five minutes on what you really ship. Ten on a door for reports. Fifteen on a threat model of two lines. Fifteen on one test that attacks your own code. Fifteen on a release that needs no stored key. Then stop, and go back to the thing you like doing.

You are not a rare case. We took a small web app, express, pg, react, react-dom, vite, vitest, eslint and typescript, and looked at every package in its lockfile. There are 240, with the builds for other operating systems. For 122 of them, npm lists exactly one account that can publish.

![Bars. 240 packages in the lockfile, 122 have one account that can publish. Of those 122, 55 have no security policy we could find, 21 were published without a stored token, 16 have both a policy and no stored token.](https://www.bugb.io/images/blog/one-hour-of-security-for-an-open-source-maintainer-one-person.png "Counted from the npm registry and the repositories on 26 December 2026.")

This is not a list of careless people. Those packages work, for free, in other people's apps. Sixteen already have both a policy and a release without a stored token.

We did the hour on a sample package called `pathset`. It has one function and ten lines. `set({}, 'user.name', 'Ana')` gives you `{ user: { name: 'Ana' } }`.

## Minutes 0 to 5: look inside the parcel

```sh
npm pack --dry-run
```

This prints what npm would upload, and uploads nothing. Ours said this.

```text
npm notice 43B .env
npm notice 76B README.md
npm notice 277B index.js
npm notice 43B notes/todo.txt
npm notice 259B package.json
npm notice 212B test/set.test.js
```

The first line is a file with a token in it. It was never committed, so nobody sees it on GitHub. npm does not read git. It reads your folder, and it leaves out what `.gitignore` or `.npmignore` names. Our `.gitignore` had one line, `node_modules`.

Do not fix this with a longer list of things to hide. Name what you ship, in `package.json`.

```json
"files": ["index.js"]
```

The same command now lists three files: the readme, the code and `package.json`. Tomorrow's stray file stays home too.

## Minutes 5 to 15: a door that is not a public issue

Two things, and the first is a switch. On GitHub, open Settings, then Advanced Security, and press Enable beside [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository). Your repository gets a "Report a vulnerability" button, and what comes through it stays between you and the reporter until you publish.

Then a `SECURITY.md`. Keep it honest and short. This is the whole file we wrote.

```markdown
# Security

Found a way to make `set()` change something it should not? Please do not open an issue.
Use **Report a vulnerability** on the Security tab of this repository. Only I can read it.

- You get an answer within 7 days. I do this alone, in the evenings.
- Supported: the newest 1.x version.
- In scope: any path that changes an object other than the one you passed in.
- Out of scope: your app passing a value it should not have, because `set()` never looks at values.
```

The last two lines save you the most time. They tell a researcher, and the tools that now send reports in bulk, what your package promises and what it does not. You can only write them if you know. That is the next step.

A `security.txt` file is for [websites](https://securitytxt.org/). If your package has no site of its own, skip it with a clear conscience.

## Minutes 15 to 30: a threat model of two lines

The words sound like a week of meetings. For one function it is two questions. What could a stranger do through this code? What could a stranger do through me?

We used GuardLink, which is free and keeps the answers as comments beside the code. In a package you want it small, so ask it to stay inside its own folder.

```sh
guardlink init . --mode inline --no-root-files
```

Then the two answers, in the file of definitions it made.

```js
// @threat A path from a stranger could change every object in the app (#every-object) [high] cwe:CWE-1321 -- "Someone could make the app treat every visitor as an admin. Technical: a key such as __proto__ reaches Object.prototype"
// @threat Somebody else could publish as us (#publish-as-us) [critical] cwe:CWE-522 -- "Everyone who installs the next version could run code we never wrote. Technical: a long lived npm token is copied from a laptop or a CI job"
```

The first one needs a sentence. In JavaScript nearly all objects share a parent. If your code can be talked into writing on the parent, every object in the app changes at once. A package that sets values by path is exactly the place where that happens.

We gave the function a name in the same file, `#set`, and put one `@exposes` line above it to say the hole is there. Then we ran `guardlink validate .`

```text
⚠  1 unmitigated exposure(s):
   #set → #every-object [high] (index.js:2)
```

Now it is written down, with a line number, and it will keep saying so until something changes.

## Minutes 30 to 45: one test that attacks you

This was the part that surprised us. The famous fix is to refuse the key `__proto__`. So we wrote it. Then we wrote a test that does not ask whether the key was refused. It asks whether a brand new, empty object has suddenly become an admin.

```js
const spellings = [
  '__proto__.admin',
  'constructor.prototype.admin',
  ['__proto__', 'admin'],
  [['__proto__'], 'admin'],
];

for (const path of spellings) {
  test(`no path changes every object: ${JSON.stringify(path)}`, () => {
    try { set({}, path, true); } catch {}
    const changed = ({}).admin;
    delete Object.prototype.admin;
    assert.equal(changed, undefined);
  });
}
```

![Animation of four spellings of one attack against three fixes. Refusing one word stops two of four. Refusing three words stops three of four. Turning every key into text first stops all four.](https://www.bugb.io/images/blog/one-hour-of-security-for-an-open-source-maintainer-four-spellings.gif "The last spelling hides the word inside a list. It got past two fixes.")

Refusing one word stopped two of the four. Refusing `constructor` and `prototype` as well stopped three. The fourth hides the word in a list of its own. The check compares a list with a word, finds them different and says go ahead. One line later JavaScript turns that list into text, and it is `__proto__` again.

The fix that held turns every key into text before it checks.

```diff
-  const keys = Array.isArray(path) ? path : path.split('.');
+  const keys = (Array.isArray(path) ? path : path.split('.')).map(String);
+  if (keys.some((key) => NEVER.has(key))) throw new TypeError('pathset: that key is not allowed');
```

Take the lesson to your own package. Do not test that your check runs. Test that the bad thing did not happen, and spell the attack in more than one way. Four spellings, not one, is the difference between a fix and a feeling.

## Minutes 45 to 60: release without a key

The other threat is you. If a token that can publish your package sits on a laptop or in a CI secret, whoever copies it is you.

npm is ending this anyway. Its target is 28 February 2027. On that day it [plans to expire](https://blog.github.com/changelog/2026-12-14-npm-ending-bypass-2fa-direct-publishing-feb-28-2027-whats-next-ga/) the tokens that publish directly and skip the second factor. If your release job uses one, it stops when they do.

The replacement is called [trusted publishing](https://docs.npmjs.com/trusted-publishers/). You tell npm once which repository and which workflow file may publish, and npm gives that workflow a short lived pass each time. Add [staged publishing](https://docs.npmjs.com/staged-publishing/) and the new version waits until you approve it with your second factor.

![A release in five steps. You push a tag, GitHub runs the tests, the version waits on npm where nobody can install it, you approve it with your second factor, then everybody can install it.](https://www.bugb.io/images/blog/one-hour-of-security-for-an-open-source-maintainer-release.png "The approval is the step a stolen repository cannot do for itself.")

```yaml
name: release
on:
  push:
    tags: ['v*']
permissions:
  contents: read
  id-token: write
jobs:
  stage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@df4cb1c069e1874edd31b4311f1884172cec0e10 # v6.0.3
      - uses: actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38 # v6.5.0
        with:
          node-version: 24
          registry-url: https://registry.npmjs.org
          package-manager-cache: false
      - run: npm test
      - run: npm stage publish
```

Four things that will cost you an evening if nobody says them.

- **Leave direct publishing off.** npm asks whether the workflow may also run a plain `npm publish`. Say no, or somebody with your repository can skip the wait.
- **Do the npm side last.** A new trusted publisher that has not published within 2 days expires, and you start again. Set it up when a release is ready.
- **Use Node 24 here.** Staging needs npm 11.15 or newer. Today's Node 22 still comes with npm 10.9.
- **Close the old way.** After the first release works, open the package settings on npmjs.com, choose "Require two-factor authentication and disallow tokens", then revoke the token. Until then you have two doors, and one is the old one.

If your package has dependencies, add `npm ci` before `npm test`. You can rehearse from your own folder without logging in. `npx npm@12 stage publish --dry-run` shows the parcel and sends nothing.

## What the hour does not buy

We ran everything here except the clicks on GitHub and npm, which need a real package. The minutes are a budget, not a stopwatch reading.

The hour does not check the packages you depend on. It does not find a hole you did not think of, and one function has fewer of those than your project does. A person holding your open laptop and your second factor is still you. And no file answers a reporter. If a week is too short for you, write three.

If you have ten minutes and not sixty, run `npm pack --dry-run` and press the Enable button.

The next time somebody writes to you about a hole, it will arrive in private, against a list of what you promise, with a test file waiting for one more line. For what to do in that hour, read [the first hour of a zero day](https://www.bugb.io/blogs/zero-day-the-first-hour).
