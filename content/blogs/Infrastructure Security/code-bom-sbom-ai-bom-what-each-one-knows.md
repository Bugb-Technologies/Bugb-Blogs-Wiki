---
title: "SBOM, code BOM and AI BOM: what each list knows about your app"
slug: "code-bom-sbom-ai-bom-what-each-one-knows"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We made three lists for one small app: the packages it ships, what its own code does, and which AI agents act on it. Then we asked all three the same five questions. Each list fully answered one of them, and the two hardest needed two lists together."
category: "infrastructure-security"
---

A customer asks for your SBOM. You run one command, send a file with 111 packages in it, and feel prepared. The next mail says: "Thank you. Your support bot can issue refunds. Which part of the file covers that?"

None of it. An SBOM is the list of parts you ship, like the ingredients on a jar. It does not know what your own code does with them, and it has never heard of the bot. For that you need two more lists. A **code BOM** maps your own code: which addresses answer, who may open them, what they can touch. An **AI BOM** lists the agents: the ones inside your app, the ones your developers work with, and what each may do.

We made all three for one small app and asked them the same five questions.

![Three stacked cards. SBOM, what you ship, 111 packages. Code BOM, what your own code does, 7 ways in. AI BOM, who acts on it, 2 agents.](https://www.bugb.io/images/blog/code-bom-sbom-ai-bom-what-each-one-knows-three-lists.png "Each list has a different subject. None of them is a longer version of another.")

## The app and the three commands

The app is a help desk for a web shop, six short TypeScript files that we wrote for this. It has a few web addresses, imports reply templates from YAML files, and hands two tools to a bot that answers customers: look up an order, issue a refund.

The SBOM comes with npm, and [npm's own page](https://github.com/npm/cli/blob/latest/docs/lib/content/commands/npm-sbom.md) describes it. The AI BOM comes from GuardLink, our free tool. It reads the agents' settings files, and the notes in your code that say which tools you hand to a bot.

```bash
npm sbom --sbom-format cyclonedx > sbom.json
npx -y guardlink ai-bom -o ai-bom.json
```

Both files are CycloneDX, a public format that [covers software, machine learning models and more](https://github.com/CycloneDX/specification), so the tools you use for one can usually open the other.

"Code BOM" is a younger name, and you will not find it on that page. We mean the map that a code graph draws: every function, which one calls which, and where the outside comes in. Ours came from the code graph in Bravos.

## Question 1: an alert names qs. Do we have it?

This is what an SBOM is for. One search, and the answer is exact:

```text
$ jq -r '.components[] | select(.name=="qs") | .purl' sbom.json
pkg:npm/qs@6.17.2
```

Nobody on this team ever chose `qs`. It came along with `express`. The code BOM would have missed it, because our own files import five packages and `qs` is not among them. 106 of the 111 are like that.

## Question 2: can a stranger reach yaml.load?

Somebody remembers that `yaml.load` in the library `js-yaml` used to run code hidden in a file. Is that us?

The code BOM finds the call: `src/server.ts`, line 29, behind `POST /replies/import`, which needs a login. It reads our code and not the version number, so it marks the call as one that may run code. So: yes, a signed in person can send text there.

The SBOM has the other half. The version is 4.3.3, and [since version 4.0](https://github.com/nodeca/js-yaml/blob/4.1.0/CHANGELOG.md) the tags that carry code have moved out and `load` is "safe by default". We sent it the old attack to be sure. It answered "unknown tag".

One list alone would have started an argument here. The code BOM shouts, the SBOM shrugs, and you need both to close the question in five minutes. If you want to see what this looks like when the answer is bad, we took [an old version of the same library apart](https://www.bugb.io/blogs/reachable-is-not-the-same-as-exploitable).

## Question 3: what answers without a login?

Here is the part of the code BOM we would print and hang on the wall:

| Address | Who may open it |
| --- | --- |
| `GET /health` | Anyone |
| `GET /customers/export` | **Anyone** |
| `GET /orders/:id` | Signed in |
| `POST /orders/:id/refund` | Signed in |
| `POST /replies/import` | Signed in |

The second line is a mistake, and the most serious thing in the whole app. We started the app with two made up customers and asked, without a cookie:

```text
/orders/1          401
/customers/export  200  [{"name":"Sample One","email":"one@example.com"}, ...
```

The other two lists are perfectly clean on this. Every package could be up to date and every agent on a short leash, and the customer list would still be open. It is one missing word in the code we wrote ourselves.

## Question 4: who can send a customer's money back?

![The question goes to each list in turn. The SBOM has no line about it. The code BOM finds two ways in, a web address and a tool for a bot. The AI BOM says the reply bot holds that tool, with no approval step written down.](https://www.bugb.io/images/blog/code-bom-sbom-ai-bom-what-each-one-knows-refund.gif "The second way in is the one people forget.")

The code BOM says that two places call `refundOrder`: the web address, and the tool called `issue_refund`. The address has a login in front of it. The tool does not, because it is not a web address, and a review that walks through the routes never meets it.

The AI BOM says who is holding that tool: the reply bot, which reads what customers write all day. We had written down that the tool spends money, and no approval step, so GuardLink also lists it among the effects with nobody in front (shortened):

```text
$ npx -y guardlink lookup "ungated effects"
"effect": "spend",
"description": "refundOrder sends money back",
"file": "src/agent.ts",
```

Put together, it is a sentence you can take to a meeting: a customer can write to a bot that can pay them, and no person is in between.

## Question 5: what may the coding agent run without asking?

This one is not about the app at all. It is about the laptop where the app is written. Only the AI BOM has it, from the settings file in the repository:

- `npm test`, without asking.
- `npx` with anything after it, without asking.
- `git push`, only after a question.

The middle one means "download any package and run it". Neither your ingredients nor your code will tell you that somebody agreed to this. We went through [a settings file like this one](https://www.bugb.io/blogs/what-can-your-coding-agent-reach) line by line, if you want to check yours.

## The score

![Five questions in rows, three lists in columns. The SBOM fully answers one, the code BOM fully answers one, the AI BOM fully answers one. Two questions need two lists together.](https://www.bugb.io/images/blog/code-bom-sbom-ai-bom-what-each-one-knows-five-questions.png "Three questions have one owner. The two hardest need two lists.")

Which one should you make first? Go by the question that keeps coming back.

- **"Are we affected by this alert?"** SBOM. It is one command, so let your build write one for every release and keep them. You will want the one from March, too.
- **"Is this endpoint protected?" and "what breaks if I change this?"** Code BOM. It goes out of date with every commit, so make it from the code each time and do not maintain it by hand.
- **"What can the AI do?"** AI BOM. Make one when somebody adds an agent, a tool or a settings file, and read the difference in the pull request.

## What all three leave out

**Whether something can be attacked.** Lists say what is there. The open customer export was only certain once we had asked for it.

**Whether a guard is any good.** The code BOM says "signed in" because a function called `requireLogin` stands there. In our sample that function only checks that some cookie exists. Any cookie. A list will not blush for you, so read the guard once yourself.

**The services you call.** The app sends mail through somebody else's API. The code BOM shows a call going out, and the SBOM has no line for it, because it is not a package.

**What nobody wrote down.** The part about the reply bot came from three short notes in the code. Without them, the AI BOM would list the coding agent and stay silent about the bot. It also does not name the model behind it. The format has a place for models, and our file left it empty.

**What the tools could not follow.** Our code graph called its list of callers a lower bound, since the extra type checker for TypeScript was not installed. A good map marks its blank spots. Be careful with one that has none.

## Ten minutes, with what you have

Run the two commands at the top. Then make the poor man's code BOM, the list of addresses and whatever stands in front of them:

```bash
grep -rnE "(app|router)\.(get|post|put|patch|delete)\(" src
```

In our sample it prints five lines, and the one without `requireLogin` that is not a health check jumps out at you. In a real project you will get more lines and some of the guards will live elsewhere. Read it anyway, once, with a coffee.

When the list gets too long for coffee, [the code graph in Bravos](https://www.bugb.io/bravos/code-graph) draws it for you, and your coding agent can ask it the same questions before it changes anything.
