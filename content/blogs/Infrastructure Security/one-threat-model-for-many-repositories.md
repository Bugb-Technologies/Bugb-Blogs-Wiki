---
title: "Three clean repositories, one hole: a threat model for the whole system"
slug: "one-threat-model-for-many-repositories"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A note typed in the shop ran as code in the warehouse, and each of three repositories was right to call itself clean. How to link their threat models, what the merged view shows, and four things to agree on before you rely on it."
category: "infrastructure-security"
---

"The API cleans that, right?"

It is a fair question, asked in a chat, by somebody who maintains one repository out of three. The person who maintains the API would have said no. Nobody asked them, because the question was a sentence in a head and never reached a keyboard.

Holes like this live between repositories. The frontend is fine, the API is fine, the worker is fine, and a stranger's text runs as code on a screen in the warehouse. To see it you have to look at the road through all three at once. You can do that with free tools: keep a small threat model in each repository, give shared things one name, link the repositories, and read the road from the first stranger to the last screen.

We built such a shop with the free tool [GuardLink](https://github.com/Bugb-Technologies/guardlink) to see what the joined view really adds. The honest answer is that joining alone found nothing. Reading the road did.

## Three teams, three true sentences

A customer orders something and types a note for the packer.

- `shop-web` takes the order and shows the customer their order page. It escapes the note there, so special characters are shown as text.
- `orders-api` stores the note exactly as typed. That is the right thing for a database to do, and a comment says that whoever shows the note must escape it.
- `packing-worker` fetches the order and writes a packing slip, a small web page for the warehouse.

The worker has these notes above its one function. They are GuardLink annotations, comments that a program can read. `@flows` is a step that data takes. `@assumes` is something the author trusts without checking.

```python
# @flows #orders-api -> #packing-slip via GET./orders/<number>
# @flows #packing-slip -> WarehouseScreen via slip.html
# @assumes #packing-slip -- "Notes were checked by the shop before they got here"
def print_slip(number):
```

We ran `guardlink validate .` in each repository. All three ended with the same line.

```
✓ All annotations valid, no unmitigated exposures.
```

![Three repositories. The shop escapes the note on its own page, the api stores it as typed, the worker trusts what the api sends, and each says clean. Below them, a stranger types a note, it is stored and passed on, and it runs in the warehouse.](https://www.bugb.io/images/blog/one-threat-model-for-many-repositories-three-clean.png "Every answer is right for its own repository.")

Then we started all three on one machine and ordered something with the note `Ring twice <script>document.title="run by a customer"</script>`. The customer's page showed it as harmless text. The packing slip had this in it.

```html
<h1>Pack order 1</h1><p>Note: Ring twice <script>document.title="run by a customer"</script></p>
```

We opened the slip in a browser, and the title of the window changed to "run by a customer". Ours only renames a window. A real one would act with the rights of whoever packs the boxes. OWASP describes this family as [blind cross site scripting](https://community.owasp.org/attacks/xss/): the text goes in at the front, and it runs later, in a back office tool the attacker never sees.

![A note with a script tag is typed in the order form, kept as typed by the api, shown as text on the customer page and run as code on the packing slip.](https://www.bugb.io/images/blog/one-threat-model-for-many-repositories-trip.gif "The api served both readers the same text. Only one of them escaped it.")

## Linking them, and the first disappointment

With the three folders side by side, linking is one command.

```
guardlink link-project ./shop-web ./orders-api ./packing-worker --workspace shop
```

It writes a small `workspace.yaml` into each repository with the names of the three members. Look at the change before you commit it, because the command also adds instruction files for coding agents, such as `AGENTS.md`.

Before linking, the worker complained that `#orders-api` was never defined. After linking, it knew where that name lives.

```
⚠ worker.py:7: Linked reference: #orders-api is defined in sibling orders-api; resolved at merge, coverage is not checked here.
```

Next, each repository writes a report and `merge` puts them together. The [full guide](https://docs.bugb.io/guardlink/guides/link-repositories-into-a-workspace/) has the details.

```
guardlink report . --format json -o guardlink-report.json     # in each repository
guardlink merge shop-web/guardlink-report.json orders-api/guardlink-report.json \
  packing-worker/guardlink-report.json --strict -o shop.html --json shop.json
```

```
✓ shop — 3/3 repos loaded
  21 annotations | 4 assets | 3 threats | 3 controls
  3 mitigations | 0 exposures | 0 unmitigated
```

Zero. The hole is there, we had just watched it run, and the joined model is as calm as the three separate ones. Of course it is. A merge adds up what people wrote, and nobody had written this down. Three teams who each believe they are fine add up to one system that believes it is fine.

## Read the road, not the total

What does change is the length of the road. In the worker's repository alone, the walk to the warehouse starts at a friend.

```
1. #orders-api --GET./orders/<number>--> #packing-slip --slip.html--> WarehouseScreen
```

Nothing here looks alarming. It is our own API. Now the same command, `guardlink paths . --all`, in the folder that holds the three linked repositories. This is the second of the two roads it printed.

```
2. Customer --POST./order--> #order-form --POST./orders--> #orders-api --GET./orders/<number>--> #packing-slip --slip.html--> WarehouseScreen
   mitigated by #note-limit, #bound-values
     shop-web/server.js:6
     shop-web/server.js:7
     packing-worker/worker.py:7
     packing-worker/worker.py:8
```

The first word is different. It says `Customer`. A person we know nothing about has a straight road to a screen in our warehouse, through two repositories and two programming languages, with a line number for each step.

Read the second line too. "Mitigated by" lists the protections on that road. `#note-limit` is a limit of 300 characters. `#bound-values` protects the database from a trick with quotes. Both are real, and neither has anything to do with code in a note. The other road, the one to the customer's own page, has a third name on it, `#escape-on-page`. Put the two lists beside each other and the missing word is the bug.

You do need `--all` for this. Without it, the command hides every road that has any protection on it, even one against a different threat, and this road disappears. We wrote about that trap, with a short script that asks about one threat at a time, in [the post about the door nobody guards](https://www.bugb.io/blogs/undefended-paths-find-the-door-nobody-guards).

## Now somebody can own it

Once the road is visible, the sentence is easy to write, and it belongs to the repository that builds the page.

```diff
- # @assumes #packing-slip -- "Notes were checked by the shop before they got here"
+ # @exposes #packing-slip to #note-script [high] cwe:CWE-79 -- "The note is put in the page as it was typed"
```

`#note-script` is a threat that `shop-web` had already defined, because it guards against it on its own page. The worker can use the same name, since names are shared across linked repositories. We made the reports again, and `guardlink estate shop.json` had something to say.

```
Repositories
  ✓ orders-api — 0 open, 0 confirmed  6963765
  ⚠ packing-worker — 1 open, 0 confirmed  ef2e5ca
  ✓ shop-web — 0 open, 0 confirmed  e2bad29

1 open exposure(s) — 1 high

  packing-worker
    [high] #packing-slip → #note-script
        packing-worker/worker.py:9  The note is put in the page as it was typed
```

One list for the whole system, and each line has an owner. The repair is `html.escape(order['note'])` in the worker, with its own note about it. Afterwards the slip held `&lt;script&gt;`, no script ran in the browser, and the estate was back to zero for a better reason.

The API stays as it is. If it had started to escape notes, the customer's page would escape them a second time and show rubbish, and the next reader might need the plain text for a label or a CSV file. Escape where the text becomes a page.

## Before you rely on the joined view

It is only as good as what goes into it. Agree on four things first.

**Name every report you expect.** Write the paths out one by one, as above, and keep `--strict` on. We deleted the worker's report and ran the command again. It stopped with an error, which is what you want from a job that speaks for three teams.

```
✗ 1 of 3 repositories could not be read (packing-worker) — this estate was answered in part
```

**Only the owner may call a thing safe.** We put one line in `orders-api` that said the packing slip was safe because the API uses bound values. That is the kind of thing a tired person writes. It is true about the database, it says nothing about the slip, and the slip still ran the script. A few lines over the merged file find every sentence like that.

```python
import json, sys

model = json.load(open(sys.argv[1]))["model"]
repo = lambda note: note["location"]["file"].split("/")[0]
home = {"#" + a["id"]: repo(a) for a in model["assets"]}
for m in model["mitigations"]:
    if home.get(m["asset"]) != repo(m):
        print(f"{m['asset']} belongs to {home.get(m['asset'])}, but {m['location']['file']} says it is safe")
```

```
#packing-slip belongs to packing-worker, but orders-api/app.py says it is safe
```

**A rename breaks the thread quietly.** When we renamed the threat in `shop-web`, that repository still validated. Only the merge noticed that the worker was now pointing at a name that no longer exists. A shared name is an interface, so change it the way you change an API.

**A pipeline sees one repository.** A build normally checks out only its own code. There, the worker's check passes with a warning that its siblings were not read. The joined answer has to come from a job that collects all reports. GuardLink's repository has [two example workflows](https://github.com/Bugb-Technologies/guardlink/tree/main/examples/ci) for this, one for each service and one that merges.

## Is it worth it for you?

If you have one repository, no. If you have three that hand each other data typed by strangers, yes, but you can find out this afternoon without any tool.

Take one text field that a stranger can fill in. Follow it on paper through every repository until it reaches a screen, a file, a mail or a command. At each handover write one line: who checks this text, and against what. Then send the line to the person on the other side and ask if it is true.

The first "I thought you did that" is your finding.

If you would rather have the lines live beside the code and stay there when people leave, that is what the [threat model in Bravos](https://www.bugb.io/bravos/threat-model) is for, with your coding agent keeping the notes as it changes each service.
