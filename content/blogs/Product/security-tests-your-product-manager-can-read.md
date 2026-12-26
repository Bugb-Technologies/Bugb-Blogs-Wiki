---
title: "Security tests your product manager can read"
slug: "security-tests-your-product-manager-can-read"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Four security rules written as plain sentences, turned into tests that anybody can check. One of the four was false when we ran it, and another was true and still wrong. With the small script, so you can try it on your own app today."
category: "company"
---

"Can support see bank accounts?" somebody asks in a sales call. The product manager says no. She is sure, because she wrote that requirement herself last spring.

Is it still true? She cannot read the tests. The developers can, but the tests say things like `test_get_invoice_serializer_excludes_field`, and nobody has compared that line with her sentence since the day it was written. So a promise to a customer rests on a memory.

There is a simple way out. Write the rule as one sentence that a product person signs. Put a few examples under it, also in plain words. Let a small script act out the examples against the real app, and print the same sentence back with one word in front of it, `HOLDS` or `FALSE`. We tried it on a small invoice app with four sentences. The first one was false.

## The file that everybody signs

This is the complete test file. No code hides behind it that you would have to trust, apart from a short script further down.

```text
RULE 1  Support may see an invoice, never a bank account.
  sara  opens    /invoices/1            sees        Harbour Cafe
  adam  opens    /invoices/1            sees        NL91
  sara  opens    any page               never sees  NL\d\d

RULE 2  A customer only ever sees their own company.
  ana   opens    /invoices/1            sees        Harbour Cafe
  ana   opens    /invoices/2            never sees  Northwind
  ben   opens    any page               never sees  Harbour|NL91

RULE 3  A paid invoice cannot be changed by anybody.
  adam  changes  invoice 1 to 950       is told     changed
  adam  changes  invoice 2 to 1         is told     no
  ben   changes  invoice 2 to 1         is told     no

RULE 4  A refund above 500 needs a second person.
  adam  refunds  500 on invoice 1       is told     sent
  adam  refunds  501 on invoice 1       is told     waiting
  adam  approves the last refund        is told     no
  ines  approves the last refund        is told     sent
```

Sara works in support, Adam and Ines in accounts, Ana and Ben are customers. Two odd things need a word. `NL\d\d` means "NL and two digits", the way our test bank accounts begin, and a bar means "or".

Two habits make this file honest. Every rule has at least one line where something is allowed, because an app that refuses everybody would keep all four rules and be useless. And two rules say "any page". The script asks the app for the list of all its pages and opens every one, so nobody has to remember them.

## One of the four was false

```text
FALSE  1  Support may see an invoice, never a bank account.
         sara opened /invoices/1/history and saw NL02
HOLDS  2  A customer only ever sees their own company.
HOLDS  3  A paid invoice cannot be changed by anybody.
HOLDS  4  A refund above 500 needs a second person.
```

The invoice page was right. It takes the bank account out for support. But the app also keeps a history of changes, and one line of it says "bank account changed from NL02 to NL91", with both numbers in full. The developer who built the history was thinking about changes, not about bank accounts. The sentence was about bank accounts, so it noticed.

![Four boxes. The sentence about support and bank accounts leads to three examples, then the app is asked as Sara and as Adam, and the answer is FALSE because Sara saw an old bank account in the history.](https://www.bugb.io/images/blog/security-tests-your-product-manager-can-read-sentence.png "The person who wrote the first box can read the last one.")

Read that output again as the product manager. She does not need to know what a route is. She knows who Sara is, what a history is, and that the answer in the sales call was wrong.

## One of the four was true, and still wrong

Rule 4 holds. 501 waits for a second person, and Adam cannot approve his own refund. Now ask the person who wrote it one question. What about two refunds of 300?

We tried it. Both were sent at once.

![Two rows of bars against a limit of 500. One refund of 501 waits for a second person. Two refunds of 300 on the same invoice go out with one person.](https://www.bugb.io/images/blog/security-tests-your-product-manager-can-read-refund.png "The code does what the sentence says. That is the problem.")

This is not a bug a developer can find, because the code does exactly what was asked. It is also not something a scanner can know. It needs the owner of the rule to say what the rule was for. If it was there so that no single person can send a lot of money away, the sentence should say that.

> Refunds above 500 in total on one invoice need a second person.

With the new words, and examples of 300, then 200, then 1, the same code gives a different answer:

```text
FALSE  4  Refunds above 500 in total on one invoice need a second person.
         adam refunds 1 on invoice 1: expected waiting, got sent
```

Then the repair is clear, for this rule and for the first one.

```diff
-    return jsonify([h for h in history if h["invoice"] == id])
+    lines = [h for h in history if h["invoice"] == id]
+    if STAFF.get(me()) == "support": lines = [h for h in lines if "bank account" not in h["text"]]
+    return jsonify(lines)

-    waits = amount > 500
+    waits = amount + sum(r["amount"] for r in refunds if r["invoice"] == id) > 500
```

After that all four hold. The first repair is a plaster, by the way. It depends on the words "bank account" in a text. The better one is to never write the number into the history, and the sentence will keep either of them honest.

## Next month somebody adds a page

The real test of a test is the change that nobody connects with it. We added a print page, four lines, a very normal request. We did not touch the rules file.

```text
FALSE  1  Support may see an invoice, never a bank account.
         sara opened /invoices/1/print and saw NL91
         sara opened /invoices/2/print and saw NL20
```

A test for the invoice page would have stayed green, because the invoice page is still fine.

![Animation of the same four sentences at four moments. First the bank account rule is false. Then the refund rule gets clearer words and is false too. After the repair all four hold. When a print page is added, the bank account rule is false again.](https://www.bugb.io/images/blog/security-tests-your-product-manager-can-read-runs.gif "The report has four lines on every day of the year.")

## How to write a sentence that can be false

A rule is useful when you can imagine the moment it breaks. Compare:

| Nobody can test this | Somebody can sign this |
| --- | --- |
| Customer data is protected | A customer only ever sees their own company |
| Support has limited access | Support may see an invoice, never a bank account |
| Large refunds are controlled | Refunds above 500 in total on one invoice need a second person |
| Old accounts are handled properly | A person who left cannot open anything, from the minute they are removed |

Name a person, a thing and a word like never, only or needs. Leave out how it is built. If a sentence needs "normally" or "should", there is a decision in it that nobody has taken yet. Take it now, in a meeting, and not in the middle of an incident.

You may owe somebody these sentences anyway. The OWASP security standard, ASVS 5.0, [starts its chapter on permissions](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x17-V8-Authorization.md) with documentation. Before it asks for a single check in the code, it wants written rules on who may use which function and see which data, and at its second level also which field. "Never a bank account" is a rule about a field.

## The script

It is 32 lines and only understands five phrases. It stops when it meets one it does not know, because a line that is skipped in silence is worse than no line.

### `ask.py`, for a Flask app

```python
import re, sys
import app as shop

def pages():                                  # every page the app has, today and later
    for rule in shop.app.url_map.iter_rules():
        if "GET" in rule.methods and rule.endpoint != "static":
            for id in (1, 2): yield re.sub(r"<.*?>", str(id), rule.rule)

def do(who, what):
    web, head = shop.app.test_client(), {"X-User": who}
    if what == "opens any page": return [(p, web.get(p, headers=head).text) for p in pages()]
    if m := re.match(r"opens (/\S+)", what): return [(m[1], web.get(m[1], headers=head).text)]
    if m := re.match(r"changes invoice (\d+) to (\d+)", what): r = web.post(f"/invoices/{m[1]}/total", json={"total": int(m[2])}, headers=head)
    elif m := re.match(r"refunds (\d+) on invoice (\d+)", what): r = web.post(f"/invoices/{m[2]}/refunds", json={"amount": int(m[1])}, headers=head)
    elif what == "approves the last refund": r = web.post(f"/refunds/{len(shop.refunds) - 1}/approve", headers=head)
    else: sys.exit(f"nobody taught me: {what}")
    return [(what, "no" if r.status_code >= 400 else r.text)]

false = 0
for block in open(sys.argv[1] if len(sys.argv) > 1 else "rules.txt").read().split("RULE ")[1:]:
    title, *lines = block.strip().splitlines(); shop.reset(); wrong = []
    for line in lines:
        who, what, test, words = re.match(r"\s+(\S+)\s+(.+?)\s{2,}(sees|never sees|is told)\s+(.+)", line).groups()
        what = " ".join(what.split())
        for place, answer in do(who, what):
            hit = re.search(words, answer)
            if test == "never sees" and hit: wrong.append(f"{who} opened {place} and saw {hit[0]}")
            if test != "never sees" and not hit: wrong.append(f"{who} {what}: expected {words}, got {answer[:40]}")
    print(f"{'FALSE' if wrong else 'HOLDS':6} {title}")
    for w in wrong: print("         " + w)
    false += bool(wrong)
sys.exit(bool(false))
```

### `app.py`, the sample app with its mistakes left in

```python
from flask import Flask, abort, jsonify, request
app = Flask(__name__)
STAFF = {"sara": "support", "adam": "accountant", "ines": "accountant"}
CUSTOMERS = {"ana": 1, "ben": 2}
invoices, history, refunds = {}, [], []

def reset():
    history.clear(); refunds.clear()
    invoices.update({
        1: dict(id=1, company=1, customer="Harbour Cafe", total=900, status="open", bank="NL91 TEST 0417 1643 00"),
        2: dict(id=2, company=2, customer="Northwind Clinic", total=7200, status="paid", bank="NL20 TEST 0550 9001 11")})
    history.append(dict(invoice=1, by="adam", text="bank account changed from NL02 TEST 0123 4567 89 to NL91 TEST 0417 1643 00"))
reset()

def me():
    return request.headers.get("X-User", "")          # stands in for a real sign in

def find(id):
    invoice = invoices.get(id) or abort(404)
    if me() in STAFF or CUSTOMERS.get(me()) == invoice["company"]: return invoice
    abort(404)

@app.get("/invoices/<int:id>")
def invoice(id):
    seen = dict(find(id))
    if STAFF.get(me()) == "support": del seen["bank"]
    return jsonify(seen)

@app.get("/invoices/<int:id>/history")
def invoice_history(id):
    find(id)
    return jsonify([h for h in history if h["invoice"] == id])

@app.post("/invoices/<int:id>/total")
def change_total(id):
    if find(id)["status"] == "paid": abort(409)
    invoices[id]["total"] = request.json["total"]
    return "changed"

@app.post("/invoices/<int:id>/refunds")
def refund(id):
    if STAFF.get(me()) != "accountant": abort(403)
    find(id); amount = request.json["amount"]
    waits = amount > 500
    refunds.append(dict(invoice=id, amount=amount, by=me(), state="waiting" if waits else "sent"))
    return ("waiting for a second person" if waits else "sent"), 202 if waits else 200

@app.post("/refunds/<int:n>/approve")
def approve(n):
    if STAFF.get(me()) != "accountant" or refunds[n]["by"] == me(): abort(403)
    refunds[n]["state"] = "sent"
    return "sent"
```

It uses our sample app, where a header stands in for the sign in, so you will change the `do` function to sign in the way your app does. Run it against a copy with test data, never against live customers, because it really does send refunds.

What it does not do: it checks the examples you wrote, plus every page it can open with a simple number. It does not know pages that need other input, files, emails that go out, or a clever attacker. A sentence that `HOLDS` means these examples held today. Say it like that in the sales call as well.

## Ten minutes, no code

Write four sentences about your own product, without opening the code. Send them to the person who built it and ask one thing. "Which of these would you bet on?" The one that gets a long answer is the one to test first.

## Where the sentences live

In the repository, next to the code, so that a change to a rule is a change that somebody sees and approves. We put the same four into a security decision record, a short page with what the team decided, and noted beside the code which places keep each rule and that the print page breaks one. Then `bravos rules` printed the sentences back, with a file and a line. Here are the first two, shortened:

```text
looks broken                 SDR-0 R1  Support may see an invoice, never a bank account.  [draft]
                             enforced at app.py:24
                             enforced at app.py:31
follows the rule, not tested SDR-0 R2  A customer only ever sees their own company.  [draft]
                             enforced at app.py:18
```

Under the first rule it also named the line that breaks it, `app.py:61`, which is the print page. It says draft, because a person has not approved the record yet, and only a person can. And it says "not tested" where it has only read the code. We like that word in a report. It is the difference between somebody told us and somebody tried.

That page is where a product person and a developer can finally look at the same line. [See what a security decision record looks like](https://www.bugb.io/bravos/security-decision-records).
