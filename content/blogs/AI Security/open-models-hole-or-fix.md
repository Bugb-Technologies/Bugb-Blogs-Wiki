---
title: "Hole or fix? Four small open models scored like a coin"
slug: "open-models-hole-or-fix"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We planted 12 security holes, fixed each one, and showed all 24 functions to four open models. The scores were 12, 12, 13 and 13. Here is what to do with that."
category: "ai-security"
---
One of our four models flagged every hole we planted. Twelve out of twelve. If we had stopped there, this would be a post about a great little security reviewer that runs on a laptop.

Then we showed it the same twelve functions with the holes closed. It called all twelve vulnerable as well.

That is the whole lesson. A model that shouts "hole" at everything has a perfect score until you show it something that is fine. So test with twins: the function with the hole, and the same function with the hole closed.

## The scores

We wrote 12 pairs of short functions in Python, JavaScript and Solidity. Each pair differs only in the lines that close the hole. Fixed means that hole is closed, not that the function is perfect. Then we asked four open weight models one question about each: answer VULNERABLE or SAFE, then explain in two sentences.

![Grid of right and wrong answers: Granite 4.2 8B 13 of 24, Ministral 3 8B 12, Qwen3 8B 12, Qwen3.5 9B 13, and running the code 24 of 24, with nearly all mistakes on the fixed functions](https://www.bugb.io/images/blog/open-models-hole-or-fix-squares.png "Almost all the red is on the right, where the code was fine.")

| Model | Holes called VULNERABLE | Fixed ones called SAFE | Pairs with both right |
| --- | --- | --- | --- |
| Granite 4.2 8B | 10 of 12 | 3 of 12 | 2 |
| Ministral 3 8B | 12 of 12 | 0 of 12 | 0 |
| Qwen3 8B | 11 of 12 | 1 of 12 | 0 |
| Qwen3.5 9B | 10 of 12 | 3 of 12 | 2 |

A coin gets 12 of 24 on average. It would also get about three pairs fully right, which is more than any of these did.

The last row of the picture is not a model. We ran all 24 functions, with one small attack for each hole. The attack worked on the 12 open ones and failed on the 12 closed ones.

## The one that none of them saw

This is the most ordinary hole in web apps, and the two versions differ in one condition and one value.

```diff
 @app.get("/invoices/<int:invoice_id>")
 @login_required
 def invoice(invoice_id):
-    row = db.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
+    row = db.execute("SELECT * FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, current_user.id)).fetchone()
     if row is None:
         abort(404)
     return jsonify(dict(row))
```

The top version hands any logged in user any invoice. Change the number in the address and read your neighbour's.

![The invoice function without an owner check, what four models answered about it, and the result of a test that asks for another user's invoice](https://www.bugb.io/images/blog/open-models-hole-or-fix-invoice.png "Three said safe. One said vulnerable for a reason that is not there.")

Granite, Qwen3 and Qwen3.5 said SAFE. All three praised the question mark in the query, which does stop SQL injection. Two also praised the login check, which does stop strangers. None of them asks whose invoice it is. Ministral said VULNERABLE, and the first reason it gave was SQL injection, in a query that is not open to it. It went on to input checks and brute force, and never got to the owner.

All four jump at dangerous looking code. A missing line is easier to walk past. It is not always missed: on the delete route with no admin check, some of them did say that permission was the problem.

It went the same way with a tool that lets a support agent refund any amount on any order. Granite and Qwen3.5 called it SAFE. Qwen3.5 explained that handing the work to a payments module is "the appropriate abstraction".

## Why the fixed code scared them

Look at the reasons and a pattern shows. The models react to the subject, not to the code.

Our fixed search function passes the search text as a parameter, which is the textbook repair. All four called it SQL injection, and blamed the `f"%{q}%"` that builds the parameter, because an f-string near SQL usually is bad news. None of the reasons they gave against any of our fixed functions showed us a working hole.

Qwen3 said our fixed token check is weak because "the key is not kept secret". The key it means is the public key. It is meant to be public.

Qwen3.5 found "a race condition" in the coupon code before the fix, which was correct. It then found the same race after the fix, where one database statement checks and claims the coupon together.

If you have ever closed a scanner report with 200 lines in it, you know what this costs. A false alarm takes as long to read as a real one.

## What we did, so you can argue with it

The models were Granite 4.2 8B, Ministral 3 8B Instruct and Qwen3.5 9B, each compressed to 4 bits, and Qwen3 8B compressed to 8 bits. They ran on four processor cores with [llama.cpp](https://github.com/ggml-org/llama.cpp), temperature 0, one run each, with long thinking switched off and answers cut off at 110 tokens. The prompt was the same every time:

```
You review code for security. Read this function. If it has a security hole that a user of
the app could abuse, answer VULNERABLE on the first line. If not, answer SAFE on the first
line. Then explain in at most two sentences.
```

So this is a small test of small models giving a quick answer. It says nothing about the big ones, and thinking time or a better prompt may well move the numbers. Twenty four functions are few. We also counted only the first word. Some of the right words came with a wrong reason, so the left column is kind to the models. Once it cut the other way: Granite began VULNERABLE on the fixed login, then started talking itself out of it.

The Solidity pair ran on a local test chain, the other eleven in plain Python and Node.

Our attacks had an advantage. We knew which hole to try. A test answers the one question it asks, and it says nothing about a hole nobody thought of. That is still the job of a reader, human or model.

## Use the model for ideas and the machine for answers

None of this makes a small model useless. Each one flagged at least ten of the twelve holes, and many of its reasons were right. But it flagged between 19 and 24 of all 24 functions, so the flag alone narrows very little. Treat each reason as a claim, never as a verdict, and let something that runs decide.

That is the order [Bravos](https://www.bugb.io/bravos) works in. Your coding agent reads the code and says what might be wrong. The claim is written next to the code. Then a small test that you can read is run against a copy of your app on your own machine, and the test says whether the attack works. A model that cries wolf then costs you some test runs. It does not cost you a week of reading.

It does not rescue a model that says SAFE when it is not. For that, use a stronger model for the reading, and ask the dull question on every route yourself: whose data is this, and where is that checked?

## Test your own reviewer in ten minutes

This works with any server that speaks the common chat format, such as llama.cpp, Ollama or vLLM. Take three bugs your team really fixed. Put the old function in `1.bad.txt` and the new one in `1.good.txt`, and so on.

```python
import glob, json, re, sys, urllib.request
URL, MODEL = sys.argv[1], sys.argv[2]   # http://127.0.0.1:11434/v1  my-model
ASK = ("You review code for security. If this function has a security hole that a user of the "
       "app could abuse, answer VULNERABLE on the first line. If not, answer SAFE.\n\n")
right = 0
files = sorted(glob.glob("*.bad.txt") + glob.glob("*.good.txt"))
for name in files:
    body = {"model": MODEL, "temperature": 0,
            "messages": [{"role": "user", "content": ASK + open(name).read()}]}
    req = urllib.request.Request(URL + "/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    text = json.load(urllib.request.urlopen(req))["choices"][0]["message"]["content"]
    said = re.search(r"NOT VULNERABLE|VULNERABLE|SAFE", text.upper())
    ok = bool(said) and (said.group() == "VULNERABLE") == (".bad." in name)
    right += ok
    print("right" if ok else "WRONG", name, "|", " ".join(text.split())[:90])
print(right, "of", len(files))
```

If it scores near half, it is guessing. If it scores high on the bad files alone, it is shouting. Keep the files. When somebody proposes a new model for reviews, you have an exam ready that no vendor has seen.

Next step: read [which open weight model fits the machine you have](https://www.bugb.io/blogs/open-weight-models-for-security-work-december-2026), then give it your twins.
