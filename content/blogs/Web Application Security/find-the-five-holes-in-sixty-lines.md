---
title: "Find the five holes in these sixty lines"
slug: "find-the-five-holes-in-sixty-lines"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A puzzle for people who review code. A small invoice app, sixty lines, five real holes and one line that only looks like a hole. Hunt first, then read the answers with the request that proves each one, and what the scanners said."
category: "web-security"
---

You have a pull request to review and a coffee that is still hot. Sixty lines of Python, tidy, short functions, the tests are green. Do you approve it?

Here is the whole app. It keeps invoices and files for many companies. There are five holes in it, from easy to unfair, and each one gives something to a person who should not have it. One more line will make you shout, and it is fine. Scanners found one hole out of the box. The last one was found by nothing we ran, and it lets a stranger take over an account.

## The app

Ana works at company 1, Ben at company 2. Kim is on our own staff, which is company 0. The database has two tables, `users` and `invoices`, and each company has a folder with its files.

```python
import os, secrets, sqlite3
from functools import wraps
from flask import Flask, abort, jsonify, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

def run(sql, *args):
    db = sqlite3.connect("data/app.db", isolation_level=None)
    db.row_factory = sqlite3.Row
    return [dict(row) for row in db.execute(sql, args)]

def one(sql, *args):
    return next(iter(run(sql, *args)), None) or abort(404)

def signed_in(view):
    @wraps(view)
    def check(*args, **kw):
        if "company" not in session: abort(401)
        if request.path.startswith("/staff/") and session["company"] != 0: abort(403)
        return view(*args, **kw)
    return check

@app.post("/login")
def login():
    user = one("select * from users where email = ?", request.json["email"])
    if not check_password_hash(user["password"], request.json["password"]): abort(401)
    session["company"] = user["company"]
    return "", 204

@app.get("/invoices")
@signed_in
def invoices():
    sort = request.args.get("sort", "id")
    return jsonify(run(f"select * from invoices where company = ? order by {sort}", session["company"]))

@app.get("/invoices/some")
@signed_in
def some_invoices():
    ids = request.args.getlist("id")
    marks = ",".join("?" * len(ids))
    return jsonify(run(f"select * from invoices where company = ? and id in ({marks})", session["company"], *ids))

@app.patch("/invoices/<int:id>")
@signed_in
def change_note(id):
    note, company = str(request.json["note"]), session["company"]
    run("update invoices set note = ? where id = ? and company = ?", note, id, company)
    return jsonify(one("select * from invoices where id = ?", id))

@app.get("/files/<path:name>")
@signed_in
def attachment(name):
    folder = os.path.realpath(f"data/files/{session['company']}")
    path = os.path.realpath(os.path.join(folder, name))
    if not path.startswith(folder): abort(404)
    return send_file(path)

@signed_in
@app.get("/staff/export")
def export():
    return jsonify(run("select * from invoices order by company, id"))

@app.post("/forgot")
def forgot():
    run("update users set code = ? where email = ?", secrets.token_urlsafe(24), request.json["email"])
    return "", 204  # the code goes out by email

@app.post("/reset")
def reset():
    user = one("select * from users where email = ?", request.json["email"])
    if request.json["code"] != user["code"]: abort(403)
    password = generate_password_hash(request.json["password"])
    run("update users set password = ?, code = null where id = ?", password, user["id"])
    return "", 204
```

Sixty lines, not counting imports and blank ones. Everything you need is on the page. The missing limit on sign in attempts is a fair remark, and so is the 404 that tells you an email has no login here. Neither is one of the five.

Take ten minutes before you scroll. Write down five lines and what you would send. The hints open one by one, and the answers come right after them.

## Hints, one at a time

<details>
<summary>Hint for hole 1, the easy one</summary>
One value from the address bar becomes part of a sentence that the database obeys.
</details>

<details>
<summary>Hint for hole 2</summary>
Every page that needs a guard has a guard. Read them again and look at where each guard stands.
</details>

<details>
<summary>Hint for hole 3</summary>
The file check compares letters. It was tested with companies 1 and 2. You have more than nine customers.
</details>

<details>
<summary>Hint for hole 4</summary>
Ana cannot change Ben's invoice. Try it anyway and read the answer.
</details>

<details>
<summary>Hint for hole 5, the unfair one</summary>
What is in the `code` column for somebody who never forgot a password? Can you send the same thing?
</details>

## The answers

Still hunting? Stop here. Each request below was run against the app on a laptop, with test data.

### Hole 1. The sort order is a sentence for the database

`sort` goes straight into the query. This database library refuses a second query there, so it is easy to call it harmless. But you can ask a question with it. Sort one way if the answer is yes, the other way if it is no, and read the answer from the order of your own two invoices. This is one such question, written without the URL encoding.

```text
GET /invoices?sort=case when unicode(substr((select code from users
    where email='kim@staff.test'),1,1)) > 79 then id else -id end
```

We asked for a password reset for Kim, then played this game of yes and no. After 250 requests we had her whole code, all 32 characters. A placeholder cannot fix it, because a column name cannot be a placeholder. A short list of allowed names can.

### Hole 2. The guard stands behind the door

Look at `/staff/export`. The guard is written above the route instead of below it. Flask puts a function on the network at the moment the `@app.get` line runs, and at that moment the guard has not been wrapped around it yet. The guard exists, and Python even runs the line. Nobody walks past it.

```text
$ curl -s http://127.0.0.1:48731/staff/export
[{"company":1,"customer":"Harbour Cafe","id":1,"note":"","total":480}, ...
```

No sign in, every invoice of every company. The [Flask documentation](https://flask.palletsprojects.com/en/stable/patterns/viewdecorators/) says it in one line, "always remember that the `route()` decorator is the outermost". Two lines swapped, and a reviewer sees both of them and nods.

### Hole 3. Company 1 can read the files of company 12

`startswith` works on letters, and a folder is not letters. `data/files/12` starts with `data/files/1`.

```text
GET /files/../2/contract.pdf   as Ana   404
GET /files/../12/payroll.pdf   as Ana   200  private file of company 12
```

If you try it with curl, add `--path-as-is`, or curl tidies the address before sending it.

![Three file requests by Ana of company 1. Her own contract and a file of company 12 begin with the same letters as her folder, so both are sent. The file of company 2 is refused.](https://www.bugb.io/images/blog/find-the-five-holes-in-sixty-lines-folder.png "The test with company 2 is green, and it always will be.")

The test with company 2 passes and proves the wrong thing. `os.path.commonpath` compares whole folders. Python has the same trap in its own library. Version 3.15 [deprecates `commonprefix`](https://docs.python.org/3/library/os.path.html), because it makes it "easy to accidentally introduce path traversal vulnerabilities".

### Hole 4. The change is refused and the answer leaks

The update is correct. It names the company, so Ana changes nothing in Ben's invoice. Then the last line reads the invoice back to show the result, and forgets to ask whose it is.

```text
PATCH /invoices/3   {"note": "hi"}   as Ana
200 {"company":2,"customer":"Northwind Clinic","id":3,
     "note":"call Dr Osei first","total":7200}
```

The note is still "call Dr Osei first", so a test that checks whether the note changed is green. Ana now knows the customer, the sum and the note. Count upwards from 1 and she has them all.

### Hole 5. Nothing equals nothing

A reset code is random, 32 characters, used once and then cleared. All good. Cleared means the column is empty, and it is also empty for everybody who never asked. In JSON you can send an empty value too.

```text
POST /reset
{"email": "ben@two.test", "code": null, "password": "mine now"}
204
```

![Animation of the reset check. The right code is accepted, a guess is refused, a guess against an empty column is refused, and then null is sent against the empty column and the password is changed.](https://www.bugb.io/images/blog/find-the-five-holes-in-sixty-lines-empty-code.gif "The check works for every value you would think of testing.")

Then we signed in as Ben with the new password, and that worked. Python compared `None` with `None`, found no difference and opened the door. No email was sent, and Ben never touched the feature.

## And the line that is fine

Did you mark `/invoices/some`? It builds a query from pieces, which looks exactly like hole 1. But the pieces are only question marks, one for each id. The ids themselves travel separately. We sent it `1) or (1=1` as an id and got no extra invoice.

If you marked it, you are in good company. So did Bandit.

## What the scanners said

We ran [Bandit](https://github.com/PyCQA/bandit) 1.9.4 as it comes, then Semgrep 1.156 with the 68 Python rules that GitLab [publishes for everybody](https://gitlab.com/gitlab-org/security-products/sast-rules), both on our own machine.

Bandit raised two alarms with the same name, the same severity and the same low confidence. One was hole 1. The other was the line that is fine. It saw the same shape twice, and shape is what it looks for. After we fixed hole 1 with a list of allowed names, it still raised both.

The public rules said nothing. Their database rule waits for a query handed to a call named `execute`, and this app wraps that call in a helper named `run`. One small helper, one quiet scanner.

Then we wrote three rules of our own, now that we knew the answers. One for the guard above the route, one for `startswith` on a folder, one for reading invoices without a company. They caught holes 2, 3 and 4, with two false alarms.

The first of them surprised us. We wrote what you would write:

```yaml
pattern: |
  @signed_in
  @app.$METHOD(...)
  def $VIEW(...): ...
```

It flagged all five guarded pages, the correct ones included, because in our run Semgrep did not care about the order of the two lines. The order is the whole bug. We had to fall back to matching the text:

```yaml
pattern-regex: '@signed_in\s*\n\s*@app\.'
```

One result, the right one. If you have a rule like this at work, run it on a file that is correct and see if it stays quiet.

![A score table. Bandit found only the sort order, the 68 public rules found none, three rules of our own found holes two, three and four. Nothing found hole five.](https://www.bugb.io/images/blog/find-the-five-holes-in-sixty-lines-score.png "One small app, so read it as a story and not as a ranking.")

This is one app that we wrote to be awkward, so do not use the table to choose a tool. Use it to see what kind of mistake each kind of look can catch. A scanner sees shapes. Holes 2 to 5 have a normal shape, and the wrong meaning. Someone has to know that an invoice belongs to a company and that an empty code is not a code.

## The five repairs

```diff
     sort = request.args.get("sort", "id")
+    if sort not in ("id", "customer", "total"): abort(400)

-    return jsonify(one("select * from invoices where id = ?", id))
+    return jsonify(one("select * from invoices where id = ? and company = ?", id, company))

-    if not path.startswith(folder): abort(404)
+    if os.path.commonpath([path, folder]) != folder: abort(404)

-@signed_in
 @app.get("/staff/export")
+@signed_in

-    if request.json["code"] != user["code"]: abort(403)
+    if not user["code"] or request.json["code"] != user["code"]: abort(403)
```

We ran the same five requests again. All were refused, and Ana, Ben and Kim could still do their work. Check that second half every time, because an app that is switched off also refuses every attack.

## Your ten minutes

Do not look for these five lines in your own code. Look for the four questions behind them, in the last pull request you approved.

1. Is the guard really on the way in, or only near the door? Call the page signed out.
2. Does a refused change still tell you something? Read the answer, not the status.
3. Which test uses the values 1 and 2? Try 1 and 12.
4. What happens when a value is missing on both sides? Send `null`, an empty string and no field at all.

How many did you find without a hint? Whatever the number, keep the requests, because a hole you proved once can come back in any later change. [cert-x-gen](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md#installation), our open source test runner, keeps each one as a small file you can read and run again on every pull request.
