---
title: "Anatomy of a security test that tells the truth"
slug: "anatomy-of-a-security-test-that-tells-the-truth"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "One of our tests found a hole in a safe shop, because the shop sold something for 49 euro. Here is a security test taken apart line by line: what it sends, what counts as proof, and what only looks like proof."
category: "web-security"
---

The test said the shop had a serious hole. It had typed `{{7*7}}` into a form and found 49 on the page. The shop was fine. The gift card costs 49 euro.

A security test can only be trusted when three things are true. The answer it looks for could not be there by accident. It looks in the place where the answer would come out. And it has a third word, beside "hole" and "held", for the times when it could not tell. Most weak tests miss one of the three, and you cannot see which by reading the green or red at the end.

So we built a tiny gift card shop in a safe and a broken version, wrote two tests that look reasonable and are wrong, and then one that is right.

## The hole we are looking for

A customer types a message for a gift card. The shop puts it in a page. Web pages are often made from a template, a text with blanks written like `{{ name }}` that the server fills in.

The safe shop puts the message in a blank. The broken shop glues the message into the template first and then fills in the blanks. Now a customer can write a blank of their own, and the server will work it out. This is called [template injection](https://github.com/OWASP/wstg/blob/HEAD/document/11-Injection/07-Server-side_Template_Injection.md), and it can end with a stranger running commands on your server.

```python
# broken: the message becomes part of the template
page = SHOP + "<p>Message: " + text + "</p>"
return render_template_string(page)

# safe: the message goes in a blank
page = SHOP + "<p>Message: {{ text }}</p>"
return render_template_string(page, text=text)
```

The usual way to test it is a small sum. Send `{{7*7}}`. If 49 comes back, the server did the maths. The OWASP testing guide uses exactly this example, and as a first poke by a person who then looks at the page, it is a fine one. As a test that runs with nobody watching, it is a trap.

## The test that says yes to everything

```python
r = requests.post(APP + "/cards", data={"message": "{{7*7}}"}, timeout=5)

if r.status_code == 200 and "49" in r.text:
    findings.append(...)
```

We ran it against both shops.

```text
safe     confirmed  says-yes
broken   confirmed  says-yes
```

It is right about the broken shop, but only by luck. It would say the same about a shop that throws the message away.

![Two shops tested two ways. Looking for 49 reports a hole in the safe shop because the price is 49 euro. A sum with a ten digit answer tells the safe shop and the broken shop apart.](https://www.bugb.io/images/blog/anatomy-of-a-security-test-that-tells-the-truth-price-tag.png "A test that is right by luck is still wrong.")

How likely is a stray 49? We took the project descriptions of the 300 most downloaded packages on PyPI, the Python package site, and kept the 292 that had more than a line or two of text. The digits 49 appear in 46 of them, about one in six. In most of those they sit inside something longer, a link or an issue number, but the test above cannot tell. Then we made a thousand sums out of two random five digit numbers and looked for their answers in all 292 texts. We found none.

That is the first rule. **The answer must be something the page would never say on its own.** A long random answer costs nothing.

There is a second way to fool yourself here. If you search the page for the thing you sent, you will find it on every safe page that shows text back. Finding your question is not proof. Finding the answer to it is.

## The test that says no to everything

The next version fixes the number and makes a new mistake.

```python
r = requests.post(APP + "/cards", data={"message": "{{ 71993 * 84421 }}"},
                  timeout=5, allow_redirects=False)

if str(71993 * 84421) in r.text:
    findings.append(...)
```

```text
safe     refuted    says-no
broken   refuted    says-no
```

The broken shop passes. Its reply to the form is a short "go and look at the card", and the message is not in it. The sum was worked out one page later, on the card itself, where 6077721053 was sitting in plain sight.

![A sum goes into the form. The reply to the form does not show it, and the weak test stops there. The finished card, one step later, shows the answer.](https://www.bugb.io/images/blog/anatomy-of-a-security-test-that-tells-the-truth-wrong-door.gif "The hole was one page further on.")

This one is worse than the first. A false alarm wastes an afternoon and somebody complains. A false "safe" makes no sound at all. The second rule is **look where the text comes out, not where it went in.** That may be another page, an email, an invoice or an admin screen.

## The honest one, in three pieces

Put the three blocks below into one file, `card-message-is-text.py`, and run it like this against your own copy.

```sh
bravos-cxg scan --no-author --scope http://127.0.0.1:8080 \
  --templates card-message-is-text.py
```

**What it sends.** Two random numbers, and a random word on both sides of the sum.

```python
# @id: card-message-is-text
# @name: A card message is text and is never run
# @severity: high
import html, json, os, re, secrets, requests

HOST, PORT = os.environ["CERT_X_GEN_TARGET_HOST"], os.environ["CERT_X_GEN_TARGET_PORT"]
APP = f"http://{HOST}:{PORT}"

word = "w" + secrets.token_hex(6)
a, b = secrets.randbelow(90000) + 10000, secrets.randbelow(90000) + 10000
sum_ = "{{ %d * %d }}" % (a, b)
answer = str(a * b)
sent = f"{word}[{sum_}]{word}"
```

The word is the part people skip. It is a luggage tag. If the tag is on the page, our message arrived and we know which bit of the page is ours. If it is missing, we are looking at the wrong page, and nothing else we see there matters.

**Where it looks.** It sends the form, follows it to the finished card and reads only what stands between the two tags. The price can be 49 euro or 4795159632 euro. We never read it.

```python
post = requests.post(APP + "/cards", data={"message": sent}, timeout=5, allow_redirects=False)
card = post.headers.get("Location", "")
page = requests.get(APP + card, timeout=5) if card.startswith("/cards/") else post

seen = re.search(word + r"\[(.*?)\]" + word,
                 html.unescape(page.text), re.S)
```

**What it is allowed to say.** This is the piece that makes it honest.

```python
findings, status = [], "errored"
if not seen:
    detail = f"could not tell: our word is not on the page (status {page.status_code})"
elif seen[1].strip() == answer:
    status, detail = "confirmed", f"sent {a} * {b}, the card shows {answer}"
    findings = [{"template_id": "card-message-is-text", "severity": "high",
                 "title": "A card message is run as code", "description": detail,
                 "evidence": {"request": f"POST /cards message={sent}",
                              "response": f"{card} shows {seen[0]}"}}]
elif seen[1] == sum_:
    status, detail = "refuted", f"the card shows the sum as we typed it: {seen[1]}"
else:
    detail = f"could not tell: the message came back changed: {seen[1][:60]}"

print(json.dumps({"findings": findings, "metadata": {"status": status, "detail": detail}}))
```

Read the `refuted` line again. It does not say "held" because the answer was missing. It says "held" because it saw our sum, untouched, printed as plain text. **A no needs evidence as much as a yes does.** Everything else is "could not tell", which is the default and is recorded as an error, not as a pass.

## Four shops, three tests

Then we added two more shops. One is closed for maintenance and answers every request with "Back soon". The other has a fix you may have seen in real life: it deletes `{{` and `}}` from the message and still glues it into the template.

| The shop | Looks for 49 | Reads the first reply | The honest one |
| --- | --- | --- | --- |
| Safe | **Hole** | Held | Held |
| Broken | Hole | **Held** | Hole |
| Closed for maintenance | **Held** | **Held** | Could not tell |
| Broken, with the half fix | Hole, because of the price | **Held** | Could not tell |

The bold ones are wrong. Here is what the honest one printed for the last two rows.

```text
closed     errored  [could not tell: our word is not on the page (status 503)]
half fix   errored  [could not tell: the message came back changed:  18729 * 31249 ]
```

The test knows nothing about half fixes. It only noticed that our braces were gone, and refused to call that safe. It was right to. The template language has [another kind of bracket](https://github.com/pallets/jinja/blob/HEAD/docs/templates.rst), and `{% print(71993 * 84421) %}` still came back as 6077721053. The shop was as open as before.

A looser test, one that only looked for the two numbers, would have found `18729 * 31249` on the card and called the half fix safe. The difference was one strict comparison.

## What it still does not know

It tests one field, one page and one template language. A different engine writes its blanks as `${ }` or `<%= %>`, and for that you need another sum. The message may also go out in an email that this test never opens. OWASP adds a good warning in the guide linked above: some templates run what you send and print nothing, so an unchanged page is not always a clean one.

So a "held" from this test means that this sum, in this field, on this version, was treated as text. Write it down in those words and nobody will be misled by it later.

It also shows only that the server does sums for strangers. That is enough to fix it. You do not need to go further and run a command to win the argument.

## Test the test, in ten minutes

Take one security test you already have. It does not matter which tool it uses.

1. Run it on your own copy of the app. Note the answer.
2. Take the protection out. Comment out the check, or go back to the commit before the fix. The test must turn red. If it stays green, it has never tested anything.
3. Put the protection back and stop the app. The test must not say "safe".
4. Put its magic word, the 49, on the page in some innocent place. The test must not say "hole".

Step 2 is the one that hurts. A test that has never been seen failing is a hope with a file name. The third step has so many ways to go wrong that we wrote [a separate article about it](https://www.bugb.io/blogs/the-security-test-that-passes-when-the-server-is-off).

The tests here are plain Python files, and we ran them with `bravos-cxg scan`, the runner that Bravos uses for its own proof. It keeps the three answers apart in the report and puts the request and reply your test wrote down next to the finding. There is [a skeleton to start from](https://github.com/Bugb-Technologies/cert-x-gen/tree/bravos-cxg-v2.3.0/templates/skeleton) in twelve languages. The runner [installs on its own](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md#installation), or together with Bravos when you [set it up](https://www.bugb.io/bravos/setup).
