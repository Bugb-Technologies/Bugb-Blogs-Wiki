---
title: "Webhook signatures: five mistakes, and tests that catch four"
slug: "testing-webhook-signatures-as-code"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We built a webhook receiver with a signature check and still got it to pay one event three times. The five classic mistakes, four short tests you can copy, and the one mistake no test from outside will show you."
category: "web-security"
---

Your payment provider calls your server and says "this customer paid". Your server adds the credits. The address it called is on the open internet, and anybody can call it.

That is why the call carries a signature, a seal made from the message and a secret that only the two of you know. Check the seal and you know who wrote the letter. Most teams do check it. The holes are in how.

We wrote a small receiver with a signature check that looks fine in review. It paid out for a letter with no seal, for a letter from an hour ago and for the same letter again and again. It also refused a customer called Zoë. Four short tests found all of that, and they stay useful after the fix, because this code gets rewritten every time somebody moves to a new framework.

## The receiver

```python
@app.post("/hook")
def hook():
    sent = request.headers.get("X-Signature")
    stamp = f"{request.headers.get('X-Event-Id')}.{request.headers.get('X-Timestamp')}."
    event = request.json
    if sent:
        body = json.dumps(event, separators=(",", ":"))
        if sent != sign((stamp + body).encode()):
            return "bad signature", 401
    add(event)
    return "ok"
```

The sender seals three things together, an id, the time and the body. That is the shape [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/HEAD/spec/standard-webhooks.md) describes, an open specification for exactly this. There are five mistakes in these eleven lines. Have a look before you read on.

![The sender seals the id, the time and the body together. The weak receiver pays out when there is no seal, checks its own rewritten copy of the body, ignores the time and never asks if the id was paid before.](https://www.bugb.io/images/blog/testing-webhook-signatures-as-code-seal.png "The seal was fine. The reading of it was not.")

## One rule for all the tests

Each test plays the real sender, with the real secret of a test setup, against your own copy of the app. And each one starts the same way.

```python
def honest():
    """A fresh account and one normal event. If this does not arrive, no refusal counts."""
    who = "acct-" + uuid.uuid4().hex[:8]
    send(b'{"account":"%s","credits":5}' % who.encode())
    if credits(who) != 5:
        tell("errored", "a normal event did not arrive, so a refusal would mean nothing")
    return who
```

Two things matter in there. A correct event has to work first, or every refusal after it is worthless. And we read the balance, never the status code. A receiver can answer 401 and still have done the work, or answer 200 and have ignored you. The money is the fact.

### The shared file, sender.py

```python
"""Plays the real sender. Shared by the four tests, not a test itself."""
import hashlib, hmac, json, os, sys, time, uuid, requests

APP = f"http://{os.environ['CERT_X_GEN_TARGET_HOST']}:{os.environ['CERT_X_GEN_TARGET_PORT']}"
KEY = b"only-an-example-key"

def send(raw, name=None, when=None, change=None, signed=True, label=None):
    """Sign raw as the real sender does, then deliver it, perhaps changed on the way."""
    name, when = name or uuid.uuid4().hex, str(int(when or time.time()))
    signature = hmac.new(KEY, f"{name}.{when}.".encode() + raw, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "X-Event-Id": label or name, "X-Timestamp": when}
    if signed:
        headers["X-Signature"] = signature
    return requests.post(APP + "/hook", data=change or raw, headers=headers, timeout=5).status_code

def credits(who):
    return int(requests.get(f"{APP}/credits/{who}", timeout=5).text)

def honest():
    """A fresh account and one normal event. If this does not arrive, no refusal counts."""
    who = "acct-" + uuid.uuid4().hex[:8]
    send(b'{"account":"%s","credits":5}' % who.encode())
    if credits(who) != 5:
        tell("errored", "a normal event did not arrive, so a refusal would mean nothing")
    return who

def tell(status, detail):
    findings = [{"template_id": os.path.basename(sys.argv[0])[:-3], "severity": "high",
                 "title": detail, "description": detail}] if status == "confirmed" else []
    print(json.dumps({"findings": findings, "metadata": {"status": status, "detail": detail}}))
    raise SystemExit

def judge(who, wanted, bad, good):
    got = credits(who)
    if got == wanted:
        tell("refuted", good)
    tell("confirmed", f"{bad} (balance {got}, should be {wanted})")
```

Each test below is a file of its own in the same folder. It starts with these three lines, with its own name in the first two.

```python
# @id: hook-needs-signature
# @name: An event without a signature is refused
from sender import *
```

## 1. No seal, no questions

`if sent:` was probably added for local testing, so that a developer could post an event by hand. It means that the attacker's best move is to send no signature at all.

```python
who = honest()
send(b'{"account":"%s","credits":900}' % who.encode(), signed=False)
judge(who, 5, "an unsigned event was paid out", "the unsigned event changed nothing")
```

```text
confirmed  hook-needs-signature  [an unsigned event was paid out (balance 905, should be 5)]
```

If you copy only one test from this page, copy this one. It is three lines, and the hole it finds needs no skill at all to use.

## 2. The seal is on the letter, not on your copy of it

The receiver reads the JSON, writes it out again and checks the seal against its own version. The same data can be spelled in many ways, and one changed character breaks a signature. So we asked which honest events survive the trip.

| Body as the sender wrote it | Python, plain `json.dumps` | Python, no spaces | Node, `JSON.stringify` |
| --- | --- | --- | --- |
| `{"account":"asha","credits":5}` | **Refused** | Passes | Passes |
| `{"account": "asha", "credits": 5}` | Passes | **Refused** | **Refused** |
| `{"account":"Zoë","credits":5}` | **Refused** | **Refused** | Passes |
| `{"account":"Zo\u00eb","credits":5}` | **Refused** | Passes | **Refused** |
| `{"url":"https:\/\/a.example"}` | **Refused** | **Refused** | **Refused** |
| `{"credits":5.0}` | **Refused** | Passes | **Refused** |

No column is all "passes". Whichever one you choose, it works with the example in the documentation and fails on a customer some weeks later. Then somebody is under pressure to make the errors stop, and mistake number one gets added on purpose.

There is an attack in it as well. We took a sealed event for 5 credits and changed the body on the way to `{"account":"asha","credits":5000,"credits":5}`. Python keeps the last of two equal names, so the rewritten copy was perfect, and the receiver said ok to bytes that nobody had sealed. Our app then paid 5. A second program that reads the stored original and keeps the first value would see 5000.

The Standard Webhooks text calls the parse and rewrite habit "a very common failure mode". The test sends honest events with odd spelling, which must arrive, and one changed after sealing, which must not.

```python
who = honest()
for raw in (f'{{"account":"{who}","credits":1,"note":"Zoë"}}',
            f'{{"account":"{who}","credits":1,"url":"https:\\/\\/a.example"}}',
            f'{{"account":"{who}", "credits":1}}'):
    before = credits(who)
    send(raw.encode())
    if credits(who) != before + 1:
        tell("confirmed", f"an honest event was refused: {raw.split(chr(44), 1)[1]}")

before = credits(who)
raw = f'{{"account":"{who}","credits":1}}'.encode()
send(raw, change=raw.replace(b"{", b'{"credits":900,'))
judge(who, before, "a body changed after signing was accepted", "honest events arrive, a changed body does not")
```

```text
confirmed  hook-signs-real-bytes  [an honest event was refused: "credits":1,"note":"Zoë"}]
```

The fix is to check the raw bytes first and only then read them. In Flask that is `request.get_data()`. In Express you have to ask for the raw body on that one route, before the JSON reader gets hold of it.

## 3. A real letter from last week

The time is inside the seal, so nobody can change it. Our receiver never compares it with a clock. An old event out of a log file, a proxy or a leaked backup is still perfectly sealed.

```python
who = honest()
send(b'{"account":"%s","credits":900}' % who.encode(), when=time.time() - 3600)
judge(who, 5, "an event from an hour ago was paid out", "the event from an hour ago changed nothing")
```

The usual answer is to refuse anything older than five minutes. That is [the default in Stripe's own library](https://github.com/stripe/stripe-node/blob/HEAD/src/Webhooks.ts), 300 seconds.

## 4. The same letter, again

Here is where a good fix makes people stop too early. We added the clock and ran the tests. Three were fine and one was still red.

```text
confirmed  hook-counts-once  [one event was paid out more than once (balance 25, should be 15)]
refuted    hook-refuses-old  [the event from an hour ago changed nothing]
```

A copy sent ten seconds later is only ten seconds old. The clock does not mind. What stops it is remembering the id and paying once.

```python
who = honest()
raw, name, when = b'{"account":"%s","credits":10}' % who.encode(), uuid.uuid4().hex, time.time()
send(raw, name, when)
send(raw, name, when)                      # the same delivery again
send(raw, name, when, label="new-name")    # again, with another id on the envelope
judge(who, 15, "one event was paid out more than once", "three deliveries, one payment")
```

![One sealed event of 10 credits is delivered three times, then an hour old one arrives. The receiver without a clock pays 40, the one with only a clock pays 30, the one with a clock and a memory for ids pays 10.](https://www.bugb.io/images/blog/testing-webhook-signatures-as-code-replay.gif "You need the clock and the memory.")

This is not only about attackers. Senders repeat a delivery when your answer is slow, so an honest system will send you the same event twice too.

The last `send` puts a new id on the outside. That one matters when the id is not part of the seal. GitHub, for example, tells you to use the `X-GitHub-Delivery` header [to spot a repeated delivery](https://github.com/github/docs/blob/HEAD/content/webhooks/using-webhooks/best-practices-for-using-webhooks.md), and its signature is [made from the body](https://github.com/github/docs/blob/HEAD/content/webhooks/using-webhooks/validating-webhook-deliveries.md) alone. Somebody who has a copy can write any id on the envelope. In such a case, also remember a fingerprint of the body, or make the action itself safe to repeat.

Keep the ids in your database, in a column that allows each one only once, and save the id and the payment together. Our sample keeps them in memory, which forgets everything at the next restart.

## 5. The one no test will show you

`sent != sign(...)` compares two texts and may stop at the first difference. In theory, somebody who measures the answer time very finely can guess a signature piece by piece. Every guide says to use a comparison that always takes equally long, and they are right.

We wanted a test for it, so we measured. On our machine, with Python 3.13, comparing two 64 character signatures took this long, as the middle value of 4,000 rounds.

| First wrong character | `==` | `hmac.compare_digest` |
| --- | --- | --- |
| 1 | 47.26 ns | 83.66 ns |
| 17 | 47.36 ns | 83.64 ns |
| 33 | 47.98 ns | 83.72 ns |
| 64 | 47.98 ns | 83.70 ns |

The leak is there, and it is tiny. There is one step of about 0.6 billionths of a second, and it seems to appear once the first half is right, not character by character. A run just before this one, with the machine busier, took 78 to 80 ns for the same work, a far bigger swing than the step. We would not trust a test that claims to see it through a network. Other languages and other machines may leak more.

So this one is a rule for the code and not a request to the app. With Semgrep it is a few lines.

```yaml
rules:
  - id: signature-compared-with-equals
    languages: [python]
    severity: ERROR
    message: Compare signatures with hmac.compare_digest
    patterns:
      - pattern-either:
          - pattern: $LEFT == $SIGN(...)
          - pattern: $LEFT != $SIGN(...)
      - metavariable-regex:
          metavariable: $SIGN
          regex: .*(sign|hexdigest|digest)$
```

It found line 18 in the old file and nothing in the new one. Fix it, it costs you a word or two. But fix it last. A missing header check is worth a thousand of these.

One warning about the safe functions. They are picky. Python's raises an error when a text has a letter outside plain ASCII, and Node's `timingSafeEqual` throws when the two lengths differ. An attacker chooses that header, so turn both sides into bytes in Python and compare the lengths first in Node. Otherwise a silly header gives you a crash where you wanted a calm 401.

## The fixed receiver

```python
@app.post("/hook")
def hook():
    sent = request.headers.get("X-Signature", "")
    name = request.headers.get("X-Event-Id", "")
    when = request.headers.get("X-Timestamp", "0")
    raw = request.get_data()
    wanted = sign(f"{name}.{when}.".encode() + raw)
    if not hmac.compare_digest(sent.encode(), wanted.encode()):
        return "bad signature", 401
    if abs(time.time() - int(when)) > 300:
        return "too old", 401
    if name in seen:
        return "already done"
    seen.add(name)
    add(json.loads(raw))
    return "ok"
```

```text
refuted    hook-counts-once       [three deliveries, one payment]
refuted    hook-needs-signature   [the unsigned event changed nothing]
refuted    hook-refuses-old       [the event from an hour ago changed nothing]
refuted    hook-signs-real-bytes  [honest events arrive, a changed body does not]
```

We ran them with [bravos-cxg](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md#installation), the free test runner that comes with Bravos. This command ended with 2 before the fix and 0 after it.

```sh
bravos-cxg scan --no-author --scope http://127.0.0.1:8080 \
  --template-dir tests --fail-on confirmed,errored,timed-out
```

## What these tests leave open

They know the test secret, so they say nothing about how well the real one is kept. They do not try two copies in the same instant, which is where a memory without a database rule falls over. And they cover one receiver. Most products have several by now, one for payments, one for mail, one for the chat tool, and the check on the newest is usually a copy of the oldest.

So here is ten minutes of work. Search your code for every address that a machine calls. For each one, send a harmless event to your own copy with no signature header and look at the database, not at the answer.

If you use a coding agent, this is a good rule to have in place before it writes the next receiver: nothing changes until the raw bytes are checked. In Bravos that sentence can be a rule in a record a code owner approves, and the agent is shown the record before it edits the code it covers. [Here is how records work](https://www.bugb.io/bravos/security-decision-records).
