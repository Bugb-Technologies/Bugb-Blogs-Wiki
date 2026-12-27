---
title: "Your mobile backend trusts the app too much"
slug: "your-mobile-backend-trusts-the-app-too-much"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Your server cannot know that it is talking to your app. We built an API that trusts the phone in four ways, broke each with curl, closed it, and found our own test missed four checks."
category: "mobile-security"
---

Your server never sees your app. It sees a request. Your app can write that request, and so can a terminal, a script or a changed copy of your app. Anything the server believes only because "our app would never send that" is open to whoever types it.

No setting fixes this. The server has to decide for itself, from things it holds, on every call. We built a small ordering API that trusts the phone in four ordinary ways, to see each one break and to write the test that keeps it closed. Everything ran on our own machine.

![Four cases of what the app means to send and what a caller can send instead: a price of 1, an is admin flag, an old style request with a negative amount, and a device check that the phone passes for itself.](https://www.bugb.io/images/blog/your-mobile-backend-trusts-the-app-too-much-claims.png "Each trust, and the request that uses it.")

## Four requests

Ravi is a normal customer with a normal sign in token and a balance of 500. Every request below uses his token.

```text
$ POST /orders {"item":"beans","qty":3,"price":1}
{"total":3} [200]
$ PATCH /me {"name":"Ravi","is_admin":true}
{"balance":500,"is_admin":true,"name":"Ravi"} [200]
$ GET /admin/orders 
[{"item":"beans","total":3,"who":"Ravi"}] [200]
$ GET /min-version 
{"min":"1.2.0"} [200]
$ POST /gift {"amount":-100000}
{"balance":100500} [200]
$ POST /payouts {"amount":200,"device_ok":true}
{"balance":100300,"sent":200} [200]
```

Beans cost 1800 a bag. Ravi paid 3 for three bags, made himself staff, read the order list, raised his balance to 100500 and sent money out. He broke no login. He typed. Each line is one `curl` command with the token his phone already holds.

## 1. The price came from the phone

The app reads the menu, shows the price and sends it back with the order. The server multiplies what it was given. The fix is to take only the choice from the caller and everything else from your own data.

```python
if body.get("item") not in MENU:
    abort(400)
total = MENU[body["item"]] * whole_number(body.get("qty"))
```

`whole_number` accepts an integer from 1 to 10000 and nothing else, so no minus quantities and no fractions. The extra `price` field is simply ignored now, and the answer is 5400.

The same holds for discounts, delivery fees, points and currency. If the app can compute it, the server must compute it again.

## 2. The admin button was only hidden

The app shows no staff button to customers. The server checked `is_admin` on the staff list, which looks right. But the profile route copied every field of the request into the user, so Ravi set the flag himself.

```python
if set(body) - {"name"}:      # a list of what may change
    abort(400)
u.update(body)
```

OWASP files this under [broken object property level authorization](https://github.com/OWASP/API-Security/blob/master/editions/2023/en/0xa3-broken-object-property-level-authorization.md), in plain words changing a field that should not be yours to change. List what may change. Never list what may not, because next month somebody adds a field.

## 3. The version check locked out only the honest

Say version 1.0 of the app let you send a gift of any amount, minus included. Version 1.2.0 checks the number, and on start it asks `/min-version` and refuses to run if it is older. It feels like the old app is gone.

The old request still works, because the route still accepts it. The phone does the refusing, and only your own app agrees to be refused. A version number in a header would not help either, since the caller writes the header.

```python
amount = whole_number(body.get("amount"))
if amount > u["balance"]:
    abort(400)
```

The rule moved into the server, so it now holds for every version, including the ones that never existed. Keep the force update as a kindness to users. Count on it for nothing.

## 4. The phone judged itself

Android and iOS both offer a service that says something about whether the app and device look genuine. It only helps if your server reads the answer. Ours asked the phone to read it and report `device_ok`.

The server must receive the token itself and check it. On Android, Google's [Play Integrity guide](https://developer.android.com/google/play/integrity/standard) has your server send the encrypted token to Google to be opened, then compare a hash of the request it received with the hash in the verdict. Without that hash, the guide says, the token is tied to the device and not to the request. We stood in for the real service with a token signed by a key that only our server and test hold, so this shows the checks, not Google's or Apple's format.

```python
ok = (hmac.compare_digest(sig, good)
      and v["app"] == "com.example.cornercafe" and v["device_ok"]
      and v["request_hash"] == hashlib.sha256(raw_body).hexdigest()
      and time.time() - v["at"] < 60 and token not in USED)
```

In order: the verdict is signed, it is about our app, the device passed, it was issued for these exact bytes, it is fresh, and it has not been used. The third line matters most. Without it, a good verdict for a payout of 5 pays 400.

A passing verdict is still not proof. The trojan [Hirudo](https://www.bugb.io/resources/case-studies/hirudo-patched-banking-apps) relays integrity requests to a server its operator controls, says ThreatFabric, and hands the answer to a patched bank app. Treat the verdict as one signal, and keep limits and a second step on large payments.

## Test each one, then test the test

For each trust we wrote one test that does the honest thing first and the dishonest thing second. The honest half matters. A server that rejects everyone would pass an attack only test.

```python
def price():
    honest = call("POST", "/orders", json={"item": "beans", "qty": 3})
    attack = call("POST", "/orders", json={"item": "beans", "qty": 3, "price": 1})
    assert attack.json()["total"] == 5400, "the caller set the price"
    assert honest.json()["total"] == 5400
```

Against the weak server all four failed. Against the fixed one all four passed. We could have stopped there.

Instead we deleted the verdict checks one at a time and ran the tests again. Deleting any of four left everything green: the signature, the age, the device result and the app name. Our test only tried a reused token, a made up one and a changed amount. A server that took a verdict signed with any key at all would have passed.

![Deleting the used once check or the request check made the test fail. Deleting the signature, age, device or app name checks left it green until four more lines were added.](https://www.bugb.io/images/blog/your-mobile-backend-trusts-the-app-too-much-mutants.png "A passing test says nothing about checks it never tries.")

```python
assert payout(5, key="my own key")[0] == 403, "anybody can sign a verdict"
assert payout(5, age=3600)[0] == 403, "an hour old verdict was taken"
assert payout(5, device_ok=False)[0] == 403, "a failed verdict was taken"
assert payout(5, app="com.example.other")[0] == 403, "another app's verdict was taken"
```

We added the first three and thought we were done. Then we deleted the app name check, and the run stayed green again. With all four, each of the six deletions fails the run. Do this with your own guards. It takes a minute per check.

## What this does not cover

The sample keeps used tokens in memory. For its standard requests, Google says, a Play Integrity token that is opened again and again comes back with its verdicts cleared, but our stand in had to keep its own list. With two servers you need a shared store, and marking a token as used must happen in one step, or two fast requests can both get through. We did not try rate limits, or one customer reading another's order, which is its own problem and as common.

Nor does any of this stop a person from running a changed app. It makes that pointless for these four.

## Ten minutes on your own app

Sign in as a test customer on a staging copy. Capture the requests your app sends for a purchase, a profile edit and one money action. Replay each with one value changed: a price, an extra role field, a minus sign. Then replay the last one exactly, twice. Anything that succeeds and should not is your list for this week.

Then write the rules down where the next change will meet them: "the server computes every amount", "a profile edit changes only listed fields". The next screen will be written by someone, or some agent, who never read this. In Bravos those lines live in a [security decision record](https://www.bugb.io/bravos/security-decision-records) your team approves, and the agent is shown it on its first edit to the code it covers.
