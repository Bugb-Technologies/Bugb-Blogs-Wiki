---
title: "How to threat model a wallet or exchange in an hour"
slug: "threat-model-a-wallet-or-exchange-in-an-hour"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Blockchain security does not stop at the contract. Draw the web app, signer, node, keys, support desk and domain, write the model beside the code, and find the road to the money that nobody checks."
category: "cryptography-privacy"
---
To threat model a wallet or an exchange, draw every part that can start money moving, write down how data travels between them, and then walk each road to the signer asking one question: who checks that a customer wanted this? The smart contract is one box on that drawing, and often not the one that hurts. [Binance says that in October 2026 an intruder used its internal signing service](https://www.bugb.io/resources/case-studies/binance-signing-service) to send transactions outside the normal withdrawal process.

Here is the method on a small sample wallet we wrote, with the real output. It has a road into the signer that the first scan does not show.

## Minute 0 to 15: draw the parts

List the things that can move money or change where money goes. For most teams that is seven: the web app customers use, the approval step, the signer (the program that says yes to a transaction), the keys, the node client that broadcasts, the support panel staff use, and the domain name.

![Diagram of a wallet: customers use the web app, which goes through approvals to the signer, support staff use a panel that goes straight to the signer, a registrar controls the domain that visitors load, and the signer reads keys and sends through a node client to the blockchain](https://www.bugb.io/images/blog/threat-model-a-wallet-or-exchange-in-an-hour-parts.png "Outsiders at the top, the signer in the middle, and a chain that cannot take anything back.")

Put the people outside the company at the edges and include the ones you do not think of as attackers: your own support staff and your domain registrar. The domain is not theory. [Across says social engineering of its registrar](https://www.bugb.io/resources/case-studies/across-domain-hijack) gave an attacker control of its web address in November.

## Minute 15 to 40: write it beside the code

We use [GuardLink](https://github.com/Bugb-Technologies/guardlink), an open source format where security facts are comments next to the code they describe.

```bash
npm install -g guardlink
guardlink init --mode inline
```

First name the parts, the bad things and the guards once, in `.guardlink/definitions.ts`. A few of ours:

```ts
// @asset Wallet.Approvals (#approvals) -- "Holds withdrawals until risk rules pass"
// @asset Wallet.Signer (#signer) -- "Signs transactions with the hot wallet key"
// @asset Wallet.Support (#support) -- "Internal admin panel for support staff"
// @threat Money leaves that no customer asked for (#unapproved-send) [critical] -- "Funds could be sent to an address no customer chose. Technical: the signer signs a transaction without checking it against an approved order"
// @threat Someone outside the company calls the signer (#stranger-calls-signer) [critical] -- "An outsider could ask for signatures. Technical: missing caller authentication on the signing interface"
// @control Approval_Queue (#approval-queue) -- "Limits and checks before a withdrawal is approved"
// @control Service_Token (#service-token) -- "The signer accepts calls only with an internal token"
// @control Signer_Order_Check (#signer-order-check) -- "The signer looks up the approved order itself"
```

Then, at each function, say where data goes and what protects it. This is the signer as we first wrote it:

```python
"""The signer. It holds the only code path to the key."""
from wallet import keys, node

TOKEN = "internal-service-token"

# @mitigates #signer against #stranger-calls-signer using #service-token -- "Callers need the internal token"
def sign(token, order_id, to, amount):
    if token != TOKEN:
        raise PermissionError("bad token")
    # @flows #keys -> #signer -- "Key loaded to sign"
    signed = keys.sign(f"{to}:{amount}")
    # @flows #signer -> #node -- "Signed transaction"
    return node.send(signed)
```

And this is the tool support uses when a withdrawal gets stuck:

```python
"""Admin panel. Support can retry a withdrawal that got stuck."""
from wallet import signer

# @flows SupportStaff -> #support via POST./support/retry -- "Support retries a stuck withdrawal"
def retry(staff, order_id, to, amount):
    if not staff.get("is_support"):
        raise PermissionError("support only")
    # @flows #support -> #signer -- "Sends the order details from the form"
    return signer.sign(signer.TOKEN, order_id, to, amount)
```

Every line with an `@` is a claim somebody can read and argue with. `@flows` says data moves, `@mitigates` says a named control answers a named threat. We did the same for the web app, approvals, the node client and the DNS records. For the domain we had no control to claim, so we wrote the risk as `@exposes` with a note to ask the registrar how its staff verify a change.

## Minute 40 to 45: ask for the open roads

`guardlink validate .` checks the annotations parse and that every reference exists. Ours passes and reports one open exposure, the domain. Then `guardlink paths .` follows the flows from outsiders to the end points and prints the roads with no control on them.

```text
Flow graph: 3 entries, 2 exits

1 path from an entry point to a sink, through a declared asset

1. Registrar --> #domain --> VisitorBrowser
     infra/dns.py:3
     infra/dns.py:4

Paths already covered by a control are hidden — pass --all to include them.
```

One road, and it is the domain. If you stop here you will believe the signer is fine. Read the last line and pass `--all`:

```text
2. SupportStaff --POST./support/retry--> #support --> #signer --> #node --JSON-RPC--> Blockchain
   mitigated by #service-token

3. Customer --POST./withdrawals--> #web --> #approvals --> #signer --> #node --JSON-RPC--> Blockchain
   mitigated by #two-factor, #approval-queue, #service-token
```

Road 2 counted as covered because one control sits on it. The control is real. It answers "is a stranger calling the signer?" It says nothing about "did a customer ask for this money?" This is how it is meant to work: the [GuardLink readme](https://github.com/Bugb-Technologies/guardlink) says it reports routes with no recorded mitigation along the way. So a road is hidden as soon as it has any control, which we showed with a calendar app in [the post on undefended paths](https://www.bugb.io/blogs/undefended-paths-find-the-door-nobody-guards).

## Minute 45 to 60: state the rule and test it

So write the rule that matters for a wallet: **every road into the signer passes a control that answers the threat about the money.** It is 15 lines of Python over the tool's own JSON output.

```python
"""Every road into the signer must pass a control that answers the threat about the money."""
import json, subprocess, sys

def guardlink(*args):
    return json.loads(subprocess.run(["guardlink", *args], capture_output=True, text=True).stdout)

model = guardlink("parse", ".")
guards = {m["asset"] for m in model["mitigations"] if m["threat"] == "#unapproved-send"}
bad = 0
for p in guardlink("paths", ".", "--all", "--json")["findings"]:
    if "#signer" in p["chain"]:
        ok = guards & set(p["assetsOnPath"])
        bad += not ok
        print("ok  " if ok else "OPEN", " -> ".join(p["chain"]))
sys.exit(1 if bad else 0)
```

```text
OPEN SupportStaff -> #support -> #signer -> #node -> Blockchain
ok   Customer -> #web -> #approvals -> #signer -> #node -> Blockchain
```

It exits with code 1, so it can stop a build. Is the finding real or only a drawing? We ran the sample code. A customer asking for 900 units is stopped by the limit. A support user calling retry with an address and amount of their own choosing gets a signature:

```text
customer asks for 900: needs a second person
support retries order 999 with its own address and amount:
  addr-somebody-else:900|sig=b269e7accb6b
```

Order 999 never existed. Anyone who holds a support login, or steals one, could do this.

## The fix

The signer must not believe its caller about money. It takes an order number, looks the order up itself, uses that address and amount, and uses it once.

```diff
-def sign(token, order_id, to, amount):
+def sign(token, order_id):
     if token != TOKEN:
         raise PermissionError("bad token")
+    order = ORDERS.pop(order_id, None)
+    if order is None:
+        raise PermissionError("no approved order")
+    to, amount = order["to"], order["amount"]
```

We added the matching claim, `@mitigates #signer against #unapproved-send using #signer-order-check`, and moved the order book into its own module that only approvals writes. Support now sends a number and nothing else. The same checks again:

```text
support retries order 999: no approved order
ok   SupportStaff -> #support -> #signer -> #node -> Blockchain
ok   Customer -> #web -> #approvals -> #signer -> #node -> Blockchain
```

![Animation of two roads to the signer: the customer road has three controls, the support road only checks the caller, then after the fix the signer looks up the approved order itself](https://www.bugb.io/images/blog/threat-model-a-wallet-or-exchange-in-an-hour-roads.gif "The support road had a lock on the door and nothing on the safe.")

In a real system the order book has to live where the support panel and the web app cannot write to it. In our toy they share one process, which is fine for showing the idea and useless as protection. A stuck withdrawal is then retried by sending the already signed transaction again, not by signing a new one.

## Questions the drawing should raise

- Which processes that hold keys also accept connections from strangers? [Chainflip says a library flaw](https://www.bugb.io/resources/case-studies/chainflip-libzmq-key-shares) let an outsider copy key shares.
- How does your signer pick its one time numbers, if it writes its own signing code? See the [Lighter case](https://www.bugb.io/resources/case-studies/lighter-nonce-reuse-api-keys).
- Which transaction types can the signer sign that the business never needs?
- What does your app believe when the node answers? We did not model that road here. You should.
- Who is paged when the balance of the main wallet moves?

## What this does not do

The model is only what you wrote. A road you forgot to declare is invisible, and `@mitigates` records a claim that a control exists, not proof that it works. The rule script also trusts that each claim sits on the part where the check really runs. Put the order check on the wrong asset and it will say `ok`. That is why the last step runs the code. It also does nothing about a laptop where somebody is talked into running a script. And an hour gets you a first drawing and the loudest gap, not a finished model.

Your ten minutes: draw your own signer in the middle of a page and every arrow that reaches it. Circle each arrow where the address or amount comes from the caller. To have your coding agent help write and keep these notes, start with [threat modeling in Bravos](https://www.bugb.io/bravos/threat-model).
