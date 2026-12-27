---
title: "A leaked LLM key: what it costs and how to make it cost little"
slug: "a-leaked-llm-key-and-the-bill"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A stolen model key is money, taken by the hour. A small budget gate you can run, with one key per app, a daily cap and an alert, and the mistake that let 100 calls through a $1 limit."
category: "ai-security"
---
A leaked model key is a payment card with no name on it. Whoever holds it can spend until something stops them, and the first thing to notice is often the invoice. The fix is three habits: the real provider key lives in one place, every app gets its own key with its own daily limit, and somebody is told before the limit is reached. The catch is in how you count. We built the gate, and the obvious way of checking a budget let $3.54 through a $1.00 limit.

## What it has cost others

[Google and Mandiant reported](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) on 16 November that Mandiant handled several incidents this year where stolen cloud access was used to run models on the victim's bill. In some, one day passed 100,000 US dollars. The worst reached 1 million before it was stopped. In [one case](https://www.bugb.io/resources/case-studies/mandiant-llmjacking-one-credential), a single set of credentials produced millions of model calls in about 24 hours.

People are looking for these keys. Microsoft says the AI agents it watched searching for leaked secrets [repeatedly focused on credentials for AI services](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/). Frappe says the main aim of its December intrusion [appears to have been finding and using API keys](https://docs.frappe.io/cloud/security-incident-2026-12-23), above all for AI model providers.

And you do not need a thief. An agent that decides to try once more, forever, spends the same money.

## The gate

A gate is a small server between your apps and the provider. Apps send their own key to the gate. Only the gate knows the real one. This is 69 lines of Python with nothing to install:

```python
"""A small budget gate in front of a model API. Python standard library only.
The real provider key lives here. Each app gets its own key with its own limits."""
import http.server, json, os, sys, threading, time, urllib.request

UPSTREAM = os.environ["UPSTREAM"]
REAL_KEY = os.environ["PROVIDER_KEY"]
MODE = os.environ.get("MODE", "reserve")        # "reserve", or "after" to see the weak version
PRICE_IN, PRICE_OUT = 3 / 1e6, 15 / 1e6         # dollars a token, example rates, use your own
MAX_OUT = 2000
APPS = {                                         # one key per app
    "key-support-bot": {"name": "support-bot", "day_limit": 1.00, "per_minute": 600},
    "key-ci-review":   {"name": "ci-review",   "day_limit": 0.50, "per_minute": 30},
}
spent, held, calls, warned = {}, {}, {}, set()
lock = threading.Lock()

def alert(app, text):                            # send this to chat or a pager
    print(f"ALERT {app}: {text}", flush=True)

class Gate(http.server.BaseHTTPRequestHandler):
    def answer(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        app = APPS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        if not app:
            return self.answer(401, {"error": "unknown key"})
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        req = json.loads(raw)
        req["max_tokens"] = max(1, min(int(req.get("max_tokens", MAX_OUT)), MAX_OUT))
        name, limit = app["name"], app["day_limit"]
        # the most this call can cost: a token is at least one byte of input
        worst = len(raw) * PRICE_IN + req["max_tokens"] * PRICE_OUT
        day = (name, time.strftime("%Y-%m-%d"))
        with lock:
            now = time.time()
            recent = [t for t in calls.get(name, []) if now - t < 60]
            if len(recent) >= app["per_minute"]:
                return self.answer(429, {"error": "too many calls a minute"})
            used = spent.get(day, 0) + (held.get(day, 0) + worst if MODE == "reserve" else 0)
            if used > limit or (MODE == "after" and used >= limit):
                if (day, "stop") not in warned:
                    warned.add((day, "stop")); alert(name, f"stopped, day limit ${limit:.2f}")
                return self.answer(402, {"error": "day budget used up"})
            calls[name] = recent + [now]
            held[day] = held.get(day, 0) + worst
        cost = worst                              # if the call fails, count the worst case
        try:
            out = urllib.request.urlopen(urllib.request.Request(
                UPSTREAM, json.dumps(req).encode(),
                {"Authorization": "Bearer " + REAL_KEY, "Content-Type": "application/json"}), timeout=60)
            reply = json.load(out)
            u = reply["usage"]
            cost = u["input_tokens"] * PRICE_IN + u["output_tokens"] * PRICE_OUT
        except Exception as problem:
            return self.answer(502, {"error": str(problem)})
        finally:
            with lock:
                held[day] -= worst
                spent[day] = spent.get(day, 0) + cost
                for share in (0.5, 0.8):
                    if spent[day] >= share * limit and (day, share) not in warned:
                        warned.add((day, share)); alert(name, f"{share:.0%} of ${limit:.2f} used")
        self.answer(200, reply)

    def log_message(self, *a):
        pass

class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128

Server(("127.0.0.1", int(sys.argv[1])), Gate).serve_forever()
```

The prices and limits in it are example numbers. Put your own in, and change the key header and the two usage field names to match your provider. The reply cap needs a floor as well as a ceiling, because a negative `max_tokens` would make the worst case negative and hand the caller extra budget. It also limits calls a minute: with the limit at 30, 35 quick calls got 30 answers and five refusals with status 429. A made up key got 401.

## What it did to a runaway loop

We had no real model in the test. A small local server pretended to be the provider: it counted tokens, waited 0.3 seconds and added up the bill at the same example rates. A second script played an agent that keeps resending a long build log. The gate's daily limit was $1.00.

```text
=== loop, key straight to the provider, 200 turns
answered 200 refused 0
provider billed $7.09
=== same loop through the gateway
ALERT support-bot: 50% of $1.00 used
ALERT support-bot: 80% of $1.00 used
ALERT support-bot: stopped, day limit $1.00
answered 27 refused 1 {402}
provider billed $0.96
```

The loop stopped on its first refusal, at call 28, with two warnings before it. In a real system, send `alert` to a chat channel someone reads at night, and make your agent treat 402 as final. An agent that retries a refusal for hours costs nothing here, but it is still broken.

## The mistake: counting after

The obvious budget check asks: is what we have spent already over the limit? Then it forwards the call. We set the gate to that version and sent 100 calls at the same moment.

```text
=== 100 calls at once, check what is already spent
ALERT support-bot: 50% of $1.00 used
ALERT support-bot: 80% of $1.00 used
answered 100 refused 0
provider billed $3.54
```

All 100 passed. When each one arrived, nothing had been billed yet, because no answer had come back. A thief does not queue politely.

![Animation of ten calls arriving together: checking past spend lets all ten through, reserving the worst case first lets three through](https://www.bugb.io/images/blog/a-leaked-llm-key-and-the-bill-race.gif "The same ten calls under two ways of counting.")

The fix is to do what a hotel does with your card: hold the most it could cost before letting you in, then settle. The gate adds up spent money, money held by calls still running, and the worst case of the new one. The worst case is the reply cap times the output price, plus the input, counting one token for every byte of the request, which is a generous ceiling.

```text
=== 100 calls at once, reserve the worst case first
ALERT support-bot: stopped, day limit $1.00
ALERT support-bot: 50% of $1.00 used
answered 19 refused 81 {402}
provider billed $0.67
```

![Four runs compared against a one dollar limit: 7.09, 0.96, 3.54 and 0.67 dollars billed](https://www.bugb.io/images/blog/a-leaked-llm-key-and-the-bill-bill.png "Same loop, four setups.")

Note the price of safety. It refused 81 calls while only $0.67 had been billed, because it assumed each call in flight would be as large as allowed. If your app runs many calls at once, give it a limit with room for that, or lower the reply cap. The alerts also arrive in an odd order, since calls are refused before the first answers are settled.

## Ten minutes, no new server

1. List every place a model key is written down: repositories and their history, CI settings, laptops, notebooks. `git log --all --oneline -i -G 'api_?key'` lists commits worth reading.
2. Count the apps that share one key. Split them, so you can revoke one without breaking the rest.
3. Open your provider's billing page. Set the limit it offers, and read whether it stops calls or only sends mail.
4. Turn off models and cloud regions you do not use.

If you would rather not write a gate, gateway products do this job. Test theirs the same way, with many calls at once. And patch it: the gate holds the real key, and attackers [have exploited a flaw in one popular gateway](https://www.bugb.io/resources/case-studies/mandiant-llmjacking-one-credential) to turn limited keys into administrator ones.

## What this does not do

This is a teaching gate. It keeps its counts in memory, so a restart sets every budget to zero: put them in a database. It does not stream replies, does not price cached or tool calls, and runs as one process. It passes every other field through, the model name included, so allow only what you have priced. It trusts the provider's usage numbers. A thief who steals an app key can still spend that app's daily limit every day until someone revokes it, and one who steals the real key walks straight past. Keep the real key in a secret store and nowhere else.

Finding where your own code holds and uses keys is a job for the code. [Bravos](https://www.bugb.io/bravos) works inside your coding agent and helps a team record which parts of the code use which credential, so a new one gets noticed in review. It does not watch your provider's bill, and your coding agent has its own AI provider with its own key and limits to set.

One next step: run your loop against the gate, then see [where an agent of yours can act without a person](https://www.bugb.io/blogs/the-refund-tool-needs-a-human-gate).
