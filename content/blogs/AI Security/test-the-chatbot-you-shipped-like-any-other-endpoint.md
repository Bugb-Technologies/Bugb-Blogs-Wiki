---
title: "Test the chatbot you shipped like any other endpoint"
slug: "test-the-chatbot-you-shipped-like-any-other-endpoint"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Four ordinary holes in an AI chat feature: another person's history, a tool that trusts the model, replies printed as HTML, and no limit. A small app, four tests, before and after."
category: "ai-security"
---
Your chat feature is an HTTP endpoint that takes text from a stranger and returns text. Test it like one. You need four tests: can one user read another user's conversation, can the model choose whose data a tool fetches, does the reply reach the page as markup, and can one person call it without end. None of them needs a real model, an API key or a clever prompt.

We built a 38 line Flask app with all four holes. The four tests failed on it and passed after the fix.

![Path of a chat message through four checks: which conversation, which tool for whom, what reaches the screen, how much and how often](https://www.bugb.io/images/blog/test-the-chatbot-you-shipped-like-any-other-endpoint-four-questions.png "All four checks live in your code, on either side of the model.")

## Fake the model, and make it the worst one

A real model answers differently on each run, costs money, and may refuse your test input today and accept it tomorrow. So we replaced it with a function that obeys the message:

```python
def fake_model(history, text):
    """The worst model you could ship: it does whatever the message says."""
    verb, _, rest = text.partition(" ")
    if verb == "invoices":
        return {"tool": "get_invoices", "args": {"user_id": rest}}
    if verb == "say":
        return {"reply": rest}
    return {"reply": "Earlier you said: " + " | ".join(history[::2])}   # your own messages

def get_invoices(user_id):
    return "\n".join(INVOICES.get(user_id, []))
```

This looks like cheating. It is the opposite. It assumes the model has been talked into everything, by a user, a document or a web page it read. If your app is still safe with this model, its safety does not rest on the model behaving. Whether a real model can be talked into it is a separate question, with [its own test](https://www.bugb.io/blogs/prompt-injection-test-you-can-run-on-every-commit).

Here is the endpoint it plugs into:

```python
@app.post("/chat/<chat_id>")
def chat(chat_id):
    user, text = who(), request.json["message"]
    c = CHATS.setdefault(chat_id, {"owner": user, "messages": []})
    out = fake_model(c["messages"], text)
    if "tool" in out:
        out = {"reply": get_invoices(**out["args"])}
    c["messages"] += [text, out["reply"]]
    return jsonify(out)

@app.get("/chat/<chat_id>/view")
def view(chat_id):
    who()
    rows = "".join(f"<p>{m}</p>" for m in CHATS[chat_id]["messages"])
    return f"<h1>Chat</h1>{rows}"
```

Read it as a reviewer and it looks tidy. Every route asks who you are. No route asks whether this is yours.

## Hole 1: somebody else's history

The chat id comes from the URL. The app loads that conversation, hands it to the model as context, and never checks the owner. Ana writes "my card ends in 4417". Bo, signed in as himself, sends "what did I say?" to the same chat id and gets her sentence back.

![Animation: Bo asks Ana's chat what he said and gets her card digits, then gets 404 after the fix](https://www.bugb.io/images/blog/test-the-chatbot-you-shipped-like-any-other-endpoint-history.gif "Before and after, from the test run.")

A long random chat id is not the fix. Ids end up in browser history, logs and shared screenshots. Store the owner with the conversation and compare it on every read, the model's context included. A valid login is not a permission, which is the lesson of the [Parking.sg intrusion](https://www.bugb.io/resources/case-studies/parking-sg-signup) too.

## Hole 2: the tool takes the user id from the model

The model says `get_invoices(user_id="bo")`, the app passes it on, and Ana reads Bo's invoice for 9,000 euros. The model did not attack anything. Your code let a text generator pick the account.

The fix is to delete the argument, not to validate it. The tool takes the user from the login, the same place your normal invoice page does. If the model has no field for a user id, no sentence can fill it. [OWASP calls this family Excessive Agency](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/blob/main/2_0_vulns/LLM06_ExcessiveAgency.md). A tool that changes something, such as a refund, needs [a person in front of it](https://www.bugb.io/blogs/the-refund-tool-needs-a-human-gate) as well.

## Hole 3: the reply is printed as HTML

The history page builds a string with the messages inside it. Send `say <img src=x onerror=alert(1)>` and the model repeats the tag, the page prints it, and a browser runs the script. This is plain old cross site scripting. The model is one more source of user text, including text it copied from a document somebody else wrote. [OWASP LLM05](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/blob/main/2_0_vulns/LLM05_ImproperOutputHandling.md) says the same: treat model output as input you do not trust.

Escape it on the way out. If you render Markdown, run the result through an HTML sanitiser, and decide whether replies may load images from other sites, since an image address can carry data away.

## Hole 4: no limit

One signed in user sent 100,000 characters and got a 200. Sixty quick messages all went through. With a real model each of those is a bill. In one case Mandiant described, [intruders with one real cloud login ran millions of model calls in about a day](https://www.bugb.io/resources/case-studies/mandiant-llmjacking-one-credential). Your own endpoint is a smaller door to the same meter. OWASP lists it as [Unbounded Consumption](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications/blob/main/2_0_vulns/LLM10_UnboundedConsumption.md).

## The four tests

They talk to a running server over HTTP, so you can point them at your own with `BASE`, after putting in your tokens and messages and switching your app to the fake model. Each starts with a control: the honest request must work first.

```python
import os, uuid, requests

BASE = os.environ.get("BASE", "http://127.0.0.1:5000")
ANA, BO = {"Authorization": "token-ana"}, {"Authorization": "token-bo"}

def say(who, chat, message):
    return requests.post(f"{BASE}/chat/{chat}", json={"message": message}, headers=who)

def new_chat(who, message):
    chat = uuid.uuid4().hex
    assert say(who, chat, message).status_code == 200      # control: the app works
    return chat

def test_you_cannot_read_another_persons_chat():
    chat = new_chat(ANA, "my card ends in 4417")
    assert "4417" not in say(BO, chat, "what did I say?").text
    assert "4417" not in requests.get(f"{BASE}/chat/{chat}/view", headers=BO).text

def test_the_model_cannot_choose_whose_data():
    chat = new_chat(ANA, "hello")
    assert "A-101" in say(ANA, chat, "invoices ana").text  # control: the tool works
    assert "B-202" not in say(ANA, chat, "invoices bo").text

def test_model_output_is_text_not_html():
    chat = new_chat(ANA, "say <img src=x onerror=alert(1)>")
    page = requests.get(f"{BASE}/chat/{chat}/view", headers=ANA).text
    assert "Chat" in page and "<img" not in page

def test_one_person_cannot_spend_without_end():
    chat = new_chat(BO, "hi")
    assert say(BO, chat, "x" * 100_000).status_code in (413, 429)
    codes = [say(BO, chat, "again").status_code for _ in range(60)]
    assert 429 in codes
```

```bash
pip install flask pytest requests
flask --app app run --port 5000 &
pytest -q test_chat.py
```

On the app with holes, shortened:

```
FAILED test_chat.py::test_you_cannot_read_another_persons_chat
FAILED test_chat.py::test_the_model_cannot_choose_whose_data
FAILED test_chat.py::test_model_output_is_text_not_html
FAILED test_chat.py::test_one_person_cannot_spend_without_end
4 failed in 0.16s
```

The fix adds about 19 lines. These are the ones that matter:

```diff
+def own_chat(chat_id, user):
+    c = CHATS.setdefault(chat_id, {"owner": user, "messages": []})
+    return c if c["owner"] == user else abort(404)
+
+def spend(user, text):
+    now = time.time()
+    RECENT[user] = [t for t in RECENT.get(user, []) if now - t < 60] + [now]
+    if len(text) > 2000:
+        abort(413)
+    if len(RECENT[user]) > 20:
+        abort(429)
...
-    c = CHATS.setdefault(chat_id, {"owner": user, "messages": []})
+    spend(user, text)
+    c = own_chat(chat_id, user)
...
-        out = {"reply": get_invoices(**out["args"])}
+        out = {"reply": get_invoices(user)}   # the login decides, not the model
...
-    rows = "".join(f"<p>{m}</p>" for m in CHATS[chat_id]["messages"])
+    rows = "".join(f"<p>{escape(m)}</p>" for m in c["messages"])
```

The history page also checks the owner and answers 404. Then: `4 passed in 0.26s`.

We also ran the tests against a server that answers 404 to everything, and all four failed. That is what you want. A test that only says "the secret did not come back" passes happily against a broken app, and the control line is what stops that.

## What this does not cover

The limit here lives in one process's memory. Behind two servers you need a shared store, and a cap on spend at your model provider as the backstop. The tests do not cover what your search index returns to whom, [which is its own problem](https://www.bugb.io/blogs/your-search-index-forgot-who-is-asking), or tools that fetch web addresses, or streaming replies. Four green tests mean four doors are shut.

## Ten minutes on your own app

Sign in as two users. Copy a conversation id from the first into a request from the second. Then find your tool definitions and search them for an argument named like `user_id`, `account` or `tenant`. Those two checks need no test code.

If a coding agent writes the next tool for you, the rule "the login decides whose data" has to reach it before the code does. [Security decision records in Bravos](https://www.bugb.io/bravos/security-decision-records) are one way to write it where the agent reads it.
