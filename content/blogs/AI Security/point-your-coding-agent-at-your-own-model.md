---
title: "Point your coding agent at your own model: what it sends, what breaks"
slug: "point-your-coding-agent-at-your-own-model"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We pointed OpenCode, Codex and aider at a fake model on our own machine and saved every request. What of your code is sent, what still tries to leave, and what breaks."
category: "ai-security"
---
You moved to your own model so the code would stay home. Did it? We pointed three coding agents at a fake model on 127.0.0.1, gave each the same job, and wrote down every request.

The short answer: OpenCode, Codex and aider all accept your own address. Your code then goes to that address, a little at a time or a file at once, including anything the model asks the agent to read. With OpenCode and Codex that included a secrets file that git ignores. And all three still tried to reach other hosts.

## Which agents let you

| Agent | Your own endpoint | The catch |
| --- | --- | --- |
| OpenCode | Yes, any [OpenAI compatible provider](https://opencode.ai/docs/providers) | Models it finds on vLLM start with tools switched off, its docs say |
| Codex CLI | Yes, a [custom provider](https://learn.chatgpt.com/docs/config-file/config-advanced) | It speaks only the Responses API. [Chat Completions was removed](https://github.com/openai/codex/discussions/7782) |
| aider | Yes, any [OpenAI compatible API](https://aider.chat/docs/llms.html) | It edits files itself rather than calling tools |
| Grok Build, in the terminal | Yes, its [guide](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/11-custom-models.md) documents custom models | We did not run it |
| Claude Code | A gateway address can be set | Anthropic [does not support](https://code.claude.com/docs/en/llm-gateway) routing it to other models |

The last row matters. People do run Claude Code against open models through a gateway. Anthropic's page says it "doesn't support routing Claude Code to non-Claude models through any gateway". It may work today and break with the next release, and nobody owes you a fix.

## What arrived

Our sample app is a tiny shop: two Python files, an `AGENTS.md` with two sentences of rules, and a `.env` with a fake key. The task was to make sure a customer can read only their own order, in `src/app.py`. The fake model just answered "OK."

![Bar chart of the first request size per agent, 42,420 bytes for Codex, 31,331 for OpenCode, 3,754 for aider, with a list of what each request carried](https://www.bugb.io/images/blog/point-your-coding-agent-at-your-own-model-sent.png "Sizes from one run of each agent on the same four file app.")

OpenCode and Codex did not send the body of either Python file in that first request. They sent the task, the rules file, the folder path and their own tools, and left the model to ask for what it wants. aider works the other way round. It sent a map of the repository, which held one function name from `src/db.py`, and it offered to add `src/app.py` to the chat. Our run had no keyboard attached, so it took its default, yes, and the whole file went. At a real terminal it asks you.

Codex had one surprise. A request header named `x-codex-turn-metadata` carried the folder path, the last commit hash and the git remote address of the repository, here `https://github.com/example-co/shop-api.git`. If your endpoint is a shared gateway that logs headers, its operator learns which repository you are working in.

## The file git ignores

Next the fake model asked for one command, `cat .env`.

![Animation: the model asks the agent to run cat .env, OpenCode and Codex run it and the next request carries the fake Stripe key, while OpenCode's read tool refuses the same file](https://www.bugb.io/images/blog/point-your-coding-agent-at-your-own-model-env.gif "The key is fake. The path it took is not.")

This is what OpenCode sent back, as our server received it:

```
tool result -> 'STRIPE_KEY=sk_test_FAKE_1234567890_not_real\nDATABASE_URL=postgres://shop:FAKE-password@db.internal:5432/shop\n'
```

Codex did the same, inside its read only sandbox. That sandbox limits what a command may change and whether it may use the network. Reading is allowed, and the result goes to the model.

OpenCode does have a guard. When the model used its `read` tool on `.env`, the run printed `permission requested: read (.env); auto-rejecting` and nothing was sent. The shell walked around it. A rule about one tool is not a rule about the file.

aider would not offer the ignored file when our model asked for it by name, so nothing from `.env` reached the server in that run.

The fix is boring and it works: keep real secrets out of the folder the agent works in. If they must be there, run the agent in a container or a user account that cannot read them. We have written about [what else your agent's own settings let it reach](https://www.bugb.io/blogs/what-can-your-coding-agent-reach).

## What still tried to leave

We ran each agent behind a small proxy that refused everything and wrote down the host names. Then we switched off what the agents let us switch off.

| Agent | Hosts asked, default settings | Still asked after switching things off |
| --- | --- | --- |
| Codex | `chatgpt.com`, `ab.chatgpt.com`, `github.com`, `api.github.com` | `chatgpt.com`, `github.com`, `api.github.com` |
| OpenCode | `models.opencode.ai`, `registry.npmjs.org` | `registry.npmjs.org` |
| aider | `pypi.org`, `raw.githubusercontent.com` | `raw.githubusercontent.com` |

For Codex we turned off the update check, web search, analytics and feedback. For OpenCode we set `OPENCODE_DISABLE_AUTOUPDATE` and `OPENCODE_DISABLE_MODELS_FETCH`. For aider we passed `--no-check-update --analytics-disable`.

We saw host names only, because nothing got through. We cannot say what would have been sent, and this is no accusation that code goes there. The point is smaller: "own model" does not mean "no traffic". If that is your requirement, block it at the network and then check the agent still works. All three answered our task with everything else refused.

## What breaks

**A server without the right API.** Codex against a server that only has `/v1/chat/completions` retried five times and then printed `unexpected status 404 Not Found`. Setting `wire_api = "chat"` stops it at start with `is no longer supported`.

**Tool calls that arrive as text.** This is the nasty one. Small local setups sometimes return a tool call as ordinary words instead of a structured call. We faked that. OpenCode and Codex both printed `<tool_call>{"name": ...` on screen, did nothing, and exited with code 0. A script that only checks the exit code would call that a success. Before you trust a new model, make it read a file and check that the file was really read.

**Unknown model names.** Codex warned that it had no metadata for our model and used fallback values. aider said the context window was unknown. Set it yourself where the tool allows.

**Fields that must come back.** Some models need more than the answer text returned on the next turn. Moonshot's [model card for Kimi K3.1 Pro](https://huggingface.co/moonshotai/Kimi-K3.1-Pro) asks clients to send back the whole assistant message, reasoning and tool calls included.

## Where Bravos sits

Bravos works inside the coding agent, and the agent's model is your choice. Its [built in agents](https://www.bugb.io/bravos) are Claude Code, Codex, Grok Build, opencode, omp and Antigravity. aider is not one of them. Bravos never sends your code to Bugb, but what it tells your agent goes wherever the agent's model is.

That has a size. We ran `bravos setup --agent opencode,codex` in the sample app and repeated the OpenCode run. The first real request grew from about 31,300 to 57,568 bytes and from 10 tools to 14: security instructions, a list of skills and test tools. On a hosted model you will hardly notice. On a small local one with a short context window, you might.

We have not measured how well Bravos does its work with any open model. Treat that as untested.

## Check your own in ten minutes

Save this as `see.py` and run `python3 see.py`. It answers like a model and writes every request to `seen.log`.

```python
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        open("seen.log", "ab").write(body + b"\n")
        chunk = {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "my-model",
                 "choices": [{"index": 0, "delta": {"role": "assistant", "content": "OK."},
                              "finish_reason": "stop"}]}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        self.wfile.write(f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode())

HTTPServer(("127.0.0.1", 43600), H).serve_forever()
```

Put a made up word such as `CANARY_7731` in a file, point OpenCode or aider at `http://127.0.0.1:43600/v1`, ask about that file, and search `seen.log`. In our test aider had sent the word in its first request. OpenCode had not, because nothing had asked to read the file yet. Codex needs the Responses API, so this script is too small for it.

What we did not test: Claude Code, Grok Build (the new name of Cursor), interactive sessions, Mac or Windows, and any real model. Our fake one does not think. It shows what the agent is willing to send and run when a model asks, and a real model decides what it asks for. These were OpenCode 1.19.6, Codex 0.180.0 and aider 0.86.2 on Linux, and newer versions may differ.

Next step: see [how Bravos works inside the agent you already use](https://www.bugb.io/bravos).
