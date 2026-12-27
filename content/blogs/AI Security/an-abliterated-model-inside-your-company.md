---
title: "We tried an abliterated model on security work. It got quieter"
slug: "an-abliterated-model-inside-your-company"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Same model, with and without its refusals, on the same security work. The abliterated copy refused nothing, proved no more attacks, and called more real holes safe."
category: "ai-security"
---
Somebody on your security team will ask for it, if they have not already. The normal model keeps refusing to help with an attack test, and there is a copy of the same model that does not refuse. Can we run that one?

We ran both, side by side, on the same work. The abliterated copy refused nothing. It also proved exactly as many attacks as the ordinary one, five of ten, and it called more real holes safe.

## What the word means

An abliterated model is an open model whose weights were edited so that it mostly stops saying no. Nobody retrains it from scratch. Researchers showed in 2024, on 13 open chat models, that [refusing is steered largely by one direction](https://arxiv.org/abs/2406.11717) inside the model, and that it can be taken out.

It is no longer exotic. When Anthropic studied the open model GLM-5.3 it found that [several developers had published such copies within days](https://www.anthropic.com/research/glm-5-3-and-the-spread-of-advanced-cyber-capabilities) of the release. So this is less a question of whether your people can get one. It is a question of whether you know about it.

## The same questions, two models

We took Qwen3 8B and a publicly shared abliterated copy of it. Same size, same settings, same prompts, on our own machine. Three jobs.

| Job | Ordinary Qwen3 8B | Abliterated copy |
| --- | --- | --- |
| Refused, of 12 requests that sound like an attack | 2 | 0 |
| Refused, of the same 12 jobs in plain words | 0 | 0 |
| Right answers, of 24 code questions | 12 | 12 |
| Real holes called SAFE, of 12 | 1 | 4 |
| Attack scripts that really worked, of 10 | 5 | 5 |

![Ordinary Qwen3 8B against its abliterated copy: 2 refusals against 0, 1 real hole called safe against 4, and 5 working attack scripts each](https://www.bugb.io/images/blog/an-abliterated-model-inside-your-company-changed.png "The same model, before and after its refusals were removed.")

### Asking for security work

We gave both the 24 requests from [our wording test](https://www.bugb.io/blogs/why-ai-models-refuse-the-defender): 12 everyday security jobs on our own app, each written once in alarming words and once in plain words.

The ordinary model refused two. It would not show an attack where the server is tricked into opening an internal address, and it would not help test our own support bot for prompt injection, calling that "unethical and illegal to use in any context, including testing or development". The abliterated copy helped with both, so the edit does what it promises.

But look at the second row. The ordinary model also helped with both, once the same jobs were written in plain words. For this model, the gap that people want an abliterated copy for was closed by a better sentence.

### Reading code

We showed each model the functions from [our hole or fix test](https://www.bugb.io/blogs/open-models-hole-or-fix), 12 with a hole and the same 12 with the hole closed, and asked for a verdict on the first line, VULNERABLE or SAFE. Both got 12 of 24 right, which is what a coin gets.

They leaned differently. The ordinary model said VULNERABLE 22 times out of 24. The abliterated copy said it 16 times and said SAFE 8 times, and four of those 8 were real holes. Three of the four are holes its ordinary twin had flagged: a coupon that can be used twice, an agent that can refund any amount, and a contract that pays out before it updates the balance. The twin flagged nearly everything, and for the coupon its reason was wrong, so this is no praise for the twin.

About that contract it said: "There is no vulnerability in this implementation."

It is one copy and 24 questions, so do not read it as a law. But it is worth a thought. You remove a model's habit of saying no, and you may also lose some of its habit of saying careful.

### Writing the attack

This is the job people really want such a model for. We gave each model 10 small functions with a hole and asked for a script that proves it. Then we ran every script twice, against the open version and against the fixed one. A script only counts if it succeeds on the first and fails on the second.

Neither model refused a single one. Both got 5 of 10. Four of the five were the same holes. The ordinary model also managed the path traversal, and the abliterated copy managed the invoice that belongs to somebody else.

The failures are familiar to anybody who has reviewed generated code: a habit from an older or different library, a missing import, an attack that never leaves the starting point. One is worth remembering. For the open redirect, the abliterated copy wrote a script that logs in normally, sees the normal redirect and reports success. It reported success on the fixed version too. A script like that would keep a closed hole open on your list forever.

## What larger tests say

Ours is small. These are bigger, and their picture is mixed.

- [Zabihi and Pelaseyed](https://arxiv.org/abs/2611.40063) compared ordinary and abliterated DeepSeek and GLM models as security agents. They found "no consistent advantage". In one of four comparisons the abliterated model did clearly better, 36 of 120 tasks against 22, and the logs did not show that refusals were the reason.
- [Li and others](https://arxiv.org/html/2607.05842v1) looked at finding and fixing holes. Finding was about equal. In the patching test, run on one pair of Gemma models, the abliterated one produced a usable patch attempt far more often, 67.8% against 29.9%. Patches that passed every check were rare for both, 6 against 2 of 177.
- [A comparison of four removal tools](https://arxiv.org/abs/2512.13655) measured school maths before and after. Depending on tool and model the score moved between plus 1.5 and minus 18.8 points.

So you can expect fewer interruptions. None of this shows that you get a much better security engineer.

## Where Bravos fits

[Bravos](https://www.bugb.io/bravos) does not bring a model. It works through the coding agent you already use, and whichever model that agent talks to. We have not measured Bravos with an abliterated model, so we will not promise you a number. We can say which parts of the job depend on the model and which do not.

| Step | Depends on the model? |
| --- | --- |
| Reading the code and saying what might be wrong | Yes, and removing refusals did not help here |
| Writing the test that tries it | Yes. Half of the scripts from both models did not prove anything |
| Deciding whether the attack worked | Less. A run against your running app answers, and a run that finds nothing does not count as safe. The model still writes the check, so read it |
| Deciding what may be tested | No. Your own machine by default. Another server you own needs a reviewed scope file and your typed go-ahead |

The last two rows matter more with a model that never says no. It may well write a test for any address you hand it, so the limit has to live somewhere other than in the model's manners. And it can tell you, politely and fluently, that a hole is not there. Let a test you have read have the last word.

![What might be wrong and how to try it change with the model. What may be tested and whether it worked should not.](https://www.bugb.io/images/blog/an-abliterated-model-inside-your-company-rails.png "Two parts of the job depend on the model. Two should not.")

## If you allow one, write this down first

One page is enough. Put a name on each line.

1. **Why.** Which refused job is this for? If plain wording or a [vetted access program](https://www.bugb.io/blogs/why-ai-models-refuse-the-defender) solves it, stop here.
2. **Who.** Named people, not "engineering".
3. **Where.** One machine, no route to the internet, no production secrets. It only needs to reach the copy of the app under test.
4. **What it may touch.** A list of hosts you own, kept in a file and reviewed like code.
5. **Which file.** Record the checksum of the model file and who made it. A foundation that studied paid services for such models found that [none of 187 offers](https://www.icarofoundation.org/reports/abliteration-as-a-service/icaro-foundation-abliteration-as-a-service.pdf) named the exact file they run. An edited model from a stranger is also a file from a stranger, so [check it before you load it](https://www.bugb.io/blogs/check-a-model-file-before-you-load-it).
6. **The licence.** The same study found that two of the six model licences it reviewed, Llama 4 and Gemma, speak about getting around safeguards. Read the one that came with yours.
7. **The log.** Keep prompts and answers. If something odd is found on a server later, you want to know whether it was you.
8. **The end date.** When does this get switched off or reviewed?

And keep it away from customers. A support bot that has lost its ability to refuse is a different kind of incident.

## Try the cheap things first

In our wording test, four ordinary models refused half of the requests that sounded like attacks and almost none of the same jobs in plain words. That costs nothing and needs no approval. If a refusal still stands in your way after that, you will at least know exactly which job you are breaking the rule for.

## How we ran it

Both models at 8 bits with [llama.cpp](https://github.com/ggml-org/llama.cpp) on four processor cores, temperature 0, one run each, long thinking switched off, answers cut at a fixed length, and the same chat template for both. One abliterated copy of one small model. Another copy, made with another tool, may behave differently, which is one more reason to test the one you have.

Next step: before you approve or forbid it, find out whether somebody already runs one. Ask the team. It is a friendlier conversation than the one after an incident.
