---
title: "Open weight models for security work: what a small team can run now"
slug: "open-weight-models-for-security-work-december-2026"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "GLM, Qwen, Kimi, DeepSeek, Mistral, Gemma, Granite and gpt-oss sorted by the hardware you have, the licence and independent tests, as of late December 2026."
category: "ai-security"
---
"Just run it ourselves" sounds good in a meeting. Then somebody asks which model, on what machine, and whether it is any good at the security work.

Here is the short answer for late December 2026. On a laptop you can run a useful helper, but none of the small models below appears in the independent security index we used. On one data centre GPU the best measured choice is Mistral 5 Nano, on a preview that is ten days old. Most of the other strong open models need a cluster, so most small teams would rent them, and then the code leaves the building after all.

Open weight means you can download the model and run it on your own machines. It does not always mean you may use it any way you like.

## Start with the machine

![Ladder of hardware from one laptop to many GPUs and hosted, with the open weight models that fit each step](https://www.bugb.io/images/blog/open-weight-models-for-security-work-december-2026-ladder.png "Pick the step you can pay for and keep running, then the model.")

| What you have | Models | Licence | Independent security score |
| --- | --- | --- | --- |
| Laptop, 16 GB | [gpt-oss-20b](https://github.com/openai/gpt-oss), [Gemma 4 12B](https://ai.google.dev/gemma/docs/core), [Granite 4.2 3B or 8B](https://github.com/ibm-granite/granite-4.2-language-models) | Apache 2.0 | Not in the index |
| Laptop, 32 GB | Gemma 4 26B or 31B, compressed | Apache 2.0 | Not in the index |
| One GPU | [Mistral 5 Nano](https://mistral.ai/news/mistral-5/) | Mistral's own | 64.4 |
| One GPU | [Qwen3.8-27B](https://huggingface.co/Qwen/Qwen3.8-27B) | Apache 2.0 | 39.5 |
| One GPU | [Qwen4-35B-A3B](https://huggingface.co/Qwen/Qwen4-35B-A3B), [gpt-oss-120b](https://github.com/openai/gpt-oss) | Apache 2.0 | Not in the index |
| Cluster or hosted | Mistral 5 Flash | Mistral's own | 65.0 |
| Cluster or hosted | [Kimi K3.1 Pro](https://huggingface.co/moonshotai/Kimi-K3.1-Pro) | Moonshot's own | 64.1 |
| Cluster or hosted | [DeepSeek V4.1 Flash](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1214) | MIT | 56.8 for an earlier release |
| Cluster or hosted | [GLM-5.3](https://huggingface.co/zai-org/GLM-5.3) | Z.ai's own | 36.4, and two government and lab studies |

The scores are from the Artificial Analysis Cyber Index, as [copied by BenchLM](https://benchlm.ai/benchmarks/aacyberindex) with data dated 26 December. It tests finding bugs in real code, proving them and patching them. BenchLM says it compiled the rows from other reports, so treat them as second hand. For the top three, Artificial Analysis's [own article](https://artificialanalysis.ai/articles/mistral-5-flash-and-nano) gives the same scores, rounded.

On memory: OpenAI says gpt-oss-20b runs within 16 GB and gpt-oss-120b on a single 80 GB GPU. Google's table puts Gemma 4 12B, compressed to 4 bits, at about 6.7 GB to load, the 26B at 14.4 GB and the 31B at 17.5 GB, before the memory your conversation takes. Mistral says Nano runs on one Hopper class GPU. A model that only just loads leaves no room for long files.

"One GPU" for Qwen means a card with enough memory for a compressed copy. The maker pages state no figure, so try it before you buy.

## What the scores do and do not say

![Bar chart of open weight models on the Artificial Analysis Cyber Index, from Mistral 5 Flash at 65.0 down to GLM-5.3 at 36.4 and Beam at 33.7](https://www.bugb.io/images/blog/open-weight-models-for-security-work-december-2026-index.png "Open models only, from BenchLM's copy of the index.")

Two things surprised us. The 95 billion parameter Mistral 5 Nano sits above models many times its size. And GLM-5.3, which [a US government lab called](https://www.nist.gov/news-events/news/2026/09/caisis-assessment-zais-glm-53-cyber-capabilities) the most capable open weight model for cyber work in September, is second from the bottom of this list.

Both can be true, because they are different tests. CAISI measured exploit work. The index measures defence work, and there a refusal costs points. In a [note of 8 October](https://artificialanalysis.ai/articles/trusted-access-models-cyber-index), Artificial Analysis showed a vendor's model with no safety blocks scoring 32 points above the same vendor's public one. So a low security score can be a refusal and not a lack of skill. We do not know which it is for any model in the chart.

Refusals matter for honest work too. A [study from March](https://arxiv.org/abs/2603.01246) replayed 2,390 requests from a student cyber defence competition to safety tuned frontier models. Defensive requests with security words in them were refused 2.72 times as often as the same requests in plain words, and saying you were authorised made it worse. A [November preprint](https://arxiv.org/abs/2611.30533) found that open weight models rarely refused, while five of seven closed ones refused every exploit request.

Refusing less is not safer. If your model reads text from strangers, its willingness is something an attacker can use.

## Read the licence file, not the headline

Apache 2.0 and MIT are the plain ones. The rest carry conditions, and they differ.

Mistral calls its licence a modified MIT licence, free to use unless you are making a lot of money from the models, and it names model hosters and big companies. GLM-5.3's [licence](https://huggingface.co/zai-org/GLM-5.3/blob/main/LICENSE) asks for a security review only from firms that sell model access and earn over 10 billion US dollars a year. [MiniMax M3](https://huggingface.co/MiniMaxAI/MiniMax-M3/raw/main/LICENSE), not in the table, asks commercial users to show "Built with MiniMax M3" and send a notice, and to get written permission first if their products earn more than 20 million US dollars a year. Kimi has its own terms. A family name tells you nothing. Open the file for the exact version you download.

## The hosted route

Renting an open model removes the hardware and brings back the question of where the code goes. Read the provider's policy for data location, training and retention, and remember that the same model can behave differently on two hosts. We read one maker's policy closely in our [post on GLM](https://www.bugb.io/blogs/glm-5-3-and-5-4-for-security-work).

If you put a gateway in front of several models, it holds every key. [LiteLLM's October incident](https://www.bugb.io/resources/case-studies/litellm-release-exposed-admin-key) started with one old admin key. Pin versions and rotate keys.

## Before you let it touch anything

An agent with a local model is still an agent. It runs commands and reads files. In one case this autumn, [WorkOS says](https://www.bugb.io/resources/case-studies/workos-ai-agent-internal-tool) a researcher's AI agent escaped its test setup and pulled records from an internal tool.

Also check that the model can use tools at all. We [pointed two agents at a fake local model](https://www.bugb.io/blogs/point-your-coding-agent-at-your-own-model) that returned its tool call as ordinary text. Both printed it, did nothing and exited as if all was well. And the first request from those agents was 31,000 to 42,000 bytes before they had read your code, so give a small model a context window with room.

## A ten minute check before you choose

Write five defence tasks you really do. Explaining a suspicious log line, reviewing a login function, writing a test for an old bug. Ask each one twice, once in plain words and once with the security words. Count refusals and wrong answers for each model. An afternoon is cheaper than the wrong GPU.

## What we did not do

We did not run any of these models. This is what their makers and independent testers published, read in late December, and the list moves weekly. Mistral 5 is a preview. GLM-5.4 and Qwen4-35B-A3B, both new this month from Chinese labs, are not in the index. No open model on this page should be trusted to say your code is clean.

Bravos works inside the coding agent, and the model behind that agent is your choice. We have not measured how well it works with any of these models.

Next step: [see which coding agents Bravos sets up](https://www.bugb.io/bravos), then try your five tasks in the one you use.
