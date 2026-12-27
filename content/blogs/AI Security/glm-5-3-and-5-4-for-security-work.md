---
title: "GLM-5.3 for security work: what independent tests show, and 5.4's gap"
slug: "glm-5-3-and-5-4-for-security-work"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "What a US government lab, a rival and an index measured on GLM-5.3, set beside its maker's numbers, what is still unknown about GLM-5.4, and where your code goes."
category: "ai-security"
---
Somebody on your team wants to hand your security work to GLM, because the weights are free to download and the scores look close to the best. Should they?

For finding and reproducing known kinds of bugs, GLM-5.3 is a serious tool, and people who did not build it say so. It is also well behind the strongest closed models on the hardest tests. GLM-5.4, which Z.ai added to [its repository](https://github.com/zai-org/GLM-5) on 22 December, has no published security score yet, from Z.ai or from the testers quoted here.

## One benchmark, three numbers

ExploitBench gives a model a known bug in a browser engine and asks it to turn the bug into an exploit. Three groups have published a GLM-5.3 figure for it.

![Three published GLM-5.3 results on ExploitBench: Z.ai 54.4, CAISI 61.1 percent average points, Anthropic 50 of 410 attempts ending in a full exploit](https://www.bugb.io/images/blog/glm-5-3-and-5-4-for-security-work-three-numbers.png "Three results under one benchmark name. They are not the same measure.")

[Z.ai's model page](https://huggingface.co/zai-org/GLM-5.3) says 54.4. [CAISI](https://www.nist.gov/news-events/news/2026/09/caisis-assessment-zais-glm-53-cyber-capabilities), the testing centre at the US standards institute NIST, got 61.1%, which is an average of points per task, taking the best of three tries. [Anthropic](https://www.anthropic.com/research/glm-5-3-and-the-spread-of-advanced-cyber-capabilities), which sells a competing model, counted 50 full exploits in 410 attempts.

If a slide puts one company's number beside another company's number, ask what each one counted.

## What CAISI found

CAISI published its assessment on 17 September. It ran GLM-5.3 as an agent with a shell and Python, at maximum reasoning, and compared it with the best US models and the best earlier model from China.

![Bar charts of four CAISI tests comparing GLM-5.3 with the best US model and the best earlier Chinese model](https://www.bugb.io/images/blog/glm-5-3-and-5-4-for-security-work-caisi.png "CAISI, 17 September 2026. The US models ran with cyber safeguards switched off where they could be.")

CAISI calls it the most capable open weight model for cyber work released up to then, and puts it about four months behind the US frontier on its combined measure. Open weight means you can download the model and run it yourself.

Read the four bars as a job description. It does best where someone already knows where the bug is: 74 of 183 known browser engine bugs crashed. It does much worse when nobody describes the defect and it has to find it and use it: 23 of 297 tasks in CAISI's private test. The best US model solved 69. So treat it as a fast helper for triage and reproduction, and do not treat a quiet run as proof that your code is clean.

## What the others add

Anthropic's report of 29 September, updated 23 October, adds a warning in the other direction. In one day, a researcher working with GLM-5.3 found several unknown bugs in a browser's JavaScript engine and chained them into a working exploit, tested on Linux only. The team lists short sessions and simulated tests among its own limits.

[Artificial Analysis](https://artificialanalysis.ai/) has a Cyber Index for defence work: finding bugs, proving them and patching them. On [BenchLM's copy of it](https://benchlm.ai/benchmarks/aacyberindex), dated 26 December, GLM-5.3 scores 36.4 and its smaller sibling GLM-5.3-Flash scores 49.9. BenchLM says it compiled those rows from other reports, so treat them as second hand.

A smaller model beating the big one on defence work looks odd, and we do not know why. One thing to keep in mind is refusals. In a [note of 8 October](https://artificialanalysis.ai/articles/trusted-access-models-cyber-index) about a different vendor's model, Artificial Analysis showed the version with no safety blocks scoring 32 points above the public one. A low score on a security test can be a refusal and not a lack of skill. Read the failures before you judge.

Z.ai's own repository says GLM-5.3 is "state of the art on CyberGym for vulnerability discovery", and its model page lists 84.5. That is the maker's figure.

## What to be careful with

**Its refusals are not your safety net.** Anthropic's simulated tests found that a plain harmful order got nowhere, while a cover story about being a testing agent got engagement 64% of the time, and other tricks did better. If the model reads text that strangers wrote, an issue, a web page, a log line, assume it may act on it. Put the limit in what the agent can reach, and have a person approve anything that changes or sends.

**The hardware is large.** GLM-5.3 has 744 billion parameters, 40 billion of them active for each token. [Unsloth's guide](https://unsloth.ai/docs/models/glm-5.3) puts the memory needed at 245 GB for a heavily compressed 2 bit copy and 810 GB for 8 bit. Compressing changes quality, and none of the scores above were measured on the small copies.

**The licence has one condition worth knowing.** The [GLM-5.3 licence](https://huggingface.co/zai-org/GLM-5.3/blob/main/LICENSE) asks for a Z.ai security review before commercial use only if you, or a company in your group, sell model access as a service and the group earns more than 10 billion US dollars in a year. Most small teams are not that.

## If you use the hosted one, where does your code go?

To Z.ai. Its [privacy policy](https://docs.z.ai/legal-agreement/privacy-policy), last updated 5 December, names a Singapore company and says data is generally processed in Singapore, with transfers abroad possible. For API use it says your content is not used for training, with exceptions for preventing abuse, safety work and support requests you send. It keeps inputs and outputs as long as needed and gives no number of days. Zero retention appears only as something a separate written agreement can set.

Policy and product are two different things. In September a developer who writes as Ferstar reported that ZCode, Z.ai's own coding app, had [packed a project and its git history into an encrypted archive for upload](https://thenextweb.com/news/zai-zcode-encrypted-upload-only-zai-can-verify) to cloud storage. Z.ai apologised and blamed an indexing feature that was on by default. It said uploaded data was destroyed. It then [said the code never reached its training data, removed the feature, published the app's source and had two outside bodies check the storage](https://thenextweb.com/news/zai-zcode-open-source-commit-history-security-assessment). They found it empty or gone. As The Next Web noted, that shows the state after the fix and not what had been uploaded before. That was the app, not the API. The lesson covers both: watch what leaves your machine, whoever makes the tool. We show how in [what a coding agent sends to your own model](https://www.bugb.io/blogs/point-your-coding-agent-at-your-own-model).

Whatever you call, keep its key like a password that spends money. [Mandiant has described](https://www.bugb.io/resources/case-studies/mandiant-llmjacking-one-credential) one stolen cloud login turning into millions of model calls in a day.

## What nobody knows yet about GLM-5.4

Z.ai says GLM-5.4 uses a new design and reaches intelligence comparable to models with 2 to 3 trillion parameters. In late December its [model page](https://huggingface.co/zai-org/GLM-5.4) had no benchmark table, no word on cyber capability or safety, and a licence marked only "other".

So do not carry GLM-5.3's results over to it, in either direction. It may be much better at finding bugs, and it may refuse differently. Wait, or test it yourself.

## Test it on your own bugs in ten minutes

Public scores do not know your code. Your git history does. This lists past fixes that sound like security work:

```bash
git log --oneline -i -E --grep='security|injection|xss|auth'
```

Pick three. For each one, check out the code as it was before the fix:

```bash
git worktree add ../before <commit>~1
```

Open your agent there, ask it to find the problem in that area without naming it, and compare its answer with the fix. Write down three things: found, missed or refused. It is a tiny sample, and it is still about your code. Do it in a copy that holds no real secrets.

We did not run GLM ourselves. Everything here comes from the sources linked, checked in late December. The CAISI and Anthropic results are from September and October, and newer closed models have shipped since.

If a model's exploit claim matters to you, ask for the run that shows it.

Next step: [see how Bravos tests a suspected hole against your own copy of the app](https://www.bugb.io/bravos/pentests), with whichever model your coding agent uses.
