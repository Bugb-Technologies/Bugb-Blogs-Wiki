---
title: "Cybersecurity forecasts for 2027 and 2028, and how each could be wrong"
slug: "cybersecurity-forecasts-and-how-each-could-be-wrong"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "What NCSC, Gartner and Google Cloud predict, in their own words, the measurement that would prove each one wrong, and three forecasts of ours with numbers and dates."
category: "research"
---

A forecast lands on your desk with a budget request attached. "Attackers will move faster." "Half of all incidents will involve AI." Before you spend against it, ask one thing: what would we see if it were false?

Some of the serious ones pass that test. Some cannot fail, whatever happens. Here they are in their authors' words, with the measurement we would use, and three of our own that you can use against us.

![Forecasts sorted by whether they can be checked. A shrinking time to exploit and a share of response effort can be checked. A realistic possibility and exposure to fines are hard to check.](https://www.bugb.io/images/blog/cybersecurity-forecasts-and-how-each-could-be-wrong-check.png "The sorting is our judgement.")

## The time to exploit will shrink

**Who.** The UK's National Cyber Security Centre, in its [assessment of AI and the cyber threat](https://www.ncsc.gov.uk/report/impact-ai-cyber-threat-now-2027), May 2025.

**Words.** "The time between disclosure and exploitation has shrunk to days and AI will almost certainly reduce this further."

**Wrong if** the gap stays flat or grows up to 2027.

This one can be measured, roughly. CISA, the US cyber agency, keeps a public list of holes known to be used in attacks. We took every entry and counted the days from the hole's publication to its arrival on the list. The median, the middle value, was 26 days for entries added in 2025 and 9 days for those added in 2026, up to 23 December.

![Median days from publication to CISA listing by quarter: 29, 14, 14 and 45.5 in 2025, then 33, 15, 8 and 6 in 2026.](https://www.bugb.io/images/blog/cybersecurity-forecasts-and-how-each-could-be-wrong-days.png "Falling all of 2026, after a jump in late 2025.")

Look at the late 2025 bar before you draw a straight line. The number jumped to 45.5 and then fell four quarters running. And a listing date is when CISA added the hole, not when the first attacker used it. Mandiant, using its own incident data for 2025, [estimated the mean time to exploit at minus 7 days](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026): on average, use came before the patch. Two honest clocks, two different things.

## Critical systems may fall behind

**Words.** From the same report: "there is a realistic possibility of critical systems becoming more vulnerable to advanced threat actors by 2027." It hangs this on a lag, or no change, in defences.

**Wrong if** in 2028 nobody can show it. But "a realistic possibility" is already compatible with it not happening. It is useful as a warning and useless as a bet. The report's firmer line, that there will "almost certainly" be a divide between systems that keep up and those that do not, needs someone to publish compromise rates for both groups. Ask who will.

## AI malware against critical infrastructure by 2028

**Words.** The NCSC's release for its annual review, November 2026, said [AI-powered malware is "highly likely to be used in ransomware attack on Britain's critical national infrastructure by 2028"](https://www.ncsc.gov.uk/sites/default/files/2026-11/Cyber-chief-UK-facing-AI-powered-attacks-on-critical-infrastructure-within-two-years.pdf).

**Wrong if** 2028 ends without one. The catch: a quiet record can also mean an attack that was not reported, or not recognised. One confirmed case settles it. No case settles little.

## Half of incident response will be about your own AI apps

**Who.** Gartner, March 2026.

**Words.** The headline of its [press release](https://www.gartner.com/en/newsroom/press-releases/2026-03-17-gartner-predicts-ai-applications-will-drive-50-percent-of-cybersecurity-incident-response-efforts-by-2028): "AI Applications Will Drive 50% of Cybersecurity Incident Response Efforts by 2028". The text says it means incidents involving applications that companies build themselves.

**Wrong if** the 2028 reports from incident response firms show a small share of cases about such applications. There is a catch here too: "effort" is not "incidents", and few firms publish hours.

The same release says that "through 2027, manual AI compliance processes will expose 75% of regulated organizations to fines exceeding 5% of their global revenue". We cannot find a way to test it. A fine is an event you can count. Being exposed to one is not.

## Security moves into the coding loop

**Who.** Google Cloud's [security forecast for 2027](https://cloud.google.com/blog/products/identity-security/cloud-ciso-perspectives-our-security-forecast-2027/), November 2026.

**Words.** "In 2027, security becomes a closed-loop, continuous system embedded directly into the software delivery pipeline."

**Wrong if** at the end of 2027 most teams still test a few times a year and fix from a ticket queue. It is a company that sells security describing a direction, with no number. The same post carries a sharper claim from Google's Sandra Joyce, about today: adversaries are poisoning open source software and the tools that coding agents pull in on their own. Poisoned open source has cases behind it, such as [code written to steal credentials, published to PyPI by a project's own bot account](https://www.bugb.io/resources/case-studies/pymilvus-pypi-bot-account-release). That case does not show a coding agent pulling it in, or how often any of this happens.

## Ours, so you can hold us to them

These are opinions. We will have been wrong if the number misses.

1. **The median stays low.** For holes CISA adds to its list during 2027, the median time from publication to listing will be **10 days or fewer**. Check on 31 January 2028.
2. **The flood does not stop.** At least **150,000** CVE records will be published in 2027. A CVE is the public id of a hole. We counted 123,735 published in 2026 up to 27 December, with ids from 2024 to 2026, and 52,855 of them since 1 October. Count published records with ids from 2025 to 2027, by publication date, on 31 January 2028. More records does not mean software got that much worse. More bodies are publishing, and in bigger batches.
3. **The list keeps its pace.** CISA will add **at least 300** holes in 2027. It added 383 in 2026 to 23 December, and 245 in 2025. Check on 31 January 2028.

If the first one fails, defenders got a breather or CISA changed how it lists. If the second fails, the publishing surge was a one off. If the third fails, we read two years as a trend when they were not.

## Count it yourself

Ten minutes, no tool to buy. This checks the third forecast:

```bash
curl -s https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o kev.json
python3 -c 'import json,collections;print(sorted(collections.Counter(v["dateAdded"][:4] for v in json.load(open("kev.json"))["vulnerabilities"]).items()))'
```

On 27 December 2026 it printed:

```text
[('2021', 311), ('2022', 555), ('2023', 187), ('2024', 186), ('2025', 245), ('2026', 383)]
```

The 2021 and 2022 figures are large because the list was new and old holes were being added. It is a reminder that a list measures the people who keep it as much as the world.

## What to do with a forecast

This is not every forecast, and our picture of the future comes from one government list and one public database. Neither sees attacks nobody reported. Use a forecast to choose what to watch, and pick the number that would change your plan before it arrives. Ours is the first one: if holes are listed within days, a monthly patch round is too slow for anything that faces the internet.

Next step: when the next listed hole is in your stack, you want to have practised. Rehearse [the first hour of a zero day](https://www.bugb.io/blogs/zero-day-the-first-hour).
