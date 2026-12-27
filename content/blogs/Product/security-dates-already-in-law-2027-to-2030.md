---
title: "Security dates already fixed for 2027 to 2030, and the job for each"
slug: "security-dates-already-in-law-2027-to-2030"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Cyber Resilience Act, AI Act and post quantum dates for 2027 to 2030, read at the source. Which are law and which are advice, who each one touches, and the one job to start now."
category: "research"
---

Somebody in your company will ask which security dates you have to meet, and the usual answer mixes law, government advice and things a vendor said on a slide. Here are the ones that are written down. The nearest big ones are 2 December 2027 for the EU AI Act's high risk uses and 11 December 2027 for the main duties of the Cyber Resilience Act. The post quantum dates run from 2028 to 2035.

This is a reading of public documents by security people, not legal advice.

![A timeline from December 2027 to 2035 showing the AI Act, the Cyber Resilience Act and the post quantum dates of the United Kingdom, Australia, the United States and NIST.](https://www.bugb.io/images/blog/security-dates-already-in-law-2027-to-2030-timeline.png "Not all of these bind you. The next sections say which do.")

## Know what kind of date it is

A date in an EU regulation is law for those it covers. A US executive order binds federal agencies, and reaches you through contracts. A NIST report like the one below sets out how NIST plans to retire algorithms in its standards. US federal systems follow those standards, and many others copy them. Guidance from the UK's NCSC or Australia's ASD is advice, with more weight if a customer writes it into a contract.

Dates also move. The AI Act's did, in July 2026. So write the source and the day you read it beside each date in your own plan.

## 11 December 2027: the Cyber Resilience Act

**Who it touches.** Makers of products with digital elements sold in the EU, which covers much software as well as devices.

Part of it is already running. Since 11 September 2026 a maker who learns of an actively exploited vulnerability owes an early warning within 24 hours and a fuller notice within 72 hours. A final report is due no later than 14 days after a fix or other corrective measure is available. The European Commission says these reporting duties cover [all products with digital elements made available in the EU](https://commission.europa.eu/news-and-media/news/safer-and-more-secure-digital-products-2026-09-11_en), including ones already on the market. The same page says the main obligations apply from 11 December 2027.

**The one job to begin now.** For every version you ship, keep a list of what is inside it. When a hole in a library is in the news, the first question is which of your releases carry it. A 24 hour clock leaves no time to work that out from memory. Releases also go wrong on their own: a LiteLLM release followed [one old admin key](https://www.bugb.io/resources/case-studies/litellm-release-exposed-admin-key), and a signed PyXCP release [carried a dropper](https://www.bugb.io/resources/case-studies/pyxcp-pypi-signed-release-dropper).

Ten minute version: pick the version your biggest customer runs and try to print its dependency list. If you cannot, that is this week's ticket.

## 2 December 2027 and 2 August 2028: the AI Act

An [amending regulation published in July 2026](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng/xhtml) moved two dates. High risk systems listed by use, in Annex III, now start on 2 December 2027. High risk systems tied to products under other EU rules, in Annex I, start on 2 August 2028. It also gave generative AI systems already on the market before 2 August 2026 four extra months to mark their output, and that time has passed.

**Who it touches.** Annex III is a list of areas, and they are closer to ordinary business than people expect: [biometrics, critical infrastructure, education, employment, essential services such as public benefits, law enforcement, migration and justice](https://ai-act-service-desk.ec.europa.eu/en/ai-act/annex-3). Not everything in those areas is high risk, and the detail under each heading decides. A tool that ranks job applicants is the sort of thing to check.

**The one job to begin now.** Write down every place where a model's output changes what happens to a person. One row each: what it decides, who can overrule it, and what gets logged. You need that list to know whether the Act applies at all, and it takes an afternoon, not a project.

## 2028 to 2035: post quantum cryptography

A large enough quantum computer would break RSA and elliptic curve cryptography, the maths behind most secure connections and software signatures. Nobody can give you the day. The dates below are when governments want you to have moved anyway, partly because traffic recorded today could be read later.

**NIST**, in [IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), approved in October 2026: RSA, ECDSA, EdDSA and Diffie Hellman key exchange are deprecated after 2030, meaning allowed but carrying a known risk, and disallowed after 2035.

**United States federal agencies**, under [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) of 22 June 2026: high value and high impact systems move to new key exchange by 31 December 2030 and new signatures by 31 December 2031. National security systems are handled separately. The order also gave the federal purchasing council 180 days to publish a proposed rule that would make covered contractors comply by 31 December 2030. A proposed rule is not a final one, so check where it stands.

**United Kingdom**, [NCSC guidance](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines): by 2028 know where you depend on this cryptography and have a first plan, by 2031 finish the most urgent moves, by 2035 finish.

**Australia**, [ASD guidance](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography): a refined plan by the end of 2026, which is this week, a start on critical systems by the end of 2028, and the move to post quantum cryptography finished by the end of 2030. This is the tightest timetable here.

**The one job to begin now.** Find where you use it. A search of your own code is a crude start, and worth ten minutes:

```bash
git grep -I -i -E '\b(RS|PS|ES)(256|384|512)\b|\b(RSA|ECDSA|ECDH|EdDSA|Ed25519|Ed448|Diffie.?Hellman)\w*'
```

We ran it on [PyJWT](https://github.com/jpadilla/pyjwt), a well known token library, at commit 6908581 of 25 December 2026. It matched 458 lines in 31 files. Narrowed to the library's own code, it was 117 lines in 5 files. Most hits are tests and documents, and that is the lesson: a raw count tells you little until someone sorts real use from mention.

The search also misses a lot. TLS settings on a load balancer, certificates, a cloud provider's signing keys and everything inside your dependencies will not appear. Add those by hand, with an owner and how long the data must stay secret. Cryptography fails in ordinary ways too: at Lighter, [a reused nonce](https://www.bugb.io/resources/case-studies/lighter-nonce-reuse-api-keys) gave away API keys with no quantum computer at all.

## One page for your plan

![Four cards that match a situation to a first job. Selling into the EU: list what is in each release. AI that affects people: write down each place. Long lived secrets: find RSA and elliptic curves. Government customers: ask which system you touch.](https://www.bugb.io/images/blog/security-dates-already-in-law-2027-to-2030-jobs.png "Start with the card that describes you.")

Put four columns in a sheet: date, source, the day you read it, owner. A date with no owner will arrive unnoticed.

We left out rules whose text or status we could not confirm. The US incident reporting rule for critical infrastructure is one. This is also not a full list: sector rules in finance, health and payments have their own clocks.

Next step: if you sell into the EU, read [what the Cyber Resilience Act asks of a software team](https://www.bugb.io/compliance/eu-cyber-resilience-act).
