---
title: "DORA and NIS2: what your bank customer will ask a small software vendor"
slug: "dora-and-nis2-what-your-bank-customer-will-ask-a-software-vendor"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "The bank sends eleven pages of new contract terms and you are twelve people. Which articles they come from, what to have ready, the incident clocks worked out for one Friday, and an exit test you can copy."
category: "company"
---
You are twelve people and you just won a bank. Then an attachment arrives: new contract terms about audits, exits, subcontractors and incidents, "required under DORA". The next customer, a hospital group, sends something similar and calls it NIS2.

Neither law is mainly about you. DORA binds the bank and NIS2 binds the hospital, and both tell them to pass duties down to the people who sell them software. So nearly everything they ask comes back to five things: give the data back, help during an incident, say where the data lives, let them check you, and let them leave. Have those five ready and most of the attachment is paperwork.

We read the texts for the exact words, then did the two parts you can do on a computer: the exit, and the clocks.

![Five contract clauses from DORA article 30, each with the thing a vendor can show for it, starting with a tested full export](https://www.bugb.io/images/blog/dora-and-nis2-what-your-bank-customer-will-ask-a-software-vendor-clauses.png "The article number is what to look for in the attachment.")

## Are you even in it

For the bank, almost certainly yes. [DORA](https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng), in use since 17 January 2025, covers "digital and data services provided through ICT systems to one or more internal or external users on an ongoing basis". That is most software sold as a subscription. The bank must keep a register of every such contract, and article 30 lists what has to be in yours.

The first question to ask back is worth more than any policy document: **does our product support a critical or important function?** If the answer is no, you get the short list in article 30(2). If it is yes, you also get 30(3), and that is the long one. The main points:

| | Every contract, 30(2) | Critical or important, 30(3) adds |
| --- | --- | --- |
| Service | What you do, and service levels | Exact targets they can measure |
| Data | Where it is, how it is protected, how it comes back | Security measures, and a contingency plan you have tested |
| Incident | You help, free or at a price fixed beforehand | You report anything that could seriously affect the service |
| Checks | You cooperate with their authorities | Access, inspection and audit, and joining their attack tests |
| Leaving | Notice periods | An exit plan with a transition period |

Get the answer in writing. We would expect many small tools to belong in the left column, and a template that arrives with everything ticked is an invitation to ask.

For the hospital it is looser. [NIS2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng) is a directive, so each country has its own law. Article 21 makes covered companies look after "supply chain security" and weigh the practices of each direct supplier, "including their secure development procedures". There is no fixed list of clauses for most of them. Expect a questionnaire, and expect questions about how you build.

You may also be covered by NIS2 yourself. As a rule it starts at medium size and only for listed kinds of business, but cloud services and managed service providers are on the list. If that could be you, ask a lawyer in your country, because then the clocks below are yours too.

## If this customer left today, what would they get back?

Article 30(2)(d) wants the contract to cover "access, recovery and return in an easily accessible format" of the bank's data, if the contract ends and also if your company does. Most teams answer this one with "we have an export button".

So did our sample, a small case tracker with two customers. We called one Harbour Bank and wrote a drill of about 25 lines that asks a plain question of every table: which rows belong to this customer, and are they in the export?

```text
MISSING  approvals          0 of   205
ok       cases            240 of   240
MISSING  files              0 of   133
MISSING  login_events       0 of  1400
MISSING  notes            152 of   910
ok       users             12 of    12
```

![Bars for six tables. Cases and users came back whole, 152 of 910 notes came back, approvals, files and login events not at all](https://www.bugb.io/images/blog/dora-and-nis2-what-your-bank-customer-will-ask-a-software-vendor-export.png "The button worked. It worked for version one of the product.")

Nobody broke anything here. The export was written for the first version, when notes were only sent out for closed cases. Then came approvals, files and a login history, and nobody went back to the button. For a bank the missing approvals are the worst of it: who said yes to what is the part an auditor asks for years later.

The whole idea of the drill is a list that says who owns each table, and a complaint when a table is not on it:

```python
OWNER = {"users": "customer_id = :c", "cases": "customer_id = :c",
         "notes": "case_id in (select id from cases where customer_id = :c)",
         "files": "case_id in (select id from cases where customer_id = :c)",
         ...}

for t in sorted(set(tables) - KEEP_OUT):
    if t not in OWNER:
        print(f"UNKNOWN  {t:14} nobody has said whose data this is"); missing += 1; continue
```

Run it with your other tests. The next person who adds a table gets a red build with a fair question in it. After the repair all six lines said ok. It also reports rows that belong to somebody else, which in an export is the worse mistake.

The drill counts rows and does not open anything. Our `files` rows held a storage path, not the document. If yours do too, download one by hand and see if it opens on a computer that has never met your product.

## Friday, 17:40

Now the incident. Your team sees strange logins on a Friday evening. When does what have to happen? We put the time limits into a short script and gave it a date. The bank's limits come from [a separate regulation](https://eur-lex.europa.eu/eli/reg_del/2025/301/oj/eng): four hours after it decides the incident is major, and no later than 24 hours after it learned of it. (If it only decides later than that, it gets four hours from the decision.) The next report is due within 72 hours of the first. We assumed the bank needs three hours to decide.

```text
your team notices: Fri 15 Jan 17:40
you tell the bank: Fri 15 Jan 18:30 (0.8 hours later)

the bank, DORA (2025/301 article 5), clock starts when the bank knows
  Sat 16 Jan 01:30  initial notification
  Tue 19 Jan 01:30  intermediate report
  Fri 19 Feb 01:30  final report

you, NIS2 (article 23), only if you are in scope and it is significant
  Sat 16 Jan 17:40  early warning
  Mon 18 Jan 17:40  incident notification
  Thu 18 Feb 17:40  final report
```

![A timeline that fills in from Friday 17:40. The bank must send its first notice on Saturday at 01:30 and the next report on Tuesday](https://www.bugb.io/images/blog/dora-and-nis2-what-your-bank-customer-will-ask-a-software-vendor-clocks.gif "Doing it right means your phone rings on Friday night.")

Look at the first line for the bank. If you do the right thing and call within the hour, somebody there is writing to an authority at half past one on Saturday morning, and the facts they need are in your head. Banks get no weekend pause for the first two reports. That is what "assistance" in article 30(2)(f) means on a real evening, and why the contract should say what that help costs before you need it.

Then we ran it again for the vendor who waits until Monday morning. These are the lines that changed most:

```text
you tell the bank: Mon 18 Jan 09:10 (63.5 hours later)
  Mon 18 Jan 16:10  initial notification
  Sat 16 Jan 17:40  early warning   ALREADY LATE
```

The bank's own clock moves, because it starts when the bank knows. Yours, if you have one, starts when you become aware that the incident is significant, and here that was Friday. And the bank now has a supplier who sat on it for a weekend, which is a conversation about your contract and not about an incident.

What to send in the first hour is short. What you saw, when, whether their data could be involved, what you have already switched off, and who answers the phone tonight. "We do not know yet" is a fine answer to any of it.

You may hear that a single reporting desk is coming and all this will get simpler. Something is under way: in October the member states [agreed their position](https://www.consilium.europa.eu/en/press/press-releases/2026/10/21/digital-rulebook-council-agrees-position-to-simplify-data-protection-privacy-and-cyber-reporting-rules) on one national entry point per country. The talks with the European Parliament can start only when it has its own position, and on 26 December 2026 we found none. So today's clocks are the ones to plan for.

## Testing, and the word audit

Two articles explain most testing questions. Article 25 lists what a bank's test programme can include: vulnerability scans, open source checks, source code reviews "where feasible", end-to-end tests, penetration tests. Article 24 wants the systems behind critical or important functions tested at least once a year. Some of those run on your code, so the yearly request lands on you.

The audit right in 30(3)(e) sounds frightening, "unrestricted" is the word used. The same point lets both sides agree on other ways to give assurance if an audit would touch the rights of your other clients. For a small vendor that sentence is gold. Offer the other way first: a folder with the test, the version it ran against, the raw result, what was found and when it was fixed.

If you use subcontractors, a hosting company for instance, and the function is critical, [another regulation](https://eur-lex.europa.eu/eli/reg_del/2025/532/oj/eng) hands the same access and audit rights down to them and has you announce material changes. Keep one list of who they are, what they do and in which country. It answers three clauses at once.

## This week, for free

1. Ask each finance customer whether you support a critical or important function.
2. Write the owner list for your tables and compare one real export with it. Ten minutes gets you the first missing table.
3. Put a phone number and a second person behind it. Test it on a Saturday.
4. Write the list of subcontractors with countries.
5. Start the folder with the last test you ran, even if it is a small one.

This is what we read as engineers. It is not legal advice, nor a way to tick either law off. Your contract and your country's version of NIS2 come before anything on this page. The drill and the clocks are sample code with one bank and invented dates.

If the questionnaire is already in your inbox, [answering a security questionnaire from evidence](https://www.bugb.io/solutions/security-questionnaire) is the page to read next.
