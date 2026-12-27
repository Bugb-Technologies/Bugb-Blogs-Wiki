---
title: "Who was attacked in late 2026, and what the attackers were after"
slug: "who-was-attacked-and-what-the-attackers-wanted-q4-2026"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We counted 52 case studies by the kind of organisation and by the attacker's aim. The biggest answer on aims is that nobody published one. The rest is mostly money, keys and a route to customers."
category: "research"
---

The most common answer to "what did they want?" is that nobody said. In 14 of our 52 case studies no victim, researcher or authority published the attacker's aim. After that come moving money or coins (13), taking keys and secrets (12), reaching the victim's customers (5), extortion (4) and disruption (1). In 3 studies there was no criminal aim to count. Two are about flaws that researchers found, and in the third a test agent went where nobody meant it to.

Read those numbers as a description of our shelf, not of the world. All but one rest on public reports, and we chose them because each report was good enough to teach from. The exception is a flaw we reported to Portainer ourselves. That choice bends the result. Most of them happened from October to December 2026. A few happened earlier and were published late.

## The aims, one group at a time

![Bar chart of attacker aims in 52 case studies, with unknown, money, keys, customers, extortion, none and disruption](https://www.bugb.io/images/blog/who-was-attacked-and-what-the-attackers-wanted-q4-2026-goals.png "What the attackers were after in our 52 case studies, as far as anyone published it.")

**Money or coins, 13.** Nine of the 13 are crypto cases. On a blockchain a flaw can be turned into money in one transaction, and the transaction is public, so the aim is rarely in doubt. Crypto teams also tend to publish a report, which is one reason they are over-represented here.

**Keys and secrets, 12.** A key is rarely the end. It is what the attacker uses next: to run models on somebody else's bill, to publish a package under a trusted name, or to read a database. When the stolen thing is a credential, the damage is often still ahead when the report is written.

**The victim's customers, 5.** This is the group that should worry any company that sells software or runs a site that others trust. The attacker does not want you. They want the people who already let you in. In [the Optimizely case](https://www.bugb.io/resources/case-studies/optimizely-script-checkout-pages) edited code ran inside customers' own web pages and copied card fields. In [the ConnectWise case](https://www.bugb.io/resources/case-studies/connectwise-microsoft-365-app-identities) a vendor's app credentials were used to sign in to customer Microsoft 365 tenants.

**Extortion, 4.** Ransomware dominates published counts, yet it is a small group here. We think that is partly because a ransomware victim often says little about how it happened, which leaves less to write a careful study about. One exception is [IDCF Cloud](https://www.bugb.io/resources/case-studies/idc-frontier-idcf-cloud-ransomware), where the company tied ransomware on customer servers to a flaw in its portal login.

**Disruption, 1.** [Refrigeration controllers in France](https://www.bugb.io/resources/case-studies/french-refrigeration-controller-attack) were attacked on 11 and 12 October, and the French state attributes it to two cyber units of Iran's IRGC. Disruption is our label for the aim. It is one case, and it is a reminder that not every attacker sends a bill.

**Resale of data, 0.** None of the 52 has it as the recorded aim. That says more about what gets published than about what happens, because sales do show up outside our set. TSMC said leaked employee data matched data held by one of its cloud providers, and [The Record reported](https://therecord.media/tsmc-confirms-employee-data-breach-cloud-provider) that a seller on a criminal forum asked 3 bitcoin for it. Australia Post [said in its notice](https://auspost.com.au/content/dam/auspost/documents/service-updates/customer-statement-of-notification.pdf) of 23 December that customer data had been offered for sale online.

## Which kinds of organisation

Here the gap between our set and the published counts is the story.

![Comparison of sector shares in our 52 case studies and in Check Point's October 2026 list of claimed ransomware victims](https://www.bugb.io/images/blog/who-was-attacked-and-what-the-attackers-wanted-q4-2026-sectors.png "Our case studies beside Check Point's claimed ransomware victims by sector, October 2026.")

Technology and open source make up 23 of our 52, crypto 11 and mobile 5. Retail, finance and education have 3 each, government 2, transport and energy 1 each. Health and manufacturing have none.

Now compare [Check Point Research for October](https://blog.checkpoint.com/research/october-2026-cyber-threat-landscape-record-ransomware-rising-genai-risk-and-an-ai-powered-newcomer/). Of the victims that ransomware gangs claimed on leak sites that month, business services were 31.5%, consumer businesses 14.9%, industrial manufacturing 11.6% and healthcare 8.3%. These are criminals' claims, counted by Check Point, and they cover one kind of attack in one month.

The same report has a second sector measure: how often organisations were attacked, by attacks of every kind. Education led with 5,934 attacks per organisation per week, then agriculture with 3,218 and telecom with 3,068. So the sector that gets named most on leak sites is not the sector that gets hit most often.

If you run a clinic or a factory, do not read our zeros as safety. They mean that we did not find a public account with enough detail to teach from.

## Turn it round and ask about yourself

Sector tables tell you who else was hit. Aims tell you what to protect. This takes ten minutes and a sheet of paper. Write one line for each of these.

1. **Money.** What can move money or anything like money from our systems, and who can trigger it? Include refunds, payouts and credits.
2. **Keys.** Which one key would cost us the most if copied today? Where is it stored, and when was it last changed?
3. **Customers.** What of ours runs inside a customer's system or browser? Think of scripts, apps with granted rights, packages and updates.
4. **Extortion.** If our files were encrypted tonight, which backup could not be reached with the same login?
5. **Disruption.** What physical or business process stops if one system is switched off?

The line you cannot fill in is the one to start with. For most software teams it is the third, because nobody owns the list of what they ship into other people's houses.

To see where the first way in was in the same 52 cases, read [how attackers got in](https://www.bugb.io/blogs/how-attackers-got-in-q4-2026).

## What this count cannot do

It cannot tell you your odds. It has no denominator, it favours victims who publish, and each case got one aim even where an attacker may have had several. Some labels are our reading of a report that does not use our words. It also says nothing about which tool, ours or anybody's, would have changed an outcome.

Your next step: pick the line you could not fill in and open [the case studies](https://www.bugb.io/resources/case-studies). Find the one closest to it and run its check on your own system.
