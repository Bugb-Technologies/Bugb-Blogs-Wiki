---
title: "What free AI attack tools change for a company of 20 people"
slug: "what-changed-when-attack-tools-became-free"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "One attacker spent about 30 dollars on AI to go after 25 addresses. We read seven original reports from October to December to see which old beliefs broke and which old defences held, then tried three of those defences on a small login."
category: "research"
---

Thirty dollars. That is what Microsoft thinks one attacker paid for AI over five days, while [going after 25 addresses](https://www.microsoft.com/en-us/security/blog/2026/12/23/behind-the-prompts-what-agentic-attackers-own-conversations-reveal/) of banks and other finance firms around the world. About 1.20 dollars each.

If you run a small company, you have said the sentence. "Nobody would bother with us." It was never a statement about you. It was a statement about price, and the price has fallen to less than a coffee.

We read seven reports from October to December, each from a company or an agency that had to deal with the attacks. Three comfortable beliefs do not survive them. We are too small. We will patch it this month. We had a test in spring. The good news is on the other side of the page. A second step at sign in, a check on the server and a key switched off quickly still work, and none of them is new.

![An attacker's AI costs were 30 dollars for 25 addresses of finance firms, which is 1.20 dollars for each address over five days.](https://www.bugb.io/images/blog/what-changed-when-attack-tools-became-free-price.png "Only the AI is counted. Servers and the attacker's own time are not.")

## Five of them, side by side

| Report | What got them in | What held, or would have |
| --- | --- | --- |
| [Microsoft, 21 October](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/). App identities stolen from a software supplier, then sign in attempts at more than 2,250 organisations. That counts attempts, not break-ins | Trust the customers had once given to the supplier's app | **Held:** sign in. Of the same group's 151,000 password guesses none worked, and nearly 98% met a locked account. **Would have helped:** giving the supplier's app fewer rights |
| [Swiss cyber agency, 24 November](https://www.bacs.admin.ch/de/26-ki-agenten-1-de). First cases in Switzerland. In every case known by then the attackers got in | Standard or easily guessed passwords, and known holes in systems facing the internet | **Would have helped:** a second step at sign in with no exceptions, and critical patches within 24 hours |
| [Sophos, on a campaign from October to November](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign). A queue of 103 named organisations | "Old, well-known weaknesses caused by poor configuration" | **Held:** in one case forged administrator tokens looked genuine, and a check on the server still refused them |
| [CrowdStrike, 10 December](https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/). About 290 organisations in almost 60 countries and territories | Mostly web apps open to the internet, then stolen sign ins | **Held:** switching off credentials, rules that deny everything, and blocking at the web firewall. **Did not hold:** blocking addresses |
| [Microsoft, 21 December](https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/). One internet provider | A custom web app open to the internet, with database passwords the attacker could recover | **Would have helped:** no passwords in files, and servers that cannot call out or call each other freely |

"Would have helped" is our reading of each report's own advice. "Held" means the report says it did.

Look down the middle column. There is no secret hole in it, nothing a small company could not have. A guessable password. A supplier with too many rights. An app somebody wrote in house.

## Belief one: we are too small

Sophos found the attackers' own to do list, left open on the internet. New names were added on 26 different days, up to 12 in one day, with as many as 16 break-in attempts running side by side. That is not somebody choosing victims with care. It is a queue, and joining a queue costs next to nothing.

Be careful with this, though. The reports name banks, ministries, chip makers and payment firms. None of them counts companies of 20 people, so nobody can tell you how many were hit. What we can say is that the reason to skip you is gone.

## Belief two: we will patch it this month

![Two clocks. The attacker's shows a database password used after 7 minutes, three more servers after 13 minutes and privileged access in under three hours in some cases. Yours shows a 24 hour limit for patches and 365 days between yearly tests.](https://www.bugb.io/images/blog/what-changed-when-attack-tools-became-free-clocks.png "The two sides measure time in different units.")

At the internet provider, about seven minutes passed between the first command Microsoft recovered and the attacker reading subscriber records. Within 13 minutes there were back doors on three more servers. Microsoft adds that it cannot tell how much of this the AI did. The [FBI gives under three hours](https://www.ic3.gov/csa/2026/261113.pdf) for some break-ins, from choosing the target to privileged access. Some, not most.

Twenty people cannot patch everything in a day. You can keep a list of what faces the internet, and patch that in a day. For most small companies it is short. The website, the VPN, the thing somebody opened for a demo.

## Belief three: we had a test in spring

A yearly test is still worth having, and we [wrote about what it is good for](https://www.bugb.io/blogs/a-pentest-is-a-photo-your-code-is-a-film). But the queue does not know when your test was. It arrives on the Tuesday after somebody added a new page. The questions a tester asks once must also be asked by something that runs on every change.

## We tried three old defences

The Swiss report says guessable passwords. So we built a login for a company of 20 people on our own machine. Two of them had weak passwords. One was third on our attacker's list of 40, the other thirtieth. Our script tried one password on everybody, then the next, which is how it is done when you do not want to be noticed. All 800 tries were over in seconds.

| What was switched on | Who got in |
| --- | --- |
| Nothing | Both. The first after 47 tries, in under a second |
| Lock an account after 5 wrong tries | One. The third password came before the lock |
| 10 tries a minute from one address | Nobody |
| The same, and the attacker uses 80 addresses | Both |
| The lock and the address limit, against 80 addresses | One |
| Both, plus a code from the phone | Nobody |

![Twenty accounts. The third common password opens account 7. The lock closes the others from the sixth try on. With a phone code the password of person 7 still fits, but nobody gets in.](https://www.bugb.io/images/blog/what-changed-when-attack-tools-became-free-spray.gif "The lock is fast, but one good guess is faster.")

Three things to take from this toy.

The address limit looks perfect until the attacker has a second address. CrowdStrike saw the same with real agents. "IP and tool-level blocks were ineffective, as agents instantly rerouted traffic."

The lock saves the person whose password is far down the list and not the one whose password is near the top. It also has a price. By the end of our run all 20 people were locked out, and none of them had done anything. CrowdStrike saw 129 of 135 accounts locked at one organisation in 11 minutes. Decide now how your team would sign in on such a morning.

The phone code was the only one that did not care how good the guess was. A code can be tricked out of a person by a false sign in page. A passkey, which works only on the real site, is better where you can have it.

## What 20 people can do this week

* **Monday.** List every account that can sign in without a second step. Start with email, the cloud console, the code host and the domain name. Include the shared one that everybody forgot.
* **Tuesday.** Open the list of outside apps allowed into your mail or cloud. Remove what you do not use. Those customers were not reached through their own mistake.
* **Wednesday.** List what faces the internet. Give each line an owner and a day to patch.
* **Thursday.** Search your code and its history for passwords and keys. Change what you find, because deleting the line does not take it back.
* **Friday.** Do the drill below.

The drill takes ten minutes. Pick one key on your test system. One person says "it has leaked" and starts a watch. Stop it when that key is refused, not when somebody says it is done. In the CrowdStrike cases, switching off stolen credentials was one of the three things that ended it. Many teams learn that only one person knows where the button is, and that this person is on holiday.

## What these reports cannot tell you

Five of the seven come from companies that sell protection, and we sell some too. They describe the attacks that somebody noticed. The 30 dollars covers the AI, not the servers or the hours. And our login is a toy with 20 invented people. It shows the order in which things fail, not how often.

None of this asks you to buy an AI to fight an AI. It asks you to finish the ordinary work, and then to have something that notices when a change undoes it. That second half is what we build. [See how Bravos tests an app again after it changes](https://www.bugb.io/bravos/pentests).
