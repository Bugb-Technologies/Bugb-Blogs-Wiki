---
title: "Six of ten crypto incidents we studied did not start in the contract"
slug: "crypto-losses-that-were-not-contract-bugs-q4-2026"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A signing service, a library, a reused number, a domain registrar and a price feed. Where ten crypto incidents of late 2026 got in, who reported each amount, and which check looks at that part."
category: "cryptography-privacy"
---
The biggest crypto incident we studied this quarter did not come through a flaw in a smart contract. Binance says an intruder used its internal signing service, and puts the assets affected at about 6.34 billion US dollars. We wrote up ten crypto incidents from October to December 2026 in which money moved or a front door was taken. Four began with a flaw in a contract. Six began somewhere else. If your security plan is one contract audit, it looks at one row of the table below.

These ten are the cases we chose to study, not every crypto incident of the quarter, so read the six in ten as a description of this set and nothing wider.

![Stack of seven layers from domain name to runtime, with the contract layer highlighted as the only one a contract audit looks at, and the names of the incidents beside each layer](https://www.bugb.io/images/blog/crypto-losses-that-were-not-contract-bugs-q4-2026-layers.png "The audit is one layer. The quarter's incidents reached many.")

## The table

| Part that gave way | Loss, and who says so | A check that looks at that part |
|---|---|---|
| [Signing service](https://www.bugb.io/resources/case-studies/binance-signing-service), reached through staff computers | About 6.34 billion affected, about 2.85 billion frozen or intercepted. [Binance, 3 November](https://www.binance.com/en/blog/community/3229153443759566763), subject to reconciliation | Test what the signer agrees to. Who can start a workload beside it? |
| [Network library](https://www.bugb.io/resources/case-studies/chainflip-libzmq-key-shares) inside validators | About 12.6 million. [Chainflip](https://chainflip.io/blog/incident-report-vault-exploit-21-november-2026-part-1) | List native libraries. Ask which strangers reach the process holding keys |
| [Reused signing number](https://www.bugb.io/resources/case-studies/lighter-nonce-reuse-api-keys), then a pool rule | 10.39 million USDC left, about 5 million returned. Lighter, as [quoted by rekt.news](https://rekt.news/lighter-rekt) | Check published signatures for repeats. List every way money leaves |
| [Chain software](https://www.bugb.io/resources/case-studies/apechain-revert-bug-inflated-ape): a failed call did not undo everything | About 9.87 million (138 million APE). ApeCoin's post-mortem, as [told by The Breach Ledger](https://thebreachledger.substack.com/p/the-bug-that-lived-for-years-then) | Fail every step on purpose and compare all state |
| [Runtime, then price source](https://www.bugb.io/resources/case-studies/hydration-zero-address-oracle) | About 1,421 ETH, around 2.23 million. Hydration's figure in [SigintZero's account](https://sigintzero.com/blog/hydration-2-23m-frontier-address-zero-oracle-takeover) | Bound each price change. Watch fixes in the layers under you |
| [Domain registrar](https://www.bugb.io/resources/case-studies/across-domain-hijack) | No figure published by Across. [Cointelegraph](https://cointelegraph.com/news/across-protocol-restores-website-after-hackers-hijack-domain) carries its statements | Registry lock, registrar login, a watch on what the name serves |
| The contract itself (four cases) | K3 about 3.43 million BOLD ([Certora](https://www.certora.com/blog/provable-sbold-exploit-leftover-approval-attack)). Hylo about 5.19 million to the attacker ([Solana Tracker](https://www.solanatracker.io/blog/hylo-exploit)). EVAA about 1.21 million ([The Block](https://www.theblock.co/news/defi/2026-12-19-audited-defi-protocols-panoptic-and-evaa-lose-over-1-5-million-in-separate-exploits-456225)). zkLink Nova about 783,000 ([Crypto Times on SlowMist](https://www.cryptotimes.io/2026/10/31/slowmist-links-783k-zklink-exploit-to-transient-storage-reuse/)) | Audit, plus tests for rules that must always hold |

The amounts are not the same kind of number. Binance counts assets affected and says it covered the loss with company funds. Lighter's is what was withdrawn. Hylo's is what the attacker ended up with. Do not add them up. The third column is the kind of check that looks at that part. We do not know that any of them would have changed what happened.

![Bar chart of amounts for eight incidents: the three largest bars, Chainflip, Lighter and ApeChain, are ones where the way in was outside the contract](https://www.bugb.io/images/blog/crypto-losses-that-were-not-contract-bugs-q4-2026-bars.png "Without Binance, which would dwarf the chart.")

## Five doors an audit does not open

**The person with access.** Binance describes a chain that started months before the theft. An engineer installed a tampered package in June. In September another ran an "assignment" repository from a fake job interview. By 29 October the intruder held a token that could deploy containers, and used the signing service from inside. The contract code is not in that story.

**The library under your service.** Chainflip says a newly registered validator, which never joined the signing set, was still allowed to connect to the others, and used a memory flaw in ZeroMQ to copy key shares. Its own report found no flaw in the vault contracts or the signature scheme. A lock file for Python or Node may not even name such a library.

**The number that must not repeat.** Signatures need a fresh secret number each time. Lighter says signing code outside its official kits reused one, so private API keys could be calculated from public signatures. Then a public pool gave a way around the limits on those keys.

**The address people type.** Across says its registrar was socially engineered and its domain pointed at a phishing site. No contract changed. It told anyone who had connected a wallet that day to revoke the permissions granted, because a permission like that stays valid after the domain comes back.

**The layer you did not write.** On Hydration, according to SigintZero, a bug in the Ethereum compatibility layer let an account act as the zero address, which owned a price receiver. ApeChain's case sat in chain software. In both, the trouble began below the application that the team was building.

## And the four that were contracts

This is not an argument against audits. K3's vault checked what came in after a swap and not what left. EVAA's account contract did not properly undo a change that its pool had refused, so their records stopped agreeing. Hylo had two prices for one token. SlowMist says a one time value in zkLink Nova could be used again. Those are the things a contract review is for, though EVAA says earlier audits missed its bug, and many of their rules can be written as tests today. We put five checks of this kind into [one small contract with five tests](https://www.bugb.io/blogs/five-smart-contract-checks-you-can-run-today).

## Your ten minutes

Copy the table. Put your own parts in the first column: domain, web app, support panel, the service that signs, the keys, the node, the libraries they load, the contracts. In the second column write who last looked at that part, and when. In the third write what they looked for.

Blank cells are the finding. Look first at the registrar row and at the libraries, because no contract audit is meant to fill them.

Then draw the roads between those parts and ask who checks the money on each one. We show that with a sample wallet in [how to threat model a wallet or exchange in an hour](https://www.bugb.io/blogs/threat-model-a-wallet-or-exchange-in-an-hour).
