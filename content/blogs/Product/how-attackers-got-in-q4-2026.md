---
title: "How attackers got in: 52 case studies from late 2026"
slug: "how-attackers-got-in-q4-2026"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We read 52 case studies and wrote down the first way in for each, as the reports tell it. Every case is linked, and each group ends with one check you can run on Monday."
category: "research"
---
In 52 case studies, the largest group of first ways in was a flaw in software, with 17. A stolen or leaked login or key follows with 9, and so does a route through another company, with 9. A person was tricked in 6. In 6 nobody has published how it happened. A wrong setting or permission accounts for 3, and 2 studies are flaws that researchers found before any known attack.

Do not read that as a ranking of what attackers do in the world. We chose cases that had a good public report, and 11 of them are crypto, where the code is public and the money moves where anyone can watch. Without those, 41 cases remain: 9 flaws, 9 logins or keys, 8 through another company, 6 not published, 4 people tricked, 3 settings and 2 research findings. The lead of software flaws disappears.

![Bar chart of the first way in across 52 case studies, with crypto cases shown separately: flaws 17, logins or keys 9, another company 9, person tricked 6, not published 6, settings 3, no attack 2](https://www.bugb.io/images/blog/how-attackers-got-in-q4-2026-ways.png "First way in, as the reports tell it. Crypto cases are shaded differently.")

## How we counted

One study, one label, for the first door the report describes. If the door belonged to another company, such as a supplier, a registrar or a cloud service, the label is "another company", even when the supplier's own door was a stolen password. If nobody has said, the label is "not published", and we did not guess. Some of these events began before October, one of them in 2023. They are here because they were reported or studied in the period. Each row links to its study.

## Flaw in software, 17

| Case | As reported |
|---|---|
| [ApeChain](https://www.bugb.io/resources/case-studies/apechain-revert-bug-inflated-ape) | Undo list in chain code missed a value |
| [Chainflip](https://www.bugb.io/resources/case-studies/chainflip-libzmq-key-shares) | Memory bug in a messaging library |
| [Convertr](https://www.bugb.io/resources/case-studies/convertr-checkout-skimmer) | Self hosted analytics, suspected only |
| [Coupler.io](https://www.bugb.io/resources/case-studies/coupler-io-data-pipeline) | Customer input run as commands |
| [EVAA](https://www.bugb.io/resources/case-studies/evaa-ton-deposit-record-bug) | A refused change was not undone |
| [Frappe Cloud](https://www.bugb.io/resources/case-studies/frappe-cloud-intrusion) | Flaws not described |
| [Hydration](https://www.bugb.io/resources/case-studies/hydration-zero-address-oracle) | Runtime bug let a caller be address zero |
| [Hylo](https://www.bugb.io/resources/case-studies/hylo-stale-price-exploit) | Two prices for one asset |
| [IDCF Cloud](https://www.bugb.io/resources/case-studies/idc-frontier-idcf-cloud-ransomware) | Open source part of the portal login |
| [K3 sBOLD](https://www.bugb.io/resources/case-studies/k3-sbold-vault-approval-exploit) | Vault left an approval behind |
| [Lighter](https://www.bugb.io/resources/case-studies/lighter-nonce-reuse-api-keys) | Signing code reused a number |
| [NocoDB](https://www.bugb.io/resources/case-studies/nocodb-cloud-url-fetch) | Server fetched an internal address |
| [PaperCut](https://www.bugb.io/resources/case-studies/papercut-ai-exploitation) | Two zero day flaws |
| [PLAID KARTE](https://www.bugb.io/resources/case-studies/plaid-karte-supplier-breach) | Weakness on a public route |
| [Tolgee](https://www.bugb.io/resources/case-studies/tolgee-file-import) | File import read server files |
| [Warlock ransomware](https://www.bugb.io/resources/case-studies/warlock-ransomware-sharepoint) | SharePoint, likely |
| [zkLink Nova](https://www.bugb.io/resources/case-studies/zklink-nova-reused-check) | A one time value could be used twice |

Eight of these are crypto systems. Convertr's entry is a suspicion by the security firm Sansec, and Symantec calls the SharePoint route in the Warlock case likely.

**Monday check.** List every field where a customer's input is fetched, run or read as a file. For each, try it on your own machine with something it should never accept, such as an internal address or a placeholder that asks for an environment variable. For software you did not write, find which of your servers answer from the internet and what version each runs.

## Stolen or leaked login or key, 9

| Case | As reported |
|---|---|
| [GhostAction](https://www.bugb.io/resources/case-studies/ghostaction-github-workflow-secret-theft) | GitHub credentials stolen earlier |
| [LiteLLM](https://www.bugb.io/resources/case-studies/litellm-release-exposed-admin-key) | Admin key committed to a public repo |
| [LLMjacking cases](https://www.bugb.io/resources/case-studies/mandiant-llmjacking-one-credential) | Real cloud credentials, several cases |
| [Lolipop hosting](https://www.bugb.io/resources/case-studies/gmo-pepabo-lolipop-passwords) | A credential was used, source not published |
| [Microsoft Key Vault case](https://www.bugb.io/resources/case-studies/microsoft-leaked-client-secrets-key-vault) | Client secrets leaked or stolen |
| [pymilvus](https://www.bugb.io/resources/case-studies/pymilvus-pypi-bot-account-release) | Project bot account, takeover not explained |
| [pyxcp](https://www.bugb.io/resources/case-studies/pyxcp-pypi-signed-release-dropper) | Maintainer access, takeover not explained |
| [Technical University of Denmark](https://www.bugb.io/resources/case-studies/dtu-mfa-enrolment-attack) | Guest account, then a password caught |
| [Todoist](https://www.bugb.io/resources/case-studies/todoist-stolen-credential-workflows) | Version control credential |

Often nobody says how the login was first taken. LiteLLM does: a key committed to a public repository was used 136 days later. Deleting a key from a file does not remove it from git history. We made a two commit repository with a fake key, replaced it with an environment variable, and searched both places:

```bash
P='AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9_-]{20,}|BEGIN [A-Z ]*PRIVATE KEY'
git grep -nE "$P"
git log --all -p --format='== %h %s' | grep -E "^==|^[+-].*($P)"
```

The first search found nothing. The second printed this:

```text
== a15259c read the key from the environment
-ADMIN_KEY = "sk-sample-000000000000000000000000"
== e27a5b1 add settings
+ADMIN_KEY = "sk-sample-000000000000000000000000"
```

**Monday check.** Run those three lines in your main repository. It takes a minute and it only knows four shapes of key, so an empty answer proves little. For every real hit, revoke the key first and tidy the history later.

## Through another company, 9

| Case | As reported |
|---|---|
| [Across](https://www.bugb.io/resources/case-studies/across-domain-hijack) | Domain registrar was talked into it |
| [Cathay Pacific](https://www.bugb.io/resources/case-studies/cathay-pacific-amadeus-system-account) | System account at Amadeus |
| [ConnectWise](https://www.bugb.io/resources/case-studies/connectwise-microsoft-365-app-identities) | Vendor app credentials |
| [Crédit Mutuel Arkéa](https://www.bugb.io/resources/case-studies/credit-mutuel-arkea-transfers) | Service provider platform |
| [Denmark CPR register](https://www.bugb.io/resources/case-studies/denmark-cpr-register-access) | A company's lawful access was misused |
| [Equinor](https://www.bugb.io/resources/case-studies/equinor-azure-api-management) | Flaw in a cloud vendor's service |
| [Optimizely](https://www.bugb.io/resources/case-studies/optimizely-script-checkout-pages) | Script vendor's sign-up flaw |
| [Osaka Metropolitan University](https://www.bugb.io/resources/case-studies/osaka-university-ransomware-contractor) | Contractor's accounts |
| [Qubole](https://www.bugb.io/resources/case-studies/qubole-aws-role-trust) | Vendor's AWS keys used on customer roles |

Your own code review rarely sees these.

**Monday check.** Write down every outside company that can sign in to something of yours, what it reaches and when it last did. In AWS, read the trust policy of each role. In Microsoft 365, read the list of apps with consent. Remove one that nobody can explain.

## A person was tricked, 6

| Case | As reported |
|---|---|
| [1Password](https://www.bugb.io/resources/case-studies/1password-github-fake-interview) | Coding test from a fake recruiter |
| [Binance](https://www.bugb.io/resources/case-studies/binance-signing-service) | Fake job interview, tampered package |
| [CyberDakait](https://www.bugb.io/resources/case-studies/cyberdakait-india-bank-trojans) | Phone call, then a fake bank app |
| [Fake recruiters and settings files](https://www.bugb.io/resources/case-studies/midnight-neptune-claude-code-settings) | Fake recruiters and fake meetings |
| [Hirudo](https://www.bugb.io/resources/case-studies/hirudo-patched-banking-apps) | Fake update inside another app |
| [IBC bank](https://www.bugb.io/resources/case-studies/ibc-bank-cloud-impersonation) | Someone posed as staff |

1Password and Binance both describe a fake job process that ended with a developer running code. Google describes fake recruiters leading to changed Claude Code settings inside company repositories.

**Monday check.** On the computer a developer would use for a take home test, ask what it can reach: SSH keys, a cloud login, a repository token. If the answer is production, decide on a separate machine or account for strangers' code.

## Wrong setting or permission, 3

| Case | As reported |
|---|---|
| [Parking.sg](https://www.bugb.io/resources/case-studies/parking-sg-signup) | Sign-up left on, checks missing |
| [University of Copenhagen](https://www.bugb.io/resources/case-studies/university-of-copenhagen-test-data) | Configuration error in a test system |
| [WorkOS](https://www.bugb.io/resources/case-studies/workos-ai-agent-internal-tool) | Internal tool online, development password |

**Monday check.** Create a fresh account that belongs to nobody, or use none at all, and call every read route of your app. Look at what answers. Parking.sg had records read through a sign-up method nobody had reviewed, with permission checks missing behind it.

## Not published, 6

| Case | As reported |
|---|---|
| [alwaysdata](https://www.bugb.io/resources/case-studies/alwaysdata-intrusion) | Flaw fixed, not described |
| [DarkSword on news sites](https://www.bugb.io/resources/case-studies/darksword-ios-news-sites) | How the sites were changed is not published |
| [French refrigeration controllers](https://www.bugb.io/resources/case-studies/french-refrigeration-controller-attack) | Way in not published per site |
| [KFC Japan and Nojima](https://www.bugb.io/resources/case-studies/kfc-nojima-analytics-copy) | Two cases, neither says how |
| [Rakuten Securities](https://www.bugb.io/resources/case-studies/rakuten-securities-test-environment) | Test system, way in not published |
| [TzRAT](https://www.bugb.io/resources/case-studies/tzrat-android-adb-self-pairing) | How phones get the app is not known |

They include a hosting company that says an intruder could reach all its data, and a broker that reported millions of records.

**Monday check.** Find the oldest login record you still have. If an incident were found today and had started three months ago, could you say how it began?

## Found by researchers, no attack known, 2

| Case | As reported |
|---|---|
| [Applebee's and Wyndham apps](https://www.bugb.io/resources/case-studies/applebees-wyndham-app-password) | Researcher found passwords inside apps |
| [Portainer](https://www.bugb.io/resources/case-studies/portainer-terminal-missing-owner-check) | Our report of a flaw, no attack known |

**Monday check.** Unpack the app file you publish and search it for passwords and keys. Then, for one thing in your product that has an owner, list every route that reaches it and check that each one asks who owns it.

![Six checks, one for each group with its count: software flaws, logins and keys, other companies, people, settings and unpublished routes](https://www.bugb.io/images/blog/how-attackers-got-in-q4-2026-monday.png "One check per group.")

## What this table cannot do

It cannot tell you which of these is most likely for you. Other samples give other mixes. Coveware, for example, reported that in the ransomware cases it handled from July to September, phishing and social engineering were about 29% of entries and unpatched appliances and edge devices about 11 to 12% ([Coveware by Veeam, 28 October 2026](https://www.veeam.com/blog/cyber-extortion-payment-trends-q3-2026.html)). That is another period, another sample and only ransomware.

A code tool helps with the doors in your own code. [Bravos](https://www.bugb.io/bravos) works inside a coding agent, reads your code and keeps a threat model next to it, and it is free to start on a developer's machine. It does not watch your suppliers, your staff logins or your laptops.

Pick the group you have checked least, and do its Monday check this week.
