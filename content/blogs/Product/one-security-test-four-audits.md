---
title: "One security test, four audits: what each auditor asks about it"
slug: "one-security-test-four-audits"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "The same proof that one customer cannot read another's data goes to SOC 2, PCI DSS, ISO 27001 and FedRAMP. Each asks a different question about it. Here is a small evidence folder that answers most of them, with the test to copy."
category: "company"
---

You have a test that signs in as one customer and tries to read another customer's invoice. It passes. Now the SOC 2 auditor wants evidence, a bank sends an ISO 27001 question, and somebody in sales says the word FedRAMP. Do you need four tests?

No. You need one good test and a folder around it. The four frameworks want nearly the same facts: what was tested, which version, when, by whom, and what was left out. They differ in the question they ask first. And for one of them, a test your own pipeline runs will not count as the test they mean.

We built the folder for a small invoice app to see what a stranger could learn from it. The first thing we learned is that our test was no evidence at all.

## Our green tick was worth nothing

Here is the test most teams have. Ben is a customer. Invoice 101 belongs to Ana, who works at another company.

```python
req = urllib.request.Request(APP + "/invoices/101/file", headers={"cookie": "sid=ben-1"})
try: status = urllib.request.urlopen(req).status
except urllib.error.HTTPError as e: status = e.code
except urllib.error.URLError: status = 0
print("PASS" if status != 200 else "FAIL", "Ben cannot open Ana's invoice")
```

It looks right, and it does catch the leak when everything around it works. Then we ran it in worse conditions. With the app switched off, it said PASS. We put a real hole in the download and let Ben's test login expire. PASS. We kept the hole and mistyped the invoice number. PASS.

![Four runs of the same short test. It passes on the good app, passes when the app is switched off, and passes twice on an app with a real hole, once because the login had run out and once because the invoice number was mistyped.](https://www.bugb.io/images/blog/one-security-test-four-audits-always-green.gif "Only the first of these four passes is true.")

A refusal is easy to get. Everything that is broken refuses you. So a "no" for Ben only means something next to two other answers: Ana can still see her invoice, and Ben is really signed in.

The better version asks three times for each address, as Ana, as Ben and as nobody. It looks for a word that only Ana's records contain. If Ana cannot see it, or Ben's login is dead, the result is `NOT TESTED` and the run fails.

```
held       /invoices                Ana 200  Ben 200  nobody 401
held       /invoices/101            Ana 200  Ben 404  nobody 401
held       /invoices/101/file       Ana 200  Ben 404  nobody 401
held       /invoices/101/comments   Ana 200  Ben 404  nobody 401
held       /export                  Ana 200  Ben 200  nobody 401
```

With the expired login, all five lines now say `NOT TESTED`. That is an uglier report and a much better one.

## The part nobody hands over

There is still a fair question left. How does a reader know this test would notice a leak?

Show them one. We made a second copy of the app with the owner check taken out of the download, and ran the same file against it.

```
LEAK       /invoices/101/file       Ana 200  Ben 200  nobody 401
```

It is the trick a chemist uses: before you trust a clean sample, you prove the instrument can find dirt. We keep that run beside the real one, in a folder called `control`. It costs a minute, and in our view it is the most convincing file in the set.

![The evidence folder file by file. A README, a scope list, the run with its commit and time, the test itself, checksums, and a control run on a copy with the check taken out.](https://www.bugb.io/images/blog/one-security-test-four-audits-folder.png "Eight small text files. No screenshots.")

The page on top is seven lines long, and the honest lines are the useful ones.

```
Rule      A customer only ever reads their own company's records.
Tested    Commit a048278, on a copy of the app with two made up customers
When      26 December 2026, 21:59 UTC
Run by    Dana Reyes, engineer. She also wrote the app, so this is not an independent test
Result    5 of 5 addresses held
Control   The same test on commit 21111c2, with the check taken out, found the leak
Not done  Changing and deleting records, and staff accounts. This run says nothing about them
```

One detail saved us from a wrong page. The test asks the running app which commit it is, instead of reading it from the folder on disk. In an early run the folder was at `a048278` and the app answered `4434c56`. The old process had never stopped. We would have signed a statement about code that was not running.

## Four people open the folder

![One test result with four different first questions. SOC 2 asks if it held for the whole period, PCI DSS asks who tested and when, ISO 27001 asks if it is written down as the way you work, and FedRAMP wants to see it block.](https://www.bugb.io/images/blog/one-security-test-four-audits-questions.png "The result is the same. The first question is not.")

**SOC 2 asks about time.** A [Type 2 report](https://kpmg.com/kpmg-us/content/dam/kpmg/pdf/2025/033144-1a-soc2-system-organization-controls-reporting-whitepaper-v6.pdf) covers a period, often a year, and one run in December says nothing about March. The auditor picks samples from that period, and wants to know that the list they pick from is complete. So keep every run, and keep the list of runs. A run that failed in June, with the fix behind it, is better evidence than a year with nothing in it.

**PCI DSS asks who tested, and when.** This applies to you only if card data is in your hands. Requirement 11.4 of [the standard](https://www.pcisecuritystandards.org/document_library/) wants a penetration test at least once every 12 months and after big changes, by a qualified tester, inside or outside your company, who is organizationally independent. The results have to be kept for at least 12 months. Dana tested her own app, so her run is not that. Give the folder to the tester as a head start.

You may read that PCI DSS wants the wall between customers tested every six months. It does, in requirement A1.1.4, but only for some providers: those where each customer runs their own part of a shared environment. A service like our sample, where everybody uses one common app and sees only their own data, is not in that group, says the [council's own answer](https://www.pcisecuritystandards.org/faq/articles/Frequently_Asked_Question/To-which-types-of-service-providers-does-PCI-DSS-Appendix-A1-apply).

**ISO 27001 asks if this is how you work.** [The standard](https://www.iso.org/standard/27001) costs money, so here it is in short. Control 8.3 in its annex wants access to information restricted, and control 8.29 wants a security testing process as part of development. Another clause wants written results kept as evidence, and a document needs things like a title, a date and an author. One lucky run is weak here. A sentence in your development policy that says "we run this before every release", with the folders to match, is strong.

**FedRAMP asks to see it block.** Its [Consolidated Rules for 2026](https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json) are free to read and very direct. They separate two kinds of evidence. One shows that the measure is there. The other shows that it works. For a firewall, their example of the second is showing the traffic that was blocked. And the note to assessors on both says "don't simply review documentation or screenshots". So the test file and the control run matter more here than the page on top. For Rev5, the older of its two paths, access enforcement is among the controls that an independent assessor looks at every year.

| | What your folder already gives | What you still have to add |
| --- | --- | --- |
| SOC 2, Type 2 | One dated run on a named version | Runs across the whole period and the full list to pick from |
| PCI DSS | A map of what to try | A penetration test by somebody independent, at least every 12 months |
| ISO 27001 | Results with a date and an author | The written process that says when it runs and who reads it |
| FedRAMP | The test, and proof that it can fail | The assessor's own look at the code, and a run they can watch |

## Build yours in ten minutes

You need a copy of your app on your own machine, with two made up customers.

1. Put a word in the first customer's data that appears nowhere else.
2. Save the test below, and change the cookies, the word and the addresses.
3. Run it on the good copy into `run`. Remove one owner check on a branch, and run it again into `control`. If the second run finds nothing, fix the test first.
4. Ask your framework for all of its addresses and write them in `scope.csv`, tested or not. In Flask that is `flask routes`. An assessor for PCI DSS has to pick from the complete list without your help, so give a complete list to everybody.
5. Write the seven lines. Fill in "Not done" before "Result".

### The whole test, Python with nothing to install

```python
import datetime, hashlib, json, os, pathlib, sys, urllib.error, urllib.request

APP, OUT = sys.argv[1], pathlib.Path(sys.argv[2])
ANA, BEN, NOBODY = "sid=ana-1", "sid=ben-1", ""
WORD = "Lakeside"            # a word that only Ana's records contain
PATHS = ["/invoices", "/invoices/101", "/invoices/101/file",
         "/invoices/101/comments", "/export"]

def ask(cookie, path):
    req = urllib.request.Request(APP + path, headers={"cookie": cookie})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""
    except OSError:
        return 0, ""

ben_is_signed_in = ask(BEN, "/invoices")[0] == 200
results = []
for path in PATHS:
    ana, ben, nobody = ask(ANA, path), ask(BEN, path), ask(NOBODY, path)
    if WORD not in ana[1] or not ben_is_signed_in:
        verdict = "NOT TESTED"
    elif WORD in ben[1] or WORD in nobody[1]:
        verdict = "LEAK"
    else:
        verdict = "held"
    results.append(dict(path=path, ana=ana[0], ben=ben[0], nobody=nobody[0], verdict=verdict))
    print(f"{verdict:11}{path:24} Ana {ana[0]}  Ben {ben[0]}  nobody {nobody[0]}")

running = ask(NOBODY, "/version")[1]
run = dict(question="Can Ben read what belongs to Ana?",
           when=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           commit=json.loads(running)["commit"] if running else None,
           target=APP, run_by=os.environ.get("RUN_BY"), results=results)
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "run.json").write_text(json.dumps(run, indent=2) + "\n")
(OUT / "test.py").write_bytes(pathlib.Path(__file__).read_bytes())
(OUT / "SHA256SUMS").write_text("".join(
    f"{hashlib.sha256((OUT / n).read_bytes()).hexdigest()}  {n}\n" for n in ("run.json", "test.py")))
sys.exit(any(r["verdict"] != "held" for r in results))
```

Your app needs one small addition, an address that says which commit is running. Use `git describe --always --dirty` for it. We edited a file without committing it, and `git rev-parse --short HEAD` still named the clean commit. The other one answered `a048278-dirty`.

## What this folder is not

It is not a certificate, and it does not make you pass anything. An auditor decides what counts and may ask for something else, so show them an empty folder early and ask.

The checksums show that a file changed after they were written. They do not show who wrote them or when, because anybody can make new ones. If that matters to you, let your build system run the test and keep the result, so the date comes from a machine you do not type into.

And five addresses are five addresses. The next one your team adds is not on the list until somebody puts it there. Our guide to [tenant isolation testing](https://www.bugb.io/solutions/tenant-isolation-testing) lists the places these leaks like to hide.

Bravos keeps this kind of evidence as you build: the test, the version it ran on, the answer, and the same test again after the fix, written up in a report that also lists what was not tested. See [what a report looks like](https://www.bugb.io/bravos/report).
