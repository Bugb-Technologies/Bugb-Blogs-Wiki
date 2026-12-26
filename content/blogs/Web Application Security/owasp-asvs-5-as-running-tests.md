---
title: "OWASP ASVS 5.0 as running tests: sort 70 requirements, run three"
slug: "owasp-asvs-5-as-running-tests"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We sorted every level 1 requirement of OWASP ASVS 5.0 into a test, a code rule or a question for a person. Then we wrote three as tests. One found that a wrong password was accepted, in a hash the standard itself approves."
category: "web-security"
---

Somebody asks if your app meets ASVS. You open the spreadsheet. It has 345 rows and a column called "status", and by row 40 you are typing "yes" because it feels like yes.

Do this instead. Give every row one of three homes. A **test** if a few requests from outside can show it broken. A **code rule** if it is about every line you write. A **person** if the answer depends on something your team decided and may never have written down.

We did it for all 70 requirements of level 1, the level everybody starts with. 48 fit a test, 17 fit a code rule, and 5 need a person first. Then we wrote three tests, and the first one we pointed at our own sample app signed us in with the wrong password.

![Three questions with a count beside each. Can you show it broken from outside, 48. Is it about every line of code, 17. Is the answer written down anywhere, 5. The total is the 70 level 1 requirements of ASVS 5.0.0.](https://www.bugb.io/images/blog/owasp-asvs-5-as-running-tests-three-questions.png "Three homes for a requirement. The counts are our reading, and yours may move by a few.")

ASVS is OWASP's list of things a web app must do to be called secure. We used the released 5.0.0 list from [its repository](https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0), which comes as a CSV file, so you can sort it too. The standard agrees with the idea. Its chapter on assessment says the harder requirements need checks written for your own application, and sums it up in one line: `testable using automation != running an off the shelf tool`.

## Ten rows, three homes

| Requirement | In plain words | Level | Home |
| --- | --- | --- | --- |
| 6.2.8 | The password is checked exactly as typed | 1 | Test |
| 7.4.2 | Disable a member and the open sessions end too | 1 | Test |
| 8.2.2 | You can open only the records you may see | 1 | Test |
| 15.3.3 | A form cannot change a field it does not show | 2 | Test |
| 1.2.4 | Database queries never glue text together | 1 | Code rule |
| 1.3.2 | No `eval` | 1 | Code rule |
| 15.3.2 | Calls to other sites do not follow redirects | 2 | Code rule |
| 8.1.1 | The rules for who may do what are written down | 1 | Person |
| 15.1.1 | You said how fast you fix a library with a hole | 1 | Person |
| 14.1.1 | You listed which data is sensitive | 2 | Person |

The full sort of level 1 is at the end. Now the interesting part.

## The wrong password that worked

Our sample is a small Flask app with members, sessions and an admin. It hashes passwords with bcrypt, which is on the standard's own list of approved ways to store a password, with a cost of 10 or more.

Requirement 6.2.8 says the app must check the password "exactly as received from the user, without any modifications such as truncation or case transformation". Truncation means cutting the end off. It sounds like something nobody would do.

So the test signs up with 100 characters. Then it signs in with the first 72 and a wrong ending.

```python
real = secrets.token_hex(50)                 # 100 characters
almost = real[:72] + "this part is wrong"    # right start, wrong end

email, status, _ = new_member(real)
...
need(login(email, real)[0] == 200, "the right password must sign in")
need(login(email, "x" + real[1:])[0] == 401, "a password wrong at the start must fail")

status, _ = login(email, almost)
if status == 200:
    report("confirmed", "signed in with the first 72 characters and a wrong ending", ...)
```

It signed in. bcrypt reads 72 bytes and ignores the rest. The usual unit tests, right password in and wrong password out, are both green on this app, because nobody writes a wrong password that is right for 72 characters.

![An animation of a 100 character password as squares. bcrypt keeps the first 72 and drops 28. Someone signs in with a wrong ending and gets 200, welcome. After the fix the same attempt gets 401.](https://www.bugb.io/images/blog/owasp-asvs-5-as-running-tests-password.gif "The end of the password was never compared, so it could be anything.")

How bad is it? For a random password of 100 characters, not very. 72 good characters are plenty. It gets worse when the app puts something in front of the password before hashing, because then the fixed part eats the 72 bytes. The point is smaller and more useful: the row said "yes" and the app said no.

Then we got a second surprise. We changed nothing in the app and moved the `bcrypt` package from 4.3.0 to 5.0.0. The same test came back with a third answer.

```text
errored    asvs-v5.0.0-6.2.8 → 127.0.0.1  [control failed: sign up answered 500]
```

Since 5.0.0 the [package refuses](https://pypi.org/project/bcrypt/) more than 72 bytes with an error, where it used to cut in silence. That is the better behaviour, and it turned our quiet hole into a broken sign up page. A row in a spreadsheet would have stayed "yes" through both.

The fix squeezes the whole password into a fixed 44 characters first, then gives that to bcrypt. The `bcrypt` package page describes the same approach.

```diff
+def whole(password):
+    # bcrypt reads 72 bytes at most, so give it a fixed 44 made from all of them
+    return base64.b64encode(hashlib.sha256(password.encode()).digest())
+
 def pw_hash(password):
-    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(10))
+    return bcrypt.hashpw(whole(password), bcrypt.gensalt(10))
```

On a real app the old hashes no longer match after this change. Keep the old check beside the new one and store a new hash when each person next signs in.

## Two more, and all three together

**7.4.2, the open laptop.** An admin disables a member. Our app refused the next sign in, which is what everybody tries by hand. The session that was already open kept working, because `active` was checked at sign in and nowhere else.

![A timeline. Ana signs in at 10:00. At 10:05 on her last day an admin presses Disable. A new sign in gets 401, and the laptop that was already open still gets 200.](https://www.bugb.io/images/blog/owasp-asvs-5-as-running-tests-disabled.png "The button worked for the door and forgot the person already in the room.")

**15.3.3, the field nobody showed.** The profile form has a name. The test sends a name and `role=admin`. Our app saved both. The test then asks the app again who this member is, because a reply can say one thing and the database another.

We ran the three with `bravos-cxg`, which is free and open source. The `--fail-on` part makes a build fail. We cut the output to the lines that matter.

```text
$ bravos-cxg scan --no-author --scope http://127.0.0.1:$PORT --override-ports $PORT \
    --template-dir checks --fail-on confirmed,errored

  confirmed  asvs-v5.0.0-15.3.3 → 127.0.0.1  [a member sent role=admin and is now an admin]
  confirmed  asvs-v5.0.0-6.2.8 → 127.0.0.1  [signed in with the first 72 characters and a wrong ending]
  confirmed  asvs-v5.0.0-7.4.2 → 127.0.0.1  [old session still answers 200 as member]
exit 2
```

After three small fixes:

```text
  refuted    asvs-v5.0.0-15.3.3 → 127.0.0.1  [answered 400, role is still member]
  refuted    asvs-v5.0.0-6.2.8 → 127.0.0.1  [the wrong ending was refused with 401]
  refuted    asvs-v5.0.0-7.4.2 → 127.0.0.1  [old session answers 401]
exit 0
```

And with the app switched off, all three came back `errored` and the build failed. That matters more than it looks. Each test first proves that the honest thing works, so silence can never count as a pass.

The names are not decoration. ASVS recommends quoting the version with the number, as in `v5.0.0-6.2.8`, because numbers move between versions. A test with that name answers the auditor's question by itself.

## Where a test is the wrong home

You could test 1.2.4, no glued queries, by attacking every input. You would test the inputs you remembered. A search rule reads every line, including the one written tonight.

```yaml
- id: asvs-1-2-4-query-built-from-text
  languages: [python]
  severity: ERROR
  message: "ASVS 1.2.4: this query is glued together. Name the column, pass the value with ?"
  pattern-either:
    - pattern: $DB.execute(f"...", ...)
    - pattern: $DB.execute("..." + $X, ...)
    - pattern: $DB.execute("..." % $X, ...)
```

Run with Semgrep on the first version of the app, it stopped at one line.

```text
61┆ db.execute(f"update members set {field} = ? where id = ?", (value, m["id"]))
```

Look at it twice. That is the same line that let a member become an admin. The values are passed safely, and the column name comes from the visitor. One bad line broke two requirements, the test caught one and the rule caught the other. A second rule, for 15.3.2, found a link preview that follows redirects.

A rule has its own blind spot. It knows the shapes you gave it. Build the query two lines earlier in a variable and this one says nothing.

## The five that need a person

Four of the five are rows that ask for a document. ASVS 5 has 31 of these across its levels, always in the first section of a chapter, and it gives the reason plainly: the rules "will differ for every application", so the standard cannot write them for you.

It is tempting to leave them for last, as paperwork. They come first. Take 8.2.2, open only the records you may see. We cannot write that test until somebody says whether a manager may read the invoices of another team. No scanner knows, and neither does your coding agent. It will pick an answer, quietly.

![A person decides that managers read their own team only, requirement 8.1.1. The test for 8.2.2 asks for the invoice of another team, and the next developer or agent reads the decision before a change. The test leaves a dated result on every change.](https://www.bugb.io/images/blog/owasp-asvs-5-as-running-tests-one-decision.png "The decision comes first, and two readers use it.")

So write the sentence, put it beside the code, and let the test carry its number. We keep ours as [security decision records](https://www.bugb.io/bravos/security-decision-records), and a text file works too.

## What this does not give you

OWASP certifies nobody, and it says so. Three green tests are three requirements out of 345, on the paths they walk. The test for 7.4.2 knows one kind of session. If you add access tokens for a phone app next month, it will stay green and be wrong, until someone reads the row again. Level 2 has 183 more rows and many are harder to place.

## Ten minutes, today

1. Download the 5.0.0 CSV and keep the rows where `L` is 1.
2. Go down the list with the three questions. Do not answer "yes" anywhere. Only write test, rule or person.
3. Pick 7.4.2. Sign in to a copy of your app in two browsers, disable that member as an admin, and press reload in the first.

If the page still loads, you have your first test to write. [CERT-X-GEN](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md#installation), the engine behind `bravos-cxg`, runs it on every change after that.

### How we sorted all 70 level 1 requirements

**Test (48):** 2.2.1, 2.2.2, 2.3.1, 3.2.1, 3.3.1, 3.4.1, 3.4.2, 3.5.1, 3.5.2, 3.5.3, 4.1.1, 4.4.1, 5.2.1, 5.2.2, 5.3.1, 5.3.2, 6.2.1 to 6.2.8, 6.3.1, 6.3.2, 6.4.1, 7.2.4, 7.4.1, 7.4.2, 8.2.1, 8.2.2, 8.3.1, 9.1.1, 9.1.2, 9.1.3, 9.2.1, 10.4.1 to 10.4.5, 12.1.1, 12.2.1, 12.2.2, 13.4.1, 14.3.1, 15.3.1

**Code rule (17):** 1.2.1 to 1.2.5, 1.3.1, 1.3.2, 1.5.1, 3.2.2, 7.2.1, 7.2.2, 7.2.3, 11.3.1, 11.3.2, 11.4.1, 14.2.1, 15.2.1

**Person (5):** 2.1.1, 6.1.1, 6.4.2, 8.1.1, 15.1.1

Several tests need a person's answer before they can be written, for example 6.3.1, 8.2.1 and 8.2.2. Several rules are weaker than a careful reader. Where two homes fit, we took the one that notices a bad change sooner.
