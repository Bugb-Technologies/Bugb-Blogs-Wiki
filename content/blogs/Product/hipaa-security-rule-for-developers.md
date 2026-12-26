---
title: "HIPAA for the person who writes the code: one export, seven checks"
slug: "hipaa-security-rule-for-developers"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "What the HIPAA Security Rule asks of code today, what the proposed update would add, and a patient export that failed five of seven checks. The missing log line turned 47 letters into 1,240."
category: "company"
---
A laptop is stolen from the front desk of a clinic. On it is a file your code produced three weeks ago: patients to call before their visit. The clinic asks you one question. Whose data was in it?

That question is most of HIPAA for a developer. The [Security Rule](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C) asks your code for few things: a separate login for every person, access only for those who were given it, a record of what happened in the system, proof of who is asking, protection of data on the move, and tests that are repeated when things change. The much stricter update you may have read about is still a proposal. So the job today is to do the small list well, and the record is the part most teams get wrong.

We built the smallest version of that clinic to see how wrong.

## An export that works fine

Our sample has 1,240 invented patients in two clinics. The export is a handful of lines, and it does its job. This is the part that matters:

```python
@app.get("/export/reminders")
def reminders():
    """A list the front desk uses to call patients before a visit."""
    me()
    doctor = request.args.get("doctor", type=int)
    cur = db().execute("select * from patients where doctor = ? order by id", (doctor,))
```

There is a login. The front desk is happy. A reviewer in a hurry would let it pass. Then we asked it seven questions, most of them taken from a line in the rule:

```text
ok   the front desk still gets its list, 47 rows
BAD  only patients of her clinic, 13 from another one
BAD  columns: id, clinic, doctor, name, born, phone, ssn, diagnosis, next_visit
BAD  a colleague who may not export gets 200
ok   nobody signed in gets 401
BAD  the record names who took it and which patients: no record
BAD  when the record cannot be written, the export answers 200 with 47 patients
```

Five of seven are bad. The list was for making phone calls, and it carried the diagnosis and the social security number of 47 people, 13 of them patients of a clinic she does not work for. Doctor number 7 has patients in both, and nobody had told the query.

![Nine columns of the patient table, with only name, phone and next visit kept. Before, 47 people, after, 34 people from one clinic](https://www.bugb.io/images/blog/hipaa-security-rule-for-developers-columns.png "Select star is how a call list turns into a medical file.")

## The question the log could not answer

Now back to the laptop. The app did log something. This is the whole trace of that file, as the web server wrote it:

```text
127.0.0.1 - - [26/Dec/2026 22:03:00] "GET /export/reminders?doctor=7 HTTP/1.1" 200 -
```

No user and no patients. Whoever held the file, this line does not say.

The natural next idea is to run the query again and see who comes out. We tried that too, on the repaired app, after moving 14 patients to or from that doctor, the way three ordinary weeks would:

```text
in the file that left: 34
same query today:      32
in the file, missing from today's answer: 8
in today's answer, never in the file:     6
the record matches the file: True
```

Two numbers that look close, 34 and 32, and still 14 mistakes. Eight people would never hear that their data is gone. Six would get a frightening letter about a file they were not in.

![A stolen laptop, then three places asked who was in the file. The server log and the database fail, the export record lists 34 patients](https://www.bugb.io/images/blog/hipaa-security-rule-for-developers-who.gif "Only the record written at the moment of the export still knows.")

This matters because of how the [breach rules](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-D) are built. Use of patient data outside the rules is presumed to be a breach unless a risk assessment shows a low probability that the data was compromised. The people affected must be told without unreasonable delay, 60 calendar days at the latest. A software vendor must name each affected person to the clinic, as far as possible. From 500 people on, the government is told at the same time as the patients, and if more than 500 of them live in one state, so is the press.

So if you cannot tie the file to one request, the careful answer is everybody that login was able to export. In our first version that is all 1,240, because the query looked at both clinics. A record would have cut it to the 47 people in the file. In the repaired version it is 900 without the record and 34 with it. This is our reading and not legal advice, but you can do the sum for your own app before a lawyer does it for you.

![Bars for the first version, 1,240 people without an export record and 47 with one, and for the repaired version, 900 and 34, with a dashed line at 500 people](https://www.bugb.io/images/blog/hipaa-security-rule-for-developers-letters.png "Same file, same thief. The log line makes most of the difference.")

One thing changes the whole story: these duties are about unsecured data. If the laptop's disk was properly encrypted, you may be having a much shorter conversation.

## The repair

```diff
-    me()
-    doctor = request.args.get("doctor", type=int)
-    cur = db().execute("select * from patients where doctor = ? order by id", (doctor,))
+    user = me()
+    if not user["may_export"]:
+        record(user, [], "refused")
+        abort(403)
+    rows = db().execute(f"select id, {COLUMNS} from patients where doctor = ? and clinic = ? order by id",
+                        (request.args.get("doctor", type=int), user["clinic"])).fetchall()
+    record(user, [r[0] for r in rows], "sent")     # first the record, then the file
```

Three choices in there are worth copying.

**The record comes first.** If it cannot be written, the export stops. We broke the table on purpose, and the new version answered 500 with 0 patients. The old one sent the file anyway. For an export that is the right trade. For the screen a nurse needs in an emergency it is not, and the rule asks for an emergency way in, so decide this per page.

**It keeps patient numbers, not names.** A log full of names is one more place with patient data to protect.

**Refused tries are recorded too.** Somebody who asks for a file they may not have is worth a line.

After the change every check is good, and an eighth one looks into the record itself:

```text
ok   the front desk still gets its list, 34 rows
ok   only patients of her clinic, 0 from another one
ok   columns: name, phone, next_visit
ok   a colleague who may not export gets 403
ok   nobody signed in gets 401
ok   the record names who took it and which patients: kim, 34
ok   no patient name in the record itself
ok   when the record cannot be written, the export answers 500 with 0 patients
```

## Which line of the rule each check comes from

| The rule says | Section | What we check |
| --- | --- | --- |
| Access only for people who have been given it | 164.312(a) | Wrong clinic and wrong role get nothing |
| A unique name or number for each user | 164.312(a)(2)(i) | The record says kim, not "front desk" |
| Record and examine activity | 164.312(b) | Who, when, which patients, which columns |
| Verify who is asking | 164.312(d) | No login gets 401 |
| Regularly review those records | 164.308(a)(1)(ii)(D) | A person, a day in the calendar |
| Evaluate, and again after changes | 164.308(a)(8) | The checks run on every change |

Two things surprise people who read it for the first time. The rule never says "penetration test". It asks for a periodic technical evaluation, and another one when your environment or operations change. And encryption is marked "addressable", which does not mean optional: you either do it, or write down why it is not reasonable in your case and do something equivalent where you can. Encrypt. It is less work than the essay. The papers you write about all this have to be kept for six years.

The three columns come from the rule next door. The Security Rule does not count columns, but the [Privacy Rule](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-E) wants the use of patient data kept to the minimum necessary, in 164.502(b). And a file that never held a diagnosis cannot lose one.

## The update everybody writes about

The government [proposed a stricter Security Rule](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm) in the last days of 2024. By its [own fact sheet](https://hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/factsheet) it would ask for:

- a penetration test at least once every 12 months and a vulnerability scan at least every six months
- encryption of stored and moving data, and a second login step, with few exceptions
- no more difference between "required" and "addressable"
- written procedures to bring certain systems and data back within 72 hours

That would answer the testing question with dates. But it is not law. On 26 December 2026, two years later, we found no final rule. The health department [still lists it as a proposal](https://www.hhs.gov/hipaa/for-professionals/regulatory-initiatives/index.html), the fact sheet says the current rule stays in effect meanwhile, and this July the date for a final decision [moved to July 2027](https://hklaw.com/en/insights/publications/2026/07/hipaa-security-rule-amendments-now-projected-for-july-2027). As proposed, it would take effect 60 days after it is published, and you would then have 180 days to comply. If a vendor tells you it already applies, ask for the page.

## Ten minutes on your own app

1. Find the exports. Search the code for `text/csv`, `attachment` and `xlsx`.
2. Pick the one with the most sensitive columns and run it as a normal test user.
3. Now try to answer from your logs alone: who took it, when, and which people were in it?
4. Ask for the same file as a user from another customer.
5. Count how many people that login could export in total. That is your number if the answer to step 3 is a shrug.

If your team keeps its security notes beside the code with [GuardLink](https://guardlink.bugb.io), which is free, mark the places that handle patient data with `@handles phi`. Then the list is one question away. This is the answer for our sample app, shortened:

```text
$ guardlink lookup "handles phi"
  "count": 2,
      "asset": "#export-record",
      "description": "Patient numbers only, never names",
      "file": "app.py",
      "line": 18
      "asset": "#reminder-export",
      "description": "Name, phone and visit day. No diagnosis, no social security number",
      "file": "app.py",
      "line": 25
```

## What this does not cover

Passing these checks does not make anyone HIPAA compliant, and no tool can. The rule also asks for a risk analysis, training, contracts with everyone who touches the data, backups and a plan for bad days. Our sample is one route in one small app. It says nothing about paper, about email, or about the copy somebody makes after the file has left.

What it does settle is the first question on the worst day. Checks like the one for the wrong clinic can run on every change. [How Bravos tests that one customer cannot see another](https://www.bugb.io/solutions/tenant-isolation-testing) shows how that is done.
