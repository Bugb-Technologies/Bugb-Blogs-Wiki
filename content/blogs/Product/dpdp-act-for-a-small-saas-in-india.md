---
title: "DPDP for a small SaaS in India: can you say whose data went out?"
slug: "dpdp-act-for-a-small-saas-in-india"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "From 13 May 2027 a personal data breach in India means telling each person whose data went out. We staged one on a small booking app. The ordinary log missed three people and blamed two for nothing. One small function fixed that."
category: "company"
---

A staff password leaks. Somebody signs in at two in the morning, opens four pages of your customer list and leaves. On Monday you find out, close the login, and then comes the question you cannot answer from memory: whose data was on those pages?

India's data protection rules will ask you exactly that. The [Digital Personal Data Protection Rules, 2025](https://egazette.gov.in/WriteReadData/2025/267650.pdf) carry the date 13 November 2025, and the part with your duties starts eighteen months later. By our count that is **13 May 2027**, and the matching sections of [the Act](https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf) start [on the same clock](https://dpdpa.in/notification_timeline_act.pdf). From then on, after any personal data breach you tell each affected person without delay, and you give the Data Protection Board a detailed report within 72 hours of finding out, unless the Board agrees in writing to more. If you hold the data for another business, the letter may be theirs to send. The list of people can still only come from you.

So a small SaaS needs to be able to do four things on demand: **say whose data went out, tell them, hand one person their data, and erase one person.** The last three can be built any time. The first one has to be running before the bad night, because an ordinary request log cannot answer it afterwards. We tried.

This is an engineer's reading, not legal advice. Take the open questions near the end to a lawyer.

![Two rows. The law: the gazette is dated 13 November 2025, consent managers 13 November 2026, now is time to build, your duties start 13 May 2027. The day it happens to you: you find out, each person and a first note to the Board without delay, the detailed report within 72 hours.](https://www.bugb.io/images/blog/dpdp-act-for-a-small-saas-in-india-dates.png "Two clocks. The second one starts when you find out.")

## We staged the bad night

Our sample is a small booking app with 60 made up customers in three cities. It keeps the log everybody has: time, who, which address. One staff login is "stolen" and makes four requests on a Friday night.

```text
2026-12-18T02:10 ravi GET /people?city=Pune 200
2026-12-18T02:11 ravi GET /people?city=Pune&from=10 200
2026-12-18T02:12 ravi GET /today.csv 200
2026-12-18T02:13 ravi GET /people/7 200
```

Looks like enough. You know the pages, so open them again and write down the names.

But three days have passed, and a business does not stand still. One customer cancelled a booking. One walked in without one. Two corrected their city. One asked to be erased. Five ordinary events, and this is what came out when we opened the same four pages on Monday:

| | People |
| --- | --- |
| Really on those pages on Friday | 23 |
| On the same pages on Monday | 22 |
| Missed, so never told | 3 |
| Told for nothing | 2 |

![Sixty squares, one for each customer. Four pages light up 23 of them. Asking the old log on Monday leaves three red squares that were missed and two dashed ones that were never on the pages. With names in the log the same 23 light up.](https://www.bugb.io/images/blog/dpdp-act-for-a-small-saas-in-india-who-was-in-it.gif "Sixty customers, one bad night, two ways to ask who was in it.")

We made it easy for the old log, too. We could ask for Friday's bookings on Monday, which many apps do not allow.

22 against 23 looks almost right. That is the trap: the number is close and the list is wrong in five places. The log says which question was asked. It does not say what the answer was.

## Piece one: write down who was in the answer

The fix is one function. Every answer with a person in it leaves through it, and it writes one line per person.

```python
def give(rows, fields):
    """Every answer that carries personal data leaves through here."""
    who, line = staff(), f"{request.method} {request.full_path.rstrip('?')}"
    db.executemany("insert into seen values (?, ?, ?, ?, ?)",
                   [(NOW(), who, r["id"], " ".join(fields), line) for r in rows])
    db.commit()
    return [{f: r[f] for f in ("id", *fields)} for r in rows]
```

The list, the search, the single record and the CSV file all call `give`. It keeps the person's number and the names of the fields. It does not keep the values, or your log becomes a second copy of your customer table.

We ran the same night again and asked the `seen` table on Monday. 23 people, the same 23.

The rules point here too. Rule 6 asks for "visibility on the accessing of such personal data, through appropriate logs, monitoring and review", and for those logs to be kept for one year.

## Piece two: the notice, ready before you need it

With that table, the breach report is a query and a letter. Ours takes the login, the time window and the moment you found out.

```text
people whose data went out       23
  still customers                22
  erased since, contact kept     1
  erased since, nobody to write  0
full report to the Board by      24 December 2026, 09:00

to: p7@example.test
What happened: on 2026-12-18 between 02:00 and 03:00 somebody used a staff
  login that was not theirs and opened your record. We found out on 2026-12-21.
What they saw: city, email, name, phone.
What it can mean for you: calls or messages that pretend to come from us.
What we did: the login is closed and every staff login was renewed.
What you can do: do not trust a call that asks for a payment for your booking.
Questions: Meera, privacy@example.test, 00000 00000
```

Those lines are not our style, they are rule 7. The person must learn what happened, how much and when, what it can mean for them, what you are doing about it, what they can do, and who can answer questions. In plain words, through their account or the contact they gave you.

Two details surprised us. The rule says "any personal data breach", and it names no size below which you may stay quiet. And the 72 hours run from the moment you become aware. The Board hears from you twice: a first note without delay, then the detailed report.

Write the letter now, with blanks. At 09:00 on that Monday nobody writes well.

## Piece three: one person, everything you hold

Section 11 of the Act lets a person ask what you hold, what you do with it and who else received it. Three questions, one file.

```json
{
  "bookings": [{"day": "2026-12-21", "service": "haircut"}],
  "what we do with it": ["keep your bookings", "send a reminder the day before"],
  "what we hold": {"city": "Delhi", "email": "p7@example.test", "id": 7,
                   "name": "Person 7", "phone": "0000000007"},
  "who else gets it": ["Example Mail, sends the reminder"]
}
```

The bookings and the record come from the database. The other two parts do not, because no table holds them. Somebody has to write down why each field exists and which outside services receive it. You need the same list for the notice you show when you collect the data.

## Piece four: erase, but not everything at once

Section 12 of the Act lets people ask you to erase them, unless you still need the data or a law says keep it. And rule 8 tells you to keep personal data and the logs of what was done with it for at least one year from that use, for the purposes listed in a schedule, and to erase it afterwards.

Our person 12 shows why this matters. She was on the stolen pages on Friday and asked to be erased on Sunday. If the app forgets her completely, on Monday nobody can tell her.

So erasing in the sample takes her out of the product at once and puts one sealed row aside with a date on it. No page of the app reads that table. A script runs every night:

```python
db.execute("delete from erased where keep_until < ?", (today,))
db.execute("delete from seen where at < ?", (str(year_ago),))
```

We moved the date forward to check it. On 20 December 2027 her row is still there. On 21 December 2027 it is gone.

## What you should be able to show

| Somebody asks | You open |
| --- | --- |
| Whose data did this login see? | The `seen` table |
| What will you send us after a breach? | The letter with blanks, and the name of who sends it |
| What do you hold about me? | The export |
| Am I gone? | The sealed row and its date |
| Where do complaints go, and how fast? | A page with a contact. Rule 14 allows at most ninety days |

## What we are not sure of

- **How much to keep after an erase.** We keep the whole record sealed for a year. That is how we read rule 8(3), and its own example is a shop that must keep the order for a year after the customer deletes the account. A lawyer may tell you less is enough for your case.
- **Whether the letter is yours to send.** The rules put it on what they call the Data Fiduciary, the one who decides why the data is used. Ask which of you and your customer that is.
- **Whether you get a lighter version.** Section 17(3) lets the government free some companies, startups included, from parts of the Act. Telling people about a breach is not one of those parts.
- **The date.** The gazette carries the date 13 November 2025, and in August 2026 [the government told Parliament](https://www.pib.gov.in/PressReleasePage.aspx?PRID=2294910&reg=48&lang=2) the same day and the same eighteen months. A cut to twelve months for the largest data holders was [reported as a proposal](https://dpdprules.org/blog/dpdp-18-months-to-12-months-proposal) in January 2026. We found no published change when we looked on 26 December 2026. Look again before you plan around May.

The sample also has a gap you should know about. `give` sees what the app hands out. Somebody who copies the database file or a backup passes it by, and then the honest list is everybody.

## Ten minutes, today

Open your own request log and pick one line from last Friday that returned a list of customers. Try to write down who was on that list, that day, as it was then. If you cannot, find the places in your code where lists of people leave, and send them all through one function like the one above.

The other half is making the bad night less likely: one customer reading another's records, a staff login that still works after somebody left. Our page on [penetration testing for a SaaS in India](https://www.bugb.io/compliance/vapt-for-saas-india) shows what such a test covers and what the report should contain.
