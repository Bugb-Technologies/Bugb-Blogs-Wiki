---
title: "Undefended paths: how to find the door in your app that nobody guards"
slug: "undefended-paths-find-the-door-nobody-guards"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We built a small clinic app with three ways to the same appointments and asked a free tool to walk each one. It found the open door, and three times it said nothing while the door was open. Here is how to read both answers."
category: "web-security"
---

A doctor wants her day on her phone. You add a calendar link. It takes twenty minutes, she is happy, and now anybody who guesses the link can read who is coming on Monday and why.

The patient page is still locked. The front desk search is still locked. You built a third way into the same room and forgot that it was a door.

There is a direct way to find this. Write down who can start where, which part of the code they pass through and what they reach. Then let a program follow the roads and print the ones with no lock on them. In [GuardLink](https://github.com/Bugb-Technologies/guardlink), which is free and keeps these notes as comments beside the code, the command is `guardlink paths`. It uses no AI. It follows your notes like a finger on a floor plan.

We tried it on an app with one open door. It found the door. It also reported nothing three times when the door was open, and those three are the more useful part of this post.

## The building

Our app is a clinic in about fifty lines of Python. One table holds the appointments, with the name of the patient and the reason for the visit. Three addresses lead to it.

```python
# @flows Patient -> #patient-page via GET./appointments/<number>
# @flows #patient-page -> #query
# @mitigates #patient-page against #visit-leak using #owner-check -- "The name on the row must be the name in the session"
@app.get("/appointments/<int:number>")

# @flows FrontDesk -> #desk-search via GET./desk/search
# @flows #desk-search -> #query
# @mitigates #desk-search against #visit-leak using #staff-role -- "Refuses anybody who is not staff"
@app.get("/desk/search")

# @flows CalendarApp -> #calendar-feed via GET./calendar/<doctor>.ics
# @flows #calendar-feed -> #query
@app.get("/calendar/<doctor>.ics")
```

A `@flows` line is one step of a walk. A `@mitigates` line is a lock, and it names the threat it is there for. `#query` is the one function that talks to the database, the corridor that every visitor uses.

The calendar feed has no lock line because there is no lock. Nobody was careless. A calendar app fetches a link on its own and has no way to fill in your login page, so the login was left off and nothing was put in its place.

![Three visitors walk towards the same room. The patient and the front desk are stopped by a question at their door. The calendar app walks through its door and the corridor into the room without being asked anything.](https://www.bugb.io/images/blog/undefended-paths-find-the-door-nobody-guards-walk.gif "Same room, three doors, and only two of them ask a question.")

## The walk

```
$ guardlink paths .
Flow graph: 3 entries, 1 exit

1 path from an entry point to a sink, through a declared asset

1. CalendarApp --GET./calendar/<doctor>.ics--> #calendar-feed --> #query --sqlite3--> AppointmentsTable
     app.py:49
     app.py:50
     app.py:17
```

Three people can start, one room is at the end, and one road has no lock. The three line numbers are the three steps, so you can open each one and argue with it. Give every visitor a name of their own, as we did here. "Internet" three times would tell you much less than patient, front desk and calendar app.

This is a claim made from notes. To know if it is true, ask the running app. We sent one request with no login at all.

```
$ curl http://127.0.0.1:$PORT/calendar/rao.ics
BEGIN:VEVENT
UID:1@clinic
DTSTART:20270104T090000
SUMMARY:mina, Test results, second visit
END:VEVENT
```

The same stranger got a 404 from the patient page. A patient called Leo, properly signed in, got a 404 for Mina's appointment and a 403 from the front desk search. The locks work. They are on the other doors.

This is an ordinary mistake in real products. In May 2026 a [Drupal module for calendar feeds](https://www.drupal.org/sa-contrib-2026-037) got a critical advisory because it "doesn't sufficiently check entity or field access" when it builds a feed. In July, [CVE-2026-11896](https://app.opencve.io/cve/CVE-2026-11896) described a WordPress calendar plugin whose export gave private, draft and trashed events to people who were not signed in. The rule they broke was written down in 1975, by [Saltzer and Schroeder](https://web.mit.edu/Saltzer/www/publications/protection/Basic.html): "Every access to every object must be checked for authority." Every access means every door, also the one made for a robot.

## Three times it said nothing

You run a check like this for its silence. You want to see "no paths found" and go home. So we tried to earn that silence without closing the door, and it was easy.

**1. We drew the room as part of the building.** In our first version the appointments table was declared as one of our own parts, which sounds right. The walk needs a start and an end outside the parts you declared, so there was no end to walk to. GuardLink was honest about it.

```
No annotated flow ends outside the declared assets, so no source-to-sink route was evaluated.
[...] This is not a
clean result: no route was examined.
```

So read the words and not only the exit code. The repair is to leave the table undeclared and let the last step point at it by name.

**2. We added a true note.** This one surprised us. The corridor function passes every value beside the SQL and never inside it, so SQL injection is handled. We wrote that down, because it is true and because you are supposed to.

```diff
+ # @mitigates #query against #sqli using #bound-values -- "Every value is passed as an argument"
  def query(sql, *args):
```

The open door vanished from the report. With `--all`, which also prints the roads it considers defended, you can see why.

```
1. CalendarApp --GET./calendar/<doctor>.ics--> #calendar-feed --> #query --sqlite3--> AppointmentsTable
   mitigated by #bound-values
```

The command asks whether there is any lock on the road, and the [README](https://github.com/Bugb-Technologies/guardlink#readme) says so: it reports routes "with no recorded mitigation along the way". It does not ask whether the lock is for the threat you have in mind. There is a fire extinguisher in the corridor, so the road counts as looked after, and a stranger walks past it.

![The road of the calendar app has one lock on it, against SQL injection. Asked for any lock, the answer is yes and nothing is reported. Asked for a lock against a stranger reading visits, the answer is no and the calendar feed is open.](https://www.bugb.io/images/blog/undefended-paths-find-the-door-nobody-guards-true-note.png "The better question has the name of a threat in it.")

**3. We wrote the lock down and did not build it.** One `@mitigates` line above the feed, no change in the code. The report went quiet and the names kept coming out of the feed. No tool that reads notes can catch this alone. The request can.

## Ask about one threat at a time

The second silence has a cheap cure. The command gives its answer as JSON too, so a few lines can ask the sharper question: for this one threat, which roads have no lock against it?

```python
import json, subprocess, sys

def ask(*words):
    return json.loads(subprocess.run(["guardlink", *words], capture_output=True, text=True).stdout)

threat = sys.argv[1]
locks = {m["asset"]: m["control"] for m in ask("parse", ".")["mitigations"] if m["threat"] == threat}
for path in ask("paths", ".", "--all", "--json")["findings"]:
    held = [locks[a] for a in path["assetsOnPath"] if a in locks]
    print("held by " + ", ".join(held) if held else "OPEN", "|", " > ".join(path["chain"]))
```

With the true note still in place, the door is back.

```
$ python ask.py '#visit-leak'
OPEN | CalendarApp > #calendar-feed > #query > AppointmentsTable
held by #staff-role | FrontDesk > #desk-search > #query > AppointmentsTable
held by #owner-check | Patient > #patient-page > #query > AppointmentsTable
```

Run it once for each threat you care about. For most products that is a short list, and "somebody reads what is not theirs" is at the top.

## Closing a door that cannot ask for a password

A calendar app cannot sign in, so the address itself has to be the key. Google Calendar works this way with its [secret address](https://support.google.com/calendar/answer/37648), and has a Reset button for the day it leaks.

We made two changes. The doctor's name in the address became a long random key, stored only as a hash, that can be replaced. And the feed stopped saying what it does not need to say. The title of every event is now "Visit". If the link leaks one day, it leaks times and no names.

After that, `/calendar/rao.ics` answered 404, the address with the key answered with `SUMMARY:Visit`, and the first line of our script changed from OPEN to `held by #feed-key`. This time both the note and the app said so.

## The door that nobody drew

Then we added a fourth address, `/waiting-room`, for the screen on the wall. It shows times and names to anybody who asks. We wrote no notes for it.

`guardlink paths` was silent. So was our script. A walk can only start at a door that is on the plan.

![Four addresses in the app. The appointment page, the desk search and the calendar feed are on the map. The waiting room screen, which shows names to anybody, is not.](https://www.bugb.io/images/blog/undefended-paths-find-the-door-nobody-guards-fourth-door.png "The most dangerous door is the one missing from the plan.")

Your framework knows all the doors, because it has to open them. So compare the two lists. This is for Flask, and most frameworks have a similar list.

```python
import json, re, subprocess
from app import app

model = json.loads(subprocess.run(["guardlink", "parse", "."], capture_output=True, text=True).stdout)
drawn = {f["route"]["method"] + " " + f["route"]["path"] for f in model["flows"] if f.get("route")}
for rule in app.url_map.iter_rules():
    path = re.sub(r"<\w+:", "<", rule.rule)
    for method in rule.methods - {"HEAD", "OPTIONS"}:
        if f"{method} {path}" not in drawn:
            print("not on the map:", method, path)
```

```
not on the map: GET /static/<filename>
not on the map: POST /login/<name>
not on the map: GET /waiting-room
```

Two of these are fine and one is a hole. That is a good result for a list you can read in five seconds.

## Ten minutes on your own app

Take one room, not the whole building. Choose the table you would least like to see on the internet.

1. Search your code for every place that reads it. Include the export, the mail, the feed, the webhook and the admin page.
2. For each one, write who stands at that door. If the answer is "a robot" or "a screen", go there first.
3. Ask for each address with no login, on your own machine, and see what comes back.

That works on paper. If you want it to keep working next month, write the steps as `@flows` lines and put `guardlink paths . --fail-on-found` in your pipeline, which exits with 1 when an open road appears. Then remember what green means here: nothing was found on the map you drew. It does not say the map is complete or the locks are real.

Drawing the map is the part people give up on. In Bravos, the code graph lists the routes it finds in the code and points out the new ones that have no notes, so your coding agent knows what to draw. [See how the code graph works](https://www.bugb.io/bravos/code-graph).
