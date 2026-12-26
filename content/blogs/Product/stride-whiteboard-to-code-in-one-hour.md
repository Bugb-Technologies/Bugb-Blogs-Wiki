---
title: "From a STRIDE whiteboard to your code in one hour"
slug: "stride-whiteboard-to-code-in-one-hour"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We took thirteen STRIDE notes from a whiteboard and gave each one a place in the code of a small vet clinic app. Nine fitted, four did not, and one file turned out to have no note at all."
category: "research"
---

There is a photo of a whiteboard in your team chat. Boxes, arrows, red notes, somebody's coffee. The meeting was good. Nobody has opened the photo since.

Here is how to rescue it. Take one note at a time and look for the line of code it is about. Write the note there, as a comment. If you cannot find a line, say why. Then ask the opposite question: which files have no note? That second question found the worst surprise in our test, and no whiteboard can ask it.

You need the photo, the repository and about an hour.

## The board

We built a small booking app for a vet clinic. Eight Python files and a backup script, 199 lines in all. Pet owners book visits and see X-rays. Staff upload the images and delete visits. A text message company sends reminders.

Then we wrote the board the way these boards look, with [STRIDE](https://learn.microsoft.com/en-us/archive/msdn-magazine/2006/november/uncover-security-design-flaws-using-the-stride-approach) as the guide. STRIDE is six letters for six ways things go wrong. Someone pretends to be another person, changes something, denies it, sees too much, blocks the service, or gets more power than they should have.

| | The note on the board |
| --- | --- |
| S | Someone guesses an owner's password |
| S | A fake message pretends to come from the text message company |
| T | An owner changes the price in the booking form |
| T | Somebody edits the database by hand |
| R | Staff delete a visit and deny it |
| I | An owner sees another pet's X-ray |
| I | The backup gets copied from the office share |
| I | A laptop is stolen while signed in |
| D | A huge picture fills the disk |
| D | Someone burns our message credit |
| D | The hosting company is down |
| E | An owner becomes staff |
| E | A colleague who left still gets in |

Thirteen notes. All sensible. None of them says where to look.

## Give every note an address

We used [GuardLink](https://github.com/Bugb-Technologies/guardlink), our free and open source tool that reads short security notes from code comments. The first ten minutes go into one file that names the boxes and the threats once.

```bash
npm install -g guardlink
guardlink init . --mode inline
```

```ts
// @asset Clinic.PhotoFolder (#photos) -- "Folder with X-ray images"
// @threat An owner could see the X-ray of another pet (#other-pet) [high] cwe:CWE-639 -- "A stranger could see medical images of a pet they do not own. Technical: object looked up by id alone"
```

Then the walk. For the X-ray note you search for the place that shows an X-ray, and you read it.

```python
# @exposes #photos to #other-pet [high] cwe:CWE-639 -- "Any owner could open the X-ray of a pet that is not theirs. Technical: show() looks the image up by id and never compares pets.owner_id with g.me"
# @audit #photos -- "Join pets and check the owner, as book() does"
@bp.get("/xrays/<int:xray_id>")
@signed_in
def show(xray_id):
    row = db().execute("select path from xrays where id = ?", (xray_id,)).fetchone()
```

See what happened to the sentence. On the board it was a worry. Beside the code it is a claim, with a function name in it, and anybody can check it. The next line even says how to fix it, because `book()` in another file already does it right.

Your coding agent can do the searching and typing here. You do the reading, because "we already handle that" is the most expensive sentence in security.

![The thirteen notes in a list. Nine get a file name beside them, one of those turns green because the code is already safe. Four are marked no file. At the end a red box shows that calendar_feed.py had no note.](https://www.bugb.io/images/blog/stride-whiteboard-to-code-in-one-hour-notes.gif "Nine placed, four without a file, and one file without a note.")

## What reading changed

Nine notes found a home. Then we tried several of them on the running app, with two owners called Mia and Tom, and one staff account.

```text
price=1 in the booking form          200 {'id': 1, 'price': 12000}
Tom opens the X-ray of Mia's pet     200 b'PNG-of-Biscuit'
Tom deletes Mia's visit              403
Tom posts role=staff to /profile     200 saved
Tom deletes Mia's visit again        200 deleted
```

**One note was already solved.** The price comes from a list on the server and the form is ignored. On a board that note would stay red for years. In the code it becomes `@mitigates`, with the reason, and the next person does not worry about it again.

**One note was worse than it looked.** "An owner becomes staff" sounds like a movie plot. The profile page saves every field you send if a column has the same name, and `role` is a column. One extra field, and Tom deletes other people's visits. It took the same effort as changing a phone number.

## The four notes with no file

These are the interesting ones. "No file" had four different meanings.

| The note | Why it has no line | What we did with it |
| --- | --- | --- |
| Database edited by hand | The app cannot see it happen | Wrote down what the app trusts, in `db.py` |
| Laptop stolen while signed in | It happens on a desk | Same, beside the sign in check |
| Hosting company is down | It is somebody else's promise | Left it out. It belongs in the contract and the backup plan |
| Colleague who left still gets in | The feature does not exist | Put it where the check should have been |

For the first two there is a verb made for it. `@assumes` records something the code relies on and never checks.

```python
# @assumes #db -- "Only this app and the backup open the file at CLINIC_DB. An edit from the shell leaves no trace here"
```

It looks weak. It is the most useful line in the file on the day somebody writes a script that opens the same database.

The last one deserves a minute. We looked for the code that switches a person off, found nothing, and understood that this is the finding. Nobody can leave this clinic. **A note without a file may mean the threat is not yours. It may also mean the protection was never built.** On the board both look the same.

## Now ask it backwards

Every note has been handled. The board says you are done. One command says otherwise.

```text
$ guardlink unannotated .

⚠  2 source file(s) with no annotations:
   app/__init__.py
   app/calendar_feed.py
```

The first only starts the app. The second lets an owner subscribe to their visits in a phone calendar. Nobody drew it, because it was a small favour for one customer and never felt like part of the system. We asked for it without signing in.

```text
nobody reads /calendar/1.ics         200 ['DTSTART;VALUE=DATE:20270112', 'SUMMARY:Vet, Biscuit']
```

Count up from 1 and you know which day every family is at the vet. Six people around a whiteboard can only list the doors they remember. The list of files remembers all of them.

This is where the hour pays for itself, so do not skip it when time runs short. Skip two notes instead.

## The empty answer that was wrong

We also wrote down how data moves, one `@flows` line at each entry, and asked GuardLink for paths that have no protection on them.

```text
$ guardlink paths .
No unmitigated source-to-sink paths found.
```

Nine open holes, and no open path. The same output warns that this means "not that none exists", and the reason was on our whiteboard.

We had drawn the web app as one box, as everybody does. Everything goes through that box. And the box had one protection on it, the price list. So every path went past a protection, and the tool kept quiet. A lock on the front door of a shop says nothing about the back window, unless you draw the whole street as one door.

We made two corrections. We split the web app into sign in, booking, X-rays, profile and reminders. And we gave the owner's screen its own name, because an owner who both sends and receives looked like a circle with no end. Neither one was enough alone. Together they gave the honest answer.

![Two drawings of the same app. With the web app as one box, a single price list protects the path and the tool finds zero open paths. Split into X-rays, profile and booking, two paths are open.](https://www.bugb.io/images/blog/stride-whiteboard-to-code-in-one-hour-boxes.png "Zero open paths became two, and the code did not change.")

```text
$ guardlink paths .
2 paths from an entry point to a sink, through a declared asset

1. Staff --POST./pets/<int:pet_id>/xrays--> #xrays --GET./xrays/<int:xray_id>--> Owner.Screen
2. Owner --POST./profile--> #profile --POST./profile--> #db --cp--> Office.SharedDrive
```

Keep one thing in mind. The command sees that a protection sits on the path. It does not know if it is the right one. The booking path is still hidden behind that price list, although deleting a visit leaves no trace. So read the full list too, with `guardlink paths . --all`, which names the protection on each path.

A good rule for the next whiteboard: if a box has more than one job, it is more than one box.

## How to spend the hour

- **Ten minutes.** Type the boxes and the notes into the definitions file. Split the big box now.
- **Thirty five minutes.** Walk the notes, under three minutes each. Open, solved, trusted, or no home. Write one line and move on. Do not fix anything yet.
- **Ten minutes.** Run `guardlink unannotated .` and open every file on the list.
- **Five minutes.** Run `guardlink validate .`, look at the open list and give the top three to a person with a name.

Your first `validate` will probably complain. Ours did, because we had put an apostrophe in the name of a threat. Move the apostrophe into the quoted text and it is happy.

## What this does not give you

Comments in code are claims. They are only as good as the reading behind them, and GuardLink does not check that a sentence is true. We tried some of ours on the running app for that reason. It also cannot know about a threat that nobody wrote and no file suggests. For a new feature with no code yet, the whiteboard is still the better place to think. Go there first, with people, and then do this.

And do the walk again when the app grows. With [Bravos](https://www.bugb.io/bravos/threat-model) your coding agent keeps these notes up to date while it writes the code, and you see new open ones before the pull request is merged.

Find the photo. Pick the note that scares you most. If nobody can point at its line in three minutes, you have learned something the meeting did not tell you.
