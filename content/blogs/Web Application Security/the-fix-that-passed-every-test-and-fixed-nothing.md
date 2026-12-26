---
title: "The fix passed every test and fixed nothing"
slug: "the-fix-that-passed-every-test-and-fixed-nothing"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Six popular security fixes, each with a green unit test and an attack that still works. We ran all of them, then wrote one test that found an attack we had not thought of ourselves. How to tell a real fix from a tidy one."
category: "web-security"
---

The ticket says "path traversal in the download page". Somebody writes a fix in twenty minutes, adds a test with the exact attack from the report, the test goes from red to green, and the ticket is closed. Everybody did their job. The hole is still there.

It happens because the test asks "is this one attack gone?" and nobody asks "is the thing we feared still possible?" We took six fixes that we keep seeing, wrote each one the way it is usually written, gave each the unit test it usually gets, and then attacked them on a laptop. The tests:

```text
test_review.py::test_dot_dot_slash_is_removed PASSED
test_review.py::test_internal_address_is_refused PASSED
test_review.py::test_only_pictures_are_accepted PASSED
test_review.py::test_user_does_not_see_the_button PASSED
test_review.py::test_javascript_link_is_refused PASSED
test_review.py::test_script_tag_in_a_name_is_escaped PASSED
```

Six out of six. The attacks also went six out of six.

![Six fixes in a table. Every one has a passing test. The next attack reads the file, reaches an internal page, runs a script three times and closes an account.](https://www.bugb.io/images/blog/the-fix-that-passed-every-test-and-fixed-nothing-six.png "All twelve results come from the same run of the same small app.")

## 1. Take out every dot dot slash

```python
return os.path.join(DOCS, name.replace("../", ""))
```

`../` means "one folder up", so the fix removes it. The test sends `../secret.txt` and gets a 404. Then we sent `....//secret.txt`.

```text
/docs/../secret.txt       404
/docs/....//secret.txt    200  the payroll password is swordfish
```

`replace` walks over the text once. It takes a piece out of the middle, and the two halves that remain are the piece it was looking for.

![Animation. The fix removes dot dot slash from the first name and the file is not found. In the second name it removes the middle piece, the outer characters close up into a new dot dot slash, and the secret file is sent.](https://www.bugb.io/images/blog/the-fix-that-passed-every-test-and-fixed-nothing-builds-the-attack.gif "The attacker sent something harmless. The fix turned it into the attack.")

**What holds:** do not clean the name. Work out where it really leads, then ask if that place is inside the folder.

```python
path = os.path.realpath(os.path.join(DOCS, name))
return path if os.path.commonpath([path, DOCS]) == DOCS else None
```

## 2. A list of forbidden addresses

Your server fetches a preview of a link, and a report says it can be sent to your internal pages. So there is a list now: `localhost`, `127.0.0.1` and the cloud address `169.254.169.254`.

```text
http://127.0.0.1:48742/   403
http://127.1:48742/       200  internal page, no password needed
```

`127.1` is an old short way to write the same address. The list compares spelling. The network does not care about spelling.

**What holds:** a short list of places you do want to call, compared with the host and the port together, and no following of redirects. If customers must be able to enter any address, no list of names will save you. Look up the address, check the number you got, and connect to that number. The [OWASP page on this attack](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) explains both cases.

## 3. Only names that end in .png

A customer uploaded `page.html` and it opened as a page on your own domain. The fix accepts only `.png` and `.jpg`. The test sends `page.html` and gets a refusal.

We sent the same page again, named `cat.png`, and told the server it was `text/html`. The app kept that label and served the file with it. We opened the picture in Chromium, and a script ran.

The name was checked. The browser never looks at the name. It believes the `Content-Type` label, and the label came from the stranger.

**What holds:** decide the label yourself, from the ending you allowed, and send `X-Content-Type-Options: nosniff` so that the browser does not guess. Better still, serve uploads from a different domain that has no customer sessions on it.

## 4. The button is gone

Ben could close the company account, and only an admin should. In the fix, the page no longer draws the button for Ben. The test checks the HTML for Ben and for the admin. Very clean.

```text
POST /close   as Ben, without the button   200  account closed
```

A button is a drawing of a door. The door is the address behind it, and it is still open for anybody who knows it. Ben knows it, because it was in his browser yesterday.

**What holds:** the check goes in the function that closes the account. Hiding the button is still good manners.

## 5. Lower case it, then check

Customers can put a link in their profile. Somebody used `javascript:`, which runs code when it is clicked. The fix blocks it, somebody clever then remembers `JaVaScRiPt:`, and the check gets a `.lower()`. There is a test for that too.

We put a tab inside the word, between `java` and `script`. In Chromium the link was clicked and the script ran. This is not a browser bug. The [URL Standard](https://url.spec.whatwg.org/#concept-basic-url-parser) tells browsers to "remove all ASCII tab or newline" from an address before reading it. Your check reads the word with the tab. The browser reads it without.

**What holds:** say what a link may start with, which is `https://` or `http://`, and turn everything else into nothing. You then never need to learn the other words.

## 6. Escaped, in the wrong place

This one gets past good reviewers, because the right function is called.

```python
f"""<button onclick="greet('{html.escape(name)}')">Greet</button>"""
```

The test uses `<script>` as a name and checks that it comes out harmless. It does. Then a customer calls himself `');alert(1);//`.

![The path of a customer name in four steps. It is typed with a quote, the server escapes the quote for HTML, the browser turns it back into a quote while reading the page, and then the rest of the name runs as code.](https://www.bugb.io/images/blog/the-fix-that-passed-every-test-and-fixed-nothing-escape.png "Two readers, one after the other, and the name was made safe for the first.")

`html.escape` makes a value safe for the HTML reader. But inside `onclick` there is a second reader, JavaScript, and it comes after the browser has undone the escaping. OWASP [describes the order](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): the HTML parser decodes "before the JavaScript is interpreted".

**What holds:** keep data out of code. Put the name in `data-name="..."`, where only the HTML reader sees it, and let a fixed script read it from there.

## The same mistake, six times

Each fix repeats the words of the report. Each test repeats them again. So the test can only ever prove that the fix agrees with the report.

Try to write the fear as a sentence first. "A file name never leaves the documents folder." Now the sentence is the test, and the attack does not have to be known. We let the computer throw random pieces together:

```python
def test_a_file_name_never_leaves_the_folder():
    pick = random.Random(1)
    for tries in range(1, 10_001):
        name = "".join(pick.choices(["..", ".", "/", "../", "a", "secret.txt"],
                                    k=pick.randint(1, 6)))
        got = path(name)
        inside = got is None or is_in_folder(got)
        assert inside, f"try {tries}: {name!r} left the folder"
```

Against the first fix:

```text
AssertionError: try 20: '//' left the folder
```

We expected it to find our `....//`. It found something we had not planned. `os.path.join` [throws away the folder](https://docs.python.org/3/library/os.path.html) when the second part starts with a slash, so a name like `/etc/passwd` does not even need the dots. Our own list of attacks did not have it. In this app the web framework tidies double slashes before our code sees them, so the address bar could not use it. A file name that arrives in a form or in JSON would have no such luck.

We repeated it with 1,000 different random starts. Half of them found a way out within 3 tries, and the slowest needed 27. The repaired version took all 10,000 tries and stayed inside.

| A test that repeats the report | A test that holds the fix |
| --- | --- |
| `../secret.txt` gives 404 | No name ever leads outside the folder |
| `127.0.0.1` is refused | Only the partner's address is ever called |
| `page.html` is refused | Nothing uploaded is ever served as a page |
| Ben does not see the button | Ben's request to close is refused, and the account is still open |
| `JaVaScRiPt:` is refused | Every link starts with `https://` or `http://` |
| `<script>` is escaped | A strange name is shown as text and the page does nothing else |

Keep the left column. It protects you from the exact attack that somebody already knows. Just do not close the ticket with it.

One warning about the right column. A test that says "never" is also happy when the feature is broken. So each of our runs began with an honest request: the public file, the partner's address, the admin closing an account, Ana's name on the button. Those had to work before any refusal counted.

What these tests do not do: they check one app and the places we pointed them at. A second download page with its own code needs its own test, and nobody will tell you it exists.

## Try it on the last fix you merged

Open your last three security fixes and look only at the tests. Is there a single attack string in there, the one from the report? Then write the fear as one sentence, change the string in three ways, and run it. It takes ten minutes, and it is much nicer to find out today.

That sentence is worth keeping where the next person will edit the code. In Bravos it becomes a rule with a test tied to it. On the Team plan, a change that touches the rule waits until the test has run again or the pull request says why not. [See how the check before a pull request works](https://www.bugb.io/bravos/pre-pr-gate).
