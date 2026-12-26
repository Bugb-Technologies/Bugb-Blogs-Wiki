---
title: "The security test that passes when the server is off"
slug: "the-security-test-that-passes-when-the-server-is-off"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We left a hole open in a small payslip app and broke everything around it, eight different ways. The security check stayed green all eight times. Three extra requests made it tell the truth."
category: "web-security"
---

Here is a security check you may have in a build script right now. It asks for a payslip as the wrong person and fails if it gets one.

```sh
if curl -s -H "Authorization: ben-token" "$APP/payslips/1" | grep -q PAYSLIP-ASHA; then
  echo "LEAK"; exit 1
fi
```

Turn the server off and run it. It passes.

Of course it does. Ben did not get Asha's payslip. Nobody got anything. The check asks "did something bad come back?", and silence is the best possible answer to that.

The repair is small. In the same run, make the right person succeed. If Asha can open her payslip and Ben can open his own, then Ben being refused Asha's means something. If one of those two fails, the test must say "I could not tell" and turn the build red. Below is what happens with and without that.

## Eight ways to be green for nothing

We built an app with two payslips and left the hole in on purpose. Ben really can open Asha's. Then we broke the surroundings, one thing at a time, and never touched the hole.

We ran three common checks. The script above. The same in pytest, asking that the status is not 200. And in pytest again, asking that Asha's text is not on the page.

| What went wrong | Script | Status is not 200 | Text is not there |
| --- | --- | --- | --- |
| Nothing, the app runs | Red | Red | Red |
| The server is off | **Green** | Error | Error |
| Wrong port, something else answers | **Green** | **Green** | **Green** |
| Closed for maintenance, 503 | **Green** | **Green** | **Green** |
| The address moved to `/v2` | **Green** | **Green** | **Green** |
| Asha's test payslip was deleted | **Green** | **Green** | **Green** |
| Ben's sign in expired, 401 | **Green** | **Green** | **Green** |
| Ben is sent to a sign in page | **Green** | Red | **Green** |
| Ben is rate limited, 429 | **Green** | **Green** | **Green** |

The hole was open in every row. The script was fooled eight times out of eight, the text check seven, the status check six.

![One check in six situations. Without controls it is green whenever something around the app breaks, although the hole is open. With controls it says what it could not test, and only the fixed app gets a green.](https://www.bugb.io/images/blog/the-security-test-that-passes-when-the-server-is-off-green-light.gif "Same hole, same request. Only the last green means anything.")

Two of these deserve a closer look.

**The sign in page.** The status check went red there, which looks like a win. It is not. Python followed the redirect and got a 200 from the sign in page. The check shouted "leak" at a page that says "Sign in". Right colour, wrong reason, and the next person to look will "fix" the test.

**curl does not mind a 503.** Its own manual says that by default it [does not consider HTTP response codes to indicate failure](https://github.com/curl/curl/blob/HEAD/docs/cmdline-opts/fail.md). Add `--fail` and it does mind, but then a correct refusal, a 403 or 404, looks like a failure as well. You need to know which no you got.

## How it happens with nobody at fault

Nobody turns the server off on purpose. So we also tried the ordinary version, a build script that starts the app in the background, waits two seconds and runs the check from the top of this page. Another program was already using the port.

The app printed "Address already in use" and stopped. The script went on, the check found no payslip, and the build ended green, for an app that did not exist.

The test was right on the day it was written. Then a port, a password, a seed file or an address changed.

## Three yeses around one no

A control is a request that must succeed. Scientists use the word for the same idea: before you believe that the medicine does nothing, show that your measuring device works.

For a "must be refused" test you need more than one, and each catches something different. We tried them separately on the same eight situations.

| Controls in the test | Fooled |
| --- | --- |
| None, only a check for connection errors | 7 of 8 |
| Asha opens her own | 3 of 8, all about Ben |
| Ben opens his own | 1 of 8, the deleted payslip |
| Both | 0 of 8 |

Asha proves that the payslip exists and the address is right. Ben proves that his sign in works. If you only have time for one, take Ben, the attacker. It is the one people forget, because it feels odd to test that the attacker can do something.

Then we tried to beat our own fix, with a ninth situation. A rate limit with one request left for Ben. His control used it up. The attack got a 429, and the test with both controls said "held". Green, for nothing, again.

So there is a fourth request. After the attack, Ben opens his own payslip once more. If he cannot, the refusal a moment earlier was probably about something else.

![Four requests in order. Asha opens her payslip, Ben opens his own, Ben asks for Asha's, Ben opens his own again. The refusal counts only when the other three succeed.](https://www.bugb.io/images/blog/the-security-test-that-passes-when-the-server-is-off-four-requests.png "One attack needs three honest requests around it.")

## The test to copy

The whole file. `ask` sends one request as one person and does not follow redirects.

```python
# @id: payslip-stays-private
# @name: Ben cannot open the payslip of Asha
# @severity: high
import json, os, requests

HOST, PORT = os.environ["CERT_X_GEN_TARGET_HOST"], os.environ["CERT_X_GEN_TARGET_PORT"]

def ask(who, n):
    r = requests.get(f"http://{HOST}:{PORT}/payslips/{n}", timeout=5, allow_redirects=False,
                     headers={"Authorization": who + "-token"})
    return r.status_code, r.text

def verdict():
    status, text = ask("asha", 1)
    if "PAYSLIP-ASHA" not in text:
        return "errored", f"Asha cannot open her own payslip ({status}), so there was nothing to steal"

    def ben_works(when):
        status, text = ask("ben", 2)
        if "PAYSLIP-BEN" not in text:
            return f"Ben cannot open his own payslip {when} ({status}), so his no means nothing"

    problem = ben_works("before the attack")
    if problem:
        return "errored", problem

    status, text = ask("ben", 1)                       # the attack
    if "PAYSLIP-ASHA" in text:
        return "confirmed", f"Ben opened the payslip of Asha ({status})"

    problem = ben_works("after the attack")
    if problem:
        return "errored", problem
    if status not in (403, 404):
        return "errored", f"Ben got {status}, which is not how this app refuses"
    return "refuted", f"Asha got hers, Ben got his, Ben was refused hers ({status})"

try:
    status, detail = verdict()
except requests.RequestException as e:
    status, detail = "errored", f"no answer from the app ({type(e).__name__})"

findings = [] if status != "confirmed" else [{
    "template_id": "payslip-stays-private", "severity": "high",
    "title": "Another person can open a payslip", "description": detail}]
print(json.dumps({"findings": findings, "metadata": {"status": status, "detail": detail}}))
```

Run against the app in its different states, it says this.

```text
app runs     confirmed  [Ben opened the payslip of Asha (200)]
server off   errored    [no answer from the app (ProxyError)]
wrong port   errored    [Asha cannot open her own payslip (404), so there was nothing to steal]
expired      errored    [Ben cannot open his own payslip before the attack (401), so his no means nothing]
one left     errored    [Ben cannot open his own payslip after the attack (429), so his no means nothing]
fixed        refuted    [Asha got hers, Ben got his, Ben was refused hers (404)]
```

Put the reason in words, as here. "Errored" alone gets a shrug and a rerun. "Ben cannot open his own payslip" sends somebody to the right place.

## Your test runner can do it too

Even a perfect test is no use when nobody runs it. Many teams skip a test when the address of the app is not set, which is sensible on a laptop and dangerous on the build server. We tried it in three common runners. A result of 0 is what your build shows as green.

| What happened | pytest 9.2 | node 22 | go 1.27 |
| --- | --- | --- | --- |
| Every test was skipped | **0** | **0** | **0** |
| No test matched the name | 5 | **0** | **0** |

Pytest has [a special number for "no tests were collected"](https://github.com/pytest-dev/pytest/blob/HEAD/doc/en/reference/exit-codes.rst). The other two said fine.

Our own tool is not innocent here either. `bravos-cxg scan` writes "errored" clearly in its report and, [as its README says](https://github.com/Bugb-Technologies/cert-x-gen/blob/bravos-cxg-v2.3.0/README.md), still ends with 0 unless you ask for more. In a build, ask for more.

```sh
bravos-cxg scan --no-author --scope http://127.0.0.1:8080 \
  --templates payslip-stays-private.py \
  --fail-on confirmed,errored,timed-out
```

With that last line it ended with 2 for the open hole and in all eight broken situations, and with 0 only for the fixed app. Add `skipped` when a skipped test should stop the build too. The same page states a second limit. If you give it a simple matcher with no controls, a 404 counts as "held", exactly as in the table above. It marks such an answer as "inferred" and not "declared", so look for that word.

## What controls do not fix

They show that the road to the lock was open. They do not show that you tried the right lock. If the payslip can also be downloaded as a file, and the test never asks for the file, all four requests go well and the hole is still there.

They cost a little, too. Four requests where there was one, two test people whose sign in must be kept alive, and a red build now and then because a test account expired. We think that red build is the point. It is the moment you find out you had no test.

## Ten minutes today

Stop your app. Not production, your own copy. Now run the security tests.

Every test that is still green goes on a list. Start with the one that guards the thing you would least like to read about in the news, and give it a person who is allowed in.

This is also how Bravos treats proof. An attack that fails is recorded as held only when the app answered and the honest request still worked. Otherwise the claim stays open, with the reason beside it. [See how its tests work](https://www.bugb.io/bravos/pentests).
