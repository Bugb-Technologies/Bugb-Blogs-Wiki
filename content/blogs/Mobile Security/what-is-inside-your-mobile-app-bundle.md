---
title: "What is inside your mobile app bundle? Five minutes to find out"
slug: "what-is-inside-your-mobile-app-bundle"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We built a small Android release, unpacked it and read the keys back. Then a release check that fails when a secret is inside, including one that never touched your repository."
category: "mobile-security"
---

Every person who installs your app gets a copy of the file. They can open it, and it takes a zip tool and a few minutes. Whatever your build put inside, they now have: keys, passwords, internal addresses, the names of screens you hide from customers.

We wanted to see how that looks on a release we control, so we built one. It is a tiny ordering app for a made up cafe, with made up secrets, compiled, signed and packaged like a real Android release. It is 12,771 bytes. Below is what came out, and a check that fails your release before a stranger reads it.

## Minute one: unzip it

An APK, the file Android installs, is a zip archive.

```text
$ unzip -q cornercafe-release.apk -d open && find open -type f | sort
open/AndroidManifest.xml
open/META-INF/CAFE.RSA
open/META-INF/CAFE.SF
open/META-INF/MANIFEST.MF
open/assets/config.json
open/classes.dex
open/resources.arsc
```

`classes.dex` is your code. `resources.arsc` holds values such as the ones in `strings.xml`. `assets` holds any file you dropped in, exactly as you wrote it. Ours said:

```text
$ cat open/assets/config.json
{
  "api": "https://api.cornercafe.example/v2",
  "staging": "https://staging.cornercafe.example/v2",
  "analyticsBucket": "cornercafe-orders-export"
}
```

## Minute two: read the code's strings

`strings` prints every run of readable characters in a file. No decompiler needed.

```text
$ strings -n 8 open/classes.dex | grep -Ei 'demo-|admin|==$|Bearer'
/admin/refunds
#Bearer demo-pay-secret-4f9c1e77a2b8
bGF0dGUtYWRtaW4tMjAyNg==
demo-pay-secret-4f9c1e77a2b8
```

There is the payment key, twice. The second copy exists because the compiler glued `"Bearer "` to the key while building.

The line ending in `==` is the database password. We had stored it in base64, a way of rewriting text in other letters, so that it would not be readable. Anyone can turn it back. It is a disguise, not a lock.

`/admin/refunds` is a path used by a staff screen. The manifest, which lists what the app contains, shows that screen with `exported` set to true, so other apps on the phone may try to open it:

```text
$ aapt dump xmltree cornercafe-release.apk AndroidManifest.xml
  ...
  A: android:name(0x01010003)=".StaffMenuActivity" (Raw: ".StaffMenuActivity")
  A: android:exported(0x01010010)=(type 0x12)0xffffffff
```

`aapt` comes with the Android build tools, and `aapt dump --values resources` prints the maps key we had put in `strings.xml`.

![A list of the files inside the APK and what each one gave away: the payment key, database password and admin path from the code file, the maps key from resources, and the staging server from assets.](https://www.bugb.io/images/blog/what-is-inside-your-mobile-app-bundle-inside.png "One unzip, four places to read.")

## The key was never in the repository

The payment key is not typed anywhere in our source. The build script reads it from the build machine and writes it into a generated class, which is a common way to keep keys out of git.

It does keep them out of git. It puts them straight into the file you publish. A scan of your repository can come back clean and be right, because the secret joins the app later.

![The repository holds no key, the build reads it from the build machine, and the published file contains it in clear text.](https://www.bugb.io/images/blog/what-is-inside-your-mobile-app-bundle-path.png "Clean source, dirty release.")

This is not only a toy problem. In the autumn of 2026 a researcher found database passwords inside the Android apps of [Applebee's and Wyndham](https://www.bugb.io/resources/case-studies/applebees-wyndham-app-password). Android's own guidance says an attacker with reverse engineering tools can [retrieve a hard coded secret very easily](https://developer.android.com/privacy-and-security/risks/hardcoded-cryptographic-secrets).

## The trap: grep on the APK says you are clean

The first check most people write is a search of the APK file. It gave us this:

![Searching the APK file finds only the maps key. The other three strings return zero because their files are compressed inside the zip.](https://www.bugb.io/images/blog/what-is-inside-your-mobile-app-bundle-grep.png "Three of four strings are invisible to a search of the packed file.")

Three strings that are certainly inside return zero. Their files are compressed, so the bytes in the APK are not the bytes of your text. A release step built on that search passes forever.

## A check that fails the release

Guessing what a secret looks like is weak. You already know your secrets. Your build machine has them. So search the release for those exact values, in the shapes they commonly take.

Here is the whole thing. It takes the names of environment variables, never the values, so nothing sensitive sits in the command or the log.

```python
#!/usr/bin/env python3
"""usage: check_release.py app.apk NAME [NAME ...]
Each NAME is an environment variable holding a value that must never ship."""
import base64, os, re, sys, zipfile

def shapes(value):
    raw = value.encode()
    yield "as text", raw
    yield "as UTF-16", value.encode("utf-16-le")
    yield "as hex", raw.hex().encode()
    # base64 looks different depending on where the value starts
    for skip in (0, 1, 2):
        cut = raw[(3 - skip) % 3:]
        cut = cut[:len(cut) - len(cut) % 3]
        yield "as base64", base64.b64encode(cut)

PATTERNS = {"private key": rb"-----BEGIN [A-Z ]*PRIVATE KEY",
            "AWS access key id": rb"AKIA[0-9A-Z]{16}",
            "password in a database address": rb"(postgres|mysql|mongodb)[a-z+]*://[^/\s:]+:[^@\s]+@"}

apk, names = sys.argv[1], sys.argv[2:]
missing = [n for n in names if len(os.environ.get(n, "")) < 8]
if missing or not names:
    sys.exit(f"nothing to search for, set these to real values: {missing or 'NAME'}")

found = set()
with zipfile.ZipFile(apk) as z:
    for entry in z.namelist():
        data = z.read(entry)          # read() decompresses
        for name in names:
            for how, needle in shapes(os.environ[name]):
                if len(needle) >= 8 and needle in data:
                    found.add(f"{entry}: {name} {how}")
        for label, pattern in PATTERNS.items():
            if re.search(pattern, data):
                found.add(f"{entry}: looks like a {label}")
    total = len(z.namelist())

for line in sorted(found):
    print("FAIL", line)
if not found:
    print(f"OK   searched {total} files for {len(names)} values")
sys.exit(1 if found else 0)
```

On the bad release:

```text
$ python3 -I check_release.py cornercafe-release.apk PAYMENT_KEY DB_PASSWORD
FAIL classes.dex: DB_PASSWORD as base64
FAIL classes.dex: PAYMENT_KEY as text
```

The pattern list found nothing here, since neither secret looks like any of the three patterns. The exact values found both.

The script also refuses to run with an empty variable. A check that searches for nothing would pass every time, and a renamed variable in your pipeline is all it takes.

## Our fix did not work the first time

We rewrote the screen so it no longer used the payment key or the password, rebuilt, and ran the check:

```text
FAIL classes.dex: PAYMENT_KEY as text
```

The code that used the key was gone. The build step that generated a class holding it was not. Our build runs no code shrinker, so the class shipped although nothing referred to it. Only after deleting that step did we get:

```text
OK   searched 7 files for 2 values
```

In a working app, the phone sends only the signed in customer's own session to your server, and the server talks to the payment provider. A key that never reaches the phone cannot be read from it.

## What this check cannot see

We tried to beat it. Writing the key in source as three constant pieces did not work, because the compiler joined them and the check failed the build. Storing the pieces in an array and joining them while the app runs did work:

```text
OK   searched 7 files for 2 values
```

The pieces `demo-pay-` and `secret-4f9c` were still readable with `strings`, and a person would put them together in seconds. So a pass means "not sitting there in the usual shapes". It does not mean safe. The script also does not open archives inside the archive, and we have only run it on APK files we built, without R8, Android's code shrinker.

Some keys are meant to ship, such as a maps key locked to your app and a small task. Leave those off the list, and lock them.

## Ten minutes, today

1. Take the release file your users actually download, not a debug build.
2. Unzip it and read `assets` and the output of `strings` on each `.dex` file.
3. Run the script with every server side secret your build machine holds.
4. Run it once against a file with a planted fake value, to see it fail.
5. If a real secret is in a published release, change the secret first. A new release does not erase old copies.

Then add the line to your release job. A source scan reads your source, and this key was in no source file, so keep a check on the built file even if you scan the code. For the source side, see [how Bravos sorts findings by what outside input can reach](https://www.bugb.io/bravos/sast).
