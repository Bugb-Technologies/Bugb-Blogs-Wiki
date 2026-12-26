---
title: "Carrying software updates across an air gap without trusting the stick"
slug: "carrying-software-updates-across-an-air-gap"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We packed a real security tool on a pretend USB stick and tampered with it in eight ways. The checksum file beside it caught one. A list signed by two people caught seven. Here is the whole routine, small enough to copy."
category: "infrastructure-security"
---

Somebody walks up to a machine that has never seen the internet. In one hand they hold a USB stick with this month's updates. They plug it in, run `sha256sum -c`, read the word OK and install.

That OK means the program matches the note lying next to it. Whoever could change the program on the stick could change the note too. So the check they trust most is the one a thief gets for free.

The safer routine is short. Outside, write a list of every file on the stick with its fingerprint and a number that goes up each time. Two people sign the list. Inside, a machine that already knows those two people checks the signatures, the number and every file, and refuses the stick if anything is missing, extra or changed. Carry the maker's own build proof along as well, because it catches the one thing your list cannot.

We built that and then attacked it.

## Why bother with a stick at all

Because the stick is how it happens. In 2021 ESET compared the attack frameworks known to reach into air gapped networks, 17 of them, and [found that all of them used USB drives](https://web-assets.esetstatic.com/wls/en/papers/white-papers/eset_jumping_the_air_gap_wp.pdf) as the physical carrier. The air gap has one door, and it fits in a pocket.

## One byte

Our cargo is a real program, the Linux build of [bravos-cxg 2.3.0](https://github.com/Bugb-Technologies/cert-x-gen/releases/tag/bravos-cxg-v2.3.0), a free test engine we publish. It weighs 25,681,584 bytes and comes with a file called `SHA256SUMS` that holds its fingerprint. A fingerprint, or hash, is a short number worked out from every byte of a file. Change the file and the number changes.

First we changed one byte inside the program.

```
$ sha256sum --ignore-missing -c SHA256SUMS
bravos-cxg-linux-amd64: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
```

Good. This is what checksums are for. A worn out stick, a copy that stopped halfway, a flipped bit. By the way, the damaged program still started and printed its version as if nothing had happened, so "it runs" is no check at all.

Then we did what a person would do. We worked out the new fingerprint and wrote it into `SHA256SUMS`.

```
$ sha256sum --ignore-missing -c SHA256SUMS
bravos-cxg-linux-amd64: OK
```

![The program and its checksum file sit on one stick. One byte is changed and both checks refuse it. Then the checksum file is rewritten as well, the checksum check says yes, and only the signed list still says no.](https://www.bugb.io/images/blog/carrying-software-updates-across-an-air-gap-one-byte.gif "Rewriting the note took one command. Rewriting the signed list needs two private keys.")

A checksum is still worth having. Compare it with a copy that came by a different road, read from the maker's page on another computer or over the phone, and it says something. Beside the file, it can only tell you about accidents.

## The packing list

Outside, a small script writes one line per file. The first line is the number of this trip.

```
carry 42
7ce077da...9beb8644  453  SHA256SUMS
0641e996...0cb5a4dc  30  advisories.txt
814253eb...2657f27f  25681584  bravos-cxg-linux-amd64
91e755e3...0d5cb30c  12088  bundle.jsonl
```

Then two people sign it, each on their own machine with their own key. You already have the tool for this. It is `ssh-keygen`, the program that makes your SSH keys.

```sh
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n carry MANIFEST
mv MANIFEST.sig MANIFEST.priya.sig
```

The word after `-n` says what the signature is for, so nobody can take something you signed for another purpose and pass it off as a packing list.

Inside, the receiving machine holds three things before the stick arrives: the public keys of the two people, the number of the last trip, and the key file for checking the maker's proof, which we get to below. They came in on another day by another route.

![Two columns. On the stick travel the program, its checksum file, the build proof, the advisories and the list signed twice. Already inside wait two public keys, the last trip number and the key file for the maker's proof.](https://www.bugb.io/images/blog/carrying-software-updates-across-an-air-gap-two-piles.png "If the keys arrive on the same stick as the files, you are back to the note beside the program.")

This is the whole receiving desk. It needs Python and `ssh-keygen`, and on our machine it took 0.15 seconds.

### receive.py, 24 lines, and the script that writes the list

```python
# receive.py <folder>    inside: allowed_signers and last_carry already live here
import hashlib, os, subprocess, sys
folder, PEOPLE = sys.argv[1], ("priya", "tomas")
manifest = os.path.join(folder, "MANIFEST")

def signed_by(who):
    cmd = ["ssh-keygen", "-Y", "verify", "-f", "allowed_signers", "-I", who,
           "-n", "carry", "-s", f"{manifest}.{who}.sig"]
    return subprocess.run(cmd, stdin=open(manifest), capture_output=True).returncode == 0

bad = [f"{who} did not sign this list" for who in PEOPLE if not signed_by(who)]
if not bad:                                  # never read a list nobody signed
    head, *rows = open(manifest).read().splitlines()
    number, last = int(head.split()[1]), int(open("last_carry").read())
    if number <= last: bad.append(f"carry {number} is not newer than carry {last}")
    want = {r.split("  ")[2]: r.split("  ")[0] for r in rows}
    have = set(os.listdir(folder)) - {"MANIFEST", *(f"MANIFEST.{w}.sig" for w in PEOPLE)}
    bad += [f"missing: {n}" for n in sorted(want.keys() - have)]
    bad += [f"not on the list: {n}" for n in sorted(have - want.keys())]
    for n in sorted(have & want.keys()):
        if hashlib.sha256(open(os.path.join(folder, n), "rb").read()).hexdigest() != want[n]:
            bad.append(f"changed: {n}")
print("REFUSED\n   " + "\n   ".join(bad) if bad else f"ACCEPTED carry {number}")
sys.exit(bool(bad))
```

```python
# pack.py <folder> <number>    outside: write the closed list of what is on the stick
import hashlib, os, sys
folder, number = sys.argv[1:3]
lines = [f"carry {number}"]
for name in sorted(os.listdir(folder)):
    if name.startswith("MANIFEST"): continue
    data = open(os.path.join(folder, name), "rb").read()
    lines.append(f"{hashlib.sha256(data).hexdigest()}  {len(data)}  {name}")
open(os.path.join(folder, "MANIFEST"), "w").write("\n".join(lines) + "\n")
```

`allowed_signers` holds one line per person: a name, then the public key.

## The maker's proof

Our two people can only promise that the stick left them in this state. They cannot promise that what they downloaded was honest.

For that you want something from the maker. Our release has no signature file next to it, but it does have a GitHub build attestation, a signed statement that this exact file came out of that exact build run in that repository. GitHub [documents how to check one offline](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline). You carry a small bundle in, 12 kilobytes in our case, and check it against a file of trusted keys you brought in earlier.

```sh
gh attestation verify bravos-cxg-linux-amd64 -R Bugb-Technologies/cert-x-gen \
  --bundle bundle.jsonl --custom-trusted-root trusted_root.jsonl
```

That ran with no network at all, though the `gh` program itself has to be carried in too. The same command without the two files failed at once, because it wanted to go and ask.

## Eight ways to cheat

We made nine sticks. One honest, eight not. Then we ran all three checks on each of them in a Linux session with no network connection.

![A table of eight tampered sticks against three checks. The checksum beside the file catches one, the signed list catches seven, and the maker's proof catches five. Every trick is caught by the signed list or the maker's proof.](https://www.bugb.io/images/blog/carrying-software-updates-across-an-air-gap-eight-tricks.png "The two good checks fail in different places, which is why you want both.")

The honest stick passed all three. After that, the interesting rows are the ones in the middle.

**Last month's stick.** Nothing on it is fake. Every signature is real, the maker's proof is real, and it would quietly put an old version back, along with every hole fixed since. Only the number stops it.

```
REFUSED
   carry 40 is not newer than carry 41
```

**A file left out.** Take away the advisories and leave everything else perfect, and the people inside never learn that something is wrong. A list that covers only the files that are there cannot tell you this. A closed list can.

```
REFUSED
   missing: advisories.txt
```

**One of the two packers.** Priya swaps the program, writes a fresh list and signs it properly. Tomas never sees it.

```
REFUSED
   tomas did not sign this list
```

NIST calls this dual authorisation, or two person control, and [ties it to insider threats](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5) in control AC-3(2) of SP 800-53. It also suggests changing the pairs now and then, so two people do not get comfortable together.

**Bad before we packed it.** The program was swapped before Priya and Tomas ever touched it. They both sign, in good faith, and our list says `ACCEPTED carry 42`. Only the maker's proof said no. Seven out of eight sounds like a good score until the eighth is the one that happens to you.

## The order at the door

1. Plug the stick into a machine that does nothing else, never into the one you are updating.
2. Copy the files off, then take the stick out. Everything after this reads the copy, so nobody can swap a file between the check and the install.
3. Run the receiving script. Any line under `REFUSED` ends the day.
4. Check the maker's proof, and pin the version you expect with `--source-ref`. We handed it an older genuine build and it answered `expected SourceRepositoryRef to be refs/tags/bravos-cxg-v2.3.0, got refs/tags/bravos-cxg-v2.2.0`.
5. Install, write the new number into `last_carry` and note who carried it, when and what.

NIST's short note on [portable storage in control systems](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.1334.pdf) adds good habits around this: scan the media before and after, write protect it when it only needs to be read, and keep logs.

## What still gets through

**A maker who was broken into.** If the bad code goes in before the build, the build signs it. Both checks pass, and they are telling the truth. Waiting a few weeks before carrying a new version in helps a little, because somebody else may notice first. It also leaves you on old holes for those weeks.

**A key that was withdrawn.** The trusted key file has no expiry date. GitHub says plainly that you will not know if a key was revoked since you made it, and suggests making a fresh one each time you bring files in.

**The stick itself.** A USB device can pretend to be a keyboard. No signature on a file helps with that, which is why step 1 exists.

**Both packers together**, or one person who holds both keys because the other was on holiday. The script cannot see that.

## Ask how the checksum got there

Take the last thing you carried in. Find its checksum file and ask one question: how did this file get here? If the answer is "on the same stick", you have been testing the stick for scratches.

Then run `ssh-keygen -Y sign` on a list of two files with a colleague, change one letter and watch the check refuse it. It costs nothing and you will trust the next refusal more.

If the tool you are carrying is ours, [the Bravos page explains what its Enterprise plan brings into a closed network](https://www.bugb.io/bravos#air-gapped), from a licence that is a plain file to bundles that are signed. Put them on the same list as everything else, and do not take our word for them either.
