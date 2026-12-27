---
title: "Trusted publishing is not approval: what provenance really proves"
slug: "trusted-publishing-is-not-approval"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A package can have a valid signature, a clean origin and malware inside. What we read in real PyPI provenance, what it cannot tell you, and the setting that puts a person before a release."
category: "web-security"
---

On 9 December 2026, version 0.31.1 of the Python library [pyxcp](https://www.bugb.io/resources/case-studies/pyxcp-pypi-signed-release-dropper) reached PyPI, built by the project's own workflow, with a valid signed attestation and, researchers at Endor Labs found, a downloader inside. Thirteen days later [pymilvus](https://www.bugb.io/resources/case-studies/pymilvus-pypi-bot-account-release) 3.0.6 shipped code written to collect secrets, from the project's own automation account through its own release job.

Both used trusted publishing, where PyPI gives a short lived upload right to a named repository and workflow, so no token has to be stored. It removes a password that can be stolen. It does not ask whether anybody meant to release this code. If your process releases whatever lands on a branch, then whoever can land code there can release, and the signature will be honest about it.

An attestation is a signed statement about where a file came from. PyPI's own documentation puts its limit [in one line](https://docs.pypi.org/attestations/security-model/): it tells you **where** a package came from, but not **whether** you should trust it.

## What is in a real one

We asked PyPI about `requests` 2.34.2, a package many Python projects install. The core of our script:

```python
files = get(f"https://pypi.org/pypi/{name}/{version}/json")["urls"]
for f in files:
    data = get(f"https://pypi.org/integrity/{name}/{version}/{f['filename']}/provenance")
    for bundle in data["attestation_bundles"]:
        print(json.dumps(bundle["publisher"]))
```

The same thing by hand:

```bash
curl -s https://pypi.org/integrity/requests/2.34.2/requests-2.34.2-py3-none-any.whl/provenance
```

The publisher it names:

```text
{"environment": "publish", "kind": "GitHub", "repository": "psf/requests", "workflow": "publish.yml"}
```

The signed statement itself is small. It holds little more than the file name and its SHA 256 hash, and it ends with `"predicate":null`. The richer facts sit in the signing certificate beside it. We decoded that:

```text
repository     https://github.com/psf/requests
commit         6e83187b8feb273ed4c6cdab5efd8d54901dfab3
branch or tag  refs/tags/v2.34.2
workflow       https://github.com/psf/requests/.github/workflows/publish.yml@refs/tags/v2.34.2
trigger        push
runner         github-hosted
environment    publish
```

That is a lot, and it is useful. Nobody can swap the file on a mirror, and you can walk from the wheel to the exact commit. But look for a person. We printed every field of that certificate and found no author, reviewer or approver.

![An attestation records the file, repository, workflow, commit, trigger and environment name. It does not record who wrote the change, whether anyone read it, or whether anyone approved the release.](https://www.bugb.io/images/blog/trusted-publishing-is-not-approval-says.png "Where it came from, and nothing about whether it should have.")

## Three more, and a surprise

| Package | Started by | From | Environment in the certificate |
| --- | --- | --- | --- |
| urllib3 2.8.1 | a push | tag `2.8.1` | `publish` |
| flask 3.1.3 | a push | tag `3.1.3` | `publish` |
| numpy 2.5.5 | a manual start | a release branch in a separate release repository | `pypi` |

The publisher block repeats what the project registered at PyPI. For `requests` and `urllib3` it names the environment. For `flask` it says `"environment": null`, while the certificate says `publish` and the workflow file at that commit names it too. So a `null` there does not mean the job had no environment.

The reverse trap matters more. An environment name does not mean a person approved. An environment is a label until somebody adds rules to it, and the rules are not written into the attestation. None of the provenance we read can tell you whether a release waited for a yes.

pymilvus adds one more point. PyPI serves no provenance for 3.0.5 or 3.0.7, although the public report on the incident says the project used trusted publishing. Uploading this way and publishing attestations are two separate things.

## The setting that puts a person in the road

On GitHub the rule lives on the environment. [Required reviewers](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#required-reviewers) make the job wait until a named person or team approves, before it can do anything.

```yaml
jobs:
  publish:
    runs-on: ubuntu-latest
    environment: pypi          # the job waits here
    permissions:
      id-token: write          # needed for trusted publishing
```

The line in the file is the small part. In the repository's environment settings:

1. Add a required reviewer who is a person, not a bot.
2. Turn on **prevent self review**, so whoever starts a release cannot approve it.
3. Turn off the option that lets administrators skip the rules. It is on by default.
4. In PyPI's publisher settings, enter the environment name. PyPI's [code then refuses](https://github.com/pypi/warehouse/blob/main/warehouse/oidc/models/github.py) a job from outside that environment. Remove any older publisher entry with no environment, which would still let it in.

Do not trust the YAML alone. If a workflow names an environment that does not exist, GitHub [creates it](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) with no protection rules. The file looks guarded and nothing waits. On Free, Pro and Team plans, required reviewers work only on public repositories.

![Without an approval step a push goes straight to PyPI with valid provenance. With a required reviewer the job waits until a second person approves it.](https://www.bugb.io/images/blog/trusted-publishing-is-not-approval-person.gif "The provenance looks the same. The process behind it does not.")

So check what GitHub actually holds. Save this as `gate.py`:

```python
import json, sys
env = json.load(sys.stdin)
rules = [r for r in env.get("protection_rules", []) if r["type"] == "required_reviewers"]
if not rules:
    sys.exit("FAIL nobody has to approve")
who = [x["reviewer"].get("login") or x["reviewer"].get("slug") for r in rules for x in r["reviewers"]]
if not all(r.get("prevent_self_review") for r in rules):
    sys.exit(f"FAIL whoever starts a release can also approve it, reviewers: {who}")
print("OK   someone else must approve, reviewers:", ", ".join(who))
```

```bash
gh api repos/OWNER/REPO/environments/pypi | python3 gate.py
```

We ran it on the example answer in GitHub's own API description, which has reviewers but lets the starter approve:

```text
FAIL whoever starts a release can also approve it, reviewers: ['octocat', 'justice-league']
```

Read the names it prints. A rule whose only reviewer is your release bot can pass this script and protect nothing. It does not check the administrator option either, so look at that one in the settings page.

On npm, the matching idea is [staged publishing](https://docs.npmjs.com/staged-publishing): the workflow uploads to a holding area, and a maintainer approves with a second factor before the version goes public. In the trusted publisher settings, allow the workflow to stage and not to publish directly.

## What approval will not do

A tired reviewer can click yes. Show them something to read, such as the output of `git log --stat` since the last release, and ask one question: did we mean to change these files? A new workflow file or a new line that runs on import should stop the release.

An administrator who is taken over can change the rules. And an approval says nothing about your dependencies, which arrive with their own releases.

If you install packages and do not publish them, provenance still earns its place. Record the publisher of each important dependency. PyPI suggests noticing when a new release comes from a different identity, or with no attestation at all. That is a reason to hold the upgrade and look.

Ten minutes: open the workflow that publishes your package, find what starts it, then run the script above on its environment. If it says FAIL, add the reviewer before the next release.

Writing the rule down keeps it from fading when the workflow is edited next year. Bravos keeps it as a [security decision record](https://www.bugb.io/bravos/security-decision-records), shown to the coding agent when it first edits the code the record covers.
