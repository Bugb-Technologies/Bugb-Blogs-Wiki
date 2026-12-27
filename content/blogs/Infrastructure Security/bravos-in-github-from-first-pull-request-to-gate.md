---
title: "A security gate in GitHub: report first, then block"
slug: "bravos-in-github-from-first-pull-request-to-gate"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "Set up Bravos checks on a GitHub repository without blocking anyone on day one. The workflow files, seven test changes, what was stopped and what got through."
category: "infrastructure-security"
---
Turn on a blocking security check on a Monday and by Wednesday somebody with admin rights has turned it off. The first red build was about an old problem, or a typo, and nobody had time.

So do it in three moves: report, then gate, then require. None of the three needs a Bravos licence.

![Three stages: report, then gate, then required check](https://www.bugb.io/images/blog/bravos-in-github-from-first-pull-request-to-gate-stages.png "Each stage is one small change to the repository.")

This assumes your repository already has a threat model in it: short notes beside the code saying what can go wrong and what stops it. If it has none, the gate will pass everything, because there is nothing to read. With [Bravos installed](https://www.bugb.io/download), which is free, you can ask your coding agent to write the first notes.

## Move one: a report that blocks nothing

Save this as `.github/workflows/security-report.yml`. It uses GuardLink, the open source tool under the gate.

```yaml
name: security report
on: pull_request
permissions:
  contents: read
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm install -g guardlink@2.9.0
      - env:
          BASE: ${{ github.base_ref }}
        run: |
          {
            echo '```'
            guardlink ci . 2>&1
            echo '```'
            guardlink diff "origin/$BASE" --markdown
          } >> "$GITHUB_STEP_SUMMARY"
```

On my sample, a small room booking app, a change that added a calendar feed put this in the summary, shortened:

```text
Unmitigated exposures: 1 (high 1)
  #bookings → #booking-leak [high] (app/bookings.py:25)
Advisory — nothing here failed the build.
```

Below it sits a table of what the pull request added. Reading that table is a skill of its own, covered in [a threat model in a pull request](https://www.bugb.io/blogs/a-threat-model-in-a-pull-request).

A week of this shows you what the model says about real changes while nobody is waiting on a red check. Fix the notes that read wrong. Move on when a few pull requests in a row show a summary the team agrees with.

## Move two: the gate

Replace the report with the [Bravos security gate](https://github.com/Bugb-Technologies/bravos-action). It runs no AI model and needs no secret you add.

```yaml
name: security gate
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
permissions:
  contents: read
  security-events: write
  actions: read
  # For the security decision records check (report-only); leave it out to skip that check.
  pull-requests: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: bravos
        uses: Bugb-Technologies/bravos-action@v1
      - if: always() && steps.bravos.outputs.sarif-file && github.event.pull_request.head.repo.full_name == github.repository
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.bravos.outputs.sarif-file }}
          category: guardlink
```

The last step sends results to GitHub code scanning. Leave it out if your repository does not have code scanning turned on. The `edited` trigger matters: it reruns the check when somebody fixes the description.

It stops a pull request for four reasons. Knowing the way out of each one before the first red check saves an argument.

| The gate says | What gets it green |
|---|---|
| The model does not parse | Fix the note. The message gives file and line |
| A new claim is too thin to check | Name the code it is about and pair it with a control or a question for a reviewer |
| New open risk, not disclosed | Fix it, or name the threat and asset in the description |
| Confirmed hole on a changed file | Fix it, or record a ticket with an owner and a date |

A change from a fork still gets the checks. Only the upload to code scanning is skipped.

## What passed and what was stopped

I ran the action's own shell steps against seven changes in a local copy of the sample. This is what a GitHub runner would execute, without GitHub around it.

![Seven test changes and the gate result for each one of them](https://www.bugb.io/images/blog/bravos-in-github-from-first-pull-request-to-gate-seven.png "Two were stopped. A pass means less than it sounds.")

The clean one passed: a receipt page with an owner check and a note saying so. The calendar feed, which answered anyone who typed a name, was stopped:

![Gate log naming the undisclosed exposure that stopped the change](https://www.bugb.io/images/blog/bravos-in-github-from-first-pull-request-to-gate-stopped.png "The message names the threat, the asset and the line.")

Writing `#booking-leak on #bookings` in the description, with a sentence about what stays open, turned it green. That is intended: the gate makes a risk visible to the reviewer, and the reviewer decides.

Now three passes worth knowing.

The description "All good, we fixed #booking-leak on #bookings" also passed. The gate asks for the two names and does not judge the sentence around them. A reviewer has to.

The same open route with no notes passed. The gate reads the model, and the model had not heard of the route. A code scan, or an agent that is told to annotate what it writes, has to cover that.

And the ticket. After I reproduced the leak with `curl` and marked it confirmed, a comment tidy in that file was stopped. One line opened it again:

```text
@ticket #booking-leak on #bookings ROOM-14 sla "High" by asha until 2027-01-15 -- "secret token in the feed URL"
```

The hole was still there. A ticket says who owns it and by when, and the gate takes that as enough. It closes nothing, so somebody has to watch that date.

## Move three: make it required

In your branch rules, require the status check named `gate`. Two GitHub behaviours can fool you here. A job skipped by its own `if` condition [reports success](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks). A whole workflow skipped by a path filter stays pending and blocks the merge. Add neither to this job.

A pull request can also edit the workflow that judges it. Require a code owner's review for `.github/workflows`, and pin the action to a full commit hash if a moving `v1` tag is more trust than you want to give. Workflow files are a target in their own right, as the [GhostAction campaign](https://www.bugb.io/resources/case-studies/ghostaction-github-workflow-secret-theft) showed.

## Where Team starts

The free gate judges the threat model. It does not read your code for bugs. On the Team plan, `bravos setup --ci` writes the workflows for you, adds a scan of code, packages, secrets and workflow files, and adds a nightly job. `--ci-preset report-only` runs all of it and fails nothing, which is move one again for the bigger set. Settings are read from the default branch, so a pull request cannot switch off its own checks. The scan needs a licence stored as a repository secret. Without it the scan lets the pull request pass and says nothing was scanned, so read the words and not only the colour. [The CI page](https://www.bugb.io/bravos/ci) lists what each job does.

If you already have security workflows, ask your agent to run the `bravos-cicd` skill, which reviews them and shows each fix before making it.

Ten minutes today: add the report workflow and open any pull request. Read the summary. If it shows nothing at all, check whether that means safe or means not yet described.
