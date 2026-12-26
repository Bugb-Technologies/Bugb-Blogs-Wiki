---
title: "What can your coding agent reach? Four small files already decided"
slug: "what-can-your-coding-agent-reach"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "We read the settings that Claude Code and Codex find in one repository, listed everything they may do without asking, and found that the most harmless rule could write files anywhere. The list, the fix, and a check for your own repository."
category: "ai-security"
---

Somebody on your team got tired of clicking yes. The agent asked to run `git log` for the ninth time that day, so they chose the option that stops the question, and the choice went into a settings file. The file went into the repository. Now it speaks for everybody who opens the project.

What your coding agent can reach is written in files like that one. In the sample below there are four: Claude Code's settings, a skill, the list of MCP servers and Codex's own configuration. You can read them all with one command, and it starts nothing:

```bash
npx -y guardlink lookup "agent config"
```

We ran it on a small invoice app that we set up the way busy teams do. The two agents could do twelve things there without a question. After we tidied up it was five.

## One repository, two agents

These are the settings Claude Code finds. Take a guess at the worst line before you read on.

```json
"allow": [
  "Bash(npm test)",
  "Bash(git log:*)",
  "Bash(git diff:*)",
  "Bash(rg:*)",
  "Bash(gh api:*)",
  "mcp__issues__get_issue"
],
"ask": ["Bash(git push:*)"],
"deny": ["Read(./.env)"]
```

It looks careful. There is even a question before `git push`, and the file with the secrets is off limits. Beside it, a hook installs packages when a session starts, and a skill for release notes may use `curl`.

Codex reads none of this. It reads `.codex/config.toml`, and that file says something else:

```toml
approval_policy = "never"
sandbox_mode = "workspace-write"

[sandbox_workspace_write]
network_access = true
```

So the careful question before `git push` protects you from one of the two agents. The other one never saw it.

![Claude Code's files allow npm test, git log, git diff, rg, gh api and curl, and ask before git push. Codex's file allows any command inside its sandbox, any website, and never asks.](https://www.bugb.io/images/blog/what-can-your-coding-agent-reach-two-agents.png "Each agent reads its own file. A rule in one says nothing to the other.")

In fairness to Codex, its defaults are stricter than this. [Its documentation](https://learn.chatgpt.com/docs/agent-approvals-security) says the network is off unless you turn it on, and that a folder marked as untrusted does not get to use its own configuration. Two lines in a shared file undid the first part for the whole team.

## The surprise was git log

You probably guessed `gh api`. That is a fair answer. It allows any call to GitHub with your own token, and that includes deleting things.

The line that surprised us is `Bash(git log:*)`. The star means "with any ending", and one of the endings is `--output`, which writes the result to a file. You also choose what the result says. So we asked the command that only reads to write a small script, one folder above the project:

```text
$ git log -1 --format='tformat:echo a log command wrote this file' --output=../outside.sh
$ sh ../outside.sh
a log command wrote this file
```

`git diff` and `git show` take the same option. The search tool in that list, `rg`, has one that is worse. With `--pre` it starts a program of your choice on every file it looks at. We tried that too, and our program ran.

![First the agent runs git log with five commits, the rule matches and commits appear on the screen. Then it runs git log with the output option, the same rule matches, and a script appears outside the project.](https://www.bugb.io/images/blog/what-can-your-coding-agent-reach-git-log.gif "The rule sees the first two words. The danger is in the last one.")

This is not a hole in Claude Code. [Its page on permissions](https://code.claude.com/docs/en/permissions) shows `git log --output=<file> main` in the table of commands that a rule with a star matches. It is written down, and we had read past it.

The same page has the nicest part. Claude Code already runs the read only forms of git without asking, with no rule at all. So for ordinary use, `Bash(git log:*)` gives you nothing you did not have. All it adds is the endings you would have wanted a question about.

## We looked in 189 public repositories

Was our sample unfair? We wrote down 189 well known open source projects first, then looked at the newest version of each on 26 December 2026.

- 142 carry at least one file written for a coding agent.
- 31 share settings for Claude Code with everybody who clones them.
- 18 of those 31 have a hook, so a command runs by itself.
- 11 of the 31 approve commands in advance.
- 6 of those 11 approve `git log`, `git show` or `git diff` with any ending.

![Bars for 189 repositories. 142 carry files for coding agents, 31 share Claude Code settings, 18 run a command by themselves, 11 approve commands, and 6 of those 11 approve git log, show or diff with any ending.](https://www.bugb.io/images/blog/what-can-your-coding-agent-reach-189-repositories.png "Counted on 26 December 2026, from the files in each main branch.")

Nobody was careless here. A rule like that is the first one a sensible person adds, because it is about reading. And it is a preference, not a break in: something still has to steer the agent towards the bad ending. A line of text in a bug report can try. That is why it matters what the agent could do if one of them worked.

## Read the list with three questions

A list of twelve lines is short enough to argue about. For each one, ask:

1. **What is the worst ending?** A rule with a star approves every ending. If you cannot name the worst one, the list does it for you. GuardLink prints it beside the rule, such as "`--pre <cmd>` runs a command per file, without asking".
2. **Which agent does it speak to?** Rules do not travel between agents. If your team uses two, you have two lists.
3. **Does a stranger's text come in, and can anything go out?** Our sample let the agent read issues, which outsiders write, and call GitHub and `curl`, all without a question. Each line is fine. Together they are a way in and a way out.

## The repair

We asked what each rule was for, and kept that.

| Before | After | Why |
| --- | --- | --- |
| `git log`, `git diff`, `rg` with any ending | No rule | Read only git and `grep` run without one |
| `gh api` with any ending | Ask first | It can also write and delete |
| Skill may use `curl` | Skill may use `gh pr list` | It only needed the pull requests |
| Packages installed at every start | No hook | You can type it on the day you need it |
| Codex never asks, network on | Asks when it needs more, network off | Codex's own recommended pair |
| Newest version of the MCP server | One fixed version | A new release should be your choice |

Then we compared the two versions with `guardlink diff HEAD~1`. This is the part about the agents, shortened:

```text
── Coding-Agent Reach (from configuration) ──
  + #claude-code to bash.gh-pr-list on #dev-workstation without asking
  - #claude-code to bash.git-log on #dev-workstation
  - #claude-code to bash.git-diff on #dev-workstation
  - #claude-code to bash.rg on #dev-workstation
  - #claude-code to bash.gh-api on #dev-workstation
  - #claude-code to bash.curl on #dev-workstation
  - #codex to any on #dev-workstation
  - #codex to network.any on #dev-workstation
```

It works in the other direction as well. We made a branch called "small-fix" that put the `git log` rule back, one line in one file, and compared it with the main branch:

```text
── New Unentitled Reaches (no cited @entitles covers them) ──
  + @agents #claude-code to bash.git-log on #dev-workstation (.claude/settings.json:5)
```

"Unentitled" means that no person has written down why this is fine. That is a sentence worth having in a pull request, because a reviewer who sees `"Bash(git log:*)"` in a list of forty changed files will nod, as we would have.

If somebody outside the team wants the list, `guardlink ai-bom` writes the same facts as a CycloneDX file, the format many companies already use for lists of software. We compare the three kinds of list in [another article](https://www.bugb.io/blogs/code-bom-sbom-ai-bom-what-each-one-knows).

## What this list cannot see

It reads the files in the repository. Your personal settings in your home folder add to them, and so can rules your company sets centrally. Neither is in the list.

It says what an agent may do, not what it will do. A sandbox can still stop a command that a rule allows. And it knows the common servers that carry strangers' text by name, so it did not flag our invented issue tracker as one. Question three stays yours.

## Ten minutes, now

Run this in a repository where you use an agent. It needs Node.js and `jq`, sends your code nowhere, and starts none of the programs it lists.

```bash
npx -y guardlink lookup "agent config" | jq -r '.results[]
  | [.actor, (if .granted_by.asks_first then "asks" else "-" end), .granted_by.raw, .granted_by.file]
  | @tsv'
```

Look at the lines with a dash and a star. Delete the ones that are only there for reading, move the ones that can send into `ask`, and open a pull request, so that the rest of the team sees what they have been agreeing to.

Then have a look at the things a settings file cannot fix, such as the keys in the terminal you start the agent from. [Our page on Claude Code security](https://www.bugb.io/solutions/claude-code-security) has six checks for that, and they are free too.
