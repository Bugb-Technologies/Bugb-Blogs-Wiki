---
title: "ClickHouse without a password: check it and lock it down"
slug: "clickhouse-authentication-bypass-detection"
date: "2026-03-04"
updated: "2026-12-24"
author: "BugB Security Team"
authorTitle: "Security Researchers"
excerpt: "ClickHouse ships with a user called default that has no password. It is safe while the server listens only on its own machine, and wide open the moment somebody changes that. One command tells you which one you have. Here is what a stranger could do on version 26.12, the settings that closed it, and what to look for after you set the password."
category: "database-security"
---

# ClickHouse without a password: check it and lock it down

## Check yours with one command

Run this from a machine outside your network. Use your own server's name.

```bash
curl -s -m 5 -w '\n[%{http_code}]\n' 'http://clickhouse.example.com:8123/?query=SELECT%20currentUser()'
```

| What you see | What it means |
|---|---|
| `default` and `[200]` | Open. The server ran a query for somebody with no password |
| `Authentication failed` and `[401]` | It asks for a login. Older versions may answer 403 |
| `[000]` | It could not be reached from there, which is what you want |

If yours is open, close port 8123 in your firewall now and read the rest after. ClickHouse also listens on port 9000 for its own client, and that port gives the same access.

Only test systems you own or have written permission to test.

## How a server ends up open

A new ClickHouse has a user called `default` with an empty password, and it may connect from any address. What keeps it private is that the server listens only on its own machine.

So it takes one change to open it, and there are two common ones.

**Changing `listen_host`.** Somebody wants to reach the server from another machine and sets `listen_host` to `0.0.0.0` or `::`. It works on the first try, with no password asked, so nobody goes back.

**Skipping the user setup in Docker.** The official image is careful. With no password set it accepts connections only from inside the container, so your app cannot connect. A quick search suggests `CLICKHOUSE_SKIP_USER_SETUP=1`, and that makes the error go away. We started the image both ways.

| How the image was started | From inside | From another address |
|---|---|---|
| No settings | Answers | Not reachable |
| `CLICKHOUSE_SKIP_USER_SETUP=1` | Answers | **Answers with no password** |

Set `CLICKHOUSE_PASSWORD` instead. It fixes the same error and keeps the door shut.

## What a stranger could do

We opened a fresh ClickHouse 26.12 to the network, left everything else as shipped, and sent queries from another address with no login.

| We tried | Result |
|---|---|
| Read every row of a table | Worked |
| Add rows | Worked |
| Delete the table | Worked |
| Make the server send a web request to an address we chose | Worked |
| **Create a new user with its own password** | **Worked** |
| Read `/etc/passwd` from the server's disk | Refused |

The web request matters because the server may be able to reach things that you cannot reach from outside, such as other machines on its network.

The new user matters most, and it is why a password alone is not the end of the job.

## Set the password, then look for visitors

### 1. Set a password without breaking the server

First make the hash of a long random password.

```bash
printf '%s' 'your long random password' | sha256sum
```

Then make a new file, `/etc/clickhouse-server/users.d/passwords.xml`. Leave `users.xml` alone, because an upgrade may replace it.

```xml
<clickhouse>
  <users>
    <default>
      <password remove="1"/>
      <password_sha256_hex>PUT THE HASH HERE</password_sha256_hex>
      <networks replace="1">
        <ip>127.0.0.1</ip>
        <ip>::1</ip>
      </networks>
    </default>
  </users>
</clickhouse>
```

Two lines in there are easy to miss.

- `password remove="1"` takes away the empty password that ships with the server. Without this line the server finds two passwords for one user and does not start.
- `networks replace="1"` replaces the rule that lets `default` connect from anywhere. Now it works only on the server itself, even for somebody who has the password.

Restart the server and run the check from the top of this page again.

### 2. Give your app its own user

Your app does not need to be `default`. Add a user inside the same `users` block that can do one job.

```xml
<report_app>
  <password_sha256_hex>PUT ANOTHER HASH HERE</password_sha256_hex>
  <networks><ip>10.0.0.0/8</ip></networks>
  <profile>readonly</profile>
  <quota>default</quota>
  <grants>
    <query>GRANT SELECT ON shop.orders</query>
  </grants>
</report_app>
```

We gave this user one table to read. Reading a second table, adding rows, creating a user and sending a web request were all refused. A login from an address outside the list was refused too.

Change `10.0.0.0/8` to the addresses your app really uses.

### 3. Look for users you did not create

This is the step that gets missed. While our server was open we created a user called `sneaky`. Then we set the password and restarted. Strangers got a 401, and **`sneaky` could still log in from another address**.

Run this as `default` on the server.

```sql
SELECT name, storage, auth_type FROM system.users
```

Users from your files show `users_xml` in the storage column. A user somebody made with a query shows `local_directory`. If you see one you do not know, note down what it is, then remove it.

```sql
DROP USER sneaky
```

Then look at what was asked while the server was open. The query log keeps the address each query came from.

```sql
SELECT event_time, user, address, substring(query, 1, 120) AS query
FROM system.query_log
WHERE type = 'QueryStart'
ORDER BY event_time DESC
LIMIT 100
```

If you find addresses you do not know, treat the data as read by somebody else. Anybody with full access could also have cleared this log, so an empty one proves little.

### 4. Ask the server what it thinks

ClickHouse now warns about this itself. On our open server this query named the problem and the user.

```sql
SELECT message FROM system.warnings
```

## Encrypt the connection

A password sent to port 8123 travels as plain text. If the app and the database are on different machines, turn on `https_port` and close the plain one. ClickHouse has a [guide to setting up TLS](https://clickhouse.com/docs/concepts/features/security/tls/configuring-tls).

## Scan more than one server

CXG is our open source scanner. This check sends a harmless query with no password and reports a server that answers it.

```bash
cxg scan --scope clickhouse.example.com --ports 8123 --templates clickhouse-auth-bypass.py
```

It reported our open server and stayed quiet on the closed one. The code is [in the template](https://github.com/Bugb-Technologies/cert-x-gen-templates/blob/main/templates/databases/clickhouse/clickhouse-auth-bypass.py), so you can read what it sends first. It does not look for weak passwords or for users that somebody left behind.

## A correction to this page

An earlier version of this page showed a configuration with both `password` and `password_sha256_hex` for the same user. ClickHouse does not start with that. The log says `Cannot specify multiple authentication methods for user default`. If you copied it, keep only the hash and add the `password remove` line above.

## Questions people ask

### Does ClickHouse have a default password?

No. The `default` user ships with an empty password, which means anybody who can reach the server is let in.

### Is it enough to block port 8123?

No. Block 9000 as well, and set a password anyway. A firewall rule is one edit away from being gone, and it does nothing about somebody already inside your network.

### Can I delete the default user?

You can, and ClickHouse [explains how](https://clickhouse.com/docs/resources/support-center/knowledge-base/security/remove-default-user). Make another user with full rights first. If you run a cluster, check that the servers do not use `default` to talk to each other.

### Can somebody change data with a plain link?

Not on the version we tried. A query sent as a GET request can only read. A POST request can change data, and a stranger can send either.

### Why did my app stop connecting after I set a password?

It was probably using `default` with no password. That tells you the server was open. Give the app its own user as shown above.

## Keep it from coming back

Settings like these slip back in when somebody, or a coding agent, edits a Docker file to make an error go away. [Bravos](https://www.bugb.io/bravos) works inside Claude Code, Codex and Cursor. It writes down that this database must ask for a password, right beside the code, and tests that on your own machine when things change. If your customers share one ClickHouse, the next thing to check is [whether one customer can see another customer's data](https://www.bugb.io/solutions/tenant-isolation-testing).

## How we tested

We ran ClickHouse 26.12.6.9 from the official image on our own machine on 24 December 2026, and made every request on a private test network. We did not test ClickHouse Cloud, which manages these settings for you.
