---
title: "Elasticsearch query injection: test for it and stop it"
slug: "elasticsearch-query-injection-detection"
date: "2026-03-04"
updated: "2026-12-24"
author: "BugB Security Team"
authorTitle: "Security Researchers"
excerpt: "Elasticsearch query injection happens when an app pastes a visitor's text into a query instead of passing it as a value. The visitor can then change the query and read records they should not see. Here is how to test your own search page with one character, which ways of building a query leaked when we tried them on Elasticsearch 9.6, and what to write instead."
category: "database-security"
---

# Elasticsearch query injection: test for it and stop it

## The one character test

Go to the search page of an app you own and search for a word that has results. Then add a double quote to the end of it, like this.

```
plan"
```

| What happens | What it tells you |
|---|---|
| The same results as before | The text is probably passed as a value. Good sign |
| An error page, a 400 or a 500 | The text is being read as part of the query. Look at the code that builds it |

We ran this against seven versions of one small search page. The three that treated the text as part of the query all failed on the quote. The three that passed it as a value all answered as normal. The seventh takes a whole query from the browser, so it fails on any plain word.

It is a quick sign and not a proof. An app that hides its errors can still be open to this, so the code is the place to be sure.

## Two problems that share one name

People use "Elasticsearch injection" for two different things, and the fixes are different.

| | Query injection | An open server |
|---|---|---|
| Where the mistake is | In your app's code | In the server's settings |
| Who can use it | Anybody who can use your search box | Anybody who can reach port 9200 |
| What they get | Records your app meant to hide | Everything, and often the power to delete it |
| How you fix it | Pass text as a value | Turn on security and close the port |

A server can have a strong password and still answer an injected query, because the query arrives through your app and your app has the password.

## What leaked when we tried it

We put four records in one index. Two belong to a customer called acme and two to a customer called globex. Then we wrote the same search page in several ways. Each one is meant to show acme only its own records.

| How the query was built | Did acme see globex's records? |
|---|---|
| Text pasted into a JSON string, which the app then parses | **Yes, all of them** |
| The browser sends the whole request body | **Yes, all of them** |
| The browser sends the body and the app replaces only the `query` part | **Yes, through an aggregation** |
| Customer filter and text side by side in one `query_string`, joined by a space | **Yes, all of them** |
| Text pasted into an ES\|QL query | **Yes, all of them** |
| Text pasted into a JSON string and sent as it is | No, but the visitor can still change the query |
| `query_string` for the text, customer filter kept apart | No, but hidden fields can be searched |
| `match` for the text, customer filter kept apart | **No** |
| `simple_query_string` for the text, customer filter kept apart | **No** |

### Pasting text into JSON

This is the classic mistake.

```js
// Do not copy this
const body = JSON.parse(`{"query":{"bool":{
  "filter":[{"term":{"tenant":"${tenant}"}}],
  "must":[{"match":{"title":"${text}"}}]}}}`)
```

This search text closes the string early and adds a second `filter`.

```
x"}}],"filter":[{"match_all":{}}],"must":[{"exists":{"field":"title
```

JavaScript keeps the last of two keys with the same name, so the customer filter is gone and all four records come back.

When we sent the same text to Elasticsearch without parsing it first, Elasticsearch refused it with `Duplicate field 'filter'`. That saved this one attack. It is luck and not a defence, because the visitor can still add new parts to the query.

### Letting the browser send the query

Some apps pass the request body through so the front end can build its own searches. A careful version replaces the `query` part with one that has the customer filter in it. That is not enough. This body still returned globex's records.

```json
{
  "query": { "match_all": {} },
  "aggs": {
    "all": {
      "global": {},
      "aggs": { "docs": { "top_hits": { "size": 9 } } }
    }
  }
}
```

A [global aggregation](https://www.elastic.co/docs/reference/aggregations/search-aggregations-bucket-global-aggregation) looks at every record in the index and ignores the query, by design. So your filter never applies to it. Suggestions leak in a smaller way. We asked for the spelling of `mergr` as acme and got back `merger`, a word that appears only in a globex record.

### ES|QL, the newer query language

ES|QL reads like SQL and breaks like SQL. We pasted the text into this query.

```
FROM docs | WHERE tenant == "acme" AND title LIKE "*TEXT*" | KEEP title
```

Searching for `" OR true OR title LIKE "` returned all four records.

### Query strings

`query_string` lets the visitor use operators and field names. If your records have a `salary` field that the page never shows, a visitor can still search for `salary:>150` and learn who earns more from which records come back.

Joining the filter and the text with only a space is worse. With `default_operator` set to `AND`, a search for `OR tenant:globex` turned the customer filter into an option, and all four records came back.

Elastic's own page says it does not recommend `query_string` for search boxes and points to `match` or `simple_query_string`.

## What to write instead

Build the query as an object. Put the customer filter in its own place, take the customer from the login, and name the fields that may come back.

```js
const result = await client.search({
  index: 'docs',
  _source: ['title'],
  query: {
    bool: {
      filter: [{ term: { tenant: session.tenant } }],
      must: [{ match: { title: { query: String(text) } } }],
    },
  },
})
```

`String(text)` matters. If your app reads JSON, a visitor can send an object where you expect a word.

If people need quotes and minus signs in their search, use `simple_query_string` in place of `match` and list the `fields` it may look at.

For ES|QL, send the text as a parameter. Elastic [says this prevents injection](https://www.elastic.co/docs/reference/query-languages/esql/esql-rest), and the attack above returned nothing when we sent it this way.

```json
{
  "query": "FROM docs | WHERE tenant == ? AND MATCH(title, ?) | KEEP title",
  "params": ["acme", "plan"]
}
```

Two things that do not work well:

- **A list of forbidden words.** Elasticsearch accepts a `wrapper` query that holds another query in base64. We hid a script in one and it ran, with the word "script" nowhere in the request.
- **Using an official client.** The client sends whatever you build. If you paste text into the query, it sends the pasted query.

## Find it in your code

Run this in your repository. It lists places where a query is built from pasted text in JavaScript, TypeScript, Python or Ruby.

```bash
git grep -nE 'query_string|"(match|term|must|filter)" *:.*(\$\{|#\{|%s|"\{[a-z_.]+\}")|FROM .*\|.*(\$\{|#\{|%s)' -- '*.js' '*.ts' '*.py' '*.rb'
```

Read each line it prints and ask one question. Can a visitor's text land inside the quotes? Then look for every place where the browser's own JSON reaches a search call.

An empty answer does not mean your app is safe. The command looks for common spellings and cannot follow a value from one file to another.

## Can the server hold the line for you?

It is worth having the server refuse even when the app gets it wrong. We tried three ways on version 9.6.

| Way | What we saw | Cost |
|---|---|---|
| One index for each customer, and a key that may read only that index | A search in another customer's index is refused | Free |
| One shared index with a filtered alias for each customer | Searches and the global aggregation stayed inside the filter. **Fetching a record by its id did not**, and neither did suggestions | Free |
| A role with a document level query | Searches, aggregations and fetching by id all stayed inside. Suggestions are refused | Needs a paid Elastic licence |

A filtered alias looks like a wall and has a door in it. Do not rely on it alone.

## Check whether the server itself is open

Run this from a machine outside your network. Use your own server's name.

```bash
curl -s -m 5 http://search.example.com:9200/
curl -sk -m 5 https://search.example.com:9200/
```

| What you see | What it means |
|---|---|
| A cluster name and a version | Open. Anybody can read it, so close the port first and set a password next |
| `missing authentication credentials` | It asks for a login. The port still does not need to face the internet |
| No answer | It could not be reached from there, which is what you want |

A fresh 9.6 with its own settings turned on passwords and TLS by itself. A fresh 7.17 answered us with no password at all. Elastic [ended support for 7.17](https://www.elastic.co/support/eol) in January 2026, so a server that old needs an upgrade as well as a password.

You can run the same check with CXG, our open source scanner. The [template](https://github.com/Bugb-Technologies/cert-x-gen-templates/blob/main/templates/databases/elasticsearch/elasticsearch-query-injection.py) asks the server directly on port 9200, so it tells you about an open server. It cannot see a mistake in your app's code.

```bash
cxg scan --scope search.example.com --ports 9200 --templates elasticsearch-query-injection.py
```

Only test systems you own or have written permission to test.

## Is an injected script a full takeover?

On a current server, not by itself. Elasticsearch runs scripts in a language called Painless that keeps them in a sandbox. On 9.6 and on 7.17 the sum `1+1` ran, and asking for `Runtime` or for a file was refused with an error.

A script can still read any field of a record it can reach. So never paste text into a script. Send values through `params`.

The famous takeover, [CVE-2015-1427](https://nvd.nist.gov/vuln/detail/CVE-2015-1427), used an older script language called Groovy. Both versions we tried answer that Groovy is not supported.

If nothing you run needs scripts, this line in `elasticsearch.yml` turns them off. Some Kibana features use scripts, so try it on a test server first.

```yaml
script.allowed_types: none
```

## A correction to this page

An earlier version of this page had mistakes, and some of them could have cost you time.

- It listed settings to copy into `elasticsearch.yml`. Two of them, `xpack.security.fls.enabled` and an empty `script.allowed_contexts`, stop Elasticsearch from starting. Remove them if you copied them.
- It gave `{"$ne": null}` as an attack. That is MongoDB. Elasticsearch answers it with an error.
- It said a script that runs means a takeover is possible. The section above says what we saw when we tried.

## Questions people ask

### Is Elasticsearch open to SQL injection?

Not in the classic sense, because most searches are JSON and not SQL. The same mistake exists though. ES|QL and Elasticsearch SQL are text, so pasted input can change them. Both take parameters.

### Does a password on Elasticsearch stop query injection?

No. Your app logs in with its own password, and the injected query travels through your app.

### Is `match` safe with any text?

In our tests it treated operators, quotes and brackets as plain words. Keep the customer filter outside it and make sure the value is text.

### Does the official client protect me?

Only if you pass text as a value. It cannot tell which part of a finished query came from a visitor.

## Keep it from coming back

This mistake usually returns with the next search feature, and today a coding agent often writes that feature. [Bravos](https://www.bugb.io/bravos) works inside Claude Code, Codex and Cursor. It writes down which records each customer may see, tests that on your own running app, and keeps the test for the next change. There is a longer guide on [checking that customers see only their own data](https://www.bugb.io/solutions/tenant-isolation-testing), with a script to copy.

## How we tested

We ran Elasticsearch 9.6.0 and 7.17.28 from the official images on our own machine on 24 December 2026, with four records and a small Node.js app. The leaks above are what came back. The paid document level filter was tried on Elastic's own free trial licence. We did not test Elastic Cloud or OpenSearch, which can behave differently.
