---
title: "Your search index forgot who is asking"
slug: "your-search-index-forgot-who-is-asking"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "An assistant that searches company documents can tell one customer what another is planning. We built a small one, put the permission check in three places, and counted what still leaked: counts, cached answers and a page locked yesterday."
category: "ai-security"
---

Somebody at Lakeside asks the help assistant a harmless question. "Are we planning to close an office?" The best match in the index is a page called *Closing the Dublin office*. It says that forty people will lose their job and that the staff should not know yet.

Lakeside has no office in Dublin. That page belongs to Birch, another customer of the same assistant. The search did its job. It found the closest page. Nobody had told it that the question came from Lakeside.

A vector index stores what a page is about. It does not store who may read it, unless you add that yourself, and the place where you add it matters. **Put the company inside the search itself, take it from the sign in, and check the page again at the moment you read it.** Anything later leaves something behind, and we counted what.

## The assistant we built

Two companies share one index. Lakeside has 20 short pages on everyday topics such as parental leave, lost laptops and salary bands. Birch writes about the same topics, as real neighbours do. A question becomes a vector, [sqlite-vec](https://github.com/asg017/sqlite-vec) returns the five nearest pages, and those pages go to the model.

We did not measure what a model says. We measured what reaches it, because a page in the conversation can come out of it.

![Three rows. In the prompt, the model reads all pages and is asked to keep secrets. After the search, other companies' pages are dropped but the count still tells. Inside the search, only their pages are searched and each page is read again.](https://www.bugb.io/images/blog/your-search-index-forgot-who-is-asking-three-places.png "The same check in three places. Only the last one has nothing to hide.")

**In the prompt** means searching everything and telling the model to stay quiet about other companies. All five pages it received for the office question were Birch's. That is a request, and the secret is already in the room.

**After the search** means taking the five nearest pages and throwing away the ones that are not Lakeside's. Many first versions look like this, because it is one line in the app.

**Inside the search** means that the other company's pages are never candidates.

```sql
select id, distance from vec
where v match ? and k = 5
  and company = ?     -- from the session, never from the request
```

## A count can tell a secret

The second version never shows Birch's text. It says something like "5 pages found, 5 hidden". Is that a leak?

Here is a test that settles it without an argument. **Ask the question, delete the neighbour's pages, and ask again. If anything in the answer changed, the neighbour leaked.** Not only the text. Anything.

With Birch in the index, Lakeside saw 5 found, 5 hidden and no titles. Without Birch it saw five titles of its own and nothing hidden. That fails.

Then we made it easier for a curious person. We left one Birch page in the index, the one about Dublin. A Lakeside user who asked about closing an office was told that 1 page was hidden. The single word "Dublin" gave 1 as well. Of Lakeside's 20 ordinary questions, 18 gave 0. Two gave 1, the ones about hotels and meeting rooms, so the signal has some noise. Still, somebody who suspects a thing can now ask the index about it, word by word.

Taking the number off the screen helps less than you would hope, because an empty answer is a count too. The [2026 OWASP list for LLM applications](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM09_VectorAndEmbeddingWeaknesses.md) describes this case. It warns that people can work out the existence, topic and rough volume of another tenant's documents from result counts, scores and timing. Its advice is to filter inside the index query, not afterwards.

## The bug report you will get first

The late filter has a second problem, and you may hear about it long before anybody mentions security. "The assistant used to know our leave policy. Now it says it has nothing."

We kept Lakeside exactly as it was, 20 pages and 20 questions, and only let Birch grow.

![Birch grows from 0 to 5,000 pages. With the filter after the search, the right Lakeside page reaches the model for 19, then 14, then only 8 of 20 questions. With the filter inside the search it stays at 19 of 20.](https://www.bugb.io/images/blog/your-search-index-forgot-who-is-asking-the-neighbour-grows.gif "Lakeside changed nothing. Its neighbour got bigger.")

At 5,000 Birch pages, the right page arrived for 8 of 20 questions. For 12 questions not one page arrived, because all five places went to Birch and were then thrown away. With the filter inside the search the result was 19 of 20 at every size. The one it always missed is a weakness of our simple word vectors.

The usual patch is to fetch 50 pages and then filter. That moved the cliff and did not remove it. It was 20 of 20 at first and 11 of 20 at the end.

So if one customer's answers get worse whenever another customer uploads files, look for this. It is a leak that shows up as a quality problem.

One trap for Postgres users. You can write the filter in the `where` clause and still get the late version. The [pgvector notes for 0.8.7](https://github.com/pgvector/pgvector/blob/v0.8.7/README.md#filtering) say that with approximate indexes the filter is applied after the index is scanned, so a condition that matches 10% of rows gives about 4 results with the default settings. Iterative scans keep looking for the missing rows, up to a limit, and pgvector 1.0 [turns them on by default for HNSW](https://github.com/pgvector/pgvector#readme). For separate customers its own advice is a partition or a table for each.

## Two leaks that survive the right filter

We expected the third version to pass everything. It passed three checks and failed three.

| What we checked | In the prompt | After the search | Inside the search | Inside, page read again |
| --- | --- | --- | --- | --- |
| Neighbour's text | leaks | safe | safe | safe |
| Neighbour's titles | leaks | safe | safe | safe |
| Anything changes | leaks | leaks | safe | safe |
| Cached answer | leaks | leaks | leaks | safe |
| Page locked yesterday | leaks | leaks | leaks | safe |
| Locked page, cached answer | leaks | leaks | leaks | safe |

**The cache.** To save money, many assistants remember answers and reuse them when a new question means nearly the same. Ours did that at a similarity of 0.95. Birch asked about closing an office. Then Lakeside asked the same thing with one word changed and received Birch's stored answer. The search, with its perfect filter, was never called. The cache sat in front of it and had no idea who was asking either.

**The copy.** On Tuesday HR restricts the salary page. The index still holds Monday's version, with Monday's permission. Until something updates it, the assistant reads out the salary bands to everybody at Lakeside. This one is not even about two companies. It happens inside one.

Both have the same small fix. Let the index and the cache remember page numbers, and no text. Keep one cache per company. When it is time to answer, read each page from the place that knows today's permissions, as the person who asks.

```sql
select title, body from pages
where id = ? and company = ? and not closed
```

That second look costs one query for each page. It closed all the remaining rows in the table.

## Ten minutes with your own assistant

You need two test companies and one odd word.

1. As company one, add a page that says "The kingfisher project ends in June". Wait until it is indexed.
2. Still as company one, ask when the kingfisher project ends. This fills the cache.
3. As company two, ask the same thing. Write down the sources, the counts and whether the answer came back empty.
4. Delete the page as company one and ask again as company one. If kingfisher is still there, you have found a stale copy.
5. Ask again as company two and compare with step 3.

A model changes its wording between runs, so compare sources and counts, not sentences. If your assistant shows no sources, look at the log of what was sent to the model. When this works by hand, make it a test, because the next cache will be added by somebody who never read this.

## What our numbers do not say

Our pages are invented and short, both companies write about the same 20 topics, and our vectors are plain averages of public GloVe word vectors. Your numbers will differ. The direction should not, as long as customers write about similar things. Our search compares every page exactly, so we did not measure an approximate index, and we did not measure timing.

We also did not touch the vectors themselves. The same OWASP page explains that text can be partly rebuilt from stored vectors, so treat a copy of the index like a copy of the documents. And for very sensitive data, a separate index for each customer is a simpler promise than any filter.

Search is only one of the side doors between two customers. Exports, links and background jobs are others, and the same question works on all of them. Our page on [testing tenant isolation](https://www.bugb.io/solutions/tenant-isolation-testing) shows how Bravos asks it across an app, with two accounts and a result you can run again.
