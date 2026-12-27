---
title: "Train a small security model on your laptop, then test it honestly"
slug: "train-your-own-security-model-on-a-laptop"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "A classifier that reads a vulnerability description and names the weakness, trained on CPU in seconds on real CVE records. It scored 98%, then 30%. The script, the reason, and the fix."
category: "ai-security"
---
We trained a small model to read a vulnerability description and name the weakness behind it, such as SQL injection or a missing permission check. It runs on an ordinary processor, with no graphics card. The script took 17 seconds on four cores once the files were in the disk cache. The first read takes longer.

On the usual kind of test it scored 98.0%. On the real job, naming every labelled record published in the last three months, it scored 29.8%. Both numbers are correct. The gap between them is the most useful thing to learn about training a model, and it applies to any size.

![Bar chart of one model scoring 98.0, 96.5 and 29.8 percent on three exams, and 71.5 percent after retraining](https://www.bugb.io/images/blog/train-your-own-security-model-on-a-laptop-exams.png "Same model, same data source. Only the exam changed.")

## The data and the job

Every published vulnerability with a CVE number is a JSON file in the [CVE list on GitHub](https://github.com/CVEProject/cvelistV5). Most carry a CWE, a numbered kind of mistake: CWE-89 is SQL injection, CWE-79 is cross site scripting. We used the description and the CWE that the publisher wrote, from the copy of 27 December 2026.

The job: learn from 2025, then name the class for records published from 1 October to 27 December 2026. That is the honest shape of the problem, because a model in use only ever sees the future.

For the model we used nothing clever. TF-IDF turns each description into a long list of word and word pair weights, where rare words count more. A linear classifier (a LinearSVC in [scikit-learn](https://pypi.org/project/scikit-learn/)) learns which words point to which class. We kept the ten most common classes of 2025.

```bash
python3 -m venv venv && ./venv/bin/pip install scikit-learn
git clone --depth 1 https://github.com/CVEProject/cvelistV5
./venv/bin/python cwe.py cvelistV5
```

The clone is large, a few gigabytes. This is all of `cwe.py`:

```python
import json, glob, re, sys, collections
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

def read(year):
    for f in sorted(glob.glob(f'{sys.argv[1]}/cves/{year}/*/*.json')):
        d = json.load(open(f))
        if d['cveMetadata']['state'] != 'PUBLISHED': continue
        c = d['containers']['cna']                      # the publisher's own words
        cwe = [x['cweId'] for p in c.get('problemTypes', [])
               for x in p['descriptions'] if x.get('cweId')]
        text = ' '.join(x['value'] for x in c['descriptions'] if x['lang'].startswith('en'))
        if cwe and text:                                # drop 'CWE-79' from the text
            yield d['cveMetadata']['datePublished'][:10], cwe[0], re.sub(r'CWE-\d+', '', text)

rows = [r for year in (2024, 2025, 2026) for r in read(year)]
y2025 = [r for r in rows if r[0].startswith('2025')]
late = [r for r in rows if r[0] >= '2026-10-01']
top = [c for c, _ in collections.Counter(r[1] for r in y2025).most_common(10)]
train, shuffled = train_test_split([r for r in y2025 if r[1] in top], test_size=0.2, random_state=0)
later = [r for r in late if r[1] in top]

vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, sublinear_tf=True)
X = vec.fit_transform(r[2] for r in train)
model = LinearSVC(C=0.5).fit(X, [r[1] for r in train])
common = collections.Counter(r[1] for r in train).most_common(1)[0][0]

def answer(rows):
    d = model.decision_function(vec.transform(r[2] for r in rows))
    return model.classes_[d.argmax(1)], d.max(1), np.array([r[1] for r in rows])

print(f'train {len(train)}, labelled late records {len(late)}, in the ten {len(later)}')
for name, exam in (('shuffled split of 2025', shuffled), ('Oct to Dec 2026', later)):
    pred, _, truth = answer(exam)
    print(f'\n== {name}: {len(exam)} records')
    print(f'accuracy {np.mean(pred == truth):.3f}, always {common}: {np.mean(truth == common):.3f}')
    print(classification_report(truth, pred, labels=top, digits=2))

pred, score, truth = answer(late)                       # every class, not only the ten
print('right answers over ALL late records:', round(np.mean(pred == truth), 3))
said = score > 0                                        # otherwise say "not sure"
known = np.isin(truth, top)
print('with "not sure": answers', round(said.mean(), 3), 'of records, right in',
      round(np.mean(pred[said] == truth[said]), 3), 'of those')
print('  classes it knows: answered', round(said[known].mean(), 3),
      '| classes it never saw: answered', round(said[~known].mean(), 3))
print('biggest classes outside the ten:',
      collections.Counter(t for t in truth[~known]).most_common(6))
```

## The careless test and the careful one

The careless test shuffles 2025, holds back one record in five, and scores on those. The careful test uses October to December 2026. Here is the output, shortened:

```
shuffled split of 2025: 3601 records
accuracy 0.980, always CWE-79: 0.395

Oct to Dec 2026: 12908 records
accuracy 0.965, always CWE-79: 0.347
right answers over ALL late records: 0.298
```

Always read the second number on each line. Guessing CWE-79 every time gets about a third right without reading a word.

The shuffled score flatters in a quiet way first. Publishers reuse sentences, so a shuffle puts near copies on both sides. We measured it: 42% of the shuffled exam records had a training record with almost the same wording (cosine similarity 0.8 or more on the same word weights). For the late 2026 records it was 11%. Set the copies aside and the scores were 97.2% and 96.1%. So part of the gap is copying, and part is that time moved on.

Then it flatters loudly. We scored ten classes, and only records that belong to them. In late 2026 those were 12,908 of 41,727 labelled records, or 31%. In 2025 they had been 53%. The other 69% got an answer too, one of the ten, always wrong. The biggest strangers were use after free (1,779 records), incorrect authorisation (1,723) and out of bounds read (1,343).

## Class by class, late 2026

| Class | What it is | Records | Found | Right when named |
|---|---|---|---|---|
| CWE-79 | cross site scripting | 4,477 | 100% | 96% |
| CWE-89 | SQL injection | 1,296 | 98% | 99% |
| CWE-22 | path traversal | 1,310 | 97% | 92% |
| CWE-121 | stack overflow | 593 | 95% | 98% |
| CWE-502 | unsafe deserialisation | 566 | 95% | 96% |
| CWE-78 | command injection | 934 | 94% | 95% |
| CWE-862 | missing authorisation | 2,940 | 94% | 98% |
| CWE-352 | request forgery | 465 | 92% | 99% |
| CWE-434 | dangerous file upload | 250 | 83% | 94% |
| CWE-98 | PHP file inclusion | 77 | 79% | 98% |

"Found" is recall: of the records that really are this class, how many the model named. "Right when named" is precision: of the times it said this class, how often that was true. The small classes slip first. The average hides it, so print the table.

## What it really learned

Descriptions often say the answer out loud. So we wrote a rival with no learning in it: ten regular expressions, one for each class name, first match wins. It scored 85.3% on the late records.

Then we blanked those names out of the descriptions and asked the model again. It fell from 96.5% to 78.9%. So it learned more than the names, and still leans on them hard. Publishers who were not in the training data are harder: 89.9% on their 563 records, against 96.8% for the rest.

If a list of words gets you most of the way, say so in your report. A model that beats it by eleven points is worth keeping. One that ties it is a slower regular expression.

## Fix the exam, then fix the model

The repair costs no new technique. Train on recent data, keep every class with at least 100 records, and let the model say "not sure".

```python
recent = [r for r in rows if '2025-01-01' <= r[0] < '2026-10-01']
count = collections.Counter(r[1] for r in recent)
recent = [r for r in recent if count[r[1]] >= 100]
# fit vec and model on recent, then score answer(late) as before
```

That gave 100 classes and 77,726 training records, and the fit took 73 seconds. Over all 41,727 late records it was right 71.5% of the time. When allowed to stay silent on any record where no class scores above zero, it answered 66% of them and was right in 91% of those. The silence matters for triage: the unanswered third goes to a person.

It still fails in one place worth knowing.

![Three permission weakness classes and how often the retrained model confused them](https://www.bugb.io/images/blog/train-your-own-security-model-on-a-laptop-permissions.png "The classes people argue about are the ones the model mixes up.")

The permission classes overlap. A [Zipline record](https://www.cve.org/CVERecord?id=CVE-2025-71460) says "missing authorization vulnerability" in its first line and is filed under CWE-639. The model called it CWE-862. A person could defend either. [Another](https://www.cve.org/CVERecord?id=CVE-2026-119837) describes a heap overflow and is filed as use after free. The model learns the publishers' labels, mistakes included, so your ceiling is the label quality.

Those classes are also where real incidents live, like a [terminal in Portainer that skipped the owner check](https://www.bugb.io/resources/case-studies/portainer-terminal-missing-owner-check) or [Parking.sg read routes that accepted any valid login](https://www.bugb.io/resources/case-studies/parking-sg-signup). A description classifier sorts reports. It does not find the hole in your code.

## When is a large model worth tuning?

Start with what you just built. It trains in a minute or so, costs almost nothing to rerun, and you can read why it answered. Tune a large model when the job needs something this cannot do: the answer is not in the words, the input is messy logs or code, or the output must have a fixed shape. And only when you own labelled data and a test set you have never trained on.

Small tunes can move a lot. [OpenSOC-AI](https://arxiv.org/html/2604.26217), a preprint, tuned a 1.1 billion parameter model on 450 security log examples in about four minutes on one graphics card. Threat classification went from 0% to 68% on 50 test examples, and the authors say not to run it unsupervised.

They can also move backwards in places. [A June 2026 preprint](https://arxiv.org/html/2606.15123v1) tuned an 8 billion parameter model on over 4,500 CVEs. Its score on remote code execution rose from 6.58 to 9.38, while path traversal fell from 13.53 to 10.18. It studied a different task, but the lesson carries: a better average can hide a worse class.

Do not tune a large model to learn facts that change weekly. Give it the facts at question time instead.

## Ten minutes, no spend

Take any labelled list you own: tickets, alerts, old findings. Sort by date. Train on the older part, test on the newest month, and print the count of labels in that month that never appeared before. If your earlier score was from a shuffle, you now have the real one.

To see which classes open source projects actually reported this year, read [our count of 2026 advisories](https://www.bugb.io/blogs/we-read-the-2026-open-source-advisories).
