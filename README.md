# http-attack-detector

[![tests](https://github.com/solomonriaz/http-attack-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/solomonriaz/http-attack-detector/actions/workflows/tests.yml)

A detector for malicious HTTP requests, trained and tested on HTTP
DATASET CSIC 2010, plus a careful look at what the usual near-perfect
scores on this dataset are really measuring.

The model is logistic regression on character 1–5-grams of the request's
path, query string and body (URL-decoded once). The baseline is a
hand-written signature list for SQL injection, XSS, path traversal,
command injection, remote file include and CRLF injection
(`src/signatures.py`).

## Results

From `metrics.json`, written by `python train.py`.

| Method | Recall | False positives |
|---|---:|---:|
| Signature rules | 13.5% | 0.0% |
| Shortcut: "page never seen in normal traffic" | 25.3% | 0.0% |
| **Character n-gram model, at 1% FPR** | **91.6%** | 1% |
| Character n-gram model, at 0.1% FPR | 88.1% | 0.1% |

The model has ROC-AUC 0.979 and PR-AUC 0.989 on 9,296 normal and 12,119
attack requests.

## Two things in this dataset that inflate scores

**1. Most "new" normal requests are copies.** 26,704 of the 36,000
requests in the normal test file are exact copies of requests in the
normal training file. Leaving them in lets a model score well by memory.
They are removed here, which leaves 9,296. Attack payloads are also
de-duplicated before the 50/50 train/test split, so no attack appears on
both sides.

**2. The page gives attacks away.** Normal traffic only ever visits 28
pages; attacks hit 1,613. A one-line rule, "flag any page normal users
never visit", catches 25% of attacks with zero false positives, and
anything with access to the path can learn the same trick. So the
results below keep only requests to those 28 pages, and the second model
never sees the path at all, only parameter names and values:

| Known pages only (9,296 normal, 9,056 attacks) | ROC-AUC | Recall at 1% FPR | Recall at 0.1% FPR |
|---|---:|---:|---:|
| Signature rules | – | 18.1% (0% FPR) | – |
| Model, path included | 0.988 | 91.1% | 86.6% |
| **Model, values only** | **0.992** | **92.7%** | **88.8%** |

The model holds up once the shortcut is gone, so it really is reading the
parameter values.

## What it misses

At 1% FPR the values-only model misses 666 "anomalous" requests on known
pages. **None of them match a signature.** Read by hand, they are mostly
malformed input, not exploits: a card number ending in a letter, a postal
code like `0529A`, a misspelled parameter name (`apellidosA`), a stray `/`
in a city name. CSIC labels any request a well-behaved app should reject
as anomalous. Catching these needs per-field validation (schemas, types,
ranges), not a payload classifier.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/download.py   # ~56 MB into data/, checksums verified
python train.py              # prints and writes metrics.json
pytest -q
```

## Limitations

- **Synthetic traffic, one app.** CSIC 2010 was generated against a single
  Spanish e-commerce test application in 2010. Real traffic has far more
  variety, and attacks have changed since.
- **Attacks in both splits come from the same generator.** The split stops
  exact copies, not near-copies, so this measures attacks *like the ones
  in training*. Expect lower recall on new attack families.
- **Labels mean "anomalous", not "malicious".** See "What it misses".
- **Headers are ignored.** In this dataset they are templated and carry
  no signal. Real attacks also use headers (User-Agent, Cookie,
  X-Forwarded-For).

## Data

HTTP DATASET CSIC 2010, by C. Torrano Giménez, A. Pérez Villegas and
G. Álvarez Marañón, Information Security Institute, Spanish National
Research Council (CSIC). The official site was unreachable when this was
written, so `scripts/download.py` pulls the original three files from a
public mirror
([msudol/Web-Application-Attack-Datasets](https://github.com/msudol/Web-Application-Attack-Datasets)),
pinned to one commit and checked by SHA-256. No licence is published for
the dataset, so it is not redistributed here.

## License

MIT, for the code in this repository.
