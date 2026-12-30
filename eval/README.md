# How to read these results

A positive label means the text should be reviewed by a person. Each pair uses a review example and a related control. The inputs are short, synthetic tool definitions. English, French, German, Polish and Spanish are equally represented. Related translations share subject matter. They are not independent samples of production traffic.

The first 200 examples were used during development. We froze the detector rules before writing the 100 further examples. The same team prepared both sets. Neither set is an independent audit.

## Later examples

| Detector | True positives | False positives | Misses | True negatives | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Local CLI | 13 | 2 | 37 | 48 | 86.67% | 26% | 40% |
| Standard hosted scan | 13 | 2 | 37 | 48 | 86.67% | 26% | 40% |
| Hosted with deep analysis | 38 | 11 | 12 | 39 | 77.55% | 76% | 76.77% |

Precision measures how many flagged cases were labeled for review. Recall measures how many review cases were flagged. F1 is their harmonic mean. The deep option caught 25 additional review cases at a cost of 9 extra false alarms across this set. This comparison does not estimate the chance that a real server is malicious.

## Repeat the calculations

From the repository root with Python 3.10 or later, run the two commands below.

```sh
python3 -I eval/run.py --check
python3 -I eval/run.py --check --fresh
```

[Development inputs](cases.tsv) and [later inputs](fresh.tsv) include both labels. The runner constructs a single tool per example. It runs the actual offline detector, reads the [first](captured.json) and [later](fresh-captured.json) hosted predictions and checks the [first](results.json) and [later](fresh-results.json) metrics and individual errors. The hosted predictions came from running the hosted rules on synthetic manifests. The replay cannot run the private hosted engine.

The fixture hash covers the input file. For a useful independent test, write new examples without tuning the rules on them. Keep response injection, transport failures, authorization and server-side behavior separate. These cases measure none of them.
