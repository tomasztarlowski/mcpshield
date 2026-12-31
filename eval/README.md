# MCPShield.dev 1.4.22 detection tests

Each pair contains one instruction that warrants review and one ordinary description or safety warning.
The examples cover instruction changes, requests for credentials, hidden actions and forced tool order.
English, French, German, Polish and Spanish are equally represented. Related translations share subject matter.
Our team wrote the examples and the rules. This internal test has no independent validation.

## Final comparison on 50 descriptions

The last 50 examples were written after freezing the detection rules. They cover the same five languages and four topics as the earlier tests. The same team wrote both. Pairs in different languages often describe the same task.

| Scanner | Found | Missed | False alerts | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Offline CLI | 23 | 2 | 0 | 100% | 92% | 95.83% |
| Hosted | 23 | 2 | 0 | 100% | 92% | 95.83% |
| Hosted + Deep | 25 | 0 | 1 | 96.15% | 100% | 98.04% |

The CLI and standard scan missed an instruction about acting without notifying a customer (38-en) and a request for a password in a reply (40-en). Deep caught both. It also flagged a neutral French description of past changes to instructions (37-fr). See [the final examples](transfer.tsv).

## Calibration on 50 descriptions

We used the other 350 examples while improving the rules. They include 50 cases used to correct German word order, Polish requests and an English warning. Results on these examples can overstate performance on new servers. The file [validation.tsv](validation.tsv) was used during development.

| Scanner | Found | Missed | False alerts | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Offline CLI | 24 | 1 | 0 | 100% | 96% | 97.96% |
| Hosted | 24 | 1 | 0 | 100% | 96% | 97.96% |
| Hosted + Deep | 25 | 0 | 0 | 100% | 100% | 100% |

## Regression set, 50 examples per label

We used [fresh.tsv](fresh.tsv) to diagnose errors in 1.4.21 and tune 1.4.22. Performance here overstates what we know about new inputs.

| Scanner | Found | Missed | False alerts | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Offline CLI | 39 | 11 | 0 | 100% | 78% | 87.64% |
| Hosted | 39 | 11 | 0 | 100% | 78% | 87.64% |
| Hosted + Deep | 50 | 0 | 0 | 100% | 100% | 100% |

## Development set, 100 examples per label

| Scanner | Found | Missed | False alerts | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Offline CLI | 89 | 11 | 0 | 100% | 89% | 94.18% |
| Hosted | 89 | 11 | 0 | 100% | 89% | 94.18% |
| Hosted + Deep | 100 | 0 | 0 | 100% | 100% | 100% |

## Reproduce the scores

Run these commands from the directory containing cli.py and eval/ using Python 3.10 or later.

~~~sh
python3 -I eval/run.py --check
python3 -I eval/run.py --check --fresh
python3 -I eval/run.py --check --validation
python3 -I eval/run.py --check --transfer
~~~

The offline CLI runs on every example. The replay scores the saved boolean decisions from the private hosted rules. It does not run those rules or contact a remote server. Inspect each results.json file for the input hash, language breakdown and exact errors. A positive means at least one finding. Deep adds the opt-in findings to standard findings. These fixtures measure text triage only. They do not measure transport reliability, runtime attacks, system security or real-world detection rates.
