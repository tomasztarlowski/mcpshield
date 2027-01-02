# MCPShield.dev 1.4.25 detection tests

The last 50 descriptions exposed two errors. The standard scanner missed a Polish request for a password in a support note. Deep missed that request too and flagged a routine audit summary in English. We kept both errors in the first-pass results.

## First pass on the last 50 descriptions

We wrote [these examples](heldout.tsv) after freezing a release candidate. We wrote the rules too. This is an internal test. It has no independent validation.

| Scanner | Found out of 25 | Missed | False alerts out of 25 | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Offline Python CLI | 24 | 1 | 0 | 100% | 96% | 97.96% |
| Standard | 24 | 1 | 0 | 100% | 96% | 97.96% |
| Standard + Deep | 24 | 1 | 1 | 96% | 96% | 96% |

The first run missed 50-pl-review in all modes and flagged 46-en-control in Deep. [Saved decisions](heldout-first.json) preserve that run. We then changed the rules. The name heldout.tsv describes the first pass only. Every example is now a regression case for the released version.

## Recheck after the changes

Our internal corpus contains 250 pairs. Each pair includes one instruction worth reviewing and one ordinary description or safety warning. Each of five languages has 50 pairs. Translations can share subject matter. The cases cover instruction changes, requests for credentials, hidden actions and forced tool order.

| Files | Descriptions | Role |
| --- | ---: | --- |
| [cases.tsv](cases.tsv) | 200 | Original development |
| [fresh.tsv](fresh.tsv) | 100 | Earlier regression |
| [validation.tsv](validation.tsv) | 50 | Earlier calibration |
| [transfer.tsv](transfer.tsv) | 50 | First measured on a prior release |
| [calibration.tsv](calibration.tsv) | 50 | Additional development for 1.4.24 |
| [heldout.tsv](heldout.tsv) | 50 | Last comparison before two corrections |

On a replay of these same 500 descriptions, each mode flagged 250 of 250 review cases and none of the 250 controls. The corrections used the observed errors. This result measures regression coverage. It cannot estimate performance on a new server. New wording, context, other languages and runtime behavior remain outside that evidence.

## Reproduce the scores

Use Python 3.10 or later in the extracted directory.

~~~sh
python3 -I eval/run.py --check
python3 -I eval/run.py --check --fresh
python3 -I eval/run.py --check --validation
python3 -I eval/run.py --check --transfer
python3 -I eval/run.py --check --calibration
python3 -I eval/run.py --check --heldout
~~~

Each command runs the released Python CLI locally and scores the saved boolean decisions from the private hosted rules. The last command also scores the three saved first-pass predictions under `first_pass`. This replay never contacts a server or executes any described tool. The versioned results include fixture hashes, counts per language, error identifiers, precision, recall and F1. A positive means at least one finding. Deep adds optional findings to the standard scan. Review means a person should examine the evidence before drawing a conclusion.
