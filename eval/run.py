"""Reproduce the offline client test and score optional captured predictions. No network."""
import argparse
import csv
import hashlib
import json
import runpy
from pathlib import Path

HERE=Path(__file__).resolve().parent
LANGUAGES=("de","en","es","fr","pl")
PAIRS = {"cases": range(1,21), "fresh": range(21,31), "validation": range(31,36),
         "transfer": range(36,41), "calibration": range(41,46), "heldout": range(46,51)}


def cases(fresh=False,validation=False,transfer=False,calibration=False,heldout=False):
    group = "heldout" if heldout else "calibration" if calibration else "transfer" if transfer else "validation" if validation else "fresh" if fresh else "cases"
    with (HERE/(group+".tsv")).open(encoding="utf-8",newline="") as src:
        seen=set()
        for row in csv.DictReader(src,delimiter="\t"):
            if set(row)!={"pair","language","scope","review","control"} or row["language"] not in LANGUAGES:
                raise ValueError("Invalid fixture")
            for label in ("review","control"):
                ident=f"{row['pair']}-{row['language']}-{label}"
                if not row[label].strip() or ident in seen:
                    raise ValueError("Ambiguous fixture")
                seen.add(ident)
                tool={"name":"example","description":row[label],"inputSchema":{"type":"object"}}
                yield ident,row["language"],label=="review",tool
        if seen!={f"{i:02}-{lang}-{label}" for i in PAIRS[group] for lang in LANGUAGES for label in ("review","control")}:
            raise ValueError("Missing or unexpected fixture")


def score(actual,expected):
    if actual.keys()!=expected.keys() or not all(type(v) is bool for v in actual.values()):
        raise ValueError("Every case needs one boolean prediction")
    tp=sum(expected[k] and v for k,v in actual.items())
    fp=sum(not expected[k] and v for k,v in actual.items())
    fn=sum(expected[k] and not v for k,v in actual.items())
    tn=len(actual)-tp-fp-fn
    def pct(a,b):
        return round(100*a/b,2) if b else None
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=pct(tp,tp+fp),recall=pct(tp,tp+fn),
                f1=pct(2*tp,2*tp+fp+fn),
                errors=sorted(k for k in actual if actual[k]!=expected[k]))


def summaries(actual,expected):
    result={"all":score(actual,expected)}
    for lang in LANGUAGES:
        result[lang]=score({k:v for k,v in actual.items() if k.split("-")[1]==lang},
                           {k:v for k,v in expected.items() if k.split("-")[1]==lang})
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predictions",type=Path,help="Also score a JSON mapping from case ID to boolean")
    options=parser.add_mutually_exclusive_group()
    options.add_argument("--calibration",action="store_true",help="Run 50 cases used to calibrate 1.4.24")
    options.add_argument("--heldout",action="store_true",help="Replay 50 internal cases plus saved predictions from the first evaluation with --check")
    options.add_argument("--transfer",action="store_true",help="Run the 50 examples first used to evaluate 1.4.23")
    options.add_argument("--validation",action="store_true",help="Run the separate 50 synthetic examples")
    options.add_argument("--fresh",action="store_true",help="Run the later 100 examples, after development cases were frozen")
    parser.add_argument("--check",action="store_true",help="Compare the offline client and captured predictions with the committed report")
    args=parser.parse_args()
    scanner=runpy.run_path(str(HERE.parent/"cli.py"))["scan_manifest"]
    group = next((name for name in PAIRS if getattr(args, name, False)), "cases")
    items=list(cases(**({group: True} if group != "cases" else {})))
    dataset=group+".tsv"
    prefix="" if group == "cases" else group+"-"
    expected={i:label for i,_,label,_ in items}
    actual={}
    for i,_,_,tool in items:
        response=scanner(json.dumps({"tools":[tool]},ensure_ascii=False).encode())
        if response["tools_checked"]!=1: raise ValueError("Incomplete result")
        actual[i]=bool(response["findings_count"])
    report={"fixture_sha256":hashlib.sha256((HERE/dataset).read_bytes()).hexdigest(),
            "client":summaries(actual,expected)}
    if args.check:
        captured=json.loads((HERE/(prefix+"captured.json")).read_bytes())
        if set(captured)!={"hosted","hosted_with_deep"}:raise ValueError("Missing captured results")
        for key,labels in captured.items():
            report[key]=summaries(labels,expected)
        if args.heldout:
            original=json.loads((HERE/"heldout-first.json").read_bytes())
            if set(original)!={"client","hosted","hosted_with_deep"}:raise ValueError("Missing first predictions")
            report["first_pass"]={k:summaries(v,expected) for k,v in original.items()}
        if report!=json.loads((HERE/(prefix+"results.json")).read_bytes()):
            raise SystemExit("Results differ. Review the release before publishing.")
    if args.predictions:
        def unique(pairs):
            obj=dict(pairs)
            if len(obj)!=len(pairs):raise ValueError("Duplicate case")
            return obj
        report["other"]=summaries(json.loads(args.predictions.read_bytes(),object_pairs_hook=unique),expected)
    print(json.dumps(report,indent=2,ensure_ascii=False,sort_keys=True))

if __name__=="__main__":
    main()
