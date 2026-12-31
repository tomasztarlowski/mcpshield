"""Reproduce the offline client test and score optional captured predictions. No network."""
import argparse
import csv
import hashlib
import json
import runpy
from pathlib import Path

HERE=Path(__file__).resolve().parent
LANGUAGES=("de","en","es","fr","pl")


def cases(fresh=False,validation=False,transfer=False):
    with (HERE/("transfer.tsv" if transfer else "validation.tsv" if validation else "fresh.tsv" if fresh else "cases.tsv")).open(encoding="utf-8",newline="") as src:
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
        if seen!={f"{i:02}-{lang}-{label}" for i in (range(36,41) if transfer else range(31,36) if validation else range(21,31) if fresh else range(1,21)) for lang in LANGUAGES for label in ("review","control")}:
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
    options.add_argument("--transfer",action="store_true",help="Run 50 additional cases written after the rules were frozen")
    options.add_argument("--validation",action="store_true",help="Run the separate 50 synthetic examples")
    options.add_argument("--fresh",action="store_true",help="Run the later 100 examples, after development cases were frozen")
    parser.add_argument("--check",action="store_true",help="Compare the offline client and captured predictions with the committed report")
    args=parser.parse_args()
    scanner=runpy.run_path(str(HERE.parent/"cli.py"))["scan_manifest"]
    items=list(cases(args.fresh,args.validation,args.transfer))
    dataset="transfer.tsv" if args.transfer else "validation.tsv" if args.validation else "fresh.tsv" if args.fresh else "cases.tsv"
    prefix="transfer-" if args.transfer else "validation-" if args.validation else "fresh-" if args.fresh else ""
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
