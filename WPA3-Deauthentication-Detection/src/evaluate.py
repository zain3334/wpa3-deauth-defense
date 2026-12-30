#!/usr/bin/env python3
"""Evaluate labeled deauthentication events; never infer labels from predictions."""
import csv,json,argparse
from pathlib import Path

def evaluate(predictions,truth):
    def read(p):
        with Path(p).open(newline='',encoding='utf-8-sig') as f:
            rows=list(csv.DictReader(f)); indexed={(r['scenario'],r['deauth_frame']):r for r in rows}
            if len(indexed)!=len(rows): raise ValueError('Duplicate event identifiers')
            return indexed
    p,t=read(predictions),read(truth); tp=tn=fp=fn=abstain=unknown=0
    for k,r in t.items():
        label=r['label']; decision=p.get(k,{}).get('decision')
        if label not in ('positive','negative','unknown'): raise ValueError('Invalid truth label: '+label)
        if label=='unknown': unknown+=1;continue
        if decision not in ('suspicious','no_anomaly'): abstain+=1;continue
        positive=label=='positive'; alarm=decision=='suspicious'
        if positive and alarm: tp+=1
        elif positive: fn+=1
        elif alarm: fp+=1
        else: tn+=1
    total=tp+tn+fp+fn
    def div(a,b): return a/b if b else None
    return dict(TP=tp,TN=tn,FP=fp,FN=fn,abstained_labeled=abstain,unknown_labels=unknown,unlabeled_predictions=len(p.keys()-t.keys()),coverage=div(total,total+abstain),accuracy=div(tp+tn,total),precision=div(tp,tp+fp),recall=div(tp,tp+fn),FPR=div(fp,fp+tn),F1=div(2*tp,2*tp+fp+fn))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('predictions');p.add_argument('truth');a=p.parse_args();print(json.dumps(evaluate(a.predictions,a.truth),indent=2))
