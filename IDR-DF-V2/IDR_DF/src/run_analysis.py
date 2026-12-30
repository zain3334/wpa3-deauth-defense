#!/usr/bin/env python3
"""Run V2 defensive offline analysis of saved traffic or extracted features."""
import argparse, csv, json, sys, subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path
from extract_features import extract
from temporal_rules import detect
from detector_v2 import augment_events, write_events
from recovery import recommendations
from evaluate import evaluate
from visualize import render
ROOT = Path(__file__).resolve().parents[1]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--pcap', type=Path)
    g.add_argument('--features', type=Path)
    p.add_argument('--truth', type=Path, help='Validated event labels in project schema')
    a = p.parse_args()
    config = json.loads((ROOT/'config/detection.json').read_text())
    window = config['window_ms']
    out = ROOT/'results'/('analysis_v2_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True)
    if a.pcap:
        features = out/'features.csv'
        print('Extracted rows:', extract(a.pcap, features), flush=True)
    else:
        features = a.features
    with features.open(newline='',encoding='utf-8-sig') as f:
        events = augment_events(detect(csv.DictReader(f),window), **config['burst'])
    write_events(out/'detection.csv', events)
    (out/'recovery_advice.json').write_text(json.dumps(recommendations(events), indent=2), encoding='utf-8')
    metrics = evaluate(out/'detection.csv', a.truth) if a.truth else None
    summary = {'mode':'offline_analysis','version':'v2','window_ms':window,
               'counts':dict(Counter(r['decision'] for r in events)), 'metrics':metrics,
               'recovery_measured':False,
               'note':'Alerts are heuristic. Independent validation is required.'}
    (out/'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    render(events, metrics, out/'report.html', window)
    print(json.dumps(summary, indent=2)); print('Report:', out/'report.html')

if __name__ == '__main__':
    try: main()
    except (OSError,ValueError,subprocess.SubprocessError,ArithmeticError) as e: sys.exit(str(e))
