#!/usr/bin/env python3
"""Generate recovery recommendations only; no network state is changed."""
import csv,json,argparse
from pathlib import Path

def recommendations(events):
    return [{'scenario':r['scenario'],'frame':r['deauth_frame'],'mode':'advisory_only','action':'Verify AP/client logs and PMF negotiation. If still connected, avoid interruption. If disconnected, use the authorized client UI to reconnect and measure restoration time.','recovery_time_ms':None,'recovery_verified':False} for r in events if r['decision']=='suspicious']
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('events');a=p.parse_args()
    with Path(a.events).open(newline='',encoding='utf-8') as f: print(json.dumps(recommendations(csv.DictReader(f)),indent=2))
