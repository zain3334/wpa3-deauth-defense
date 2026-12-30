#!/usr/bin/env python3
"""Internal temporal correlation component of the V2 detector."""
import csv
from collections import defaultdict
from decimal import Decimal, InvalidOperation
from pathlib import Path

OUTPUT = ['scenario','deauth_frame','time','src','dst','bssid','protected','reason','decision','evidence_frame','evidence_type','delta_ms','explanation']

def numeric(s):
    try:
        s=str(s).strip(); return int(s,16) if s.lower().startswith('0x') else int(s)
    except (TypeError,ValueError): return None

def mac(s): return str(s or '').strip().lower()

def usable(s):
    parts=s.split(':')
    try: return len(parts)==6 and all(len(x)==2 and 0<=int(x,16)<=255 for x in parts) and int(parts[0],16)%2==0 and s!='00:00:00:00:00:00'
    except ValueError: return False

def detect(rows, window_ms=500):
    window=Decimal(str(window_ms))/1000
    if not window.is_finite() or window<=0: raise ValueError('window_ms must be positive')
    groups=defaultdict(list)
    for r in rows:
        try: t=Decimal(r['time']); n=int(r['frame'])
        except (InvalidOperation,ValueError,KeyError): raise ValueError(f'Invalid timestamp/frame: {r}')
        if not t.is_finite(): raise ValueError('Non-finite timestamp')
        groups[r.get('scenario') or 'capture'].append((t,n,r))
    results=[]
    for scenario, frames in groups.items():
        frames.sort(key=lambda x:(x[0],x[1])); end=frames[-1][0]; pending=defaultdict(list)
        # Correlate each event only within the same AP/client/BSSID context.
        for t,n,r in frames:
            src,dst,bssid=(mac(r.get(k)) for k in ('src','dst','bssid'))
            subtype=numeric(r.get('subtype')); msg=numeric(r.get('eapol_msg'))
            key=(src,dst,bssid)
            if subtype==12:
                item={'scenario':scenario,'deauth_frame':n,'time':str(t),'src':src,'dst':dst,'bssid':bssid,'protected':r.get('protected',''),'reason':r.get('reason',''),'decision':'','evidence_frame':'','evidence_type':'','delta_ms':'','explanation':''}
                results.append(item)
                if not all(map(usable,key)) or src!=bssid:
                    item.update(decision='insufficient_context',explanation='Not an attributable AP-to-unicast-client event; outside the selected rule.')
                else: pending[key].append((t,item))
            elif subtype==1 or msg==1:
                entries=pending.pop(key,[])
                for prev,item in entries:
                    if t-prev<=window:
                        item.update(decision='suspicious',evidence_frame=n,evidence_type='Association Response' if subtype==1 else 'EAPOL M1',delta_ms=str((t-prev)*1000),explanation='Handshake progression after apparent teardown in the same observed link context.')
                    else:
                        item.update(decision='no_anomaly',explanation='No matching evidence within the observation window.')
        for entries in pending.values():
            for prev,item in entries:
                if end-prev<window:
                    item.update(decision='insufficient_context',explanation='Capture ends before the observation window closes.')
                else: item.update(decision='no_anomaly',explanation='No matching evidence within the observation window.')
    return results

def run(source,output,window_ms=500):
    with Path(source).open(newline='',encoding='utf-8-sig') as f: results=detect(csv.DictReader(f),window_ms)
    output=Path(output); output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=OUTPUT); writer.writeheader(); writer.writerows(results)
    return results

