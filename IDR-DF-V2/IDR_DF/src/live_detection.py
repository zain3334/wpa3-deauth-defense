#!/usr/bin/env python3
"""Passive IDR-DF observation of authorized lab traffic; no transmission or network changes."""
import argparse
import csv
import heapq
import json
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from temporal_rules import OUTPUT, numeric, mac, usable
from detector_v2 import BurstIndicator, V2_OUTPUT, apply_indicator
from extract_features import FIELDS, COLUMNS
from recovery import recommendations
from visualize import render

ROOT = Path(__file__).resolve().parents[1]


class StreamingDetector:
    """Correlate observed events as they arrive, with bounded pending time."""
    def __init__(self, window_ms=500, burst=None):
        self.window = Decimal(str(window_ms)) / 1000
        if not self.window.is_finite() or self.window <= 0:
            raise ValueError('window_ms must be positive')
        self.pending = defaultdict(dict)
        self.deadlines = []
        self.last = None
        self.serial = 0
        self.burst = BurstIndicator(**burst) if burst is not None else None

    def _finalize(self, items):
        if self.burst is None:
            return items
        return [apply_indicator(item, item["burst_indicator"]) for item in items]

    def feed(self, row):
        t = Decimal(row['time'])
        n = int(row['frame'])
        if not t.is_finite() or (self.last is not None and t < self.last):
            raise ValueError('Invalid or out-of-order capture timestamp; inspect capture before continuing.')
        self.last = t
        emitted = []
        # Expire only after a later captured timestamp confirms coverage.
        while self.deadlines and self.deadlines[0][0] < t:
            _, ident, key = heapq.heappop(self.deadlines)
            entries = self.pending.get(key)
            if not entries or ident not in entries:
                continue
            _, item = entries.pop(ident)
            if not entries:
                del self.pending[key]
            item.update(decision='no_anomaly', explanation='No matching evidence observed within the window.')
            emitted.append(item)
        src, dst, bssid = (mac(row.get(k)) for k in ('src','dst','bssid'))
        key = (src,dst,bssid)
        subtype, msg = numeric(row.get('subtype')), numeric(row.get('eapol_msg'))
        if subtype == 12:
            item = dict.fromkeys(OUTPUT, '')
            item.update(scenario=row.get('scenario') or 'live', deauth_frame=n, time=str(t),
                        src=src, dst=dst, bssid=bssid, protected=row.get('protected',''), reason=row.get('reason',''))
            if self.burst is not None:
                item['burst_indicator'] = self.burst.observe(item['scenario'], t, bssid)
            if not all(map(usable,key)) or src != bssid:
                item.update(decision='insufficient_context', explanation='Outside the AP-to-unicast-client rule or missing context.')
                emitted.append(item)
            else:
                self.serial += 1
                self.pending[key][self.serial] = (t,item)
                heapq.heappush(self.deadlines,(t+self.window,self.serial,key))
        elif subtype == 1 or msg == 1:
            for prev, item in self.pending.pop(key, {}).values():
                item.update(decision='suspicious', evidence_frame=n,
                            evidence_type='Association Response' if subtype == 1 else 'EAPOL M1',
                            delta_ms=str((t-prev)*1000),
                            explanation='Observed handshake progression after apparent teardown; review AP/client logs.')
                emitted.append(item)
        return self._finalize(emitted)

    def finish(self, complete=True):
        """Do not treat incomplete capture or process failure as a negative observation."""
        emitted = []
        for entries in self.pending.values():
            for prev,item in entries.values():
                covered = complete and self.last is not None and self.last-prev >= self.window
                item.update(decision='no_anomaly' if covered else 'insufficient_context',
                            explanation='No matching evidence observed within the window.' if covered else 'Observation ended before coverage could be confirmed.')
                emitted.append(item)
        self.pending.clear()
        self.deadlines.clear()
        return self._finalize(emitted)


def chosen_fields(tshark):
    result = subprocess.run([tshark,'-G','fields'], capture_output=True, text=True, check=True)
    available = {p[2] for line in result.stdout.splitlines()
                 if (p := line.split('\t'))[0]=='F' and len(p)>2}
    active = [(key,next((f for f in opts if f in available),None)) for key,opts in FIELDS.items()]
    required = {'frame','time','src','dst','bssid','subtype','eapol_msg'}
    missing = [k for k,v in active if not v and k in required]
    if missing:
        raise ValueError('Required TShark fields missing: '+', '.join(missing))
    return [(k,v) for k,v in active if v]


def capture_rows(interface, duration, log_path):
    tshark = shutil.which('tshark')
    if not tshark:
        raise ValueError('TShark not installed. Run bash install.sh on Ubuntu.')
    active = chosen_fields(tshark)
    cmd = [tshark,'-n','-l','-i',interface,'-Y','wlan','-T','fields',
           '-E','separator=/t','-E','occurrence=f']
    if duration:
        cmd.extend(['-a',f'duration:{duration}'])
    for _,field in active:
        cmd.extend(['-e',field])
    with log_path.open('w',encoding='utf-8') as err:
        proc = subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=err,text=True,encoding='utf-8',errors='replace')
        try:
            for line in proc.stdout:
                vals = line.rstrip('\r\n').split('\t')
                if len(vals)!=len(active):
                    raise ValueError('Unexpected TShark field output; see capture.log.')
                row = dict(zip((k for k,_ in active),vals))
                row['scenario']='live'
                yield row
            if proc.wait()!=0:
                raise ValueError(f'TShark stopped with an error. See {log_path}')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
            proc.stdout.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--interface',required=True,choices=['wlan2'],help='Existing passive monitor interface in the virtual lab')
    p.add_argument('--duration',type=int,help='Optional capture duration in seconds')
    a=p.parse_args()
    if a.duration is not None and a.duration<=0:
        p.error('--duration must be positive')
    config=json.loads((ROOT/'config/detection.json').read_text())
    window=config['window_ms']; burst=config['burst']
    out=ROOT/'results'/('live_v2_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True)
    events=[]; counts=Counter(); frame_counts=Counter(); rows_seen=0; status='completed'
    engine=StreamingDetector(window,burst); current=None; stream=None
    print(f'[START] Passive capture on {a.interface}',flush=True)
    print(f'[OUTPUT] {out}',flush=True)
    print('[INFO] No frames will be transmitted. Ctrl+C stops observation.',flush=True)
    with (out/'features.csv').open('w',newline='',encoding='utf-8') as ff, (out/'detection.csv').open('w',newline='',encoding='utf-8') as df:
        fw=csv.DictWriter(ff,fieldnames=COLUMNS); fw.writeheader(); ff.flush()
        dw=csv.DictWriter(df,fieldnames=V2_OUTPUT); dw.writeheader(); df.flush()
        def emit(items):
            for item in items:
                dw.writerow(item); df.flush(); events.append(item); counts[item['decision']]+=1
                print(f"[{item['decision'].upper()}] frame={item['deauth_frame']} evidence={item['evidence_frame'] or '-'}",flush=True)
        try:
            stream=capture_rows(a.interface,a.duration,out/'capture.log')
            for row in stream:
                if current is not None and current!=row['scenario']:
                    emit(engine.finish()); engine=StreamingDetector(window,burst)
                current=row['scenario']
                fw.writerow(row); ff.flush(); rows_seen+=1
                subtype=numeric(row.get('subtype')); msg=numeric(row.get('eapol_msg'))
                category={11:'authentication',0:'association_request',1:'association_response',2:'reassociation_request',3:'reassociation_response',12:'deauthentication',10:'disassociation'}.get(subtype,'other')
                if msg in (1,2,3,4): category=f'eapol_m{msg}'
                frame_counts[category]+=1
                emit(engine.feed(row))
                if rows_seen%100==0:
                    print(f'[MONITOR] decoded frames={rows_seen} | suspicious={counts["suspicious"]}',flush=True)
        except KeyboardInterrupt:
            status='stopped_by_user'
            print('\n[STOP] User stopped observation.',flush=True)
        except (ValueError,OSError,subprocess.SubprocessError,ArithmeticError) as e:
            status='error'; print(f'[ERROR] {e}',file=sys.stderr,flush=True)
        finally:
            if stream is not None:
                stream.close()
            emit(engine.finish(complete=status!='error'))
    metrics=None
    summary={'mode':'passive_live','status':status,'decoded_frames':rows_seen,
             'window_ms':window,'version':'v2','counts':dict(counts),'frame_counts':dict(frame_counts),'metrics':metrics,'recovery_measured':False}
    (out/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    (out/'recovery_advice.json').write_text(json.dumps(recommendations(events),indent=2),encoding='utf-8')
    render(events,metrics,out/'report.html',window,live=True)
    print(json.dumps(summary,indent=2)); print('Report:',out/'report.html')
    if not rows_seen:
        print('[WARNING] No decoded wireless frames; verify capture, permissions and lab state.',file=sys.stderr)
    return 1 if status=='error' else 0


if __name__=='__main__':
    try:
        sys.exit(main())
    except (ValueError,OSError,subprocess.SubprocessError) as e:
        sys.exit(str(e))
