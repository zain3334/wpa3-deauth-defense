#!/usr/bin/env python3
"""Generate abstract CSV records only (no packets, network interfaces or transmission)."""
import csv
from pathlib import Path
from extract_features import COLUMNS

def generate(folder):
    folder=Path(folder);folder.mkdir(parents=True,exist_ok=True)
    rows=[];truth=[]
    a,b,c='02:00:00:00:10:01','02:00:00:00:10:02','02:00:00:00:10:03'
    def scenario(name,kind,delay='0.120',other=False,tail='1.000',label='negative'):
        def row(n,t,sub,msg='',dst=b):
            rows.append(dict(scenario=name,frame=n,time=t,src=a,dst=dst,bssid=a,subtype=sub,protected='',reason='',eapol_msg=msg))
        row(1,'0.000',12)
        if kind=='association': row(2,delay,1,dst=c if other else b)
        if kind=='eapol': row(2,delay,32,1,dst=c if other else b)
        if kind=='eapol2': row(2,delay,32,2)
        row(3,tail,8)
        truth.append(dict(scenario=name,deauth_frame=1,label=label))
    scenario('synthetic_association','association',label='positive')
    scenario('synthetic_eapol_m1','eapol',label='positive')
    scenario('synthetic_boundary','association',delay='0.500',label='positive')
    scenario('synthetic_teardown','none')
    scenario('synthetic_other_client','association',other=True)
    scenario('synthetic_after_window','association',delay='0.750')
    scenario('synthetic_eapol_m2','eapol2')
    scenario('synthetic_truncated','none',tail='0.200',label='unknown')
    for file, data, fields in [('demo_features.csv',rows,COLUMNS),('demo_truth.csv',truth,['scenario','deauth_frame','label'])]:
        with (folder/file).open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(data)
    return folder/'demo_features.csv',folder/'demo_truth.csv'

if __name__=='__main__': print(generate(Path(__file__).resolve().parents[1]/'data'))
