#!/usr/bin/env python3
"""Read an existing capture using TShark; never capture or transmit traffic."""
import argparse, csv, shutil, subprocess, sys
from pathlib import Path

FIELDS = {
    'frame': ['frame.number'], 'time': ['frame.time_epoch'],
    'src': ['wlan.sa'], 'dst': ['wlan.da', 'wlan.ra'], 'bssid': ['wlan.bssid'],
    'subtype': ['wlan.fc.type_subtype'], 'protected': ['wlan.fc.protected'],
    'reason': ['wlan.fixed.reason_code', 'wlan.fixed.reason', 'wlan_mgt.fixed.reason_code'],
    'eapol_msg': ['wlan_rsna_eapol.keydes.msgnr', 'wlan.rsna.eapol.keydes.msgnr'],
}
COLUMNS = ['scenario'] + list(FIELDS)

def extract(capture, output):
    capture, output = Path(capture), Path(output)
    if not capture.is_file(): raise ValueError(f'Capture not found: {capture}')
    tshark = shutil.which('tshark')
    if not tshark: raise ValueError('TShark is not installed. Install package tshark first.')
    result = subprocess.run([tshark, '-G', 'fields'], capture_output=True, text=True, check=True)
    available = {p[2] for line in result.stdout.splitlines() if (p := line.split('\t'))[0] == 'F' and len(p) > 2}
    chosen = {name: next((f for f in options if f in available), None) for name, options in FIELDS.items()}
    missing = [k for k in ('frame','time','src','dst','bssid','subtype','eapol_msg') if not chosen[k]]
    if missing: raise ValueError('Required dissector fields unavailable: ' + ', '.join(missing))
    active = [(k, v) for k, v in chosen.items() if v]
    # Read all wireless frames so observation coverage includes non-handshake traffic.
    cmd = [tshark, '-n', '-r', str(capture), '-Y', 'wlan', '-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f']
    for _, field in active: cmd.extend(['-e', field])
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_suffix(output.suffix + '.tmp')
    count = 0
    try:
        with tempfile_stderr() as err, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, text=True) as proc, temp.open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS); writer.writeheader()
            for line in proc.stdout:
                vals = line.rstrip('\r\n').split('\t')
                vals += [''] * (len(active)-len(vals))
                row = dict(zip((k for k,_ in active), vals)); row['scenario'] = 'capture'
                writer.writerow(row); count += 1
            if proc.wait():
                err.seek(0); raise ValueError(err.read().decode(errors='replace').strip() or 'TShark failed')
        if not count: raise ValueError('No decoded IEEE 802.11 frames found in capture.')
        temp.replace(output)
    finally:
        temp.unlink(missing_ok=True)
    return count

def tempfile_stderr():
    import tempfile
    return tempfile.TemporaryFile()

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('capture'); p.add_argument('output'); a=p.parse_args()
    try: print(f'Extracted {extract(a.capture,a.output)} wireless rows to {a.output}')
    except (ValueError,OSError,subprocess.SubprocessError) as e: sys.exit(str(e))
