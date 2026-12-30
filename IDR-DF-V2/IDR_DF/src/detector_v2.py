#!/usr/bin/env python3
"""Experimental defensive burst indicator shared by offline and passive live analysis.
No network access or transmission. Ground truth is never used for detection.
"""
import csv
from collections import defaultdict, deque
from decimal import Decimal
from pathlib import Path

from temporal_rules import OUTPUT, mac, usable

V2_OUTPUT = OUTPUT + ['temporal_decision', 'temporal_explanation', 'burst_indicator']


class BurstIndicator:
    def __init__(self, limit=20, seconds=1):
        self.interval = Decimal(str(seconds))
        if not isinstance(limit, int) or limit < 2 or not self.interval.is_finite() or self.interval <= 0:
            raise ValueError('Invalid burst indicator settings')
        self.limit = limit
        self.recent = defaultdict(lambda: deque(maxlen=limit))

    def observe(self, scenario, timestamp, bssid):
        t = Decimal(str(timestamp))
        if not t.is_finite():
            raise ValueError('Invalid timestamp')
        bssid = mac(bssid)
        if not usable(bssid):
            return 'not_available'
        q = self.recent[(scenario, bssid)]
        if q and t < q[-1]:
            raise ValueError('Out-of-order event timestamp')
        while q and t - q[0] >= self.interval:
            q.popleft()
        q.append(t)
        return 'yes' if len(q) >= self.limit else 'no'


def apply_indicator(event, indicator):
    row = dict(event)
    row['temporal_decision'] = row['decision']
    row['temporal_explanation'] = row['explanation']
    row['burst_indicator'] = indicator
    if indicator == 'yes' and row['decision'] != 'suspicious':
        row['decision'] = 'suspicious'
        row['explanation'] = ('Elevated deauthentication activity; requires review. Temporal rule: '
                              + row['temporal_explanation'])
    return row


def augment_events(events, limit=20, seconds=1):
    indicator = BurstIndicator(limit, seconds)
    rows = sorted(events, key=lambda r: (r['scenario'], Decimal(r['time']), int(r['deauth_frame'])))
    return [apply_indicator(r, indicator.observe(r['scenario'], r['time'], r['bssid'])) for r in rows]


def write_events(path, events, fields=V2_OUTPUT):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(events)

