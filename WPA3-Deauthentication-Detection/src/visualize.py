#!/usr/bin/env python3
"""Render an offline HTML report with escaped data and no network dependencies."""
from html import escape
from collections import Counter

def render(events, metrics, output, window_ms, live=False):
    counts=Counter(r['decision'] for r in events)
    title='Passive live observation — alerts are heuristic' if live else 'Offline capture analysis — alerts are heuristic'
    summary=''.join(f'<div class="tile"><span>{escape(k)}</span><b>{counts[k]}</b></div>' for k in ('suspicious','no_anomaly','insufficient_context'))
    cols=['scenario','deauth_frame','src','dst','decision','evidence_type','delta_ms','explanation']
    cols += ['temporal_decision','burst_indicator']
    head=''.join(f'<th>{escape(c)}</th>' for c in cols)
    body=''.join('<tr>'+''.join(f'<td>{escape(str(r.get(c,"")))}</td>' for c in cols)+'</tr>' for r in events[:500])
    scores=''.join(f'<tr><td>{escape(k)}</td><td>{escape("N/A" if v is None else str(round(v,4)) if isinstance(v,float) else str(v))}</td></tr>' for k,v in (metrics or {}).items())
    output.write_text(f'''<!doctype html><html lang="en"><meta charset="utf-8"><title>IDR-DF offline report</title><style>body{{font:16px system-ui;margin:3rem auto;max-width:1100px;padding:0 1rem;color:#1b2635}}h1{{color:#193950}}.tiles{{display:flex;gap:1rem;flex-wrap:wrap}}.tile{{border:1px solid #bbb;border-radius:8px;padding:1rem;min-width:150px}}b{{display:block;font-size:2rem}}table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{padding:8px;border:1px solid #ddd;text-align:left;overflow-wrap:anywhere}}th{{background:#e7edf1}}.scroll{{overflow-x:auto}}small{{color:#555}}</style><h1>IDR-DF V2 | {'Live detection' if live else 'Offline detection'}</h1><p><strong>{escape(title)}</strong></p><p>Observation window: {window_ms} ms. Suspicious does not establish sender identity. No anomaly does not prove safety. No packets are transmitted.</p><div class="tiles">{summary}</div><h2>Event details</h2><p>Showing up to 500 events. Full records: detection.csv.</p><div class="scroll"><table><tr>{head}</tr>{body}</table></div><h2>Evaluation</h2>{('<table>'+scores+'</table>') if metrics is not None else '<p>No independent ground-truth labels supplied; accuracy and false positive rate are not measured.</p>'}<h2>Recovery</h2><p>Recommendations only; recovery time has not been measured.</p></html>''',encoding='utf-8')
