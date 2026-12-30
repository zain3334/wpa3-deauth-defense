import sys, unittest, tempfile, csv
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from temporal_rules import detect
from detector_v2 import augment_events, BurstIndicator, write_events
from live_detection import StreamingDetector

class V2Tests(unittest.TestCase):
    def test_shared_results(self):
        rows = [dict(scenario='test',frame=str(i+1),time=str(i/10),src='02:00:00:00:00:01',dst='02:00:00:00:00:02',bssid='02:00:00:00:00:01',subtype='12') for i in range(5)]
        rows.append(dict(rows[-1],frame='6',time='2',subtype='8'))
        offline = augment_events(detect(rows),limit=3,seconds=1)
        engine=StreamingDetector(500,{'limit':3,'seconds':1})
        live=[]
        for row in rows: live.extend(engine.feed(row))
        live.extend(engine.finish())
        key=lambda r:int(r['deauth_frame'])
        fields=lambda r:(r['deauth_frame'],r['temporal_decision'],r['decision'],r['burst_indicator'])
        self.assertEqual(list(map(fields,sorted(offline,key=key))),list(map(fields,sorted(live,key=key))))
        self.assertEqual(sum(r['decision']=='suspicious' for r in offline),3)
        self.assertEqual(sum(r['temporal_decision']=='suspicious' for r in offline),0)

    def test_missing_context(self):
        indicator=BurstIndicator(3,1)
        self.assertEqual(indicator.observe('test','1',''),'not_available')
        self.assertEqual(indicator.observe('test','2','ff:ff:ff:ff:ff:ff'),'not_available')

    def test_temporal_input_preserved(self):
        rows=[dict(scenario='test',frame='1',time='1',src='02:00:00:00:00:01',dst='02:00:00:00:00:02',bssid='02:00:00:00:00:01',subtype='12')]
        baseline=detect(rows)
        before=[dict(r) for r in baseline]
        result=augment_events(baseline)
        self.assertEqual(baseline,before)
        self.assertEqual(result[0]['temporal_decision'],'insufficient_context')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'out.csv'; write_events(path,result)
            with path.open() as f: self.assertEqual(next(csv.DictReader(f))['decision'],'insufficient_context')
