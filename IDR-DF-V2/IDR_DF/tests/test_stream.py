import csv, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from fixtures import generate
from temporal_rules import detect
from live_detection import StreamingDetector

class StreamTests(unittest.TestCase):
    def test_stream_matches_offline_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            source,_=generate(tmp)
            with source.open() as f: rows=list(csv.DictReader(f))
            engine=StreamingDetector(); emitted=[]; current=None
            for row in rows:
                if current is not None and current!=row['scenario']:
                    emitted+=engine.finish(); engine=StreamingDetector()
                current=row['scenario']; emitted+=engine.feed(row)
            emitted+=engine.finish()
            self.assertEqual([(e['scenario'],e['decision']) for e in emitted],[(e['scenario'],e['decision']) for e in detect(rows)])
    def test_incomplete(self):
        engine=StreamingDetector()
        row=dict(frame='1',time='1.0',src='02:00:00:00:00:01',dst='02:00:00:00:00:02',bssid='02:00:00:00:00:01',subtype='12')
        self.assertEqual(engine.feed(row),[])
        self.assertEqual(engine.finish()[0]['decision'],'insufficient_context')
    def test_error_coverage(self):
        engine=StreamingDetector()
        row=dict(frame='1',time='1.0',src='02:00:00:00:00:01',dst='02:00:00:00:00:02',bssid='02:00:00:00:00:01',subtype='12')
        engine.feed(row)
        engine.feed(dict(row,frame='2',time='1.5',subtype='8'))
        self.assertEqual(engine.finish(complete=False)[0]['decision'],'insufficient_context')
if __name__=='__main__': unittest.main()
