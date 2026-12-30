import unittest, tempfile, csv, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from fixtures import generate
from temporal_rules import run,detect
from evaluate import evaluate
class Test(unittest.TestCase):
    def test_labeled_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            p,t=generate(tmp);out=Path(tmp)/'results.csv';events=run(p,out)
            self.assertEqual([r['decision'] for r in events],['suspicious']*3+['no_anomaly']*4+['insufficient_context'])
            m=evaluate(out,t);self.assertEqual((m['TP'],m['TN'],m['FP'],m['FN'],m['unknown_labels']),(3,4,0,0,1))
    def test_no_rows(self): self.assertEqual(detect([]),[])
    def test_not_ap(self):
        r=dict(frame='1',time='0',src='02:00:00:00:00:02',dst='02:00:00:00:00:01',bssid='02:00:00:00:00:01',subtype='0x0c')
        self.assertEqual(detect([r])[0]['decision'],'insufficient_context')
if __name__=='__main__':unittest.main()
