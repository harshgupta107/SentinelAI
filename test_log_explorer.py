import unittest
from log_explorer import explore, MODES, category
class TestExplorer(unittest.TestCase):
    def test_research(self):
        self.assertEqual(category("CUDA out of memory"),"GPU memory")
        self.assertEqual(category("loss = NaN"),"Numerical stability")
        self.assertEqual(category("shape mismatch"),"Data and tensors")
    def test_upload(self):
        status,rows=explore(None,b"INFO healthy\nERROR SQLSTATE deadlock\nWARN slow\nCUDA out of memory",MODES[3])
        self.assertEqual(sum(r[3] for r in rows),3)
        self.assertNotIn("BGL",status)
        self.assertEqual(len(explore(None,b'INFO healthy',MODES[1])[1]),0)
    def test_unknown(self):
        self.assertEqual(explore(None,b'custom event')[1][0][1],'Other')
    def test_reject(self):
        for blob in (b'',b'\xff',b'\0',b'a'*1048577):
            self.assertEqual(explore(None,blob)[1],[])
    def test_filter(self):
        self.assertEqual(explore(None,b'ERROR timeout\nERROR database',area='Network')[1][0][3],1)
        self.assertEqual(explore(None,b'ERROR timeout',term='.*')[1],[])
