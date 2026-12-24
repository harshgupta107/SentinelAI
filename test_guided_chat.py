import unittest
from guided_chat import respond
class ChatTests(unittest.TestCase):
 def test_guided(self):
    calls=[]
    s=None
    for q in ['mera app band ho raha hai','connection issue','timeout']:
        _,h,s=respond(q,None,s,calls.append)
    self.assertEqual(calls,[])
    self.assertIn('Haan',h[-1]['content'])
    respond('haan',None,s,lambda q: calls.append(q) or 'report')
    self.assertEqual(calls,['socket connection timed out'])
 def test_hindi(self):
    self.assertIn('हाँ',respond('टाइमआउट',None,None,None)[1][-1]['content'])
 def test_isolation(self):
    s=respond('TLB',None,None,None)[2]
    _,h,s=respond('timeout',b'OK\nERROR timed out\nOK',s,None)
    self.assertEqual(len(h),2)
    self.assertIn('L2',h[-1]['content'])
    self.assertNotIn('L1',h[-1]['content'])
    self.assertIsNone(s['pending'])
 def test_file(self):
    for data in [b'',b'a'*1048577,b'\xff',b'\0']:
        self.assertIn('UTF-8',respond('show',data,None,None)[1][-1]['content'])

class ThermalTests(unittest.TestCase):
 def test_heat(self):
    _,h,s=respond('my system is overheating',None,None,None)
    self.assertIn('idle',h[-1]['content'])
    self.assertIsNone(s['pending'])
    self.assertIn('temperature log',respond('under load',None,s,None)[1][-1]['content'])
 def test_upload(self):
    self.assertIn('L2',respond('overheating',b'ok\nthermal warning',None,None)[1][-1]['content'])


class BootTests(unittest.TestCase):
 def test_boot(self):
    _,h,s=respond('my system is not starting',None,None,None)
    self.assertIn('power button',h[-1]['content'])
    for q,expected in [('no lights','outlet'),('black screen','manufacturer'),('stuck on Windows logo','stop code')]:
        self.assertIn(expected,respond(q,None,s.copy(),None)[1][-1]['content'])
 def test_boot_log(self):
    self.assertIn('L2',respond('boot',b'ok\nKernel-Power 41',None,None)[1][-1]['content'])
 def test_app(self):
    self.assertNotIn('power button',respond('my app is not starting',None,None,None)[1][-1]['content'])

class ScanTests(unittest.TestCase):
 def test_scan(self):
    import pandas as pd
    df=pd.DataFrame(dict(Level=['FATAL','ERROR','INFO','WARNING','SEVERE'],EventId=['A','A','B','B','C'],EventTemplate=['test']*5))
    for msg in ['find errors','show all errors','now find errors','scan logs']:
        _,h,s=respond(msg,None,None,None,df)
        self.assertIn('3 error-level',h[-1]['content'])
        self.assertIsNone(s['pending'])
 def test_scan_upload(self):
    _,h,s=respond('find errors',b'OK\nERROR abc\nFATAL def',None,None)
    self.assertIn('L2',h[-1]['content'])
    self.assertNotIn('BGL',h[-1]['content'])

class MemoryScanTests(unittest.TestCase):
 def test_grouped(self):
    import pandas as pd
    from memory_scan import broad_memory
    frame=pd.DataFrame(dict(Content=['data TLB error interrupt','total of 20 ddr error(s) detected and corrected','0 calls for correctable ddr'],EventId=['E55','E119','E7'],Node=['N1','N2','N2'],Level=['FATAL','INFO','INFO']))
    reply=respond('memory error',None,None,None,frame)[1][-1]['content']
    self.assertIn('2 matching log records',reply)
    self.assertIn('E119 messages = 20',reply)
    self.assertNotIn('E7 |',reply)
    self.assertFalse(broad_memory('memory translation error'))
    self.assertFalse(broad_memory('DDR memory errors'))
 def test_upload_only(self):
    reply=respond('memory error',b'network error\nRAM failure',None,None)[1][-1]['content']
    self.assertIn('L2',reply)
    self.assertNotIn('L1',reply)
    self.assertNotIn('BGL',reply)
