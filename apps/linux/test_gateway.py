import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
import yaml
import gateway as g

SAMPLE=dict(name='iwan0',server='192.0.2.1',port='8000',username='demo',
            password='demo-only',mtu='1400',srlinks='100',encrypt='1',listen_port=31080)
ALT=dict(SAMPLE,name='iwan1',server='2001:db8::1',listen_port=31081)

class Gateway(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.dest=Path(self.d.name)/'gateway'

    def generate(self,lines):
        g.generate(self.dest,'203.0.113.1','127.0.0.1',lines,os.environ['SING_BOX'])

    def test_multi(self):
        self.generate([SAMPLE,ALT])
        doc=(self.dest/'Stash.yaml').read_text()
        self.assertNotIn(SAMPLE['password'],doc)
        stash=yaml.safe_load(doc)
        self.assertEqual(len(stash['proxies']),2)
        self.assertEqual(len(stash['proxy-groups']),2)
        self.assertEqual(len(set(n['password'] for n in stash['proxies'])),2)
        for node in stash['proxies']:
            n=node['name']
            server=json.loads((self.dest/(n+'.json')).read_text())
            self.assertEqual(server['inbounds'][0]['password'],node['password'])
            self.assertEqual(server['outbounds'][0]['bind_interface'],n)
            self.assertEqual(server['dns']['servers'][0]['bind_interface'],n)
            self.assertIn('['+n+']',(self.dest/(n+'.conf')).read_text())
        for p in self.dest.iterdir():
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
        with self.assertRaises(ValueError):
            self.generate([ALT])
        self.assertEqual(doc,(self.dest/'Stash.yaml').read_text())

    def test_invalid(self):
        for bad in [dict(ALT,name='iwan0'),dict(ALT,listen_port=31080),dict(ALT,mtu=999),
                    dict(ALT,password='a\nport=2'),dict(ALT,srlinks=0),dict(ALT,name='../x')]:
            with self.assertRaises(ValueError):
                self.generate([SAMPLE,bad])
            self.assertFalse(self.dest.exists())

    def test_interface(self):
        result=[dict(flags=['UP','POINTOPOINT'],addr_info=[dict(scope='global',family='inet',local='192.0.2.7')])]
        with patch.object(g.subprocess,'check_output',return_value=json.dumps(result)):
            self.assertTrue(g.ready('iwan0'))
            self.assertEqual(g.tunnel_ips('iwan0'),['192.0.2.7'])
        self.assertFalse(g.ready('nonexistent0'))

    def test_stop_and_resume(self):
        first,second=Mock(),Mock()
        first.poll.return_value=second.poll.return_value=None
        with patch.object(g,'line_engine',return_value='sing-box'),patch.object(g,'check_config'),patch.object(g.signal,'signal'),patch.object(g,'ready',side_effect=[False,True,False,True]),patch.object(g.subprocess,'Popen',side_effect=[first,second]) as popen,patch.object(g.time,'sleep',side_effect=[None,None,None,KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                g.serve('iwan0','sing-box')
        self.assertEqual(popen.call_count,2)
        first.terminate.assert_called_once()
        second.terminate.assert_called_once()

if __name__=='__main__':
    unittest.main()
