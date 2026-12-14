import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch,Mock
import subprocess
import base64
import panel
import policytools as p
from test_gateway import SAMPLE


class Acceptance(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.sb=os.environ['SING_BOX']
        for context in (patch('panel.status',return_value='inactive'),patch('policytools.SETS',self.root/'sets')):
            context.start()
            self.addCleanup(context.stop)
        self.s=panel.Store(self.root/'private',self.sb)
        self.s.act('create',dict(SAMPLE,public='203.0.113.8',listen='127.0.0.1'))
        self.base=dict(kind='trojan',host='8.8.8.8',sni='example.org',exit_port=443,secret='no-real-secret')
        self.call('egress',**self.base)
        self.call('pool',**dict(self.base,title='second',host='8.8.4.4'))
        self.tag=self.line()['pool'][1]['tag']

    def line(self):
        return self.s.act('state',{})['lines'][0]

    def call(self,op,**kw):
        return self.s.act(op,dict(name='iwan0',**kw))

    def test_detours(self):
        self.call('hops',hops={'exit':self.tag})
        self.call('monitor',control_port='auto')
        self.call('split',custom='DOMAIN,example.org,exit',policy={'youtube':self.tag})
        self.assertEqual(panel.landings(self.s.deployed('iwan0'))['exit']['detour'],self.tag)
        before=self.s.deployed('iwan0')
        for paths in [{'exit':'exit'},{'exit':self.tag,self.tag:'exit'},{'exit':'other'}]:
            with self.assertRaises(ValueError):
                self.call('hops',hops=paths)
        self.assertEqual(before,self.s.deployed('iwan0'))
        self.call('hops',hops={})
        self.assertEqual(panel.landings(self.s.deployed('iwan0'))['exit']['detour'],'via-iwan')

    def test_protocols(self):
        keyfile=self.root/'key'
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',keyfile],check=True)
        key=' '.join(keyfile.with_suffix('.pub').read_text().split()[:2])
        uid='782fbf2c-cc5c-4b16-a280-b8f152559855'
        for kind,extra in [('socks4',{}),('socks5',{}),('http',{}),('https',{}),('ssh',{'host_key':key}),
            ('tuic',{'uuid':uid}),('vmess',dict(secret=uid,security='auto',aid=0)),
            ('hysteria',dict(up='12',down=12)),('hysteria2',{}),('anytls',{})]:
            with self.subTest(kind=kind):
                self.call('pool',**dict(self.base,kind=kind,user='guest',target=self.tag,title='second',**extra))
                self.assertEqual(self.line()['pool'][1]['kind'],kind)
                self.assertNotIn(self.base['secret'],str(self.line()))
                if kind in ('socks4','http','https','ssh'):
                    with self.assertRaises(ValueError):
                        self.call('hops',hops={'exit':self.tag})
                    with self.assertRaises(ValueError):
                        self.call('split',custom='',policy={'udp':self.tag})
        self.call('import',text='https://account:pass@9.9.9.9:443?sni=example.org#test')
        self.assertEqual(self.line()['pool'][-1]['kind'],'https')

    def test_resolver(self):
        d=dict(type='https',server='1.1.1.1',port=443,sni='dns.example.org',hosts='cdn.example.org 9.9.9.9',
               secondary=dict(type='tls',server='8.8.8.8',port=853,sni='dns.google',suffix='example.org test.example.net'))
        self.call('dns',resolver=d)
        self.assertEqual(self.line()['resolver']['hosts'],d['hosts'])
        cfg=self.s.config('iwan0')
        self.assertNotIn('server',next(r for r in cfg['route']['rules'] if r['action']=='resolve'))
        self.assertEqual([r['server'] for r in cfg['dns']['rules']],['static','regional'])
        with self.assertRaises(ValueError):
            self.call('dns',resolver=dict(d,hosts='x.example.org 127.0.0.1'))
        self.call('dns',resolver=dict(d,hosts='',secondary=None))
        self.assertEqual(self.s.config('iwan0')['route']['rules'][0]['server'],'secure')

    def test_set_and_preview(self):
        file=self.root/'domains.txt'
        file.write_text('DOMAIN-SUFFIX,example.org\nDOMAIN,another.example.com\n')
        digest=p.install_set('geosite-media',file,self.sb)
        p.install_set('public',p.SETS/(digest+'.srs'),self.sb)
        text='GEOSITE,media,exit\nDOMAIN-REGEX,^test[0-9]+,REJECT\nNETWORK,tcp,via-iwan'
        self.call('split',policy={},custom=text)
        self.assertEqual(self.line()['sets'],['geosite-media'])
        r=self.call('inspect-rules',custom=text,domain='test2.example.org',network='tcp')
        self.assertEqual([x['line'] for x in r['matches']],[1,2,3])
        file.write_text('DOMAIN-SUFFIX,new.example.org\n')
        fresh=p.install_set('geosite-media',file,self.sb)
        def active():
            return Path(self.s.deployed('iwan0')['route']['rule_set'][0]['path']).stem
        self.call('monitor',control_port='auto')
        self.assertEqual(active(),digest)
        self.call('rebind')
        self.assertEqual(active(),fresh)
        self.call('preset-save',key='方案1')
        self.assertEqual(self.call('preset-read',key='方案1')['custom'],text)
        self.call('preset-remove',key='方案1')
        with self.assertRaises(ValueError):
            self.call('split',policy={},custom='GEOIP,missing,exit')
        r=self.call('inspect-rules',custom='DOMAIN-SUFFIX,example.org,exit\nDOMAIN,x.example.org,exit\nDOMAIN,x.example.org,REJECT\nBAD')
        self.assertEqual(len(r['warnings']),3)
        self.call('split',policy={},custom='')
        self.assertFalse(self.line()['sets'])

    def test_source(self):
        self.call('source',url='https://feed.example.org/secret-token')
        self.assertTrue(self.line()['source'])
        self.assertNotIn('secret-token',str(self.line()))
        with self.assertRaises(ValueError):
            self.call('source',url='http://example.org/')
        self.call('source',url='')
        self.assertFalse(self.line()['source'])

    def test_rollback_running(self):
        before=self.s.deployed('iwan0')
        with patch('panel.status',return_value='active'),patch('panel.service',return_value=Mock(returncode=1)) as service:
            with self.assertRaises(ValueError):
                self.call('split',policy={'game':'exit'},custom='',restart=True)
            self.assertEqual(service.call_count,2)
        self.assertEqual(before,self.s.deployed('iwan0'))
        self.assertEqual(self.line()['policy'],{})

    def test_source_binding_and_scope(self):
        import ops,socket
        import hashlib
        previous='https://feed.example.org/original'
        self.call('source',url='https://feed.example.org/replacement')
        with self.assertRaisesRegex(ValueError,'来源已变更'):
            self.call('sync',text='trojan://hidden@8.8.8.8:8443?sni=example.org#first',
                      source_id=hashlib.sha256(previous.encode()).hexdigest())
        for addr in ('127.0.0.1','10.2.3.4','169.254.169.254','::1','::ffff:127.0.0.1'):
            with patch('socket.getaddrinfo',return_value=[(socket.AF_INET,1,6,'',(addr,443))]),self.assertRaises(ValueError):
                ops.fetch(previous)
        with self.assertRaises(ValueError):
            self.s.act('maintenance',dict(action='run'))
        with self.assertRaises(ValueError):
            panel.maintenance('restart')

    def test_set_update_versions(self):
        import hashlib
        path=self.root/'public.txt'
        path.write_text('DOMAIN,one.example.org\n')
        a=p.install_set('alpha',path,self.sb)
        p.install_set('beta',path,self.sb)
        self.call('split',custom='RULE-SET,alpha,exit\nRULE-SET,beta,REJECT',policy={})
        path.write_text('DOMAIN,two.example.org\n')
        b=p.install_set('beta',path,self.sb)
        url='https://feed.example.org/public'
        self.call('set-feed',tag='alpha',url=url)
        args=dict(tag='alpha',source_id=hashlib.sha256(url.encode()).hexdigest(),digest=b)
        with self.assertRaises(ValueError):
            self.call('set-apply',**dict(args,source_id='stale'))
        self.assertEqual(self.call('set-apply',**args)['added'],1)
        self.assertEqual(self.call('set-apply',**args)['added'],0)
        self.assertEqual([Path(x['path']).stem for x in self.s.deployed('iwan0')['route']['rule_set']],[b,a])
