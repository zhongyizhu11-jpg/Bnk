"""Integration suite with the real iwan-engine and only local encrypted hops."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
from contextlib import ExitStack
from unittest.mock import patch

import gateway as g
import panel
import test_chain
from test_gateway import SAMPLE

LOCAL='127.0.0.1'
ENGINE=os.getenv('IWAN_ENGINE')

def port():
    with socket.socket() as s:
        s.bind((LOCAL,0))
        return s.getsockname()[1]


@unittest.skipUnless(ENGINE,'set IWAN_ENGINE to the compiled scheduler')
class Integration(unittest.TestCase):
    def test_config(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'ENGINE',Path(ENGINE)),patch.object(panel,'status',return_value='inactive'):
            s=panel.Store(Path(tmp)/'state',os.environ['SING_BOX'])
            s.act('create',dict(SAMPLE,listen=LOCAL,public='203.0.113.1'))
            def act(op,**d):
                return s.act(op,dict(name='iwan0',**d))
            creds=dict(kind='trojan',secret='test-only',exit_port=443,sni='example.org')
            act('egress',host='8.8.8.8',**creds)
            act('pool',host='8.8.4.4',title='test',**creds)
            baseline=s.config('iwan0')
            for d in [dict(tcp=19,udp=1),dict(tcp=0,udp=1,weights={'exit':0}),dict(tcp=0,udp=1,quality=[0]*4)]:
                with self.assertRaises(ValueError):act('balance',balance=d)
            act('balance',balance=dict(tcp=2,udp=11,weights={'exit':3}))
            group=s.deployed('iwan0')['outbounds'][-1]
            self.assertEqual(group['weights'],[3,1])
            self.assertEqual(baseline,s.config('iwan0'))
            act('monitor',control_port='auto')
            act('split',policy={'youtube':'balance','udp':'exit'})
            self.assertEqual(panel.policy(s.config('iwan0')),dict(youtube='balance',udp='exit'))
            with self.assertRaises(ValueError):act('balance',balance=None)
            act('split',policy={})
            act('balance',balance=None)
            act('monitor',control_port='')
            self.assertEqual(s.deployed('iwan0'),baseline)

    def test_restore_scheduled_pool(self):
        import ops
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp)/'gateway'
            for obj,key,value in [(g,'ENGINE',Path(ENGINE)),(g,'ROOT',root),(ops,'KEY',Path(tmp)/'key'),(ops,'DEST',Path(tmp)/'bk')]:
                stack.enter_context(patch.object(obj,key,value))
            stack.enter_context(patch('panel.status',return_value='inactive'))
            s=panel.Store(root,os.environ['SING_BOX'])
            s.act('create',dict(SAMPLE,listen=LOCAL,public='203.0.113.1'))
            for op,host in [('egress','8.8.8.8'),('pool','8.8.4.4')]:
                s.act(op,dict(name='iwan0',kind='trojan',secret='local',exit_port=443,sni='example.org',host=host,title='secondary'))
            s.act('balance',dict(name='iwan0',balance=dict(tcp=8,udp=12)))
            saved=ops.backup()
            old=s.deployed('iwan0')
            s.act('balance',dict(name='iwan0',balance=None))
            with patch('subprocess.check_output',return_value=''),patch('builtins.input',return_value='RESTORE'):
                ops.restore(saved)
            self.assertEqual(s.deployed('iwan0'),old)
            self.assertEqual(s.profiles()['iwan0']['balance']['udp'],12)

    def test_all_paths(self):
        with ExitStack() as stack:
            run=test_chain.Loopback()
            run.tmp=tempfile.TemporaryDirectory()
            stack.callback(run.tmp.cleanup)
            stack.callback(run.doCleanups)
            target=stack.enter_context(socket.socket())
            target.bind((LOCAL,0));target.listen();target.settimeout(4)
            dst=target.getsockname()[1]
            dgram=stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            dgram.bind((LOCAL,dst));dgram.settimeout(4)
            entry=port()
            node,cfg=g.pair(LOCAL,LOCAL,'lo',entry)
            cfg['route']['rules']=[]
            servers=[]
            for tag,ip in [('exit','127.0.0.2'),('exit-b','127.0.0.3')]:
                key=secrets.token_urlsafe(32)
                listen=port()
                ss=dict(type='shadowsocks',method=node['cipher'],password=key)
                receiver=run.start_core(dict(log={'disabled':True},inbounds=[dict(ss,listen=LOCAL,listen_port=listen)],
                    outbounds=[dict(type='direct',inet4_bind_address=ip)]),listen)
                servers.append(receiver)
                cfg['outbounds'].append(dict(ss,tag=tag,server=LOCAL,server_port=listen,detour='via-iwan'))
            cfg['route']['final']='exit'
            for mode in [i for i in range(18) if i!=16]+[16]:
                label=panel.ALGORITHMS[mode]
                with self.subTest(mode=label),ExitStack() as scope:
                    live=panel.compile_live(json.loads(json.dumps(cfg)),dict(tcp=mode,udp=mode,weights={'exit-b':2}))
                    controller=port()
                    live["experimental"]=dict(clash_api=dict(external_controller='127.0.0.1:'+str(controller),secret=secrets.token_urlsafe(36)))
                    src=Path(run.tmp.name)/'engine.json'
                    src.write_text(json.dumps(live))
                    def spawn(binary,config,port):
                        p=subprocess.Popen([binary,'run','-c',config],env=dict(os.environ,RUNTIME_DIRECTORY=run.tmp.name))
                        scope.callback(g.terminate,p)
                        for _ in range(100):
                            self.assertIsNone(p.poll())
                            try:
                                with socket.create_connection((LOCAL,port),timeout=.1):return
                            except OSError:time.sleep(.02)
                        self.fail("timeout")
                    spawn(ENGINE,src,entry)
                    cport=port()
                    client=Path(run.tmp.name)/'client.json'
                    client.write_text(json.dumps(dict(log={'disabled':True},
                        inbounds=[dict(type='direct',listen=LOCAL,listen_port=cport,override_address=LOCAL,override_port=dst)],
                        outbounds=[dict(type='shadowsocks',server=LOCAL,server_port=entry,method=node['cipher'],password=node['password'])])))
                    spawn(os.environ['SING_BOX'],client,cport)
                    peers={'tcp':[],'udp':[]}
                    for i in range(4):
                        msg=f'test-{mode}-{i}'.encode()
                        with socket.create_connection((LOCAL,cport),timeout=5) as c:
                            c.sendall(msg)
                            for _ in range(2):
                                remote,peer=target.accept()
                                with remote:
                                    remote.settimeout(3)
                                    got=remote.recv(len(msg),socket.MSG_WAITALL)
                                    if not got:continue
                                    self.assertEqual(got,msg)
                                    if i==0:
                                        with patch.object(panel,'runtime',return_value=Path(run.tmp.name)/'pool.sock'):
                                            rows=panel.live_action(live,'line-connections',dict(name='iwan0'))['rows']
                                            self.assertTrue(any(r['network']=='tcp' and r['chain'][0]==('exit' if peer[0]=='127.0.0.2' else 'exit-b') for r in rows),rows)
                                    remote.sendall(got)
                                    peers['tcp'].append(peer[0])
                                    break
                            self.assertEqual(c.recv(len(msg),socket.MSG_WAITALL),msg)
                        u=scope.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                        u.settimeout(4);u.sendto(msg,(LOCAL,cport))
                        got,peer=dgram.recvfrom(80)
                        self.assertEqual(msg,got);peers['udp'].append(peer[0])
                        dgram.sendto(got,peer)
                        self.assertEqual(u.recv(80),msg)
                    with socket.socket(socket.AF_UNIX) as c:
                        c.settimeout(2);c.connect(run.tmp.name+'/pool.sock')
                        with c.makefile() as f:report=json.loads(f.readline());f.readline()
                    for proto,seen in peers.items():
                        a,b='127.0.0.2','127.0.0.3'
                        self.assertTrue(set(seen)<={a,b})
                        self.assertGreaterEqual(sum(row['flows'] for row in report[proto]),4)
                        for metric in ['up','down','samples']+(['datagrams_in','datagrams_out'] if proto=='udp' else []):
                            self.assertGreaterEqual(sum(row[metric] for row in report[proto]),4)
                        if mode in [0,1,2,8,9,14,15,17]:self.assertEqual(set(seen),{a,b})
                        if mode in [10,11,12,16]:self.assertEqual(len(set(seen)),1)
                        if mode==16:self.assertEqual(seen,[a]*4)
                    if mode==16:
                        def fail_twice(server):
                            g.terminate(server)
                            for _ in range(2):
                                with socket.create_connection((LOCAL,cport),timeout=3) as c:
                                    c.sendall(b'down')
                                    try:self.assertEqual(c.recv(1),b'')
                                    except ConnectionResetError:pass
                        fail_twice(servers[0])
                        with socket.create_connection((LOCAL,cport),timeout=4) as c:
                            c.sendall(b'backup')
                            conn,peer=target.accept()
                            with conn:
                                self.assertEqual(peer[0],'127.0.0.3')
                                conn.settimeout(3)
                                self.assertEqual(conn.recv(6,socket.MSG_WAITALL),b'backup')
                                conn.sendall(b'ok')
                            self.assertEqual(c.recv(2,socket.MSG_WAITALL),b'ok')
                        fail_twice(servers[1])
                        with socket.create_connection((LOCAL,cport),timeout=3) as c:
                            c.sendall(b'no fallback')
                            try:self.assertEqual(c.recv(1),b'')
                            except ConnectionResetError:pass
                        target.settimeout(.2)
                        with self.assertRaises(socket.timeout):target.accept()
                    print(label,'TCP/UDP OK',flush=True)
