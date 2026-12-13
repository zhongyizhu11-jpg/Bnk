"""Real sing-box loopback only. No Panabit session, external routes or DNS."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import unittest

import gateway
import panel

LOCAL='127.0.0.1'


class Loopback(unittest.TestCase):
    def test_quality_switch(self):
        import relay
        if 'with_clash_api' not in subprocess.check_output([os.environ['SING_BOX'],'version'],text=True):
            self.skipTest('requires sing-box with_clash_api')
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        def port():
            with socket.socket() as s:
                s.bind((LOCAL,0))
                return s.getsockname()[1]
        lines={}
        for name in ('iwan0','iwan1'):
            node,cfg=gateway.pair(LOCAL,LOCAL,name,port())
            lines[name]=dict(node=node,inbound=cfg['inbounds'][0])
        u=relay.build(dict(uid='alice',port=port(),control=port(),paths=list(lines),rules='',mode='quality',final='AUTO'),lines)
        self.start_core(u['config'],u['node']['port'])
        watch=relay.Watch(u)
        for _ in range(100):
            try:
                if relay.sample(u,0)['selected']=='iwan0':
                    break
            except ConnectionRefusedError:
                pass
            time.sleep(.03)
        else:
            self.fail('controller did not start')
        watch.update(dict(iwan0=110,iwan1=90),190)
        self.assertEqual(watch.selected,'iwan0')
        watch.update(dict(iwan0=0,iwan1=70),250)
        self.assertEqual(watch.selected,'iwan0')
        watch.update(dict(iwan0=0,iwan1=60),310)
        self.assertEqual(relay.sample(u,0)['selected'],'iwan1')
        watch.update(dict(iwan0=1,iwan1=120),350)
        self.assertEqual(watch.selected,'iwan1')
        self.assertEqual(watch.report['iwan0']['failed'],2)
    def test_accounting(self):
        import relay
        if 'with_clash_api' not in subprocess.check_output([os.environ['SING_BOX'],'version'],text=True):
            self.skipTest('requires sing-box with_clash_api')
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        def port():
            with socket.socket() as s:
                s.bind((LOCAL,0))
                return s.getsockname()[1]
        entry,client,frontend,control=port(),port(),port(),port()
        node,cfg=gateway.pair(LOCAL,LOCAL,'iwan0',entry)
        cfg['route']['rules']=[]
        cfg['outbounds'][0]['bind_interface']='lo'
        self.start_core(cfg,entry)
        u=relay.build(dict(uid='alice',port=frontend,control=control,paths=['iwan0'],rules='',final='iwan0'),
                      {'iwan0':dict(node=node,inbound=cfg['inbounds'][0])})
        self.start_core(u['config'],frontend)
        with socket.socket() as tcp:
            tcp.bind((LOCAL,0))
            tcp.listen()
            tcp.settimeout(4)
            local=dict(type='direct',listen=LOCAL,listen_port=client,override_address=LOCAL,override_port=tcp.getsockname()[1])
            upstream=dict(type='shadowsocks',server=LOCAL,server_port=frontend,method=node['cipher'],password=u['node']['password'])
            self.start_core(dict(log={'disabled':True},inbounds=[local],outbounds=[upstream]),client)
            tcp.accept()[0].close()
            with socket.create_connection((LOCAL,client),timeout=4) as c:
                c.sendall(b'accounting')
                with tcp.accept()[0] as conn:
                    conn.settimeout(4)
                    self.assertEqual(conn.recv(10,socket.MSG_WAITALL),b'accounting')
                    conn.sendall(b'ok')
                    self.assertEqual(c.recv(2,socket.MSG_WAITALL),b'ok')
                    time.sleep(.2)
                    stats=relay.sample(u,0)
                    self.assertGreater(stats['used'],0)
                    self.assertGreater(stats['connections'],0)

    def test_distinct_landing_addresses(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tcp=socket.socket()
        self.addCleanup(tcp.close)
        tcp.bind((LOCAL,0))
        tcp.listen()
        tcp.settimeout(4)
        target=tcp.getsockname()[1]
        udp=socket.socket(type=socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind((LOCAL,target))
        udp.settimeout(4)
        def port():
            with socket.socket() as s:
                s.bind((LOCAL,0))
                return s.getsockname()[1]
        entry=port()
        node,cfg=gateway.pair(LOCAL,LOCAL,'lo',entry)
        cfg['route']['rules']=[]
        for tag,source in [('exit','127.0.0.2'),('exit-b','127.0.0.3')]:
            key=secrets.token_urlsafe(32)
            dest=port()
            inbound=dict(type='shadowsocks',listen=LOCAL,listen_port=dest,method=node['cipher'],password=key)
            self.start_core(dict(log={'disabled':True},inbounds=[inbound],
                                 outbounds=[dict(type='direct',inet4_bind_address=source)]),dest)
            cfg['outbounds'].append(dict(tag=tag,type='shadowsocks',server=LOCAL,server_port=dest,
                                         method=node['cipher'],password=key,detour='via-iwan'))
        cfg['route']['final']='exit'
        panel.split(cfg,dict(youtube='exit-b',media='exit',udp='exit-b'))
        self.start_core(cfg,entry)
        client=port()
        local=dict(type='direct',listen=LOCAL,listen_port=client,override_address=LOCAL,override_port=target)
        upstream=dict(type='shadowsocks',server=LOCAL,server_port=entry,method=node['cipher'],password=node['password'])
        self.start_core(dict(log={'disabled':True},inbounds=[local],outbounds=[upstream]),client)
        # Ignore the empty readiness connection if forwarded.
        for domain,expected in [('www.youtube.com','127.0.0.3'),('netflix.com','127.0.0.2'),
                                ('example.org','127.0.0.2')]:
            with socket.create_connection((LOCAL,client),timeout=4) as c:
                data=f'GET / HTTP/1.1\r\nHost: {domain}\r\n\r\n'.encode()
                c.sendall(data)
                for _ in range(2):
                    conn,peer=tcp.accept()
                    with conn:
                        conn.settimeout(4)
                        payload=conn.recv(len(data),socket.MSG_WAITALL)
                        if payload:
                            self.assertEqual(payload,data)
                            self.assertEqual(peer[0],expected)
                            conn.sendall(b'ok')
                            break
                self.assertEqual(c.recv(2,socket.MSG_WAITALL),b'ok')
        with socket.socket(type=socket.SOCK_DGRAM) as u:
            u.settimeout(4)
            u.sendto(b'probe',(LOCAL,client))
            msg,peer=udp.recvfrom(64)
            self.assertEqual(peer[0],'127.0.0.3')
            udp.sendto(msg,peer)
            self.assertEqual(u.recv(64),b'probe')

    def start_core(self,config,port):
        path=Path(self.tmp.name)/f'{port}.json'
        gateway.save(path,json.dumps(config))
        proc=subprocess.Popen([os.environ['SING_BOX'],'run','-c',path])
        self.addCleanup(gateway.terminate,proc)
        for _ in range(100):
            self.assertIsNone(proc.poll())
            try:
                with socket.create_connection((LOCAL,port),timeout=.1):
                    return proc
            except OSError:
                time.sleep(.03)
        self.fail('sing-box did not listen')

    def test_tcp_udp_and_no_bypass(self):
        self.exercise(False)

    def test_one_node_udp_split(self):
        self.exercise(True)

    def exercise(self,split):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Reserve both transports until ports are assigned.
        sockets=[]
        for _ in range(6):
            tcp=socket.socket()
            udp=socket.socket(type=socket.SOCK_DGRAM)
            self.addCleanup(tcp.close)
            self.addCleanup(udp.close)
            tcp.bind((LOCAL,0))
            udp.bind(tcp.getsockname())
            sockets.append((tcp,udp))
        client,entry,exit_port,extra,second,target=[pair[0].getsockname()[1] for pair in sockets]
        tcp,udp=sockets.pop()
        tcp.listen()
        for a,b in sockets:
            a.close()
            b.close()
        node,cfg=gateway.pair(LOCAL,LOCAL,'lo',entry)
        method=node['cipher']
        key=secrets.token_urlsafe(32)
        landing=dict(type='shadowsocks',listen=LOCAL,listen_port=exit_port,method=method,password=key)
        proc=self.start_core(dict(log={'disabled':True},inbounds=[landing],outbounds=[dict(type='direct')]),exit_port)
        # Only this fixture permits private destinations and a local landing.
        cfg['route']['rules']=[]
        panel.set_exit(cfg,dict(type='shadowsocks',tag='exit',server=LOCAL,server_port=exit_port,
                               method=method,password=key,detour='via-iwan'),[])
        panel.dedicated(cfg,extra)
        if split:
            panel.split(cfg,{'udp':'via-iwan'})
        self.start_core(cfg,entry)
        local=dict(type='direct',listen=LOCAL,listen_port=client,override_address=LOCAL,override_port=target)
        upstream=dict(type='shadowsocks',server=LOCAL,server_port=entry,method=method,password=node['password'])
        self.start_core(dict(log={'disabled':True},inbounds=[local],outbounds=[upstream]),client)
        # The client readiness connection is forwarded by the direct inbound.
        tcp.settimeout(3)
        tcp.accept()[0].close()
        for step in ('chain','offline','dedicated'):
            healthy=step!='offline'
            if step=='offline':
                gateway.terminate(proc)
            if step=='dedicated':
                client=second
                local['listen_port']=second
                upstream.update(server_port=extra,password=cfg['inbounds'][1]['password'])
                self.start_core(dict(log={'disabled':True},inbounds=[local],outbounds=[upstream]),second)
                tcp.settimeout(3)
                tcp.accept()[0].close()
            tcp.settimeout(3 if healthy else .6)
            udp.settimeout(3 if healthy else .6)
            with socket.create_connection((LOCAL,client),timeout=3) as c:
                c.sendall(b'hello')
                if healthy:
                    with tcp.accept()[0] as conn:
                        conn.settimeout(3)
                        self.assertEqual(conn.recv(5,socket.MSG_WAITALL),b'hello')
                        conn.sendall(b'world')
                        self.assertEqual(c.recv(5,socket.MSG_WAITALL),b'world')
                else:
                    with self.assertRaises(socket.timeout):
                        tcp.accept()
            with socket.socket(type=socket.SOCK_DGRAM) as u:
                u.settimeout(3)
                u.sendto(b'probe',(LOCAL,client))
                if healthy or split:
                    msg,peer=udp.recvfrom(64)
                    self.assertEqual(msg,b'probe')
                    udp.sendto(b'reply',peer)
                    self.assertEqual(u.recv(64),b'reply')
                else:
                    with self.assertRaises(socket.timeout):
                        udp.recvfrom(64)


if __name__=='__main__':
    unittest.main()
