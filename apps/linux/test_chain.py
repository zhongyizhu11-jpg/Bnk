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
