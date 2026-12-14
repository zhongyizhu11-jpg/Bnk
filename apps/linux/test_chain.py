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
    def test_standby(self):
        import relay
        from unittest.mock import patch
        if 'with_clash_api' not in subprocess.check_output([os.environ['SING_BOX'],'version'],text=True):
            self.skipTest('requires sing-box with_clash_api')
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        def port():
            with socket.socket() as sock:
                sock.bind((LOCAL,0))
                return sock.getsockname()[1]
        lines={}
        for key in ('iwan0','iwan1','iwan2'):
            node,cfg=gateway.pair(LOCAL,LOCAL,key,port())
            lines[key]=dict(node=node,inbound=cfg['inbounds'][0])
        args=dict(uid='test',port=port(),control=port(),paths=list(lines),rules='',final='AUTO',
                  mode='standby',primary='iwan1',game='iwan0')
        for invalid in [dict(primary='iwan3'),dict(final='iwan0'),dict(paths=['iwan1'])]:
            with self.assertRaises(ValueError):
                relay.build(dict(args,**invalid),lines)
        user=relay.build(args,lines)
        self.assertEqual(user['config']['route']['rules'][-1]['outbound'],'iwan0')
        self.start_core(relay.manual_config(user),args['port'])
        standby=relay.Standby(user)
        def step(second,available,expected):
            with patch('relay.local_interface',side_effect=lambda name:name in available),                  patch('relay.time.monotonic',return_value=second):
                snapshot=relay.sample(user,0)
                standby.step(snapshot)
                self.assertEqual(snapshot['selected'],expected)
                self.assertEqual(relay.sample(user,0)['selected'],expected)
        step(0,lines,'iwan1')
        step(2,['iwan0'],'iwan1')
        step(4,lines,'iwan1')
        step(6,['iwan0','iwan2'],'iwan1')
        step(8,['iwan0','iwan2'],'iwan0')
        step(10,lines,'iwan0')
        step(39,lines,'iwan0')
        step(40,lines,'iwan1')
        step(42,[],'iwan1')
        step(44,[],'iwan1')
        step(46,['iwan2'],'iwan2')
        self.assertFalse(relay.local_interface('iwan9999'))
        self.assertNotIn('urltest',str(user['config']))

    def test_wireguard_loopback(self):
        import base64
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
        if 'with_wireguard' not in subprocess.check_output([os.environ['SING_BOX'],'version'],text=True):
            self.skipTest('requires sing-box with_wireguard')
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        def keypair():
            k=X25519PrivateKey.generate()
            return [base64.b64encode(x).decode() for x in (
                k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()),
                k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))]
        def port():
            with socket.socket() as s:
                s.bind((LOCAL,0))
                return s.getsockname()[1]
        local_priv,local_pub=keypair()
        remote_priv,remote_pub=keypair()
        with socket.socket(type=socket.SOCK_DGRAM) as u:
            u.bind((LOCAL,0))
            wg_port=u.getsockname()[1]
        with socket.socket() as tcp:
            tcp.bind((LOCAL,0))
            tcp.listen()
            tcp.settimeout(5)
            target=tcp.getsockname()[1]
            ready,client=port(),port()
            inbound=dict(type='direct',listen=LOCAL,listen_port=ready,override_address=LOCAL,override_port=target)
            server=dict(type='wireguard',tag='peer',system=False,mtu=1280,listen_port=wg_port,
                        private_key=remote_priv,address=['10.234.1.1/32'],bind_interface='lo',
                        peers=[dict(public_key=local_pub,allowed_ips=['10.234.1.2/32'])])
            self.start_core(dict(log={'disabled':True},inbounds=[inbound],endpoints=[server],outbounds=[dict(type='direct',tag='local')],
                                 route=dict(final='local',rules=[dict(inbound='peer',action='route',outbound='local',override_address=LOCAL)])),ready)
            tcp.accept()[0].close()
            endpoint=panel.wireguard(dict(secret=local_priv,peer_key=remote_pub,addresses='10.234.1.2/32',
                                          exit_port=wg_port),LOCAL)
            cfg=dict(log={'disabled':True},inbounds=[dict(inbound,listen_port=client,override_address='192.0.2.9')],outbounds=[dict(type='direct',tag='via-iwan',bind_interface='lo')],
                     endpoints=[endpoint],route=dict(final='exit'))
            self.start_core(cfg,client)
            with socket.create_connection((LOCAL,client),timeout=5) as c:
                c.sendall(b'wireguard')
                for _ in range(2):
                    with tcp.accept()[0] as conn:
                        conn.settimeout(5)
                        read=conn.recv(9,socket.MSG_WAITALL)
                        if read:
                            self.assertEqual(read,b'wireguard')
                            conn.sendall(b'ok')
                            break
                self.assertEqual(c.recv(2,socket.MSG_WAITALL),b'ok')
            with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket(type=socket.SOCK_DGRAM) as sender:
                udp.settimeout(5)
                sender.settimeout(5)
                udp.bind((LOCAL,target))
                sender.sendto(b'wg-udp',(LOCAL,client))
                data,peer=udp.recvfrom(64)
                self.assertEqual(data,b'wg-udp')
                udp.sendto(b'ack',peer)
                self.assertEqual(sender.recv(64),b'ack')

    def test_fake_dual_stack(self):
        import ipaddress
        import struct
        import subscriptions
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with socket.socket() as sock:
            sock.bind((LOCAL,0))
            port=sock.getsockname()[1]
        node,_=gateway.pair(LOCAL,LOCAL,'iwan0',30112)
        cfg=json.loads(subscriptions.render([node],'singfake'))
        cfg['inbounds']=[dict(type='direct',listen=LOCAL,listen_port=port)]
        cfg['route']['rules'][1]['port']=port  # use the actual exported sniff and DNS rules
        cfg.pop('experimental');cfg['log']=dict(disabled=True)
        self.start_core(cfg,port)
        with socket.socket(type=socket.SOCK_DGRAM) as resolver:
            resolver.settimeout(3)
            for qtype,network,length in [(1,'198.18.0.0/15',4),(28,'2001:2::/48',16)]:
                req=struct.pack('!6H',123,256,1,0,0,0)+b'\x07example\x03org\0'+struct.pack('!HH',qtype,1)
                resolver.sendto(req,(LOCAL,port))
                result=resolver.recv(512)
                self.assertEqual(struct.unpack('!H',result[6:8])[0],1)
                self.assertIn(ipaddress.ip_address(result[-length:]),ipaddress.ip_network(network))

    def test_manual_switch(self):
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
        self.assertNotIn('urltest',str(u['config']))
        for _ in range(100):
            try:
                if relay.sample(u,0)['selected']=='iwan0':
                    break
            except ConnectionRefusedError:
                pass
            time.sleep(.03)
        else:
            self.fail('controller did not start')
        with self.assertRaises(ValueError):
            relay.select(u,'iwan9')
        relay.select(u,'iwan1')
        self.assertEqual(relay.sample(u,0)['selected'],'iwan1')
        u['config']['outbounds'][-1]=dict(tag='AUTO',type='urltest',url='https://example.org')
        self.assertNotIn('urltest',str(relay.manual_config(u)))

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
        u=relay.build(dict(uid='alice',port=frontend,control=control,paths=['iwan0'],allow='127.0.0.1/32',rules='',final='iwan0'),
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
                    session=next(r for r in relay.sessions(u)['rows'] if r['up']>=10)
                    self.assertEqual(session['network'],'tcp')
                    self.assertIn('iwan0',session['chain'])
                    with self.assertRaises(ValueError):
                        relay.close_sessions(u,'../../')
                    relay.close_sessions(u,session['id'])
                    self.assertEqual(c.recv(1),b'')
                    relay.close_sessions(u,'all')

    def test_operator_path_check(self):
        import ops
        from concurrent.futures import ThreadPoolExecutor
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with socket.socket() as tcp,socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.settimeout(6)
            udp.settimeout(6)
            tcp.bind((LOCAL,0))
            tcp.listen()
            udp.bind(tcp.getsockname())
            with socket.socket() as sock:
                sock.bind((LOCAL,0))
                port=sock.getsockname()[1]
            _,cfg=gateway.pair(LOCAL,LOCAL,'lo',port)
            cfg['route']['rules']=[]
            cfg['outbounds'][0]['inet4_bind_address']='127.0.0.2'
            self.start_core(cfg,port)
            def echo():
                c,peer=tcp.accept()
                with c:
                    c.settimeout(3)
                    self.assertEqual(peer[0],'127.0.0.2')
                    c.sendall(c.recv(32,socket.MSG_WAITALL))
                for i in range(10):
                    data,peer=udp.recvfrom(256)
                    self.assertEqual(peer[0],'127.0.0.2')
                    udp.sendto(data if i else b'incorrect',peer)
            with ThreadPoolExecutor(1) as pool:
                task=pool.submit(echo)
                result=ops.test_path(cfg['inbounds'][0],LOCAL,tcp.getsockname()[1],os.environ['SING_BOX'])
                task.result()
                self.assertTrue(result['tcp_echo'])
                self.assertEqual(result['udp_replies'],9)
                self.assertGreater(result['udp_mean_ms'],0)

    def test_split_hosts(self):
        import policytools,struct
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with socket.socket() as sock:
            sock.bind((LOCAL,0))
            port=sock.getsockname()[1]
        data=dict(type='https',server='1.1.1.1',port=443,sni='dns.example.org',hosts='cdn.example.org 9.9.9.9',
                  secondary=dict(type='tls',server='8.8.8.8',port=853,sni='dns.google',suffix='example.org'))
        dns=policytools.split_dns(data,'lo',panel.dns_config)
        # Any miss would have to use a loopback-only resolver which is deliberately absent.
        for server in dns['servers']:
            if server['type']!='hosts':
                server.update(server=LOCAL,server_port=port)
        self.start_core(dict(log=dict(disabled=True),dns=dns,outbounds=[dict(type='direct')],
            inbounds=[dict(type='direct',listen=LOCAL,listen_port=port)],
            route=dict(rules=[dict(port=port,action='hijack-dns')])),port)
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            req=struct.pack('!6H',42,256,1,0,0,0)+b'\x03cdn\x07example\x03org\0'+struct.pack('!HH',1,1)
            client.sendto(req,(LOCAL,port))
            result=client.recv(512)
            self.assertEqual(result[6:8],b'\x00\x01')
            self.assertEqual(result[-4:],socket.inet_aton('9.9.9.9'))

    def test_distinct_landing_addresses(self):
        self.two_exits(False)

    def test_nested_detour_and_middle_failure(self):
        self.two_exits(True)

    def two_exits(self,nested):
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
            filters=[]
            if nested and tag=='exit-b':
                filters=[dict(source_ip_cidr='127.0.0.2/32',invert=True,action='reject')]
            proc=self.start_core(dict(log={'disabled':True},inbounds=[inbound],route=dict(rules=filters),
                                 outbounds=[dict(type='direct',inet4_bind_address=source)]),dest)
            if tag=='exit':
                middle=proc
            cfg['outbounds'].append(dict(tag=tag,type='shadowsocks',server=LOCAL,server_port=dest,
                                         method=node['cipher'],password=key,detour='via-iwan'))
        cfg['route']['final']='exit'
        panel.split(cfg,dict(youtube='exit-b',media='exit',udp='exit-b'),'DOMAIN,custom.example,exit-b')
        use_controller='with_clash_api' in subprocess.check_output([os.environ['SING_BOX'],'version'],text=True)
        if use_controller:
            cfg['experimental']=dict(clash_api=dict(external_controller='127.0.0.1:'+str(port()),
                                                    secret=secrets.token_urlsafe(32)))
        panel.compile_live(cfg,hops={'exit-b':'exit'} if nested else {})
        self.start_core(cfg,entry)
        client=port()
        local=dict(type='direct',listen=LOCAL,listen_port=client,override_address=LOCAL,override_port=target)
        upstream=dict(type='shadowsocks',server=LOCAL,server_port=entry,method=node['cipher'],password=node['password'])
        self.start_core(dict(log={'disabled':True},inbounds=[local],outbounds=[upstream]),client)
        # Ignore the empty readiness connection if forwarded.
        for domain,expected in [('www.youtube.com','127.0.0.3'),('netflix.com','127.0.0.2'),
                                ('example.org','127.0.0.2'),('custom.example','127.0.0.3')]:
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

        if nested:
            gateway.terminate(middle)
            tcp.settimeout(.45)
            udp.settimeout(.45)
            with socket.create_connection((LOCAL,client),timeout=4) as c:
                c.sendall(b'GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n')
                with self.assertRaises(socket.timeout):
                    tcp.accept()
            with socket.socket(type=socket.SOCK_DGRAM) as u:
                u.sendto(b'new flow',(LOCAL,client))
                with self.assertRaises(socket.timeout):
                    udp.recvfrom(64)
            return
        if use_controller:
            def choose(group,target):
                result=panel.live_action(cfg,'line-switch',dict(group=group,target=target))
                self.assertEqual(next(x['current'] for x in result['groups'] if x['group']==group),target)
            with socket.create_connection((LOCAL,client),timeout=4) as old:
                msg=b'GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n'
                old.sendall(msg)
                conn,source=tcp.accept()
                with conn:
                    conn.settimeout(4)
                    self.assertEqual(source[0],'127.0.0.3')
                    self.assertEqual(conn.recv(len(msg),socket.MSG_WAITALL),msg)
                    rows=panel.live_action(cfg,'line-connections',{})['rows']
                    self.assertTrue(any('exit-b' in r['chain'] for r in rows),rows)
                    choose('live-youtube','exit')
                    with socket.create_connection((LOCAL,client),timeout=4) as new:
                        new.sendall(msg)
                        other,peer=tcp.accept()
                        with other:
                            self.assertEqual(peer[0],'127.0.0.2')
                    old.sendall(b'still alive')
                    self.assertEqual(conn.recv(11,socket.MSG_WAITALL),b'still alive')
            choose('live-udp','exit')
            with socket.socket(type=socket.SOCK_DGRAM) as u:
                u.settimeout(4)
                u.sendto(b'new flow',(LOCAL,client))
                data,peer=udp.recvfrom(64)
                self.assertEqual(peer[0],'127.0.0.2')
                udp.sendto(data,peer)
                self.assertEqual(u.recv(64),b'new flow')

    def start_core(self,config,port):
        path=Path(self.tmp.name)/f'{port}.json'
        gateway.save(path,json.dumps(config))
        proc=subprocess.Popen([os.environ['SING_BOX'],'run','-c',path])
        self.addCleanup(gateway.terminate,proc)
        # The API starts independently of the proxy listener.
        controller=config.get('experimental',{}).get('clash_api',{}).get('external_controller')
        ports=[port]
        if controller:
            host,number=controller.rsplit(':',1)
            self.assertEqual(host, LOCAL)
            ports.append(int(number))
        for expected in ports:
            for _ in range(100):
                self.assertIsNone(proc.poll())
                try:
                    with socket.create_connection((LOCAL,expected),timeout=.1):
                        break
                except OSError:
                    time.sleep(.03)
            else:
                self.fail(f'sing-box did not listen on {expected}')
        return proc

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
