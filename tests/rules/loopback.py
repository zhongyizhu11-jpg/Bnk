"""Run against the FIXTURE lines emitted by tests/rules/main.swift only."""
import json
import os
import re
import socket
import subprocess
import sys
import struct
import ipaddress
import copy
import tempfile
import time
from pathlib import Path

core = os.getenv('SING_BOX', 'sing-box')
lines = list(sys.stdin)
mixed = [json.loads(line.split('MIXED ',1)[1]) for line in lines if 'MIXED {' in line]
fixtures = [json.loads(line.split('FIXTURE ', 1)[1]) for line in lines if 'FIXTURE {' in line]
if len(fixtures) != 3:
    raise ValueError('Expected three Swift test configurations')


def test(path, config, mode, udp, tls=False):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as echo:
        echo.bind(('127.0.0.1', 0))
        echo.settimeout(4)
        if not udp:
            echo.listen()
        port = echo.getsockname()[1]
        nodes = config['outbounds'][:4 if tls else 3]
        ins = []
        for i, node in enumerate(nodes):
            assert node['server'] in ['127.0.0.1', '::1']
            kind = node['type']
            item = dict(type=kind, tag=f'in-{i}', listen=node['server'],listen_port=node['server_port'])
            if kind == 'shadowsocks':
                item.update(method=node['method'],password=node['password'])
            else:
                assert node['tls']['insecure'] is False
                node['tls']['certificate_path'] = str(path.parent/'cert.pem')
                item['tls'] = dict(enabled=True,certificate_path=str(path.parent/'cert.pem'),
                                   key_path=str(path.parent/'key.pem'))
                user = {key:node[key] for key in ('uuid','password','flow') if key in node}
                item['users'] = [user]
                if 'transport' in node:
                    item['transport'] = dict(type='ws',path=node['transport']['path'])
            ins.append(item)
        ins.append(dict(type='direct', tag='start', listen='127.0.0.1', listen_port=31710,
                        override_address='127.0.0.1', override_port=port))
        # Keep the servers on loopback. A port override isolates the route under test.
        rules = [dict(inbound=['start'], action='route', outbound='exit'),
                 dict(inbound=[f'in-{i}' for i in range(len(nodes))], ip_cidr=['127.0.0.1/32','::1/128'],
                      port=[n['server_port'] for n in nodes]+[port], action='route', outbound='local'), dict(action='reject')]
        cfg = dict(inbounds=ins, outbounds=config['outbounds']+([dict(type='direct',tag='local')] if tls else []), route=dict(rules=rules))
        path.write_text(json.dumps(cfg))
        log = path.with_suffix('.log')
        with log.open('w') as output:
            proc = subprocess.Popen([core,'run','-c',path],stdout=output,stderr=output)
            try:
                for _ in range(150):
                    if 'sing-box started' in log.read_text():
                        break
                    if proc.poll() is not None:
                        raise RuntimeError(log.read_text())
                    time.sleep(.02)
                else:
                    raise TimeoutError('core startup')
                with socket.socket(socket.AF_INET, echo.type) as client:
                    client.settimeout(4)
                    client.connect(('127.0.0.1',31710))
                    message = os.urandom(48)
                    client.sendall(message)
                    if udp:
                        data, source = echo.recvfrom(128)
                        echo.sendto(data,source)
                        reply = client.recv(128)
                    else:
                        with echo.accept()[0] as peer:
                            peer.settimeout(4)
                            peer.sendall(peer.recv(48,socket.MSG_WAITALL))
                            reply = client.recv(48,socket.MSG_WAITALL)
                    assert reply == message
                logs = log.read_text()
                hits = [int(i) for i in re.findall(r'inbound/[a-z]+\[in-([0-9])\]: inbound (?:packet )?connection from', logs)]
                assert hits == (list(range(len(nodes))) if mode == 0 else [0]), logs
                print('UDP' if udp else 'TCP', 'verified nodes', hits)
            except Exception:
                print(log.read_text()[-1800:])
                raise
            finally:
                proc.terminate()
                proc.wait(timeout=5)


with tempfile.TemporaryDirectory() as directory:
    path = Path(directory)/'test.json'
    for index, config in enumerate(fixtures):
        path.write_text(json.dumps(config))
        subprocess.run([core,'check','-c',path],check=True)
        print('config',index,'passed')
        # Do not contact the external HTTP probe in automated tests.
        if index < 2:
            for udp in (False, True):
                test(path,config,index,udp)


def fake_dns(path, config):
    # Isolate the virtual DNS engine with a loopback-only inbound.
    cfg = dict(dns=config['dns'],outbounds=config['outbounds'],
               inbounds=[dict(type='direct',listen='127.0.0.1',listen_port=31711)],
               route=dict(rules=[dict(action='hijack-dns')]))
    path.write_text(json.dumps(cfg))
    with path.with_suffix('.log').open('w') as log:
        proc = subprocess.Popen([core,'run','-c',path],stdout=log,stderr=log)
        try:
            for _ in range(150):
                if 'sing-box started' in path.with_suffix('.log').read_text():
                    break
                if proc.poll() is not None:
                    raise RuntimeError(path.with_suffix('.log').read_text())
                time.sleep(.02)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                client.connect(('127.0.0.1',31711))
                for kind,size,subnet in [(1,4,'198.18.0.0/15'),(28,16,'fc00::/18')]:
                    query = struct.pack('!6H',123,256,1,0,0,0)+b'\x07example\x04test\x00'+struct.pack('!HH',kind,1)
                    client.send(query)
                    reply = client.recv(1024)
                    assert reply[:2]==query[:2] and reply[6:8]==b'\x00\x01' and reply[3]&15==0
                    address = ipaddress.ip_address(reply[-size:])
                    assert address in ipaddress.ip_network(subnet),address
                    print('Fake-IP',kind,address)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if len(mixed)!=12:
    raise ValueError('Expected twelve mixed fixtures')
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory)/'test.json'
    for cfg in mixed:
        path.write_text(json.dumps(cfg))
        subprocess.run([core,'check','-c',path],check=True)
    print('12 mixed configurations passed')
    fake_dns(path,mixed[1])
    subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                    '-nodes','-days','1','-subj','/CN=test.example','-addext','subjectAltName=DNS:test.example',
                    '-keyout','key.pem','-out','cert.pem'],cwd=directory,check=True)
    for udp in (False,True):
        test(path,copy.deepcopy(mixed[0]),0,udp,True)
