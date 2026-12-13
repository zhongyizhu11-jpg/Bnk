"""Run against the FIXTURE lines emitted by tests/rules/main.swift only."""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

core = os.getenv('SING_BOX', 'sing-box')
fixtures = [json.loads(line.split('FIXTURE ', 1)[1]) for line in sys.stdin if 'FIXTURE {' in line]
if len(fixtures) != 3:
    raise ValueError('Expected three Swift test configurations')


def test(path, config, mode, udp):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as echo:
        echo.bind(('127.0.0.1', 0))
        echo.settimeout(4)
        if not udp:
            echo.listen()
        port = echo.getsockname()[1]
        nodes = config['outbounds'][:3]
        ins = []
        for i, node in enumerate(nodes):
            assert node['server'] in ['127.0.0.1', '::1'] and node['server_port'] == 31701+i
            ins.append(dict(type='shadowsocks', tag=f'in-{i}', listen=node['server'],
                            listen_port=node['server_port'], method=node['method'], password=node['password']))
        ins.append(dict(type='direct', tag='start', listen='127.0.0.1', listen_port=31710,
                        override_address='127.0.0.1', override_port=port))
        # Keep the servers on loopback. A port override isolates the route under test.
        rules = [dict(inbound=['start'], action='route', outbound='exit'),
                 dict(inbound=['in-0','in-1','in-2'], ip_cidr=['127.0.0.1/32','::1/128'],
                      port=[31702,31703,port], action='route', outbound='local'), dict(action='reject')]
        cfg = dict(inbounds=ins, outbounds=config['outbounds'], route=dict(rules=rules))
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
                hits = [int(i) for i in re.findall(r'inbound/shadowsocks\[in-([0-9])\]: inbound (?:packet )?connection from', logs)]
                assert hits == ([0,1,2] if mode == 0 else [0]), logs
                print('UDP' if udp else 'TCP', 'verified nodes', hits)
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
