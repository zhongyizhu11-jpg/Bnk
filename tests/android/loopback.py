"""Host-only SS endpoint for a disposable emulator. No internet egress."""
from pathlib import Path
import json
import socket
import subprocess
import threading

def echo(kind):
    with socket.socket(type=kind) as s:
        s.bind(('127.0.0.1',42000))
        if kind==socket.SOCK_STREAM:
            s.listen()
            with s.accept()[0] as peer:
                assert peer.recv(7,socket.MSG_WAITALL)==b'bnk-tcp'
                peer.sendall(b'ok:bnk-tcp')
        else:
            data,src=s.recvfrom(100)
            assert data==b'bnk-udp'
            s.sendto(b'ok:bnk-udp',src)
        print('Host received TCP' if kind==socket.SOCK_STREAM else 'Host received UDP',flush=True)

for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM]:
    threading.Thread(target=echo,args=(kind,),daemon=True).start()
config=dict(inbounds=[dict(type='shadowsocks',listen='127.0.0.1',listen_port=8388,
                            method='aes-256-gcm',password='t'*43)],
            outbounds=[dict(type='direct',tag='local',bind_interface='lo')],
            route=dict(rules=[dict(ip_cidr=['192.0.2.42/32'],port=42000,action='route',
                                   outbound='local',override_address='127.0.0.1'),
                              dict(action='reject')]))
Path('test.json').write_text(json.dumps(config))
subprocess.run(['./sing-box','run','-c','test.json'],check=True)
