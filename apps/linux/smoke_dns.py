"""Loopback-only DoH/DoT/DoQ with a short-lived CA and negative hostname tests."""
import asyncio
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
from pathlib import Path
from contextlib import ExitStack

from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration
import gateway
import panel
from test_chain import LOCAL

QUESTION=b'\x04test\x07invalid\0\0\1\0\1'
QUERY=struct.pack('!6H',4711,256,1,0,0,0)+QUESTION
IP=socket.inet_aton('192.0.2.157')


async def main():
    with ExitStack() as stack:
        folder=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        key,cert=folder/'key',folder/'cert'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=local.invalid','-addext','subjectAltName=DNS:local.invalid',
            '-keyout',key,'-out',cert],check=True,stderr=subprocess.DEVNULL)
        seen=[]
        async def reply(reader,writer):
            try:
                head=await reader.readexactly(2)
                if head==b'PO':
                    kind='https'
                    headers=await reader.readuntil(b'\r\n\r\n')
                    assert headers.startswith(b'ST /dns-query ')
                    size=next(int(h.split(b':',1)[1]) for h in headers.splitlines() if h.lower().startswith(b'content-length:'))
                else:
                    kind='tls' if writer.get_extra_info('ssl_object') else 'quic'
                    size=int.from_bytes(head,'big')
                q=await reader.readexactly(size)
                assert q[12:].startswith(QUESTION)
                seen.append(kind)
                data=q[:2]+struct.pack('!5H',0x8180,1,1,0,0)+QUESTION+struct.pack('!HHHIH',0xc00c,1,1,20,4)+IP
                if kind=='https':
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: '+str(len(data)).encode()+b'\r\n\r\n'+data)
                else:writer.write(len(data).to_bytes(2,'big')+data)
                await writer.drain()
            except asyncio.IncompleteReadError:
                pass
            finally:
                writer.close()
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,key)
        tls.set_alpn_protocols(['http/1.1','dot'])
        srv=await asyncio.start_server(reply,LOCAL,0,ssl=tls)
        stack.callback(srv.close)
        port=srv.sockets[0].getsockname()[1]
        cfg=QuicConfiguration(is_client=False,alpn_protocols=['doq'])
        cfg.load_cert_chain(cert,key)
        server=await serve(LOCAL,port,configuration=cfg,stream_handler=lambda r,w:asyncio.create_task(reply(r,w)))
        stack.callback(server.close)
        for kind in ('https','tls','quic'):
            for valid in (True,False):
                with socket.socket() as s:
                    s.bind((LOCAL,0))
                    addr=s.getsockname()[1]
                dns=panel.dns_config(dict(type=kind,server='1.1.1.1',port=port,cache=False,
                    sni='local.invalid' if valid else 'wrong.invalid'),'lo')
                upstream=dns['servers'][0]
                upstream['server']=LOCAL
                upstream['tls']['certificate_path']=str(cert)
                trace=folder/f'{kind}-{valid}.log'
                rules=[dict(action='sniff',sniffer=['dns'],timeout='300ms'),dict(action='hijack-dns')]
                gateway_config=dict(inbounds=[dict(type='direct',listen=LOCAL,listen_port=addr)],
                    dns=dns,log=dict(level='debug',output=str(trace)),route=dict(rules=rules))
                path=folder/f'{kind}-{valid}.json'
                gateway.save(path,json.dumps(gateway_config))
                proc=subprocess.Popen([os.environ['SING_BOX'],'run','-c',path])
                stack.callback(gateway.terminate,proc)
                # Listeners can bind before the resolver finishes starting.
                # Do not inject a separate TCP connection into this DNS test.
                for _ in range(100):
                    if trace.exists() and 'sing-box started' in trace.read_text():
                        break
                    if proc.poll() is not None:
                        raise RuntimeError(f'{kind}: core exited before UDP startup')
                    await asyncio.sleep(.03)
                else:
                    raise RuntimeError(f'{kind}: core did not finish startup')
                loop=asyncio.get_running_loop()
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.setblocking(False)
                    seen.clear()
                    await loop.sock_sendto(client,QUERY,(LOCAL,addr))
                    try:
                        answer=await asyncio.wait_for(loop.sock_recv(client,4096),5 if valid else 1)
                    except asyncio.TimeoutError:
                        answer=b''
                    if valid:
                        assert answer[:2]==QUERY[:2] and answer.endswith(IP) and seen==[kind],(kind,seen,answer,trace.read_text()[-1200:])
                    else:
                        # A lost datagram cannot count as a certificate rejection.
                        errors=trace.read_text()
                        assert 'failed to verify certificate' in errors and 'wrong.invalid' in errors, errors[-1200:]
                        assert not seen and (not answer or int.from_bytes(answer[6:8],'big')==0)
                    print(kind,'validated response' if valid else 'rejected wrong hostname',flush=True)
                await asyncio.to_thread(gateway.terminate,proc)
        await asyncio.sleep(.1)

if __name__=='__main__':
    asyncio.run(main())
