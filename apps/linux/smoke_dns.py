"""Loopback-only DoH/DoT/DoQ with a short-lived CA and negative hostname tests."""
import asyncio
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
from test_chain import Loopback,LOCAL

QUESTION=b'\x04test\x07invalid\0\0\1\0\1'
QUERY=struct.pack('!6H',4711,256,1,0,0,0)+QUESTION
IP=socket.inet_aton('192.0.2.157')


async def main():
    with ExitStack() as stack:
        run=Loopback()
        run.tmp=tempfile.TemporaryDirectory()
        stack.callback(run.tmp.cleanup)
        stack.callback(run.doCleanups)
        folder=Path(run.tmp.name)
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
                gateway_config=dict(inbounds=[dict(type='direct',listen=LOCAL,listen_port=addr)],
                    dns=dns,log=dict(disabled=True),route=dict(rules=[dict(action='hijack-dns')]))
                proc=await asyncio.to_thread(run.start_core,gateway_config,addr)
                await asyncio.sleep(.16)  # TCP listener can start slightly before UDP.
                loop=asyncio.get_running_loop()
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.setblocking(False)
                    seen.clear()
                    await loop.sock_sendto(client,QUERY,(LOCAL,addr))
                    try:
                        answer=await asyncio.wait_for(loop.sock_recv(client,4096),4 if valid else 1.5)
                    except asyncio.TimeoutError:
                        answer=b''
                    if valid:
                        assert answer[:2]==QUERY[:2] and answer.endswith(IP) and seen==[kind],(kind,seen,answer)
                    else:
                        assert not seen and (not answer or int.from_bytes(answer[6:8],'big')==0)
                    print(kind,'validated response' if valid else 'rejected wrong hostname',flush=True)
                await asyncio.to_thread(gateway.terminate,proc)
        await asyncio.sleep(.1)

if __name__=='__main__':
    asyncio.run(main())
