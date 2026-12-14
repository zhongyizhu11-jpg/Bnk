"""Run the Chinese panel against four local sing-box processes without any vendor credential."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import socket
import tempfile
import threading

from playwright.sync_api import sync_playwright
import panel
from test_chain import Loopback, LOCAL
from test_gateway import SAMPLE


def unused_port():
    with socket.socket() as s:
        s.bind((LOCAL,0))
        return s.getsockname()[1]


def main():
    with ExitStack() as stack:
        pw=stack.enter_context(sync_playwright())
        run=Loopback()
        run.tmp=tempfile.TemporaryDirectory()
        stack.callback(run.tmp.cleanup)
        stack.callback(run.doCleanups)
        panel.status=lambda *args:'inactive'
        store=panel.Store(Path(run.tmp.name)/'test',os.environ['SING_BOX'])
        server=panel.server(store,False,18770)
        stack.callback(server.server_close)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        stack.callback(server.shutdown)
        entry=unused_port()
        def act(op,**kw):
            return store.act(op,dict(name='iwan0',**kw))
        store.act('create',dict(SAMPLE,public='203.0.113.15',listen=LOCAL,listen_port=entry))
        params=dict(kind='shadowsocks',method='aes-128-gcm',secret=secrets.token_urlsafe(22))
        act('egress',host='8.8.8.8',exit_port=unused_port(),**params)
        act('pool',host='8.8.4.4',exit_port=unused_port(),title='测试落地乙',**params)
        act('labels',label='本机回环测试',landing='测试落地甲')
        tag=act('state')['lines'][0]['pool'][1]['tag']
        act('split',policy=dict(youtube='exit',game=tag,ai='exit'))
        act('monitor',control_port=unused_port())
        cfg=store.deployed('iwan0')
        # Test-only private targets. Keep every connection on loopback.
        cfg['route']['rules']=[r for r in cfg['route']['rules'] if r.get('inbound')=='phone']
        cfg['outbounds'][0]['bind_interface']='lo'
        for out,source in zip(panel.landings(cfg).values(),['127.0.0.2','127.0.0.3']):
            out['server']=LOCAL
            receiver=dict(type='shadowsocks',listen=LOCAL,listen_port=out['server_port'],
                          method=out['method'],password=out['password'])
            run.start_core(dict(log={'disabled':True},inbounds=[receiver],
                                outbounds=[dict(type='direct',inet4_bind_address=source)]),out['server_port'])
        core=run.start_core(cfg,entry)
        panel.status=lambda name,kind:'active' if kind=='proxy' and core.poll() is None else 'inactive'
        target=stack.enter_context(socket.socket())
        target.bind((LOCAL,0))
        target.listen()
        target.settimeout(5)
        port=unused_port()
        inbound=dict(type='direct',listen=LOCAL,listen_port=port,override_address=LOCAL,
                     override_port=target.getsockname()[1])
        outbound=dict(type='shadowsocks',server=LOCAL,server_port=entry,
                      method=cfg['inbounds'][0]['method'],password=cfg['inbounds'][0]['password'])
        run.start_core(dict(log={'disabled':True},inbounds=[inbound],outbounds=[outbound]),port)
        def flow(expected):
            c=stack.enter_context(socket.create_connection((LOCAL,port),timeout=5))
            payload=b'GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n'
            c.sendall(payload)
            for _ in range(2):
                conn,peer=target.accept()
                stack.enter_context(conn)
                conn.settimeout(5)
                data=conn.recv(len(payload),socket.MSG_WAITALL)
                if data:
                    assert data==payload and peer[0]==expected
                    conn.sendall(b'ok')
                    assert c.recv(2,socket.MSG_WAITALL)==b'ok'
                    return c,conn
            raise AssertionError('No data received')
        original,backend=flow('127.0.0.2')
        browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
        stack.callback(browser.close)
        page=browser.new_page(viewport={'width':390,'height':844})
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.set_default_timeout(6000)
        def shot(name):
            if 'SHOTS' in os.environ:
                page.screenshot(path=Path(os.environ['SHOTS'])/('iwan-'+name+'.png'))
        # Read actual Linux loopback counters for the isolated SS test.
        # Keep the Panabit interface absent and the vendor service stopped.
        actual=panel.counters
        panel.counters=lambda name:actual('lo')
        page.goto('http://127.0.0.1:18770')
        page.fill('#key',store.admin)
        page.click('#login button')
        page.wait_for_selector('#dashboard')
        assert page.inner_text('#mainState')=='等待接口'
        if 'SHOTS' in os.environ:
            for blocks in [1,5,8,2,1,1,3,5,3,1,1,2]:
                for _ in range(blocks):
                    payload=secrets.token_bytes(16384)
                    original.sendall(payload)
                    buf=bytearray()
                    while len(buf)<len(payload):
                        part=backend.recv(len(payload)-len(buf))
                        assert part
                        buf.extend(part)
                    assert buf==payload
                page.wait_for_timeout(1020)
                page.evaluate('refresh()')
            assert '/s' in page.inner_text('#rxValue')
            assert '/s' in page.inner_text('#txValue')
            shot('loopback-mobile')
            page.set_viewport_size({'width':1280,'height':920})
            page.wait_for_timeout(150)
            shot('loopback')
            page.set_viewport_size({'width':390,'height':844})
        page.click('#routesTab')
        page.click('#rows .expand')
        page.get_by_text('在线切换',exact=True).click()
        page.get_by_role('combobox',name='YouTube',exact=True).select_option(tag)
        page.get_by_text('核心已确认切换',exact=False).wait_for()
        assert page.locator('#liveGrid select').count()==5
        shot('switch')
        second,_=flow('127.0.0.3')
        original.sendall(b'still connected')
        assert backend.recv(15,socket.MSG_WAITALL)==b'still connected'
        page.click('#liveFlows')
        page.wait_for_selector('#flows .item')
        assert '127.0.0.1' not in page.inner_text('#flows')
        assert '测试落地甲' in page.inner_text('#flows') and '测试落地乙' in page.inner_text('#flows')
        shot('flows')
        page.fill('#flowSearch','测试落地乙')
        assert page.locator('#flows .item').count()==1
        page.on('dialog',lambda dialog:dialog.accept())
        page.locator('#flows button').click()
        assert second.recv(1)==b''
        page.fill('#flowSearch','')
        page.click('#closeFlows')
        assert original.recv(1)==b''
        page.get_by_text('没有匹配的活动连接').wait_for()
        assert not errors,errors
        print('Verified live selectors, simultaneous routes, search, individual and bulk close.')


if __name__=='__main__':
    main()
