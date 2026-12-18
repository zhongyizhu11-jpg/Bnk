"""Run locally against synthetic, inactive lines. Never start tunnel services."""
import tempfile, threading, subprocess,os
from pathlib import Path
from playwright.sync_api import sync_playwright
import panel
from test_gateway import SAMPLE, ALT
import yaml
if os.getenv('IWAN_ENGINE'):panel.g.ENGINE=Path(os.environ['IWAN_ENGINE'])
panel.status=lambda *args:'inactive'
with tempfile.TemporaryDirectory() as tmp,sync_playwright() as pw:
    store=panel.Store(Path(tmp)/'state',os.environ['SING_BOX'])
    server=panel.server(store,False,18770)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    browser=pw.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
    page=browser.new_page(viewport={'width':390,'height':844})
    errors=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.set_default_timeout(5000)
    page.goto('http://127.0.0.1:18770')
    # Exercise first-run navigation before installing any test profiles.
    page.fill('#key',store.admin)
    page.click('#login button')
    page.wait_for_selector('#firstRun')
    page.screenshot(path=Path(os.environ['SHOTS'])/'iwan-start.png') if 'SHOTS' in os.environ else None
    page.click('#firstAdd')
    page.click('#nextStep')
    assert page.locator('#step1').is_visible()
    page.click('#close')
    page.click('#logout')
    page.wait_for_selector('#welcome')
    act=store.act
    for x in [SAMPLE,ALT,dict(SAMPLE,name='iwan2',listen_port=31082)]:
        act('create',dict(x,public='203.0.113.15',listen='127.0.0.1'))
    act('egress',dict(name='iwan0',kind='trojan',sni='example.org',host='8.8.8.8',exit_port=443,secret='test'))
    act('pool',dict(name='iwan0',title='测试落地乙',kind='shadowsocks',method='aes-128-gcm',host='8.8.4.4',exit_port=443,secret='test'))
    for i,t in enumerate(['主线','备用','游戏']):
        act('labels',dict(name='iwan'+str(i),label='测试专线 '+t,landing='测试落地甲' if i==0 else ''))
    tag=act('state',{})['lines'][0]['pool'][1]['tag']
    act('split',dict(name='iwan0',policy={'youtube':tag,'game':'via-iwan','ai':'exit'}))
    act('user-save',dict(uid='demo',port=35000,control=35001,paths=['iwan0','iwan1'],rules='NETWORK,udp,iwan0',final='AUTO',game='iwan0',quota=4096))
    def resize(w):
        page.set_viewport_size({'width':w,'height':844})
        page.wait_for_timeout(80)
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'), w
    def shot(name):
        if 'SHOTS' in os.environ:
            page.screenshot(path=Path(os.environ['SHOTS'])/('iwan-'+name+'.png'))
    def click(label):page.get_by_role('button',name=label,exact=True).click()
    resize(1280)
    shot('login')
    import time,base64
    key=base64.b32encode(os.urandom(20)).decode()
    panel.g.save(store.root/"otp.key",key)
    page.fill("#otp",panel.g.otp(key,int(time.time()//30)))
    page.fill('#key',store.admin)
    page.click('#login button')
    page.wait_for_selector('#dashboard')
    assert page.inner_text('#mainState')=='已停止'
    assert page.inner_text('#rxValue')=='—'
    shot('home')
    resize(390);shot('home-mobile')
    for w in [320,375,390,650,768,800,801,900,901,1000,1001,1120,1280]:
        resize(w)
        assert page.evaluate('document.querySelectorAll(".board .card:not([hidden])").length===5')
    page.select_option('#activePick','iwan1')
    page.click('#quickExport')
    assert page.inner_text('#phoneName')=='测试专线 备用'
    assert '仅本机' in page.inner_text('#phoneWarning')
    page.context.grant_permissions(['clipboard-write','clipboard-read'])
    page.click('#copyNode')
    page.get_by_text('已复制，请在手机客户端导入。').wait_for()
    link=page.evaluate('navigator.clipboard.readText()')
    assert link.startswith('ss://') and link.endswith('#iwan1')
    page.evaluate('navigator.clipboard.writeText("")')
    page.click('#showNode')
    page.wait_for_selector('#nodeCode')
    assert page.evaluate('document.getElementById("nodeCode").naturalWidth>100')
    page.click('#phoneClose')
    page.wait_for_selector('#nodeCode:not([src])',state='attached')
    page.click('#quickEdit')
    assert page.inner_text('.detail .chosen')=='设置'
    page.click('#homeTab')
    page.select_option('#activePick','iwan0')
    page.click('#theme');shot('dark-home');page.click('#theme')
    page.click('#navPool')
    assert page.inner_text('.detail .chosen')=='落地池'
    page.wait_for_selector('.record')
    shot('desktop')
    page.click('#analytics summary')
    page.click('#theme')
    shot('night')
    with page.expect_download() as report:page.click('#report')
    redacted=Path(report.value.path()).read_text()
    assert '203.0.113.15' not in redacted and '测试专线' not in redacted
    page.click('#theme');page.click('#analytics summary')
    click('落地池');click('链路编排')
    page.locator('#pathRows select').nth(1).select_option('exit')
    page.locator('#pathRows select').first.select_option(tag)
    assert page.locator('#pathError').is_visible()
    page.locator('#pathRows select').first.select_option('via-iwan')
    shot('hops')
    page.click('#options .primary')
    page.wait_for_selector('#settings',state='hidden')
    assert panel.landings(store.deployed('iwan0'))[tag]['detour']=='exit'
    click('添加落地')
    for kind in ['socks4','socks5','https','ssh','hysteria','tuic','anytls','hysteria2','vmess','vless']:
        page.select_option('#kind',kind)
        assert page.locator('#hop [name=user]').is_visible()==(kind in ['ssh','socks4','socks5','https'])
    page.select_option('#hop [name=sec]','REALITY')
    assert page.locator('#hop [name=pub]').is_visible()
    shot('protocols')
    page.click('#cancel')
    click('业务分流')
    resize(390);shot('mobile')
    for w in [320,375,390,650,651,768,900,901,1024,1440]:
        resize(w)
        for label in ['概览','设置','落地池','业务分流']:
            click(label)
            assert page.evaluate('document.querySelector(".record").scrollWidth<=document.querySelector(".record").clientWidth+1'), (w,label)
    resize(390)
    if os.getenv('IWAN_ENGINE'):
        click('落地调度')
        page.select_option('#balEnabled','yes')
        page.select_option('#balTcp','15')
        page.select_option('#balUdp','11')
        page.fill('#balWeights input[data-tag=exit]','3')
        assert page.locator('#balTcp option').count()==18
        shot('balance')
        page.click('#options .primary')
        page.wait_for_selector('#settings',state='hidden')
        assert store.profiles()['iwan0']['balance']['weights']['exit']==3
        shot('balanced')
    click('编辑分流');shot('split')
    page.select_option('#options [name=github]','exit')
    page.fill('#ruleValue','example.org');page.select_option('#ruleExit','REJECT');page.click('#addRule')
    page.click('#options .primary')
    page.get_by_text('GitHub',exact=True).wait_for()
    click('编辑分流')
    page.click('#workTitle')
    page.locator('#workRows input').first.uncheck()
    assert page.input_value('[name=custom]').startswith('#! ')
    page.locator('#workRows input').first.check()
    page.click('#trialBox summary')
    page.fill('[data-param=domain]','x.example.org')
    page.click('#trial')
    page.locator('#trialResult').filter(has_text='REJECT').wait_for()
    shot('trial')
    page.click('#cancel')
    page.get_by_text('自定义规则 · 1 条',exact=False).wait_for()
    page.fill('#lineSearch','iwan1')
    assert page.locator('.record:visible').count()==1
    click('管理 iwan1');click('落地池');click('共享落地池')
    page.click('#options .primary');page.get_by_text('共享自 iwan0',exact=False).wait_for()
    click('设置');click('实时管理')
    page.select_option('#monitorMode','auto')
    shot('monitor')
    page.click('#options .primary')
    page.wait_for_selector('#settings',state='hidden')
    assigned=panel.control_port(store.deployed('iwan1'))
    assert 1024<=assigned<=65535
    page.get_by_text(f'本机 {assigned}',exact=True).wait_for()
    click('实时管理')
    assert page.input_value('#monitorMode')=='manual'
    page.select_option('#monitorMode','')
    page.click('#options .primary')
    page.wait_for_selector('#settings',state='hidden')
    assert not panel.control_port(store.deployed('iwan1'))
    click('加密 DNS')
    page.select_option('#options [name=dnsType]','tls')
    page.fill('#options [name=dnsHost]','example.org')
    shot('dns')
    page.click('#options .primary')
    page.wait_for_selector('#settings',state='hidden')
    click('概览');page.get_by_text('DoT · 1.1.1.1',exact=False).wait_for()
    page.fill('#lineSearch','')
    page.select_option('#lineFilter','ready');page.get_by_text('未找到线路').wait_for()
    page.select_option('#lineFilter','all')
    click('管理 iwan0');click('落地池');click('批量导入')
    page.fill('#importer textarea','trojan://hidden@1.1.1.1:443?sni=example.org#测试丙')
    page.click('#importer .primary')
    page.locator('.detail .item').get_by_text('测试丙',exact=True).wait_for()
    click('管理 iwan1');click('落地池')
    page.locator('.detail .item').get_by_text('测试丙',exact=True).wait_for()
    page.wait_for_selector('#toast',state='hidden')
    shot('pool')
    page.click('#add');shot('add')
    page.click('#preset summary')
    text=panel.g.line(SAMPLE)+panel.g.line(dict(ALT,srlinks=321))
    page.set_input_files('#presetFile',dict(name='iwan.conf',mimeType='text/plain',buffer=text.encode()))
    page.select_option('#presetChoice','iwan1')
    assert page.input_value('#config [name=srlinks]')=='321'
    assert not page.input_value('#config [name=username]')
    assert not page.input_value('#config [name=password]')
    shot('preset')
    for field,value in dict(SAMPLE,name='iwan3',public='203.0.113.15',listen='127.0.0.1',listen_port=31083).items():
        if field in ('name','srlinks','port','server'):
            page.fill('#config [name='+field+']',str(value))
    page.click('#nextStep')
    page.fill('#config [name=username]',SAMPLE['username'])
    page.fill('#config [name=password]',SAMPLE['password'])
    page.click('#prevStep');page.click('#nextStep')
    assert page.input_value('#config [name=username]')==SAMPLE['username']
    page.click('#nextStep')
    page.fill('#config [name=public]','203.0.113.15')
    page.fill('#config [name=listen_port]','31083')
    page.click('#config .primary')
    click('管理 iwan3');click('设置');click('订阅名称')
    page.fill('#options [name=label]','新增测试线路')
    page.click('#options .primary')
    page.get_by_role('heading',name='新增测试线路',exact=True).wait_for()
    page.click('#userTab')
    shot('users')
    click('编辑权限')
    page.select_option('#customerForm [name=mode]','standby')
    page.select_option('#customerForm [name=primary]','iwan1')
    page.locator('#standbyNote').scroll_into_view_if_needed()
    shot('editor')
    page.click('#customerForm .primary')
    page.wait_for_selector('#customer',state='hidden')
    page.get_by_text('主备切换组',exact=True).first.wait_for()
    assert store.users()['demo']['primary']=='iwan1'
    # Local demo account only. Verify the same import scheme parsed by libbox.
    panel.status=lambda name,kind:'active' if kind=='user' else 'inactive'
    page.click('#recheck')
    click('个人订阅')
    page.fill('#domain','https://example.org')
    page.select_option('#userfmt','singbox')
    page.select_option('#mobileType','native')
    page.context.grant_permissions(['clipboard-read','clipboard-write'])
    page.click('#userCopy')
    page.get_by_text('复制成功',exact=True).wait_for()
    imported=page.evaluate('navigator.clipboard.readText()')
    assert imported.startswith('sing-box://import-remote-profile?url=https%3A%2F%2Fexample.org%2Fsub%2Fu%2Fdemo%2Fsingbox%2F')
    page.evaluate("navigator.clipboard.writeText('')")
    shot('mobile-import')
    page.select_option('#userfmt','links')
    assert not page.locator('#mobileImport').is_visible()
    page.locator('#distribution').get_by_text('关闭',exact=True).click()
    panel.status=lambda *args:'inactive'
    page.click('#recheck')
    page.click('#exportTab')
    assert page.locator('#fmt option').count()==12
    page.select_option('#fmt','mihomorules')
    with page.expect_download() as download:page.click('#download')
    path=Path(tmp)/'mihomo.yaml'
    download.value.save_as(path)
    doc=yaml.safe_load(path.read_text())
    assert len(doc['proxies'])>=3
    assert all(g['type']=='select' for g in doc['proxy-groups'])
    if 'MIHOMO' in os.environ:
        subprocess.run([os.environ['MIHOMO'],'-t','-d',os.environ['GEO_DIR'],'-f',path],check=True,timeout=15)
    resize(1280);page.wait_for_selector('#toast',state='hidden');shot('export')
    page.click('#toUsers');shot('users-desktop')
    # Use a synthetic timer for the deadline, then restore the real network.
    assert page.evaluate("""async () => {
      const originalFetch=window.fetch, timer=window.setTimeout
      window.fetch=(_,opts)=>new Promise((resolve,reject)=>opts.signal.addEventListener('abort',()=>reject(opts.signal.reason)))
      window.setTimeout=(fn,ms,...args)=>timer(fn,ms===18000?5:ms,...args)
      try {await refresh();return false}
      catch(e){return e.name==='TimeoutError' && !refreshing}
      finally{window.fetch=originalFetch;window.setTimeout=timer}
    }""")
    page.evaluate('refresh()')
    page.click('#logout');page.wait_for_selector('#welcome')
    browser.close()
    server.shutdown()
    assert not errors, errors
    print('OK')
