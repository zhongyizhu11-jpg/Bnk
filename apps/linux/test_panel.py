import base64
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
import yaml
import panel
from subscriptions import FORMATS, inventory, render
from test_gateway import SAMPLE, ALT


class Panel(unittest.TestCase):
    def test_line_control(self):
        if "with_clash_api" not in subprocess.check_output([self.s.binary,"version"],text=True):
            self.skipTest("requires sing-box with_clash_api")
        act=self.s.act
        act('create',self.sample)
        base=dict(name='iwan0',kind='trojan',host='8.8.8.8',exit_port=443,sni='example.org',secret='x')
        act('egress',base)
        act('pool',dict(base,title='乙',host='8.8.4.4'))
        act('pin',dict(name='iwan0',target='exit',pin_port=32456))
        act('split',dict(name='iwan0',policy=dict(youtube='best'),custom='NETWORK,udp,exit'))
        before=self.s.config('iwan0')
        for port in [31080,32456,18770,18771,self.admin,self.feed,0,65536]:
            with self.assertRaises(ValueError):
                act('monitor',dict(name='iwan0',control_port=port))
        act('monitor',dict(name='iwan0',control_port=32500))
        compiled=self.s.deployed('iwan0')
        secret=compiled['experimental']['clash_api']['secret']
        self.assertNotIn(secret,str(act('state',{})))
        self.assertEqual([x['tag'] for x in compiled['outbounds'] if x['type']=='selector'],
                         ['live-youtube','live-default-tcp','live-default-udp'])
        self.assertEqual([r['outbound'] for r in compiled['route']['rules'] if r.get('inbound')=='fixed-exit'],['exit'])
        self.assertEqual([r['outbound'] for r in compiled['route']['rules'] if r.get('inbound')==['phone']],['exit'])
        act('edit',dict(self.sample,mtu=1330))
        self.assertEqual(act('state',{})['lines'][0]['control_port'],32500)
        self.assertEqual(panel.policy(self.s.config('iwan0')),dict(youtube='best'))
        act('create',dict(ALT,public=self.sample['public'],listen='127.0.0.1'))
        with self.assertRaises(ValueError):
            act('monitor',dict(name='iwan1',control_port=32500))
        with self.assertRaises(ValueError):
            act('user-save',dict(uid='test',port=32000,control=32500,paths=['iwan0'],final='iwan0',rules=''))
        with patch('panel.status',return_value='active'):
            for group,target in [('live-youtube','unknown'),('live-bad','exit'),('../x','exit')]:
                with self.assertRaises(ValueError):
                    act('line-switch',dict(name='iwan0',group=group,target=target))
        act('monitor',dict(name='iwan0',control_port=''))
        restored=self.s.deployed('iwan0')
        self.assertEqual(restored['outbounds'],before['outbounds'])
        self.assertNotIn('experimental',restored)
        self.assertNotIn('live-',str(restored))

    def test_custom_route_subscription(self):
        self.s.act('create',self.sample)
        self.s.act('split',dict(name='iwan0',policy={},custom='DOMAIN,example.org,via-iwan'))
        for fmt in ('stashrules','mihomorules'):
            cfg=yaml.safe_load(self.s.export(fmt))
            self.assertIn('VPS 分流',cfg['proxies'][0]['name'])

    def test_optional_diagnostics(self):
        import ops
        self.assertEqual(ops.mtu_search(1440,lambda size:size<=1367),1367)
        self.assertIsNone(ops.mtu_search(1440,lambda size:False))
        private=dict(lines=[dict(tunnel='active',proxy='inactive',ready=False,name='sensitive')],
                     users=[dict(service='failed',valid=False,uid='private_user')])
        self.assertEqual(ops.alert_counts(private),[1,1,1])
        with patch.object(ops,'ALERTS',self.root/'settings'),patch.object(ops,'LAST',self.root/'last'),              patch('ops.login.request',return_value=private),patch('ops.http.client.HTTPSConnection') as connection:
            ops.check_alerts()
            connection.assert_not_called()
            ops.write(ops.ALERTS,json.dumps(dict(chat='9',token='dummy')))
            response=connection.return_value.getresponse.return_value
            response.status=200
            response.read.return_value=b'{"ok":true}'
            ops.check_alerts()
            ops.check_alerts()
            request=connection.return_value.request
            self.assertEqual(request.call_count,1)
            self.assertNotIn('private_user',str(request.call_args))
            self.assertNotIn('sensitive',str(request.call_args))
            private['lines'].clear()
            ops.check_alerts()
            self.assertEqual(request.call_count,2)

    def test_reality_uri(self):
        if 'with_utls' not in subprocess.check_output([self.s.binary,'version'],text=True):
            self.skipTest('requires sing-box with_utls')
        act=self.s.act
        act('create',self.sample)
        pub=base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
        link='vless://6a202681-2432-445e-99fd-91f12302e533@8.8.8.8:443?security=reality&sni=example.org&fp=chrome&sid=a7&pbk='+pub
        for suffix in ['&insecure=1','&sid=01','&security=tls']:
            with self.assertRaises(ValueError):
                act('import',dict(name='iwan0',text=link+suffix))
        act('import',dict(name='iwan0',text=link))
        self.assertEqual(panel.landings(self.s.config('iwan0'))['exit']['tls']['reality']['public_key'],pub)

    def test_endpoint_and_custom_rules(self):
        if 'with_wireguard' not in subprocess.check_output([self.s.binary,'version'],text=True):
            self.skipTest('requires sing-box with_wireguard')
        act=self.s.act
        act('create',self.sample)
        key=lambda:base64.b64encode(os.urandom(32)).decode()
        data=dict(name='iwan0',kind='wireguard',host='8.8.8.8',exit_port=51820,
                  secret=key(),peer_key=key(),psk=key(),addresses='10.51.1.2/32,fd00::2/128')
        with self.assertRaises(ValueError):
            act('egress',dict(data,secret='bad'))
        act('egress',data)
        act('pool',dict(name='iwan0',kind='trojan',host='8.8.4.4',exit_port=443,sni='example.org',secret='private',title='第二落地'))
        line=act('state',{})['lines'][0]
        self.assertNotIn(data['secret'],str(line))
        self.assertEqual(line['pool'][0]['kind'],'wireguard')
        act('create',dict(ALT,public=self.sample['public'],listen='127.0.0.1'))
        for op in ('follow','share'):
            with self.assertRaises(ValueError):
                act(op,dict(name='iwan1',source='iwan0'))
        tag=line['pool'][1]['tag']
        custom='NETWORK,udp,'+tag+'\nDOMAIN,example.org,REJECT'
        act('split',dict(name='iwan0',policy={'github':'best'},custom=custom))
        with self.assertRaises(ValueError):
            act('pool',dict(name='iwan0',kind='direct',target=tag))
        act('edit',dict(self.sample,mtu=1360))
        cfg=self.s.config('iwan0')
        self.assertEqual(panel.policy(cfg),{'github':'best'})
        self.assertEqual(cfg['endpoints'][0]['detour'],'via-iwan')
        self.assertIn(tag,str(cfg['route']['rules']))
        act('split',dict(name='iwan0',policy={},custom=''))
        act('pool',dict(name='iwan0',kind='direct',target=tag))
        act('egress',dict(name='iwan0',kind='direct'))
        self.assertNotIn('endpoints',self.s.config('iwan0'))

    def test_rule_refresh(self):
        if "with_clash_api" not in subprocess.check_output([self.s.binary,"version"],text=True):
            self.skipTest("requires sing-box with_clash_api")
        act=self.s.act
        act('create',self.sample)
        u=dict(uid='gamer',port=32900,control=33900,paths=['iwan0'],final='iwan0',rules='DST-PORT,443,iwan0')
        act('user-save',u)
        data=dict(uid=u['uid'],epoch=act('user-generation',u)['epoch'],text='NETWORK,udp,REJECT')
        self.assertEqual(self.call('/api/user-sync',data)[0],404)
        self.assertEqual(act('user-sync',data)['added'],1)
        self.assertEqual(act('user-sync',data)['added'],0)
        self.assertEqual(act('state',{})['users'][0]['remote_count'],1)
        before=self.s.users()
        self.assertEqual(before['gamer']['config']['route']['rules'][-1]['action'],'reject')
        for bad in [dict(epoch='old'),dict(text='NETWORK,tcp,iwan2'),dict(text='# empty')]:
            with self.assertRaises(ValueError):
                act('user-sync',dict(data,**bad))
        with patch('panel.status',return_value='active'),patch('panel.service') as svc:
            svc.return_value.returncode=1
            with self.assertRaises(ValueError):
                act('user-sync',dict(data,text='NETWORK,tcp,REJECT'))
            self.assertEqual(svc.call_count,2)
        self.assertEqual(self.s.users(),before)
        act('user-sync',dict(data,text=''))
        self.assertEqual(act('state',{})['users'][0]['remote_count'],0)

    def test_usage(self):
        import relay
        import calendar
        now=calendar.timegm((2026,3,2,0,1,0))
        first=dict(time=now-2*86400,used=100)
        relay.track_usage({},first)
        second=dict(time=now-86400,used=140)
        relay.track_usage(first,second)
        third=dict(time=now,used=165)
        relay.track_usage(second,third)
        with patch('time.time',return_value=now):
            self.assertEqual(relay.totals(third),dict(today=25,week=165,month=65))

    def test_follow_and_dns(self):
        act=self.s.act
        act('create',self.sample)
        other=dict(ALT,public=self.sample['public'],listen='127.0.0.1')
        act('create',other)
        base=dict(name='iwan0',kind='trojan',host='8.8.8.8',exit_port=443,sni='example.org',secret='private')
        act('egress',base)
        act('labels',dict(name='iwan1',label='直出线路'))
        act('follow',dict(name='iwan1',source='iwan0'))
        act('labels',dict(name='iwan1',label='共享线路'))
        self.assertEqual(act('state',{})['lines'][1]['label'],'共享线路')
        for op,payload in [('follow',dict(name='iwan0',source='iwan1')),('egress',dict(base,name='iwan1')),
                           ('delete',base),('egress',dict(base,kind='direct'))]:
            with self.assertRaises(ValueError):
                act(op,payload)
        for kind,port in [('tls',853),('quic',853),('https',443)]:
            spec=dict(type=kind,port=port,server='1.1.1.1',sni='example.org',cache=False)
            act('dns',dict(name='iwan1',resolver=spec))
            dns=self.s.config('iwan1')['dns']
            self.assertEqual(dns['servers'][0]['bind_interface'],'iwan1')
            self.assertTrue(dns['disable_cache'])
        for bad in [dict(type='udp'),dict(server='127.0.0.1'),dict(sni=''),dict(path='/?secret=1')]:
            with self.assertRaises(ValueError):
                act('dns',dict(name='iwan1',resolver=dict(spec,**bad)))
        act('pool',dict(base,host='8.8.4.4',title='共享节点'))
        tag=act('state',{})['lines'][1]['pool'][1]['tag']
        act('split',dict(name='iwan1',policy=dict(game=tag)))
        act('pin',dict(name='iwan1',target=tag,pin_port=33500))
        before=self.s.config('iwan0')
        with self.assertRaises(ValueError):
            act('pool',dict(base,kind='direct',target=tag))
        self.assertEqual(before,self.s.config('iwan0'))
        act('pool',dict(base,host='1.0.0.1',title='新节点',target=tag))
        act('edit',dict(other,mtu=1360))
        member=self.s.config('iwan1')
        self.assertEqual(member['dns'],dns)
        self.assertEqual(member['outbounds'][0]['bind_interface'],'iwan1')
        self.assertEqual(panel.landings(member)[tag]['server'],'1.0.0.1')
        self.assertEqual(panel.policy(member),dict(game=tag))
        self.assertEqual(member['inbounds'][1]['listen_port'],33500)
        with patch('panel.status',return_value='active'),patch('panel.service') as svc:
            svc.return_value.returncode=1
            with self.assertRaises(ValueError):
                act('sync',dict(name='iwan0',text='trojan://hidden@8.8.8.8:8443?sni=example.org#first'))
            self.assertEqual(member,self.s.config('iwan1'))
            self.assertEqual(len(panel.landings(self.s.config('iwan0'))),2)
        act('follow',dict(name='iwan1',source=''))
        act('pool',dict(base,kind='direct',target=tag))
        self.assertEqual(member,self.s.config('iwan1'))

    def test_transports(self):
        act=self.s.act
        act('create',self.sample)
        uid='782fbf2c-cc5c-4b16-a280-b8f152559855'
        vm=dict(id=uid,add='8.8.8.8',port=443,tls='tls',net='ws',host='example.org',path='/path',ps='vm')
        ss=base64.urlsafe_b64encode(b'2022-blake3-aes-128-gcm:'+base64.b64encode(b'a'*16)).decode()
        lines=['vmess://'+base64.b64encode(json.dumps(vm).encode()).decode(),
               'trojan://pw@8.8.8.8:443?sni=example.org&type=grpc&serviceName=rpc',
               'vless://'+uid+'@8.8.8.8:443?sni=example.org&security=tls&flow=xtls-rprx-vision',
               'anytls://pw@8.8.8.8:443?sni=example.org',
               'ss://'+ss+'@8.8.8.8:443']
        def add(text):
            return act('import',dict(name='iwan0',text=text))
        self.assertEqual(add('\n'.join(lines))['added'],5)
        outs=self.s.config('iwan0')['outbounds']
        self.assertEqual(outs[1]['transport']['headers']['Host'],'example.org')
        self.assertEqual(outs[2]['transport']['service_name'],'rpc')
        self.assertEqual(outs[3]['flow'],'xtls-rprx-vision')
        self.assertEqual(outs[4]['type'],'anytls')
        self.assertEqual(outs[5]['method'],'2022-blake3-aes-128-gcm')
        self.assertEqual(add('proxies:\n - {type: vless, name: ws, server: 8.8.4.4, port: 443, uuid: '+uid+', tls: true, servername: example.org, network: ws, ws-opts: {path: /ws}}')['added'],1)
        for bad in ['&type=ws','&insecure=1','&security=reality']:
            with self.assertRaises(ValueError):
                add(lines[2]+bad)

    def test_more_rules(self):
        import relay
        text=('AND,NETWORK=udp;DST-PORT=443,iwan1\nOR,DOMAIN-SUFFIX,example.org,iwan1')
        with self.assertRaises(ValueError):
            relay.route_list(text,{'iwan1'})
        rules='\n'.join(['DOMAIN-REGEX,^x[0-9]{2,3},iwan0','DOMAIN-KEYWORD,example,iwan0',
           'AND,NETWORK=udp;DST-PORT=443,iwan0','NOT,SRC-PORT=3456,REJECT-DROP',
           'OR,PROTOCOL=tls;PROTOCOL=quic,iwan0','IP-CIDR6,2001:db8::/32,iwan0',
           'SRC-IP-CIDR,192.0.2.0/24,iwan0','SRC-PORT-RANGE,5000-5010,iwan0'])
        custom=relay.route_list(rules,{'iwan0'})
        self.assertTrue(relay.needs_sniff(custom[4]))
        self.assertEqual(custom[0]['domain_regex'],'^x[0-9]{2,3}')
        cfg=dict(inbounds=[],outbounds=[dict(type='direct',tag='iwan0')],route=dict(rules=custom,final='iwan0'))
        test=self.root/'rules.json'
        test.write_text(json.dumps(cfg))
        panel.g.check_config(self.s.binary,test)

    def test_vendor_preset(self):
        import login
        from unittest.mock import Mock
        site=Mock()
        site.lstat.return_value=Mock(st_uid=0,st_mode=0o600,st_size=128)
        site.is_symlink.return_value=False
        site.read_text.return_value=panel.g.line(dict(self.sample))
        with patch.object(login,'SITE',self.root/'missing'),patch.object(login,'OFFICIAL',site),patch.object(login,'addresses',return_value=['8.8.8.8']):
            data=login.first_line()
            self.assertEqual(data['server'],self.sample['server'])
            self.assertNotIn('password',data)
            self.assertNotIn('username',data)
    def test_vendor_multi(self):
        import login
        from unittest.mock import Mock
        site=Mock()
        site.lstat.return_value=Mock(st_uid=0,st_mode=0o600,st_size=128)
        site.is_symlink.return_value=False
        site.read_text.return_value=panel.g.line(self.sample)+"""
[iwan_office]
server=192.0.2.9
username=never-import
password=never-log
port=8400
mtu=1400
srlinks=12
pipeid=12
pipeidx=0
srencryptmode=1
srpassword=test-secret
"""
        with patch.object(login,'SITE',self.root/'missing'),patch.object(login,'OFFICIAL',site),patch.object(login,'addresses',return_value=['8.8.8.8']),patch('builtins.input',return_value='2'),patch('builtins.print') as output:
            data=login.first_line()
            self.assertEqual(data['name'],'iwan0')
            self.assertEqual(data['encrypt'],'0')
            self.assertEqual(data['server'],'192.0.2.9')
            self.assertNotIn('username',data)
            self.assertNotIn('password',data)
            self.assertNotIn('test-secret',str(output.call_args_list))
            self.s.act('create',dict(data,username='new',password='changed'))
            saved=(self.root/'iwan0.conf').read_text()
            self.assertIn('pipeid=12',saved)
            self.assertIn('pipeidx=0',saved)
            self.assertNotIn('never-',saved)
            site.read_text.return_value=site.read_text.return_value.replace('srpassword=test-secret','')
            with self.assertRaises(ValueError):
                login.first_line()

    def test_admin_otp(self):
        import time
        key='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
        self.assertEqual(panel.g.otp(key,1),'287082')
        panel.g.save(self.root/'otp.key',key)
        auth='Bearer '+self.s.admin
        self.assertEqual(self.call('/api/state',{})[0],401)
        with patch('time.time',return_value=59):
            ok,token=self.s.authenticate(auth,'287082',False)
            self.assertTrue(ok)
            self.assertTrue(self.s.authenticate('Bearer '+token,'',False)[0])
            self.assertFalse(self.s.authenticate(auth,'287082',False)[0])
        self.assertFalse(self.s.authenticate('Bearer '+token,'',False)[0])
        self.assertTrue(self.s.authenticate(auth,'',True)[0])
    def test_backup(self):
        import ops
        self.assertIn("127.0.0.1:18771",ops.subscription_site("sub.example.org"))
        with self.assertRaises(ValueError):
            ops.subscription_site("example.org\n:1234")
        import ops
        from cryptography.fernet import InvalidToken
        with patch.object(ops,'KEY',self.root.parent/'key'),patch.object(ops,'DEST',self.root.parent/'backups'),patch.object(panel.g,'ROOT',self.root):
            self.s.act('create',self.sample)
            saved=ops.backup()
            self.assertNotIn(self.sample['password'],saved.read_text())
            self.assertEqual(ops.unpack(saved)['iwan0.conf'],(self.root/'iwan0.conf').read_text())
            saved.write_bytes(saved.read_bytes()[:-5])
            with self.assertRaises(InvalidToken):
                ops.unpack(saved)

    def test_refresh(self):
        act=self.s.act
        act('create',self.sample)
        link='trojan://hidden@8.8.8.8:443?sni=example.org#first'
        def sync(s):
            return act('sync',dict(name='iwan0',text=s))['added']
        self.assertEqual(sync(link),1)
        self.assertEqual(sync(link),0)
        self.assertEqual(sync(link.replace('hidden','changed')),1)
        before=self.s.config('iwan0')
        self.assertEqual(before['outbounds'][1]['password'],'changed')
        with patch('panel.status',return_value='active'),patch('panel.service') as svc:
            svc.return_value.returncode=1
            with self.assertRaises(ValueError):
                sync(link)
            self.assertEqual(self.s.config('iwan0'),before)
        self.assertEqual(self.call('/api/sync',dict(name='iwan0',text=link))[0],404)
        self.assertNotIn('hidden',str(act('state',{})))

    def test_import_and_share(self):
        act=self.s.act
        act('create',self.sample)
        act('create',dict(ALT,public=self.sample['public'],listen='127.0.0.1'))
        links='trojan://hidden@8.8.8.8:443?sni=example.org#first\nss://YWVzLTI1Ni1nY206dGVzdA@8.8.4.4:9443#second'
        def add(text):
            return act('import',dict(name='iwan0',text=text))['added']
        self.assertEqual(add(links),2)
        self.assertEqual(add(base64.b64encode(links.encode()).decode()),0)
        self.assertEqual(add('proxies:\n  - {name: x, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: test}'),1)
        self.assertEqual(add('{"outbounds":[{"type":"trojan","server":"8.8.8.8","server_port":8443,"password":"test","tls":{"enabled":true,"server_name":"example.com"}}]}'),1)
        self.assertEqual(add('hy2://test@8.8.4.4:443?sni=example.org\ntuic://782fbf2c-cc5c-4b16-a280-b8f152559855:pass@8.8.4.4:443?sni=example.org\nsocks5://test:pass@8.8.8.8:1080'),3)
        before=self.s.config('iwan0')
        for bad in ['trojan://test@127.0.0.1:443?sni=x.com','vless://test@8.8.8.8:443?type=ws','trojan://test@8.8.8.8:443?insecure=1']:
            with self.assertRaises(ValueError):
                add(links+'\n'+bad)
        self.assertEqual(before,self.s.config('iwan0'))
        self.assertNotIn('hidden',str(act('state',{})))
        self.assertEqual(act('share',dict(name='iwan1',source='iwan0'))['added'],7)
        self.assertEqual(self.s.config('iwan1')['outbounds'][0]['bind_interface'],'iwan1')

    def test_user_permissions(self):
        if "with_clash_api" not in subprocess.check_output([self.s.binary,"version"],text=True):
            self.skipTest("requires sing-box with_clash_api")
        import relay
        act=self.s.act
        act('create',self.sample)
        act('create',dict(ALT,public=self.sample['public'],listen='127.0.0.1'))
        u=dict(uid='gamer',port=32900,control=33900,paths=['iwan0','iwan1'],final='AUTO',
               game='iwan1',quota=10,rules='DOMAIN-SUFFIX,example.org,iwan0\nPORT-RANGE,10-20,REJECT')
        act('user-save',u)
        self.assertNotIn('password',str(act('state',{})))
        record=self.s.users()['gamer']
        self.assertFalse(relay.valid(record,dict(used=10485760)))
        self.assertFalse(relay.valid(dict(record,expires=1),{}))
        for bad in [dict(allow='not-a-network'),dict(rules='NETWORK,tcp,iwan2'),dict(port=31080),dict(uid='../../'),dict(paths=['iwan1'],game='iwan0')]:
            with self.assertRaises(ValueError):
                act('user-save',dict(u,**bad))
        with patch('panel.status',return_value='active'):
            for fmt in FORMATS:
                url=act('user-link',dict(uid='gamer',format=fmt))['path']
                code,doc=self.call(url,admin=False,auth=False)
                self.assertEqual(code,200)
                for n in inventory(self.root):
                    self.assertNotIn(n['password'],doc)
            from urllib.parse import urlsplit,parse_qs
            mobile=dict(uid='gamer',format='singfake',domain='https://example.org:8443/',mobile=True)
            link=urlsplit(act('user-link',mobile)['import_link'])
            self.assertEqual((link.scheme,link.netloc),('sing-box','import-remote-profile'))
            self.assertEqual(parse_qs(link.query)['url'],['https://example.org:8443'+self.s.identifier_link(record,'singfake')])
            for invalid in [dict(format='links'),dict(domain='http://example.org'),dict(domain='https://example.org:99999')]:
                with self.assertRaises(ValueError):
                    act('user-link',dict(mobile,**invalid))
            act('rotate',{})
            self.assertEqual(self.call(url,admin=False)[0],404)
            url=act('user-link',dict(uid='gamer',format='links'))['path']
        self.assertEqual(self.call(url,admin=False)[0],404)
        act('user-rotate',u)
        self.assertNotEqual(record['node']['password'],self.s.users()['gamer']['node']['password'])
        with self.assertRaises(ValueError):
            act('delete',self.sample)

    def test_multi_landing(self):
        act=self.s.act
        act('create',self.sample)
        base=dict(name='iwan0',kind='trojan',host='8.8.8.8',exit_port=443,
                  sni='example.org',secret='never-export-this')
        act('egress',base)
        act('pool',dict(base,title='落地乙',host='8.8.4.4'))
        def state():
            return act('state',{})['lines'][0]
        tag=state()['pool'][1]['tag']
        req=dict(name='iwan0',target=tag)
        selected=dict(netflix=tag,media='exit',game='via-iwan',ai='best',udp=tag)
        act('split',dict(base,policy=selected))
        act('pin',dict(req,pin_port=32004))
        act('dedicated',dict(base,extra_port=32005))
        act('pin',dict(base,target='exit',pin_port=32006))
        act('labels',dict(base,label='入口甲',landing='默认甲'))
        act('edit',dict(self.sample,mtu=1380))
        cfg=self.s.config('iwan0')
        self.assertEqual(state()['policy'],selected)
        self.assertEqual(state()['pool'][1]['port'],32004)
        self.assertEqual(state()['extra_port'],32005)
        self.assertEqual(cfg['outbounds'][-1]['outbounds'],['exit',tag])
        self.assertEqual(cfg['outbounds'][2]['detour'],'via-iwan')
        self.assertEqual(cfg['outbounds'][0]['bind_interface'],'iwan0')
        self.assertNotIn(base['secret'],str(state()))
        for fmt in FORMATS:
            self.assertNotIn(base['secret'],self.s.export(fmt))
        doc=yaml.safe_load(self.s.export('stashrules'))
        self.assertEqual({n['port'] for n in doc['proxies']},{31080,32004,32005,32006})
        self.assertIn('落地乙',str(doc))
        self.assertEqual(len({n['password'] for n in doc['proxies']}),4)
        for op,payload in [('egress',dict(base,kind='direct')),('pin',dict(req,pin_port=32005)),
                           ('pool',dict(req,kind='direct')),('pool',dict(base,title='落地乙')),
                           ('split',dict(base,policy={'ai':'unknown'}))]:
            with self.assertRaises(ValueError):
                act(op,payload)
            self.assertEqual(self.s.config('iwan0'),cfg)
        act('split',dict(base,policy={'ai':'best'}))
        with self.assertRaises(ValueError):
            act('pool',dict(req,kind='direct'))
        act('split',dict(base,policy={}))
        act('pool',dict(req,kind='direct'))
        self.assertEqual(len(state()['pool']),1)
        self.assertNotIn('32004',self.s.export('stashrules'))
        self.assertNotIn(tag,str(self.s.config('iwan0')))

    def test_cli_local_socket(self):
        import login
        srv=panel.cli_server(self.s)
        self.addCleanup(srv.server_close)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.assertEqual((self.root/'admin.sock').stat().st_mode&0o777,0o600)
        with patch.object(panel.g,'ROOT',self.root):
            self.assertEqual(login.state(),[])
            login.request('/api/create',self.sample)
            self.assertEqual(login.state()[0]['name'],'iwan0')
            with patch.object(self.s,'admin','wrong-key'):
                for _ in range(16):
                    with self.assertRaises(ValueError):
                        login.state()

    def test_vps_policy(self):
        act=self.s.act
        act('create',self.sample)
        choices=dict(game='via-iwan',media='exit',ai='exit',udp='via-iwan')
        data=dict(name='iwan0',policy=choices)
        with self.assertRaises(ValueError):
            act('split',data)
        act('egress',dict(name='iwan0',kind='trojan',host='8.8.8.8',exit_port=443,
                          sni='example.org',secret='private-landing'))
        act('split',data)
        act('edit',dict(self.sample,mtu='1340'))
        self.assertEqual(act('state',{})['lines'][0]['policy'],choices)
        before=self.s.config('iwan0')
        rules=before['route']['rules']
        self.assertEqual(rules[0]['action'],'sniff')
        self.assertEqual(rules[-1]['network'],'udp')
        self.assertEqual(rules[-5]['action'],'reject')
        self.assertIn('netflix.com',rules[-3]['domain_suffix'])
        self.assertEqual(before['route']['final'],'exit')
        for bad in [dict(ai='direct'),dict(unknown='exit'),[]]:
            with self.assertRaises(ValueError):
                act('split',dict(data,policy=bad))
        self.assertEqual(before,self.s.config('iwan0'))
        act('egress',dict(name='iwan0',kind='direct'))
        self.assertEqual(act('state',{})['lines'][0]['policy'],{})

    def test_preset_login(self):
        import login
        from unittest.mock import Mock
        params={k:v for k,v in self.sample.items() if k not in ('username','password','name')}
        params['listen']='192.0.2.2'
        site=Mock()
        site.lstat.return_value=Mock(st_uid=0,st_mode=0o600,st_size=256)
        site.is_symlink.return_value=False
        site.read_text.return_value=json.dumps(params)
        def request(path,data):
            if path=='/api/start':
                return {}
            return self.s.act(path[5:],data)
        ready=[dict(name='iwan0',ready=True,tunnel='active',proxy='active')]
        with patch.object(login,'SITE',site),patch.object(login,'enable') as enable,patch.object(login,'addresses',return_value=[params['listen']]), \
                patch.object(login,'state',side_effect=[[],ready]),patch.object(login,'request',side_effect=request), \
                patch('builtins.input',return_value='test-account') as user, \
                patch('getpass.getpass',return_value='test-password') as secret,patch('builtins.print') as output:
            login.run()
            enable.assert_called_once()
            user.assert_called_once()
            secret.assert_called_once()
            self.assertNotIn('test-password',str(output.call_args_list))
            self.assertIn('username=test-account',(self.root/'iwan0.conf').read_text())
    def test_parallel_nodes_and_mobile_rules(self):
        act=self.s.act
        act('create',self.sample)
        alias=dict(name='iwan0',label='线路甲',landing='落地乙')
        extra=dict(name='iwan0',extra_port=32000)
        with self.assertRaises(ValueError):
            act('dedicated',extra)
        act('egress',dict(name='iwan0',kind='trojan',host='8.8.8.8',exit_port=443,
                          sni='example.org',secret='private-landing'))
        act('dedicated',extra)
        with patch('panel.status',return_value='active'):
            act('labels',alias)
        for bad in ('name,REJECT','abc\nname','x'*33):
            with self.assertRaises(ValueError):
                act('labels',dict(alias,label=bad))
        for port in (18771,self.sample['listen_port']):
            with self.assertRaises(ValueError):
                act('dedicated',dict(extra,extra_port=port))
        other=dict(ALT,public=self.sample['public'],listen='127.0.0.1')
        with self.assertRaises(ValueError):
            act('create',dict(other,listen_port=32000))
        act('create',other)
        act('edit',dict(self.sample,mtu='1350'))
        path=act('link',dict(format='stashrules'))['path']
        status,doc=self.call(path,admin=False,auth=False)
        self.assertEqual(status,200)
        self.assertNotIn('private-landing',doc)
        self.assertEqual(self.s.export('mihomorules'),doc)
        dest=self.root/'mobile.yaml'
        subprocess.run(['python3','-IB',str(Path(panel.__file__).with_name('gateway.py')),
                        'export','stashrules',dest,'--root',self.root],check=True)
        self.assertEqual(dest.read_text(),doc)
        data=yaml.safe_load(doc)
        main,parallel,other=data['proxies']
        self.assertEqual(parallel['port'],32000)
        self.assertNotEqual(main['password'],parallel['password'])
        self.assertIn('线路甲',main['name'])
        self.assertIn('落地乙',main['name'])
        for fmt in set(FORMATS)-{'stashrules','mihomorules'}:
            self.assertNotIn(parallel['password'],self.s.export(fmt))
        cfg=self.s.config('iwan0')
        self.assertEqual(cfg['inbounds'][1]['password'],parallel['password'])
        self.assertEqual(cfg['route']['rules'][-1]['outbound'],'via-iwan')
        self.assertEqual(cfg['route']['rules'][-2]['action'],'reject')
        groups={g['name']:g['proxies'] for g in data['proxy-groups']}
        self.assertEqual(groups['链式代理'],[main['name']])
        self.assertIn(parallel['name'],groups['专线直出'])
        for k in ('延迟优选','故障转移','负载均衡'):
            self.assertNotIn(k,groups)
        self.assertNotIn('generate_204',doc)
        self.assertEqual(groups['游戏加速'][0],main['name'])
        self.assertEqual(groups['国内网络'][0],'DIRECT')
        self.assertEqual(data['rules'][-1],'MATCH,出口')
        self.assertIn('DOMAIN-SUFFIX,chatgpt.com,AI 服务',data['rules'])
        self.assertIn('DOMAIN-SUFFIX,netflix.com,流媒体',data['rules'])
        act('rekey',extra)
        for item in (main,parallel):
            self.assertNotIn(item['password'],self.s.export('stashrules'))
        act('egress',dict(name='iwan0',kind='direct'))
        self.assertEqual(len(self.s.config('iwan0')['inbounds']),1)
        self.assertNotIn('链式代理',self.s.export('stashrules'))
        self.assertNotIn('dedicated',str(self.s.config('iwan0')))

    def test_chain_and_account(self):
        self.s.act('create',dict(self.sample,srpassword='keep-this'))
        node=inventory(self.root)[0]
        cfg=self.root/'iwan0.json'
        def read():
            return json.loads(cfg.read_text())
        req=dict(name='iwan0',host='8.8.8.8',exit_port=443,method='aes-256-gcm',
                 sni='example.org',secret='782fbf2c-cc5c-4b16-a280-b8f152559855')
        for kind in ('trojan','vless','shadowsocks'):
            self.s.act('egress',dict(req,kind=kind))
            data=read()
            self.assertEqual(data['route']['final'],'exit')
            base,out=data['outbounds']
            self.assertEqual(base['bind_interface'],'iwan0')
            self.assertEqual(out['detour'],base['tag'])
            self.assertEqual(out['type'],kind)
            if kind!='shadowsocks':
                self.assertFalse(out['tls']['insecure'])
            self.assertEqual(cfg.stat().st_mode&0o777,0o600)
        self.s.act('edit',dict(self.sample,mtu='1380'))
        self.assertEqual(read()['outbounds'][-1],out)
        self.assertEqual(self.call('/api/account',dict(name='iwan0',username='new-user',
                         password='new-password',server='10.0.0.1'))[0],200)
        conf=(self.root/'iwan0.conf').read_text()
        for value in ('new-user','new-password','keep-this',self.sample['server']):
            self.assertIn(value,conf)
        self.assertEqual(inventory(self.root)[0],node)
        for payload in [self.call('/api/state',{})[1]]+[self.call('/download/'+f)[1] for f in FORMATS]:
            for value in ('new-user','new-password','keep-this',req['secret'],req['host']):
                self.assertNotIn(value,payload)
        self.s.act('rekey',req)
        self.assertEqual(read()['outbounds'][-1],out)
        self.s.act('egress',dict(name='iwan0',kind='direct'))
        self.assertEqual(read()['outbounds'],[base])
        self.assertEqual(read()['route']['final'],'via-iwan')
        self.assertNotIn(req['secret'],cfg.read_text())

    def test_invalid_exit(self):
        self.s.act('create',dict(self.sample,public='8.8.4.4'))
        cfg=self.root/'iwan0.json'
        before=cfg.read_bytes()
        req=dict(name='iwan0',kind='trojan',host='8.8.8.8',exit_port=443,
                 sni='example.org',secret='sample')
        for override in [dict(host=h) for h in ('::1','127.0.0.1','8.8.4.4','10.0.0.1','169.254.169.254')]+[
                dict(kind='vless'),dict(kind='unknown'),dict(sni=''),dict(exit_port=0)]:
            self.assertEqual(self.call('/api/egress',dict(req,**override))[0],400)
        with patch('panel.status',return_value='active'):
            self.assertEqual(self.call('/api/egress',req)[0],400)
        self.assertEqual(cfg.read_bytes(),before)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'private'
        self.s=panel.Store(self.root,os.environ['SING_BOX'])
        for feed in (True,False):
            srv=panel.server(self.s,feed,0)
            threading.Thread(target=srv.serve_forever,daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            if feed:
                self.feed=srv.server_port
            else:
                self.admin=srv.server_port
        mocked=patch('panel.status',return_value='inactive')
        mocked.start()
        self.addCleanup(mocked.stop)
        self.sample=dict(SAMPLE,public='203.0.113.9',listen='127.0.0.1')

    def call(self,path,body=None,admin=True,auth=True,host='localhost:18770'):
        headers={'Host':host,'Content-Type':'application/json'}
        if auth:
            headers['Authorization']='Bearer '+self.s.admin
        c=http.client.HTTPConnection('127.0.0.1',self.admin if admin else self.feed,timeout=5)
        try:
            c.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),headers)
            r=c.getresponse()
            return r.status,r.read().decode()
        finally:
            c.close()

    def test_dashboard_isolated_node(self):
        self.s.act('create',self.sample)
        self.s.act('create',dict(ALT,public=self.sample['public'],listen='127.0.0.1'))
        first,second=inventory(self.root)
        params=dict(name=second['name'])
        for op in ('/api/node-link','/api/traffic'):
            self.assertEqual(self.call(op,params,auth=False)[0],401)
            self.assertNotEqual(self.call(op,params,admin=False)[0],200)
            self.assertEqual(self.call(op,dict(name='iwan88'))[0],400)
        result=json.loads(self.call('/api/node-link',params)[1])
        self.assertEqual(result,dict(link=render([second],'links').strip()))
        self.assertNotIn(first['name'],result['link'])
        self.assertNotIn(result['link'],self.call('/api/state',{})[1])
        with patch('panel.counters',return_value=[123,456]):
            self.assertEqual(json.loads(self.call('/api/traffic',params)[1]),{'traffic':[123,456]})

    def test_access(self):
        self.assertEqual(self.call('/api/state',{},auth=False)[0],401)
        self.assertEqual(self.call('/api/state',{},host='invalid')[0],403)
        self.assertEqual(self.call('/api/create',self.sample)[0],200)
        for path in ['/','/api/state','/download/stash','/sub/links/no']:
            self.assertEqual(self.call(path,admin=False)[0],404)
        self.assertEqual(self.call('/api/start',{'name':'../../foo'})[0],400)
        self.assertEqual(self.call('/api/create',self.sample)[0],400)
        private=self.call('/api/state',{})[1]
        for secret in [self.sample['username'],self.sample['password'],inventory(self.root)[0]['password']]:
            self.assertNotIn(secret,private)
        link=json.loads(self.call('/api/link',{'format':'links'})[1])['path']
        self.assertEqual(self.call(link,admin=False,auth=False)[0],200)
        self.assertEqual(self.call(link.replace('links','stash'),admin=False)[0],404)
        self.call('/api/rotate',{})
        self.assertEqual(self.call(link,admin=False)[0],404)

    def test_exports(self):
        self.s.act('create',self.sample)
        self.s.act('create',dict(ALT,public='2001:db8::5',listen='::1'))
        nodes=inventory(self.root)
        for fmt in FORMATS:
            code,doc=self.call('/download/'+fmt)
            self.assertEqual(code,200)
            self.assertNotIn(SAMPLE['password'],doc)
            if fmt in ('stash','mihomo','provider'):
                self.assertEqual(yaml.safe_load(doc)['proxies'],nodes)
            if fmt in ('outbounds','singbox','singfake'):
                if fmt != 'outbounds':
                    self.assertIs(json.loads(doc)['route']['auto_detect_interface'], True)
                f=self.root/'check.json'
                f.write_text(doc)
                subprocess.run([self.s.binary,'check','-c',f],check=True)
            if fmt=='base64':
                self.assertEqual(base64.b64decode(doc).decode(),render(nodes,'links'))
            if fmt in ('links','qx'):
                self.assertIn('[2001:db8::5]:31081',doc)
            if fmt=='surge':
                self.assertIn('FINAL,Gateway',doc)

    def test_update(self):
        self.s.act('create',self.sample)
        original=inventory(self.root)[0]['password']
        updated=dict(self.sample,password='',username='',mtu='1350')
        self.s.act('edit',updated)
        self.assertIn('mtu=1350',(self.root/'iwan0.conf').read_text())
        self.assertIn('password=demo-only',(self.root/'iwan0.conf').read_text())
        self.assertEqual(inventory(self.root)[0]['password'],original)
        with patch('panel.status',return_value='active'):
            with self.assertRaises(ValueError):
                self.s.act('edit',updated)
        self.s.act('rekey',{'name':'iwan0'})
        self.assertNotEqual(inventory(self.root)[0]['password'],original)
        with patch('panel.service') as service:
            service.return_value.stdout='disabled'
            self.s.act('delete',{'name':'iwan0'})
        self.assertEqual(inventory(self.root),[])

    def test_rollback(self):
        self.s.act('create',self.sample)
        before=(self.root/'iwan0.json').read_bytes()
        real=panel.atomic
        calls=[]
        def fail(path,text):
            calls.append(path)
            if len(calls)==3:
                raise OSError()
            real(path,text)
        with patch('panel.atomic',side_effect=fail),self.assertRaises(OSError):
            self.s.act('rekey',{'name':'iwan0'})
        self.assertEqual((self.root/'iwan0.json').read_bytes(),before)
        self.assertFalse((self.root/'.pending').exists())


if __name__=='__main__':
    unittest.main()
