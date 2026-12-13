#!/usr/bin/env python3
"""Local-only admin API and a separate read-only subscription HTTP listener."""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socketserver
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import gateway as g
import relay,landing
from subscriptions import FORMATS,inventory,export,BUSINESS

LOCK=threading.RLock()


def atomic(path,data):
    with tempfile.TemporaryDirectory(dir=path.parent) as d:
        tmp=Path(d)/'value'
        g.save(tmp,data)
        os.replace(tmp,path)


def service(name,kind,op):
    return subprocess.run(['systemctl',op,'iwan-'+kind+'@'+name+'.service'],
                          capture_output=True,text=True,timeout=25)


def status(name,kind):
    try:
        state=service(name,kind,'is-active').stdout.strip()
        return state if state in ('active','inactive','failed','activating','deactivating') else 'unknown'
    except (OSError,subprocess.TimeoutExpired):
        return 'unknown'


def counters(name):
    try:
        return [int((Path('/sys/class/net')/name/'statistics'/k).read_text()) for k in ('rx_bytes','tx_bytes')]
    except (OSError,ValueError):
        return [None,None]


def make_exit(data):
    kind=data['kind']
    if kind=='direct':
        return None
    g.require(kind in ('shadowsocks','trojan','vless','socks5','hysteria2','tuic','vmess','anytls'),'不支持的落地类型')
    host=g.ip(data['host'])
    addr=ipaddress.ip_address(host)
    g.require(addr.is_global and not addr.is_reserved and not addr.is_loopback
              and not addr.is_link_local and not getattr(addr,'ipv4_mapped',None),'需要公网 IP')
    out=dict(tag='exit',type=kind,server=host,server_port=g.number(data['exit_port'],1,65535),
             detour='via-iwan')
    secret=g.field(data['secret'])
    if data.get('transport'):
        g.require(kind in ('vless','vmess','trojan'),'不支持该传输')
        t=data['transport']
        out['transport']=landing.transport(t['type'],t.get('path',''),t.get('host') or
            t.get('headers',{}).get('Host',''),t.get('service_name',''))
    if data.get('flow'):
        g.require(kind=='vless' and data['flow']=='xtls-rprx-vision' and not data.get('transport'),'无效流控')
        out['flow']=data['flow']
    if kind=='shadowsocks':
        g.require(data['method'] in ('aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305',
                  '2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305'),'加密方式错误')
        out.update(method=data['method'],password=secret)
    elif kind=='socks5':
        out.update(type='socks',version='5',username=g.field(data['user']),password=secret)
    else:
        domain=data['sni'].lower()
        g.require(len(domain)<=253 and '.' in domain and all(
            re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part)
            for part in domain.split('.')),'证书域名错误')
        out['tls']=dict(enabled=True,server_name=domain,insecure=False)
        if kind=='tuic':
            import uuid
            out.update(uuid=str(uuid.UUID(data['uuid'])),password=secret)
            out['tls']['alpn']=['h3']
        elif kind in ('vless','vmess'):
            import uuid
            out['uuid']=str(uuid.UUID(secret))
            if kind=='vmess':
                g.require(data['security'] in ('auto','aes-128-gcm','chacha20-poly1305'),'加密方式错误')
                out.update(alter_id=g.number(data['aid'],0,65535),security=data['security'])
        else:
            out['password']=secret
    return out


def set_exit(cfg,out,nodes):
    base=cfg['outbounds'][0]
    g.require(base['tag']=='via-iwan' and base['type']=='direct' and base.get('bind_interface'),
              '缺少专线出口')
    if out:
        g.require(not any(n['server']==out['server'] for n in nodes),'不能使用本机作为落地')
    others=[x for x in cfg['outbounds'][1:] if x['tag']!='exit']
    g.require(out or not others,'请先移除其他落地')
    cfg['outbounds']=[base,out]+others if out else [base]
    cfg['route']['final']='exit' if out else 'via-iwan'


CATEGORIES={
    'youtube':['youtube.com','youtu.be','ytimg.com','googlevideo.com'],
    'netflix':['netflix.com','nflxvideo.net','nflximg.net','nflxso.net'],
    'telegram':['telegram.org','telegram.me','t.me','telesco.pe'],
    'github':['github.com','githubusercontent.com','githubassets.com'],
    'game':BUSINESS['游戏加速'],'media':BUSINESS['流媒体'],'ai':BUSINESS['AI 服务']
}


def landings(cfg):
    return {out['tag']:out for out in cfg['outbounds'] if out.get('detour')=='via-iwan'}


def listener(cfg,tag):
    return next((x for x in cfg['inbounds'] if x['tag']==tag),{})


def fixed_port(cfg,tag,raw):
    g.require(tag in landings(cfg),'落地不存在')
    key='fixed-'+tag
    old=listener(cfg,key)
    cfg['inbounds']=[i for i in cfg['inbounds'] if i['tag']!=key]
    rules=cfg['route']['rules']
    rules[:]=[r for r in rules if r.get('inbound')!=key]
    if raw!='':
        port=g.number(raw,1024,65535)
        cfg['inbounds'].append(dict(cfg['inbounds'][0],tag=key,listen_port=port,
                                     password=old.get('password') or secrets.token_urlsafe(32)))
        rules.append(dict(inbound=key,action='route',outbound=tag))


def change_pool(cfg,data,nodes,profile):
    pool=landings(cfg)
    g.require('exit' in pool,'请先设置默认落地')
    tag=data.get('target','')
    if tag:
        g.require(tag in pool and tag!='exit','无此附加落地')
    labels=profile.setdefault('names',{})
    if data['kind']=='direct':
        g.require(tag and tag not in policy(cfg).values(),'请先解除业务引用')
        fixed_port(cfg,tag,'')
        cfg['outbounds'].remove(pool[tag])
        labels.pop(tag,None)
        return
    title=data['title'].strip()
    g.require(re.fullmatch(r'[一-鿿A-Za-z0-9 _.-]{1,32}',title)
              and title not in [v for k,v in labels.items() if k!=tag],'落地名称无效或重复')
    out=make_exit(data)
    g.require(not any(n['server']==out['server'] for n in nodes),'不能使用本机作为落地')
    if not tag:
        g.require(len(pool)<16,'每条专线最多 16 个落地')
        tag='exit-'+secrets.token_hex(6)
        cfg['outbounds'].append(out)
    else:
        cfg['outbounds'][cfg['outbounds'].index(pool[tag])]=out
    out['tag']=tag
    labels[tag]=title



def policy(cfg):
    choices={}
    for rule in cfg['route']['rules']:
        if rule.get('inbound')!='phone':
            continue
        for key,domains in CATEGORIES.items():
            if rule.get('domain_suffix')==domains:
                choices[key]=rule['outbound']
        if rule.get('network')=='udp':
            choices['udp']=rule['outbound']
    return choices


def split(cfg,choices):
    pool=landings(cfg)
    allowed={'via-iwan',*pool}
    if len(pool)>1:
        allowed.add('best')
    g.require(isinstance(choices,dict) and set(choices)<=set(CATEGORIES)|{'udp'}
              and all(v in allowed for v in choices.values()),'无效分流选择')
    cfg['outbounds']=[o for o in cfg['outbounds'] if o['tag']!='best']
    if 'best' in choices.values():
        cfg['outbounds'].append(dict(type='urltest',tag='best',outbounds=list(pool),
                                     url='https://www.gstatic.com/generate_204',interval='3m',
                                     tolerance=50,interrupt_exist_connections=False))
    rules=cfg['route']['rules']
    rules[:]=[r for r in rules if r.get('inbound')!='phone']
    if not choices:
        return
    g.require(cfg['route']['final']=='exit','请先设置落地')
    if any(k in choices for k in CATEGORIES):
        rules.insert(0,dict(inbound='phone',action='sniff',timeout='300ms'))
    for key,domains in CATEGORIES.items():
        if key in choices:
            rules.append(dict(inbound='phone',domain_suffix=domains,action='route',outbound=choices[key]))
    if 'udp' in choices:
        rules.append(dict(inbound='phone',network='udp',action='route',outbound=choices['udp']))


def dedicated(cfg,port=None,password=None):
    """Attach a separately authenticated inbound after shared DNS and IP guards."""
    cfg['inbounds']=[x for x in cfg['inbounds'] if x['tag']!='dedicated']
    rules=cfg['route']['rules']
    rules[:]=[r for r in rules if r.get('inbound')!='dedicated']
    if port:
        g.require(cfg['route']['final']=='exit','仅链式线路可增设直出入口')
        extra=dict(cfg['inbounds'][0],tag='dedicated',listen_port=port,
                   password=password or secrets.token_urlsafe(32))
        cfg['inbounds'].append(extra)
        rules.append(dict(inbound='dedicated',action='route',outbound='via-iwan'))


def inherit_landings(cfg,source):
    """Replicate the named pool but retain the member's own dialer, DNS and listeners."""
    pool=landings(source)
    g.require('exit' in pool,'请先解除共享关系')
    for item in cfg['inbounds']:
        if item['tag'].startswith('fixed-'):
            g.require(item['tag'][6:] in pool,'固定端口仍在引用该落地')
    choices=policy(cfg)
    cfg['outbounds']=[cfg['outbounds'][0],*pool.values()]
    cfg['route']['final']='exit'
    split(cfg,choices)


def inherit_names(dest,source):
    for key in ('names','landing'):
        if key in source:
            dest[key]=source[key]
        else:
            dest.pop(key,None)


def dns_config(data,name):
    kind=data['type']
    g.require(kind in ('https','tls','quic'),'需要加密 DNS')
    addr=g.ip(data['server'])
    ip=ipaddress.ip_address(addr)
    g.require(ip.is_global and not ip.is_reserved and not ip.is_link_local and
              not getattr(ip,'ipv4_mapped',None),'DNS 服务器必须为公网地址')
    domain=data['sni'].lower()
    g.require(landing.domain(domain),'DNS 证书域名错误')
    resolver=dict(type=kind,tag='secure',server=addr,server_port=g.number(data['port'],1,65535),
                  tls=dict(server_name=domain,insecure=False),bind_interface=name)
    if kind=='https':
        path=data.get('path','/dns-query')
        g.require(re.fullmatch('/[a-zA-Z0-9._/-]{0,127}',path),'DoH 路径错误')
        resolver['path']=path
    return dict(servers=[resolver],final='secure',disable_cache=not data.get('cache',True))


def host_info():
    rows={k:int(v.strip().split()[0]) for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())}
    return dict(load=round(os.getloadavg()[0],2),memory=round(100*(1-rows['MemAvailable']/rows['MemTotal'])))


class Store:
    def __init__(self,root,binary):
        self.root,self.binary=root,binary
        self.sessions={}
        self.last_login,self.retry=-1,0
        root.mkdir(mode=0o700,exist_ok=True)
        g.require(not root.is_symlink() and root.stat().st_uid==os.geteuid() and not root.stat().st_mode&0o077,
                  '配置目录必须由当前用户独占，权限 0700')
        for key in ('admin.key','feed.key'):
            if not (root/key).exists():
                g.save(root/key,secrets.token_urlsafe(32))
        self.admin=(root/'admin.key').read_text().strip()
        g.require(len(self.admin)>=40,'管理密钥异常')
        if (root/'.pending').exists():
            self.restore()

    def authenticate(self,header,code,local):
        import time
        secret=self.root/'otp.key'
        key_ok=secrets.compare_digest(header,'Bearer '+self.admin)
        if local or not secret.exists():
            return key_ok,None
        now=time.time()
        with LOCK:
            self.sessions={k:v for k,v in self.sessions.items() if v>now}
            if header in self.sessions:
                return True,None
            if not key_ok or now<self.retry or not code:
                return False,None
            self.retry=now+2
            counter=int(now//30)
            if counter<=self.last_login or not secrets.compare_digest(g.otp(secret.read_text().strip(),counter),code):
                return False,None
            if len(self.sessions)>=12:
                self.sessions.pop(next(iter(self.sessions)))
            self.last_login=counter
            token=secrets.token_urlsafe(32)
            self.sessions['Bearer '+token]=now+3600
            return True,token

    def link(self,fmt):
        key=(self.root/'feed.key').read_text().strip().encode()
        g.require(len(key)>=40,'订阅密钥异常')
        return '/sub/'+fmt+'/'+hmac.new(key,fmt.encode(),hashlib.sha256).hexdigest()

    def restore(self):
        pending=self.root/'.pending'
        for name,old in json.loads(pending.read_text()).items():
            g.require(re.fullmatch(r'(iwan[0-9]{1,4}\.(json|conf)|nodes\.json|profiles\.json|user-[a-z][a-z0-9_]{0,23}\.json|Stash\.yaml)',name),'恢复记录错误')
            if old is None:
                (self.root/name).unlink(missing_ok=True)
            else:
                atomic(self.root/name,old)
        pending.unlink()

    def commit(self,changes):
        backup={f:(self.root/f).read_text() if (self.root/f).exists() else None for f in changes}
        atomic(self.root/'.pending',json.dumps(backup))
        try:
            for name,data in changes.items():
                if data is None:
                    (self.root/name).unlink(missing_ok=True)
                else:
                    atomic(self.root/name,data)
            (self.root/'.pending').unlink()
        except Exception:
            self.restore()
            raise

    def profiles(self):
        path=self.root/'profiles.json'
        return json.loads(path.read_text()) if path.exists() else {}

    def config(self,name):
        g.require(re.fullmatch('iwan[0-9]{1,4}',name),'网卡名错误')
        return json.loads((self.root/(name+'.json')).read_text())

    def export(self,fmt):
        return export(self.root,fmt)

    def describe(self,node):
        name=node['name']
        fields=dict(s.split('=',1) for s in (self.root/(name+'.conf')).read_text().splitlines() if '=' in s)
        data={k:fields[k] for k in ('port','server','mtu','encrypt','srlinks')}
        cfg=json.loads((self.root/(name+'.json')).read_text())
        data.update(self.profiles().get(name,{}))
        data.pop('managed',None)
        data['extra_port']=listener(cfg,'dedicated').get('listen_port','')
        names=data.pop('names',{})
        data['pool']=[dict(tag=k,kind=v['type'],title=(data.get('landing') or '默认落地')
                          if k=='exit' else names.get(k,k),
                          port=listener(cfg,'fixed-'+k).get('listen_port',''))
                      for k,v in landings(cfg).items()]
        dns=cfg['dns']['servers'][0]
        data['resolver']=dict(type=dns['type'],server=dns['server'],sni=dns['tls']['server_name'],
                              port=dns.get('server_port',443),path=dns.get('path','/dns-query'),
                              cache=not cfg['dns'].get('disable_cache',False))
        ips=g.tunnel_ips(name)
        data.update(policy=policy(cfg),name=name,public=node['server'],listen_port=node['port'],listen=cfg['inbounds'][0]['listen'],
                    ips=ips,ready=bool(ips),tunnel=status(name,'tunnel'),proxy=status(name,'proxy'),
                    egress=landings(cfg).get('exit',{'type':'direct'})['type'],traffic=counters(name))
        return data

    def users(self):
        return {u['uid']:u for u in (json.loads(p.read_text()) for p in self.root.glob('user-*.json'))}

    def user_state(self,user):
        stats=relay.metrics(user)
        return dict({k:user[k] for k in ('uid','control','paths','game','rules','quota','expires')},
                    mode='manual',port=user['node']['port'],final=user['config']['route']['final'],
                    remote_count=sum(1 for x in user.get('remote','').splitlines() if x.strip() and not x.lstrip().startswith('#')),
                    selectable=any(r.get('outbound')=='AUTO' for r in user['config']['route']['rules'])
                               or user['config']['route']['final']=='AUTO',
                    totals=relay.totals(stats),stats=stats,valid=relay.valid(user,stats),service=status(user['uid'],'user'))

    def identifier_link(self,user,fmt):
        return relay.link(user,fmt,(self.root/'feed.key').read_bytes().strip())

    def user_action(self,op,data,nodes):
        uid=relay.identity(data['uid'])
        users=self.users()
        user=users.get(uid)
        path='user-'+uid+'.json'
        if op=='user-generation':
            g.require(user,'用户不存在')
            return dict(epoch=user['epoch'])
        if op in ('user-save','user-sync'):
            g.require(user or len(users)<32,'用户数量达到上限')
            state=status(uid,'user')
            reload=op=='user-sync' and state=='active'
            g.require(reload or state in ('inactive','failed'),'请先停用用户')
            if op=='user-sync':
                g.require(user and user['epoch']==data['epoch'],'用户已更换')
                remote=data['text'].strip()
                g.require(not data['text'] or any(s.strip() and not s.lstrip().startswith('#') for s in remote.splitlines()),'规则文件为空')
                if remote==user.get('remote',''):
                    return dict(added=0)
                user=dict(user,remote=remote)
                data=dict(user,port=user['node']['port'],final=user['config']['route']['final'])
            sources={}
            ports={18770,18771}
            for node in nodes:
                cfg=self.config(node['name'])
                sources[node['name']]={'node':node,'inbound':cfg['inbounds'][0]}
                ports.update(x['listen_port'] for x in cfg['inbounds'])
            for k,u in users.items():
                if k!=uid:
                    ports.update([u['node']['port'],u['control']])
            new=relay.build(data,sources,user)
            g.require(not ports.intersection({new['node']['port'],new['control']}),'端口重复')
            with tempfile.TemporaryDirectory(dir=self.root) as d:
                f=Path(d)/'user.json'
                g.save(f,json.dumps(new['config']))
                g.check_config(self.binary,f)
            old=(self.root/path).read_text() if reload else None
            self.commit({path:json.dumps(new)})
            if reload:
                import time
                try:
                    g.require(service(uid,'user','restart').returncode==0,'应用失败')
                    time.sleep(3)
                    g.require(status(uid,'user')=='active','服务未就绪')
                except Exception:
                    self.commit({path:old})
                    service(uid,'user','restart')
                    raise
            return dict(added=1) if op=='user-sync' else {}
        g.require(user,'用户不存在')
        if op=='user-link':
            g.require(relay.valid(user,relay.metrics(user)) and status(uid,'user')=='active','用户未启用')
            path=self.identifier_link(user,data['format'])
            if data.get('qr'):
                domain=data['domain'].rstrip('/')
                g.require(re.fullmatch(r'https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?',domain),'域名无效')
                png=subprocess.run(['qrencode','-o','-'],input=(domain+path).encode(),
                                   capture_output=True,check=True,timeout=5).stdout
                return dict(png=base64.b64encode(png).decode())
            return dict(path=path)
        if op=='user-select':
            g.require(status(uid,'user')=='active','用户未启用')
            relay.select(user,data['path'])
            return {}
        if op=='user-start':
            g.require(relay.valid(user,relay.metrics(user)),'已过期或超额')
            for cmd in ('enable','start'):
                g.require(service(uid,'user',cmd).returncode==0,'启用失败')
            return {}
        if op=='user-rotate':
            g.require(status(uid,'user') in ('inactive','failed'),'请先停用用户')
            user['config']['inbounds'][0]['password']=user['node']['password']=secrets.token_urlsafe(32)
            self.commit({path:json.dumps(user)})
            return {}
        g.require(op in ('user-delete','user-stop'),'无此操作')
        for cmd in ('disable','stop'):
            g.require(service(uid,'user',cmd).returncode==0,'停用失败')
        if op=='user-delete':
            self.commit({path:None})
        return {}

    def act(self,op,data):
        if (self.root/'.pending').exists():
            self.restore()
        nodes=inventory(self.root)
        if op.startswith('user-'):
            return self.user_action(op,data,nodes)
        if op=='state':
            return dict(host=host_info(),users=[self.user_state(u) for u in self.users().values()],lines=[self.describe(n) for n in nodes],formats=FORMATS)
        if op=='rotate':
            atomic(self.root/'feed.key',secrets.token_urlsafe(32))
            return {}
        if op=='link':
            fmt=data['format']
            g.require(fmt in FORMATS and nodes,'请先添加线路')
            return {'path':self.link(fmt)}
        name=data['name']
        g.require(re.fullmatch('iwan[0-9]{1,4}',name),'网卡名错误')
        old=next((n for n in nodes if n['name']==name),None)
        profiles=self.profiles()
        followers=[n['name'] for n in nodes if profiles.get(n['name'],{}).get('follow')==name]
        following=profiles.get(name,{}).get('follow')
        if following:
            g.require(op not in ('egress','pool','share','sync','import'),'请到来源线路管理落地')
        if followers:
            g.require(op not in ('delete','follow'),'请先解除共享')
        if op=='labels':
            g.require(old,'无此线路')
            entry=dict(label=data['label'].strip(),landing=data.get('landing','').strip())
            for value in entry.values():
                g.require(re.fullmatch(r'[一-鿿A-Za-z0-9 _.-]{0,32}',value),'名称无效')
            profiles.setdefault(name,{}).update(entry)
            if following:
                inherit_names(profiles[name],profiles.get(following,{}))
            for child in followers:
                inherit_names(profiles[child],profiles[name])
            self.commit({'profiles.json':json.dumps(profiles)})
            return {}
        if op in ('start','stop'):
            g.require(old,'无此线路')
            order=['tunnel','proxy'] if op=='start' else ['proxy','tunnel']
            for kind in order:
                g.require(service(name,kind,op).returncode==0,'服务操作失败，请检查 systemd 状态')
            return {}
        g.require(op in ('create','edit','delete','rekey','account','egress','dedicated','split','pool','pin','import','share','sync','follow','dns'),'未知操作')
        g.require((old is None)==(op=='create'),'线路不存在或重名')
        restarts=[]
        if op=='sync':
            state=status(name,'proxy')
            g.require(state in ('inactive','active','failed'),'服务状态未知')
            if state=='active':
                restarts.append(name)
        else:
            g.require(all(status(name,k) in ('inactive','failed') for k in ('proxy','tunnel')),
                  '请先停止线路并确认 systemd 状态')
        cf=name+'.conf'
        jf=name+'.json'
        if op in ('edit','rekey','delete'):
            g.require(not any(name in u['paths'] for u in self.users().values()),'需先解除用户授权')
        if op=='delete':
            for kind in ('proxy','tunnel'):
                g.require(service(name,kind,'is-enabled').stdout.strip() in ('disabled','not-found'),
                          '请先取消服务开机启动')
            nodes.remove(old)
            profiles.pop(name,None)
            changes={cf:None,jf:None,'profiles.json':json.dumps(profiles)}
        elif op=='dns':
            cfg=self.config(name)
            cfg['dns']=dns_config(data['resolver'],name)
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='follow':
            cfg=self.config(name)
            meta=profiles.setdefault(name,{})
            source=data['source']
            if source:
                g.require(not landings(cfg) and name!=source and any(n['name']==source for n in nodes)
                          and not profiles.get(source,{}).get('follow'),'必须选择独立来源和空线路')
                inherit_landings(cfg,self.config(source))
                meta['follow']=source
                meta.pop('managed',None)
                inherit_names(meta,profiles.get(source,{}))
            else:
                g.require(following,'未加入共享池')
                meta.pop('follow')
            changes={jf:json.dumps(cfg,indent=2),'profiles.json':json.dumps(profiles)}
        elif op in ('import','share','sync'):
            cfg=self.config(name)
            profile=profiles.setdefault(name,{})
            choices=policy(cfg)
            if op=='share':
                source=data['source']
                g.require(source!=name and any(n['name']==source for n in nodes),'来源无效')
                src=self.config(source)
                info=profiles.get(source,{})
                entries=[(info.get('names',{}).get(tag) or info.get('landing') or source,out)
                         for tag,out in landings(src).items()]
            else:
                entries=[(item['title'],make_exit(item)) for item in landing.parse(data['text'])]
            g.require(entries,'没有可导入节点')
            added=0
            if op=='sync':
                managed=profile.setdefault('managed',{})
                g.require(all(title for title,_ in entries) and len({t for t,_ in entries})==len(entries),'定时导入要求唯一名称')
            for title,out in entries:
                pool=landings(cfg)
                if op=='sync' and managed.get(title) in pool:
                    tag=managed[title]
                    g.require(not any(n['server']==out['server'] for n in nodes),'地址错误')
                    replacement=dict(out,tag=tag)
                    if pool[tag]!=replacement:
                        cfg['outbounds'][cfg['outbounds'].index(pool[tag])]=replacement
                        added+=1
                    continue
                if any(dict(old,tag='exit')==dict(out,tag='exit') for old in pool.values()):
                    continue
                g.require(len(pool)<16 and not any(n['server']==out['server'] for n in nodes),'容量或地址错误')
                title=title or '节点'+str(len(pool)+1)
                if not pool:
                    set_exit(cfg,dict(out,tag='exit'),nodes)
                    tag='exit'
                    profile['landing']=title
                else:
                    tag='exit-'+secrets.token_hex(6)
                    names=profile.setdefault('names',{})
                    used=set(names.values())|{profile.get('landing')}
                    label=title
                    j=2
                    while label in used:
                        label=title[:28]+' '+str(j)
                        j+=1
                    names[tag]=label
                    cfg['outbounds'].append(dict(out,tag=tag))
                if op=='sync':
                    managed[title]=tag
                added+=1
            if not added:
                return dict(added=0)
            split(cfg,choices)
            changes={jf:json.dumps(cfg,indent=2),'profiles.json':json.dumps(profiles)}
        elif op in ('pool','pin'):
            cfg=self.config(name)
            if op=='pool':
                choices=policy(cfg)
                meta=profiles.setdefault(name,{})
                change_pool(cfg,data,nodes,meta)
                meta['managed']={k:v for k,v in meta.get('managed',{}).items() if v!=data.get('target')}
                split(cfg,choices)
            else:
                fixed_port(cfg,data['target'],data['pin_port'])
            changes={jf:json.dumps(cfg,indent=2),'profiles.json':json.dumps(profiles)}
        elif op=='split':
            cfg=self.config(name)
            split(cfg,data['policy'])
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='dedicated':
            cfg=self.config(name)
            raw=data['extra_port']
            port=None if raw=='' else g.number(raw,1024,65535)
            dedicated(cfg,port,listener(cfg,'dedicated').get('password'))
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='account':
            fields=dict(s.split('=',1) for s in (self.root/cf).read_text().splitlines() if '=' in s)
            fields.update(name=name,username=data['username'],password=data['password'])
            changes={cf:g.line(fields)}
        elif op=='egress':
            cfg=json.loads((self.root/jf).read_text())
            out=make_exit(data)
            if not out:
                g.require(len(landings(cfg))<=1,'请先删除附加落地')
                if landings(cfg):
                    fixed_port(cfg,'exit','')
            set_exit(cfg,out,nodes)
            if not out:
                split(cfg,{})
                dedicated(cfg)
            stored=profiles.get(name,{})
            stored.pop('landing',None)
            stored['managed']={k:v for k,v in stored.get('managed',{}).items() if v!='exit'}
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='rekey':
            cfg=json.loads((self.root/jf).read_text())
            for extra in cfg['inbounds'][1:]:
                extra['password']=secrets.token_urlsafe(32)
            cfg['inbounds'][0]['password']=old['password']=secrets.token_urlsafe(32)
            changes={jf:json.dumps(cfg,indent=2)}
        else:
            params={k:data[k] for k in ('name','server','port','mtu','srlinks','encrypt','username','password')}
            if data.get('srpassword'):
                params['srpassword']=data['srpassword']
            if old:
                prev=dict(s.split('=',1) for s in (self.root/cf).read_text().splitlines() if '=' in s)
                for key in ('username','password','srpassword','pipeid','pipeidx','ipv6','gatewayv6','dnsv6'):
                    if not params.get(key) and key in prev:
                        params[key]=prev[key]
            else:
                g.require(not (self.root/cf).exists() and not (self.root/jf).exists(),'已有未登记文件')
            public=g.ip(data['public'])
            listen=str(ipaddress.ip_address(data['listen']))
            port=g.number(data['listen_port'],1024,65535)
            g.require(port not in (18770,18771) and not any(n['name']!=name and n['port']==port for n in nodes),
                      '端口重复或保留')
            node,cfg=g.pair(public,listen,name,port)
            if old:
                node['password']=cfg['inbounds'][0]['password']=old['password']
                nodes[nodes.index(old)]=node
            else:
                g.require(len(nodes)<32,'最多 32 条线路')
                nodes.append(node)
            for item in nodes:
                if item==node and not old:
                    continue
                saved=json.loads((self.root/(item['name']+'.json')).read_text())
                if item==node:
                    cfg['dns']=saved['dns']
                if saved['route']['final']=='exit':
                    pool=landings(saved)
                    g.require(all(out['server']!=public for out in pool.values()),'本机地址与已有落地冲突')
                    if item==node:
                        cfg['outbounds'].extend(pool.values())
                        cfg['route']['final']='exit'
                        split(cfg,policy(saved))
                        for extra in saved['inbounds'][1:]:
                            cfg['inbounds'].append(dict(extra,listen=listen))
                            target='via-iwan' if extra['tag']=='dedicated' else extra['tag'].removeprefix('fixed-')
                            cfg['route']['rules'].append(dict(inbound=extra['tag'],action='route',outbound=target))
            changes={cf:g.line(params),jf:json.dumps(cfg,indent=2)}
        if op in ('egress','pool','share','import','sync'):
            for child in followers:
                shadow=self.config(child)
                inherit_landings(shadow,cfg)
                inherit_names(profiles[child],profiles.get(name,{}))
                state=status(child,'proxy')
                g.require(state in ('inactive','failed') or (op=='sync' and state=='active'),
                          '手动修改共享池前需停止成员代理')
                if state=='active':
                    restarts.append(child)
                changes[child+'.json']=json.dumps(shadow,indent=2)
            changes['profiles.json']=json.dumps(profiles)
        if changes.get(jf):
            used={18770,18771}
            for u in self.users().values():
                used.update((u['control'],u['node']['port']))
            for item in nodes:
                current=cfg if item['name']==name else self.config(item['name'])
                for inbound in current['inbounds']:
                    p=inbound['listen_port']
                    g.require(p not in used,'监听端口冲突')
                    used.add(p)
            with tempfile.TemporaryDirectory(dir=self.root) as d:
                for file,content in changes.items():
                    if file.endswith('.json') and file.startswith('iwan'):
                        tmp=Path(d)/file
                        g.save(tmp,content)
                        g.check_config(self.binary,tmp)
        changes.update({'nodes.json':json.dumps(nodes),'Stash.yaml':g.stash(nodes) if nodes else None})
        if restarts:
            previous={f:(self.root/f).read_text() if (self.root/f).exists() else None for f in changes}
        self.commit(changes)
        if restarts:
            try:
                for target in restarts:
                    g.require(service(target,'proxy','restart').returncode==0,'代理重启失败')
                import time
                time.sleep(2)
                g.require(all(status(t,'proxy')=='active' for t in restarts),'代理启动失败')
            except Exception:
                self.commit(previous)
                for target in restarts:
                    service(target,'proxy','restart')
                raise
        return dict(added=added) if op in ('import','share','sync') else {}


class API(BaseHTTPRequestHandler):
    timeout=8

    def log_message(self,*args):
        pass

    def reply(self,status_code,body,ctype='application/json',filename=None):
        if not isinstance(body,str):
            body=json.dumps(body)
        content=body.encode()
        self.send_response(status_code)
        self.send_header('Content-Type',ctype+'; charset=utf-8')
        self.send_header('Content-Length',str(len(content)))
        if getattr(self,'session_token',None):
            self.send_header('X-Session',self.session_token)
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if filename:
            self.send_header('Content-Disposition','attachment; filename="'+filename+'"')
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        self.handle_request(False)

    def do_POST(self):
        self.handle_request(True)

    def handle_request(self,post):
        store=self.server.store
        try:
            if self.server.feed:
                return self.feed_request(post)
            if self.headers.get('Host') not in ('127.0.0.1:18770','localhost:18770'):
                return self.reply(403,{})
            if not post and self.path=='/':
                return self.reply(200,(HERE/'panel.html').read_text(),'text/html')
            auth=self.headers.get('Authorization','')
            ok,self.session_token=store.authenticate(auth,self.headers.get('X-OTP','') if self.path=='/api/state' else '',
                                                    isinstance(self.server,socketserver.ThreadingUnixStreamServer))
            if not ok:
                return self.reply(401,{'error':'管理密钥或动态码无效，或登录已过期'})
            if post and self.path=='/api/logout':
                with LOCK:
                    store.sessions.pop(auth,None)
                return self.reply(200,{})
            if not post and self.path.startswith('/download/'):
                return self.download(self.path[10:])
            if not post or not self.path.startswith('/api/'):
                return self.reply(404,{})
            if self.path in ('/api/sync','/api/user-generation','/api/user-sync') and not isinstance(self.server,socketserver.ThreadingUnixStreamServer):
                return self.reply(404,{})
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=131072 or self.headers.get_content_type()!='application/json':
                return self.reply(400,{})
            data=json.loads(self.rfile.read(length))
            with LOCK:
                result=store.act(self.path[5:],data)
            self.reply(200,result)
        except (KeyError,ValueError,TypeError,AttributeError,IndexError,OverflowError,RecursionError,ImportError):
            self.reply(400,{'error':'操作未完成，请检查必填参数、端口、线路是否已停止及配置校验结果。'})
        except (OSError,subprocess.SubprocessError):
            self.reply(503,{'error':'服务或文件不可用，请检查安装及权限。'})

    def feed_request(self,post):
        match=re.fullmatch('/sub/u/([a-z][a-z0-9_]{0,23})/([a-z0-9]+)/[0-9a-f]{64}',self.path)
        if match and not post and match[2] in FORMATS:
            store=self.server.store
            with LOCK:
                u=store.users().get(match[1])
                if (not u or not secrets.compare_digest(self.path,store.identifier_link(u,match[2]))
                    or not relay.valid(u,relay.metrics(u)) or status(match[1],'user')!='active'):
                    return self.reply(404,{})
                doc=relay.document(u,match[2])
            return self.reply(200,doc,'text/plain',FORMATS[match[2]][1])
        m=re.fullmatch('/sub/([a-z0-9]+)/([0-9a-f]{64})',self.path)
        if post or not m or m[1] not in FORMATS:
            return self.reply(404,{})
        return self.download(m[1],True)

    def download(self,fmt,feed=False):
        if fmt not in FORMATS:
            return self.reply(404,{})
        with LOCK:
            if feed and not secrets.compare_digest(self.server.store.link(fmt),self.path):
                return self.reply(404,{})
            document=self.server.store.export(fmt)
        return self.reply(200,document,'text/plain',FORMATS[fmt][1])


def server(store,feed,port):
    httpd=ThreadingHTTPServer(('127.0.0.1',port),API)
    httpd.store=store
    httpd.feed=feed
    return httpd


def cli_server(store):
    # Only the owner can traverse the 0700 configuration directory.
    path=store.root/'admin.sock'
    if path.is_socket():
        path.unlink()
    srv=socketserver.ThreadingUnixStreamServer(str(path),API)
    path.chmod(0o600)
    srv.store=store
    srv.feed=False
    return srv


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,default=g.ROOT)
    parser.add_argument('--binary',default='/usr/local/bin/sing-box')
    args=parser.parse_args()
    store=Store(args.root,args.binary)
    admin=server(store,False,18770)
    feed=server(store,True,18771)
    cli=cli_server(store)
    threading.Thread(target=cli.serve_forever,daemon=True).start()
    threading.Thread(target=feed.serve_forever,daemon=True).start()
    admin.serve_forever()
