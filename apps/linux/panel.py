#!/usr/bin/env python3
"""Local-only admin API and a separate read-only subscription HTTP listener."""
import argparse
import base64
from copy import deepcopy
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import adminops
import gateway as g
import relay,landing,policytools
from subscriptions import FORMATS,inventory,export,BUSINESS

LOCK=threading.RLock()
WRITER=threading.RLock()
READS={'state','traffic','line-groups','line-connections','user-connections','user-generation','link','node-link','user-link','preset-read'}
SLOW=set('start stop autostart split user-start user-stop user-delete rebind edit create pool import share balance dns monitor hops egress pin follow dedicated user-save account rekey user-rotate rotate delete preset-save preset-remove labels source'.split())


def execute_action(store,op,data):
    if op in READS:
        before=store.revision
        result=store.act(op,data)
        with LOCK:
            g.require(before==store.revision,'配置版本冲突')
        return result
    with WRITER:
        expected=data.pop('_revision',None)
        if expected is not None and expected!=store.revision:
            raise ValueError('配置版本冲突')
        result=store.act(op,data)
        if expected is not None:
            result['_revision']=store.revision
        return result



def atomic(path,data):
    g.durable_replace(path,g.encode(path,data))


def service(name,kind,op):
    return subprocess.run(['systemctl',op,'iwan-'+kind+'@'+name+'.service'],
                          capture_output=True,text=True,timeout=25)


def status(name,kind):
    try:
        state=service(name,kind,'is-active').stdout.strip()
        return state if state in ('active','inactive','failed','activating','deactivating') else 'unknown'
    except (OSError,subprocess.TimeoutExpired):
        return 'unknown'


def maintenance(action):
    timer='iwan-maintenance.timer'
    unit='iwan-maintenance.service'
    def system(*args):
        return subprocess.run(['systemctl',*args],text=True,capture_output=True,timeout=12)
    if action=='run':
        g.require(system('start','--no-block',unit).returncode==0,'无法提交维护任务')
    elif action in ('enable','disable'):
        g.require(system(action,'--now',timer).returncode==0,'无法修改定时任务')
    else:
        g.require(action=='status','无此维护操作')
    state=system('show','-p','ActiveState','-p','Result','-p','ExecMainStartTimestampMonotonic',unit)
    fields=dict(r.split('=',1) for r in state.stdout.splitlines() if '=' in r)
    result='unknown'
    if fields.get('ActiveState') in ('active','activating'):
        result='working'
    elif fields.get('ActiveState')=='failed':
        result='failed'
    else:
        stamp=Path('/run/iwan-maintenance.result')
        if stamp.is_file():
            saved=stamp.read_text().strip()
            result=saved if saved in ('success','failed') else 'unknown'
    return dict(timer=system('is-active',timer).stdout.strip()=='active',result=result)


def counters(name):
    try:
        return [int((Path('/sys/class/net')/name/'statistics'/k).read_text()) for k in ('rx_bytes','tx_bytes')]
    except (OSError,ValueError):
        return [None,None]


def wireguard(data,host):
    def key(value):
        decoded=base64.b64decode(value,validate=True)
        g.require(len(decoded)==32 and any(decoded),'WireGuard 密钥无效')
        return value
    addresses=[ipaddress.ip_interface(a.strip()) for a in data['addresses'].split(',')]
    g.require(0<len(addresses)<=2 and len({a.version for a in addresses})==len(addresses)
              and all(not (a.ip.is_unspecified or a.ip.is_multicast or a.ip.is_loopback) for a in addresses),
              'WireGuard 地址无效')
    peer=dict(address=host,port=g.number(data['exit_port'],1,65535),public_key=key(data['peer_key']),
              allowed_ips=['0.0.0.0/0' if a.version==4 else '::/0' for a in addresses])
    if data.get('psk'):
        peer['pre_shared_key']=key(data['psk'])
    return dict(type='wireguard',tag='exit',system=False,detour='via-iwan',
                mtu=g.number(data.get('wg_mtu',1280),1280,1420),private_key=key(data['secret']),
                address=[str(a) for a in addresses],peers=[peer])


def remote_host(out):
    return out['peers'][0]['address'] if out['type']=='wireguard' else out['server']


def store_pool(cfg,items):
    items=list(items)
    cfg['outbounds']=[cfg['outbounds'][0]]+[o for o in items if o['type']!='wireguard']
    endpoints=[o for o in items if o['type']=='wireguard']
    if endpoints:
        cfg['endpoints']=endpoints
    else:
        cfg.pop('endpoints',None)


def make_exit(data):
    kind=data['kind']
    if kind=='direct':
        return None
    g.require(kind in ('ssh','socks4','http','https','hysteria','wireguard','shadowsocks','trojan','vless','socks5','hysteria2','tuic','vmess','anytls'),'不支持的落地类型')
    host=g.ip(data['host'])
    addr=ipaddress.ip_address(host)
    g.require(addr.is_global and not addr.is_reserved and not addr.is_loopback
              and not addr.is_link_local and not getattr(addr,'ipv4_mapped',None),'需要公网 IP')
    if kind=='wireguard':
        return wireguard(data,host)
    out=dict(tag='exit',type=kind,server=host,server_port=g.number(data['exit_port'],1,65535),
             detour='via-iwan')
    if kind=='socks4':
        return dict(out,type='socks',version='4',username=g.field(data['user']),network='tcp')
    secret=g.field(data['secret'])
    if kind=='ssh':
        key=data['host_key'].strip()
        g.require(re.fullmatch(r'(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) [a-zA-Z0-9+/=]{32,2048}',key),'缺少可信 SSH 主机公钥')
        return dict(out,user=g.field(data['user']),password=secret,host_key=[key])
    if kind in ('http','https'):
        out.update(type='http',username=g.field(data['user']),password=secret)
        if kind=='http':
            return out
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
        if data.get('reality'):
            reality=data['reality']
            g.require(kind=='vless' and re.fullmatch('[a-zA-Z0-9_-]{43}',reality['public_key']) and
                      re.fullmatch('(?:[A-Fa-f0-9]{2}){0,8}',reality.get('short_id','')) and
                      reality.get('fingerprint','chrome') in ('chrome','firefox','safari','ios','edge','android'),
                      'REALITY 参数无效')
            out['tls'].update(utls=dict(enabled=True,fingerprint=reality.get('fingerprint','chrome')),
                              reality=dict(enabled=True,public_key=reality['public_key'],short_id=reality.get('short_id','')))
        if kind=='hysteria':
            out.update(auth_str=secret,up_mbps=g.number(data['up'],1,100000),down_mbps=g.number(data['down'],1,100000))
        elif kind=='tuic':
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
        g.require(not any(n['server']==remote_host(out) for n in nodes),'不能使用本机作为落地')
    others=[x for x in landings(cfg).values() if x['tag']!='exit']
    g.require(out or not others,'请先移除其他落地')
    store_pool(cfg,[out]+others if out else [])
    cfg['route']['final']='exit' if out else 'via-iwan'


CATEGORIES={
    'youtube':['youtube.com','youtu.be','ytimg.com','googlevideo.com'],
    'netflix':['netflix.com','nflxvideo.net','nflximg.net','nflxso.net'],
    'telegram':['telegram.org','telegram.me','t.me','telesco.pe'],
    'github':['github.com','githubusercontent.com','githubassets.com'],
    'tiktok':['tiktok.com','tiktokcdn.com','tiktokv.com'],
    'apple':['apple.com','icloud.com','mzstatic.com'],
    'google':['google.com','googleapis.com','gstatic.com','googleusercontent.com'],
    'microsoft':['microsoft.com','live.com','office.com','windowsupdate.com'],
    'wechat':['wechat.com','weixin.qq.com','qq.com'],
    'game':BUSINESS['游戏加速'],'media':BUSINESS['流媒体'],'ai':BUSINESS['AI 服务']
}


def landings(cfg):
    items=[o for o in cfg['outbounds']+cfg.get('endpoints',[]) if o.get('detour') and
           (o['tag']=='exit' or o['tag'].startswith('exit-'))]
    return {o['tag']:o for o in sorted(items,key=lambda o:o['tag']!='exit')}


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
        pool.pop(tag)
        store_pool(cfg,pool.values())
        labels.pop(tag,None)
        return
    title=data['title'].strip()
    g.require(re.fullmatch(r'[一-鿿A-Za-z0-9 _.-]{1,32}',title)
              and title not in [v for k,v in labels.items() if k!=tag],'落地名称无效或重复')
    out=make_exit(data)
    g.require(not any(n['server']==remote_host(out) for n in nodes),'不能使用本机作为落地')
    if not tag:
        g.require(len(pool)<16,'每条专线最多 16 个落地')
        tag='exit-'+secrets.token_hex(6)
    out['tag']=tag
    pool[tag]=out
    store_pool(cfg,pool.values())
    labels[tag]=title



def policy(cfg):
    choices={}
    for rule in cfg['route']['rules']:
        if rule.get('inbound')!='phone':
            continue
        for key,domains in CATEGORIES.items():
            if rule.get('domain_suffix')==domains:
                choices[key]=rule['outbound']
        if rule.get('network')=='udp' and rule.get('action')=='route':
            choices['udp']=rule['outbound']
    return choices


def split(cfg,choices,custom=''):
    pool=landings(cfg)
    allowed={'via-iwan',*pool}
    if len(pool)>1:
        allowed.update(('best','balance'))
    g.require(isinstance(choices,dict) and set(choices)<=set(CATEGORIES)|{'udp'}
              and all(v in allowed for v in choices.values()),'无效分流选择')
    cfg['outbounds']=[o for o in cfg['outbounds'] if o['tag']!='best']
    if 'best' in choices.values():
        cfg['outbounds'].append(dict(type='urltest',tag='best',outbounds=list(pool),
                                     url='https://www.gstatic.com/generate_204',interval='3m',
                                     tolerance=50,interrupt_exist_connections=False))
    rules=cfg['route']['rules']
    rules[:]=[r for r in rules if r.get('inbound') not in ('phone',['phone'])]
    if not choices and not custom:
        return
    if choices:
        g.require(cfg['route']['final']=='exit','请先设置落地')
    extra=relay.route_list(custom,allowed-{'best'})
    if any(k in choices for k in CATEGORIES) or any(relay.needs_sniff(r) for r in extra):
        rules.insert(0,dict(inbound='phone',action='sniff',timeout='300ms'))
    # List form distinguishes user-defined rules from built-in categories on round trips.
    rules.extend(dict(r,inbound=['phone']) for r in extra)
    for key,domains in CATEGORIES.items():
        if key in choices:
            rules.append(dict(inbound='phone',domain_suffix=domains,action='route',outbound=choices[key]))
    if 'udp' in choices:
        rules.append(dict(inbound='phone',network='udp',action='route',outbound=choices['udp']))


def control_port(cfg):
    api=cfg.get('experimental',{}).get('clash_api')
    if not api:
        return None
    match=re.fullmatch(r'127\.0\.0\.1:([0-9]{1,5})',api['external_controller'])
    g.require(match and len(api['secret'])>=32,'控制器必须使用本机地址和独立密钥')
    return g.number(match[1],1024,65535)


ALGORITHMS=['轮询','加权轮询','平滑加权轮询','随机','加权随机','最少连接','加权最少连接',
            '最少负载','最低首包延迟','最短响应时间','一致性哈希','Rendezvous 哈希','目标地址哈希',
            '五元组哈希','EWMA','综合质量','优先级故障转移','自适应调度']


def balance_options(cfg,data):
    tags=list(landings(cfg))
    g.require(len(tags)>1,'落地调度至少需要两个节点，请先关闭调度')
    weights=data.get('weights',{})
    g.require(isinstance(weights,dict),'权重格式错误')
    quality=[g.number(v,0,100) for v in data.get('quality',[40,25,20,15])]
    g.require(len(quality)==4 and sum(quality)>0,'质量权重不能全部为零')
    return dict(tcp=g.number(data['tcp'],0,len(ALGORITHMS)-1),udp=g.number(data['udp'],0,len(ALGORITHMS)-1),
                weights={k:g.number(weights.get(k,1),1,10000) for k in tags},
                quality=quality,cooldown=g.number(data.get('cooldown',10),0,600),
                **({'response_timeout':g.number(data['response_timeout'],1,120)} if data.get('response_timeout') else {}))


def runtime(name):
    g.require(re.fullmatch('iwan[0-9]{1,4}',name),'无效接口')
    return Path('/run/iwan-proxy-'+name)/'pool.sock'


def pool_stats(name,connections=False):
    try:
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(.2)
            c.connect(str(runtime(name)))
            with c.makefile('rb') as f:
                raw=json.loads(f.readline(32768))
                if connections:
                    active=json.loads(f.readline(300000))
                    return active if isinstance(active,dict) else {}
                return {p:[{k:r[k] for k in ('tag','active','flows','errors','blocked','first_ms','up','down','samples','latency_ms','jitter_ms','datagrams_in','datagrams_out') if k in r}
                       for r in raw.get(p,[])[:16]] for p in ('tcp','udp')}
    except (OSError,ValueError,TypeError,AttributeError,KeyError):
        return {}


def compile_live(cfg,balance=None,hops=None):
    """Only wrap route targets on the main inbound. Leave guards, custom rules and pins intact."""
    rules=cfg['route']['rules']
    pool=landings(cfg)
    policytools.apply_hops(pool,hops or {},balance)
    tcp_only={k for k,v in pool.items() if policytools.tcp_only(v)}
    if tcp_only:
        g.require(not any(o['tag']=='best' for o in cfg['outbounds']),'延迟优选包含仅 TCP 节点')
        g.require(not any(r.get('network')=='udp' and r.get('outbound') in tcp_only for r in rules),'UDP 目标仅支持 TCP')
    if balance:
        opt=balance_options(cfg,balance)
        weights=opt.pop('weights')
        cfg['outbounds'].append(dict(type='iwan_pool',tag='balance',outbounds=list(weights),
                                     weights=list(weights.values()),**opt))
    else:
        g.require(not any(r.get('outbound')=='balance' for r in rules),'请先解除分流规则对落地调度的引用')
    if not control_port(cfg) or not landings(cfg):
        if balance:
            rules.append(dict(inbound='phone',network=['tcp','udp'],action='route',outbound='balance'))
        return cfg
    targets=[*landings(cfg),'via-iwan']
    if balance:
        targets.append('balance')
    if any(o['tag']=='best' for o in cfg['outbounds']):
        targets.append('best')
    def wrap(rule,key):
        tag='live-'+key
        available=[t for t in targets if t not in tcp_only] if rule.get('network')=='udp' else targets
        if rule['outbound'] not in available:
            # No alternate UDP route was selected. Do not create a misleading group or bypass.
            return
        cfg['outbounds'].append(dict(type='selector',tag=tag,outbounds=available,
                                     default=rule['outbound'],interrupt_exist_connections=False))
        rule['outbound']=tag
    udp=False
    for rule in rules:
        if rule.get('inbound')!='phone' or rule['action']!='route':
            continue
        if rule.get('network')=='udp':
            wrap(rule,'udp')
            udp=True
        else:
            for category,domains in CATEGORIES.items():
                if rule.get('domain_suffix')==domains:
                    wrap(rule,category)
                    break
    for net in (['tcp'] if udp else ['tcp','udp']):
        rule=dict(inbound='phone',network=net,action='route',outbound='balance' if balance else cfg['route']['final'])
        wrap(rule,'default-'+net)
        rules.append(rule)
    return cfg


def canonical(cfg):
    """Recover the saved policy before every edit, never persist a transient selection."""
    for out in landings(cfg).values():
        out['detour']='via-iwan'
    cfg['outbounds']=[o for o in cfg['outbounds'] if o.get('type')!='iwan_pool']
    cfg['route']['rules']=[r for r in cfg['route']['rules'] if not (
        r.get('inbound')=='phone' and r.get('network')==['tcp','udp'] and r.get('outbound')=='balance')]
    groups={x['tag']:x['default'] for x in cfg['outbounds'] if x['tag'].startswith('live-')}
    if groups:
        cfg['outbounds']=[x for x in cfg['outbounds'] if x['tag'] not in groups]
        rules=cfg['route']['rules']
        rules[:]=[r for r in rules if r.get('outbound') not in ('live-default-tcp','live-default-udp')]
        for r in rules:
            if r.get('outbound') in groups:
                r['outbound']=groups[r['outbound']]
    return cfg


def live_action(cfg,op,data):
    port=control_port(cfg)
    g.require(port,'未开启实时管理')
    core=dict(config=cfg,control=port)
    if op=='line-connections':
        result=relay.sessions(core)
        if any(o.get('type')=='iwan_pool' for o in cfg['outbounds']):
            known=landings(cfg)
            snapshot=pool_stats(data['name'],True)
            for row in result['rows']:
                if 'balance' not in row['chain']:
                    continue
                key='|'.join(str(row[k]) for k in ('network','src','sport','port'))
                tag=snapshot.get(hashlib.sha256(key.encode()).hexdigest()[:32])
                if isinstance(tag,str) and tag in known:
                    row['chain'].insert(0,tag)
        return result
    if op=='line-close':
        relay.close_sessions(core,data['id'])
        return {}
    groups={x['tag']:x for x in cfg['outbounds'] if x['tag'].startswith('live-') and x['type']=='selector'}
    if op=='line-switch':
        key=data['group']
        g.require(key in groups and data['target'] in groups[key]['outbounds'],'未授权的出口')
        relay.choose(core,key,data['target'])
    proxies=relay.control(core,'GET','/proxies')['proxies']
    result=[]
    for tag,out in groups.items():
        current=proxies[tag]['now']
        g.require(current in out['outbounds'],'核心与配置不一致')
        result.append(dict(group=tag,current=current,default=out['default'],targets=out['outbounds']))
    if op=='line-switch':
        g.require(proxies[key]['now']==data['target'],'切换未生效')
    return dict(groups=result)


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


def inherit_landings(cfg,source,custom=''):
    """Replicate the named pool but retain the member's own dialer, DNS and listeners."""
    pool=landings(source)
    g.require(not source.get('endpoints'),'WireGuard 需要每条线路独立密钥')
    g.require('exit' in pool,'请先解除共享关系')
    for item in cfg['inbounds']:
        if item['tag'].startswith('fixed-'):
            g.require(item['tag'][6:] in pool,'固定端口仍在引用该落地')
    choices=policy(cfg)
    store_pool(cfg,pool.values())
    cfg['route']['final']='exit'
    split(cfg,choices,custom)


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
    values={}
    try:
        values['uptime']=int(float(Path('/proc/uptime').read_text().split()[0]))
        disk=os.statvfs('/')
        if disk.f_blocks:
            values['disk']=round(100*(1-disk.f_bfree/disk.f_blocks))
    except (OSError,ValueError,IndexError):
        pass
    return dict(**values,load=round(os.getloadavg()[0],2),memory=round(100*(1-rows['MemAvailable']/rows['MemTotal'])))


class Store:
    def __init__(self,root,binary,jobs_path=None):
        self.root,self.binary=root,binary
        self.jobs=adminops.Jobs(jobs_path if jobs_path is not None else root/'.admin-jobs.sqlite3')
        self.revision=secrets.token_hex(12)
        self.sessions={}
        self.last_login,self.retry=-1,0
        root.mkdir(mode=0o700,exist_ok=True)
        g.require(not root.is_symlink() and root.stat().st_uid==os.geteuid() and not root.stat().st_mode&0o077,
                  '配置目录必须由当前用户独占，权限 0700')
        for key in ('admin.key','feed.key'):
            if not (root/key).exists():
                g.save(root/key,g.encode(root/key,secrets.token_urlsafe(32)))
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
            if counter<=self.last_login or not secrets.compare_digest(g.otp(g.read(secret).strip(),counter),code):
                return False,None
            if len(self.sessions)>=12:
                self.sessions.pop(next(iter(self.sessions)))
            self.last_login=counter
            token=secrets.token_urlsafe(32)
            self.sessions['Bearer '+token]=now+3600
            return True,token

    def link(self,fmt):
        key=g.read((self.root/'feed.key')).strip().encode()
        g.require(len(key)>=40,'订阅密钥异常')
        return '/sub/'+fmt+'/'+hmac.new(key,fmt.encode(),hashlib.sha256).hexdigest()

    def restore(self):
        with LOCK, g.config_lock(self.root):
            self._restore()

    def _restore(self):
        pending=self.root/'.pending'
        journal=json.loads(g.read(pending))
        if 'version' in journal:
            g.require(journal['version']==1,'不支持的事务版本')
            journal=journal['previous']
        for name,old in journal.items():
            g.require(re.fullmatch(r'(iwan[0-9]{1,4}\.(json|conf)|nodes\.json|sources\.json|profiles\.json|user-[a-z][a-z0-9_]{0,23}\.json|Stash\.yaml)',name),'恢复记录错误')
            if old is None:
                (self.root/name).unlink(missing_ok=True)
            else:
                atomic(self.root/name,old)
        g.sync_dir(self.root)
        pending.unlink()
        g.sync_dir(self.root)

    def commit(self,changes):
        with LOCK, g.config_lock(self.root):
            g.require(not (self.root/'.pending').exists(),'存在待恢复事务')
            self._commit(changes)
            self.revision=secrets.token_hex(12)

    def _commit(self,changes):
        backup={f:g.read((self.root/f)) if (self.root/f).exists() else None for f in changes}
        atomic(self.root/'.pending',json.dumps(dict(version=1,previous=backup)))
        try:
            for name,data in changes.items():
                if data is None:
                    (self.root/name).unlink(missing_ok=True)
                else:
                    atomic(self.root/name,data)
            g.sync_dir(self.root)
        except Exception:
            self._restore()
            raise
        (self.root/'.pending').unlink()
        g.sync_dir(self.root)

    def profiles(self):
        path=self.root/'profiles.json'
        return json.loads(g.read(path)) if path.exists() else {}

    def config(self,name):
        return canonical(self.deployed(name))

    def free_control_port(self,nodes,requested):
        used={18770,18771}
        for user in self.users().values():
            used.update((user['control'],user['node']['port']))
        for node in nodes:
            cfg=self.deployed(node['name'])
            used.add(control_port(cfg))
            used.update(i['listen_port'] for i in cfg['inbounds'])
        port=0 if requested=='auto' else g.number(requested,1024,65535)
        for _ in range(32):
            with socket.socket() as probe:
                try:
                    probe.bind(('127.0.0.1',port))
                except OSError as exc:
                    raise ValueError('本机控制端口不可用') from exc
                candidate=probe.getsockname()[1]
                if port or candidate not in used:
                    return candidate
        raise ValueError('未找到可用端口，请手动指定')

    def deployed(self,name):
        g.require(re.fullmatch('iwan[0-9]{1,4}',name),'网卡名错误')
        return json.loads(g.read((self.root/(name+'.json'))))

    def export(self,fmt):
        return export(self.root,fmt)

    def restart_checked(self,name,kind):
        g.require(service(name,kind,'restart').returncode==0,'服务重启失败')
        if kind=='proxy':
            cfg=self.deployed(name)
            port=control_port(cfg)
        else:
            user=self.users()[name]
            cfg,port=user['config'],user['control']
        probe=(lambda:relay.control(dict(config=cfg,control=port),'GET','/version')) if port else None
        adminops.wait_core(name,kind,cfg,status,probe,control_port=port,binary=self.binary)

    def recover_services(self,changes,names,kind):
        try:
            self.commit(changes)
        except Exception as exc:
            raise adminops.RecoveryError('配置恢复失败') from exc
        failed=[]
        for name in names:
            try:
                self.restart_checked(name,kind)
            except Exception:
                failed.append(name)
        if failed:
            raise adminops.RecoveryError('服务恢复失败')

    def describe(self,node,profiles=None,rows=None,interfaces=None,sources=None):
        name=node['name']
        fields=dict(s.split('=',1) for s in g.read((self.root/(name+'.conf'))).splitlines() if '=' in s)
        data={k:fields[k] for k in ('port','server','mtu','encrypt','srlinks')}
        deployed=self.deployed(name)
        cfg=canonical(deepcopy(deployed))
        data['control_port']=control_port(cfg)
        data.update((self.profiles() if profiles is None else profiles).get(name,{}))
        data.pop('managed',None)
        data['presets']=list(data.get('presets',{}))
        data['source']=policytools.source_status(self.root,name) if sources is None else name in sources
        data['sets']=[x['tag'] for x in cfg['route'].get('rule_set',[])]
        if data.get('balance'):
            data['balance']=balance_options(cfg,data['balance'])
            data['pool_stats']=pool_stats(name)
        data['extra_port']=listener(cfg,'dedicated').get('listen_port','')
        names=data.pop('names',{})
        data['pool']=[dict(tag=k,kind=policytools.label(v),tcp_only=policytools.tcp_only(v),title=(data.get('landing') or '默认落地')
                          if k=='exit' else names.get(k,k),
                          port=listener(cfg,'fixed-'+k).get('listen_port',''))
                      for k,v in landings(cfg).items()]
        dns=cfg['dns']['servers'][0]
        data['resolver']=dict(type=dns['type'],server=dns['server'],sni=dns['tls']['server_name'],
                              port=dns.get('server_port',443),path=dns.get('path','/dns-query'),
                              cache=not cfg['dns'].get('disable_cache',False))
        data['resolver'].update(policytools.describe_dns(cfg['dns']))
        ips=g.tunnel_ips(name) if interfaces is None else interfaces.get(name,[])
        def unit(kind):
            if rows is None:
                return status(name,kind)
            return rows.get('iwan-'+kind+'@'+name+'.service',{}).get('ActiveState','unknown')
        data['boot']=adminops.boot_state(rows or {},name)
        data['verification']=adminops.verification(name,deployed)
        data['diagnostics']={k:{field:v for field,v in (rows or {}).get('iwan-'+k+'@'+name+'.service',{}).items()
                                if field in ('NRestarts','ExecMainStatus')} for k in ('tunnel','proxy')}
        data.update(policy=policy(cfg),name=name,public=node['server'],listen_port=node['port'],listen=cfg['inbounds'][0]['listen'],
                    ips=ips,ready=bool(ips),tunnel=unit('tunnel'),proxy=unit('proxy'),
                    egress=policytools.label(landings(cfg).get('exit',{'type':'direct'})),traffic=counters(name))
        return data

    def users(self):
        return {u['uid']:u for u in (json.loads(g.read(p)) for p in self.root.glob('user-*.json'))}

    def user_state(self,user,rows=None):
        stats=relay.metrics(user)
        return dict({k:user[k] for k in ('uid','control','paths','game','rules','quota','expires')},
                    allow=user.get('allow',''),mode='standby' if user.get('mode')=='standby' else 'manual',
                    primary=user.get('primary',user['paths'][0]),port=user['node']['port'],final=user['config']['route']['final'],
                    remote_count=sum(1 for x in user.get('remote','').splitlines() if x.strip() and not x.lstrip().startswith('#')),
                    selectable=any(r.get('outbound')=='AUTO' for r in user['config']['route']['rules'])
                               or user['config']['route']['final']=='AUTO',
                    totals=relay.totals(stats),stats=stats,valid=relay.valid(user,stats),service=status(user['uid'],'user') if rows is None else rows.get('iwan-user@'+user['uid']+'.service',{}).get('ActiveState','unknown'))

    def identifier_link(self,user,fmt):
        return relay.link(user,fmt,g.read(self.root/'feed.key').strip().encode())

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
                ports.add(control_port(cfg))
            for k,u in users.items():
                if k!=uid:
                    ports.update([u['node']['port'],u['control']])
            new=relay.build(data,sources,user)
            g.require(not ports.intersection({new['node']['port'],new['control']}),'端口重复')
            with tempfile.TemporaryDirectory(dir='/dev/shm' if (self.root/'.vault').exists() else self.root) as d:
                f=Path(d)/'user.json'
                g.save(f,json.dumps(new['config']))
                g.check_config(self.binary,f)
            old=g.read((self.root/path)) if reload else None
            self.commit({path:json.dumps(new)})
            if reload:
                try:
                    self.restart_checked(uid,'user')
                except Exception:
                    self.recover_services({path:old},[uid],'user')
                    raise
            return dict(added=1) if op=='user-sync' else {}
        g.require(user,'用户不存在')
        if op=='user-link':
            g.require(relay.valid(user,relay.metrics(user)) and status(uid,'user')=='active','用户未启用')
            path=self.identifier_link(user,data['format'])
            mobile=data.get('mobile') is True
            if data.get('qr') or mobile:
                domain=data['domain'].rstrip('/')
                g.require(re.fullmatch(r'https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?',domain),'域名无效')
                from urllib.parse import quote,urlsplit
                g.require(urlsplit(domain).port!=0,'订阅端口无效')
                payload=domain+path
                if mobile:
                    g.require(data['format'] in ('singbox','singfake'),'仅支持完整的 sing-box 配置')
                    payload='sing-box://import-remote-profile?url='+quote(payload,safe='')+'#iWAN'
                    if not data.get('qr'):
                        return dict(import_link=payload)
                png=subprocess.run(['qrencode','-o','-'],input=payload.encode(),
                                   capture_output=True,check=True,timeout=5).stdout
                return dict(png=base64.b64encode(png).decode())
            return dict(path=path)
        if op in ('user-connections','user-close'):
            g.require(status(uid,'user')=='active','用户未启用')
            if op=='user-close':
                relay.close_sessions(user,data['id'])
                return {}
            return relay.sessions(user)
        if op=='user-select':
            g.require(user.get('mode')!='standby','主备模式不接受手动选择')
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
        with LOCK:
            if (self.root/'.pending').exists():
                self.restore()
            nodes=inventory(self.root)
            revision=self.revision
        if op in ('set-feed','set-apply'):
            tag=data['tag']
            g.require(re.fullmatch('[a-z0-9][a-z0-9_-]{0,62}',tag),'规则集名称错误')
            file=self.root/'sources.json'
            sources=json.loads(g.read(file)) if file.exists() else {}
            key='set:'+tag
            if op=='set-feed':
                if data['url']:
                    sources[key]=data['url']
                else:
                    sources.pop(key,None)
                self.commit({'sources.json':json.dumps(sources)})
                return {}
            g.require(key in sources and hashlib.sha256(sources[key].encode()).hexdigest()==data['source_id'],'来源已变更')
            digest=data['digest']
            policytools.publish_set(tag,digest)
            count=0
            for node in nodes:
                oldsets=self.deployed(node['name'])['route'].get('rule_set',[])
                if any(x['tag']==tag and Path(x['path']).stem!=digest for x in oldsets):
                    self.act('rebind',dict(name=node['name'],only=tag))
                    count+=1
            return dict(added=count)
        if op=='maintenance':
            g.require(self.root==g.ROOT,'仅安装版可管理维护任务')
            return maintenance(data['action'])
        if op in ('sync','user-sync') and 'source_id' in data:
            path=self.root/'sources.json'
            key=data['name'] if op=='sync' else 'rules:'+data['uid']
            item=json.loads(g.read(path)).get(key) if path.exists() else None
            url=item.get('url') if isinstance(item,dict) else item
            g.require(url and hashlib.sha256(url.encode()).hexdigest()==data['source_id'],'来源已变更，放弃旧下载')
        if op.startswith('user-'):
            return self.user_action(op,data,nodes)
        if op=='state':
            users=self.users()
            profiles=self.profiles()
            source_file=self.root/'sources.json'
            sources=json.loads(g.read(source_file)) if source_file.exists() else {}
            rows=interfaces=None
            if self.root==g.ROOT:
                rows=adminops.services([n['name'] for n in nodes],users)
                interfaces=adminops.interfaces()
            result=dict(revision=revision,encrypted=(self.root/'.vault').exists(),
                        rule_sets=sorted(policytools.catalog()),host=host_info(),
                        algorithms=ALGORITHMS if os.access(g.ENGINE,os.X_OK) else [],
                        users=[self.user_state(u,rows) for u in users.values()],
                        lines=[self.describe(n,profiles,rows,interfaces,sources) for n in nodes],formats=FORMATS)
            with LOCK:
                g.require(revision==self.revision,'配置版本冲突')
            return result
        if op=='rotate':
            with LOCK, g.config_lock(self.root):
                atomic(self.root/'feed.key',secrets.token_urlsafe(32))
            return {}
        if op=='link':
            fmt=data['format']
            g.require(fmt in FORMATS and nodes,'请先添加线路')
            return {'path':self.link(fmt)}
        name=data['name']
        g.require(re.fullmatch('iwan[0-9]{1,4}',name),'网卡名错误')
        old=next((n for n in nodes if n['name']==name),None)
        if op=='node-link':
            g.require(old,'线路不存在')
            from subscriptions import render
            payload=render([old],'links').strip()
            if data.get('qr') is True:
                png=subprocess.run(['qrencode','-s','6','-o','-'],input=payload.encode(),
                                   capture_output=True,check=True,timeout=5).stdout
                return dict(png=base64.b64encode(png).decode())
            return dict(link=payload)
        if op=='traffic':
            g.require(old,'线路不存在')
            return dict(traffic=counters(name))
        if op in ('line-connections','line-close','line-groups','line-switch'):
            g.require(old and status(name,'proxy')=='active','线路未运行')
            return live_action(self.deployed(name),op,data)
        profiles=self.profiles()
        followers=[n['name'] for n in nodes if profiles.get(n['name'],{}).get('follow')==name]
        following=profiles.get(name,{}).get('follow')
        custom=profiles.get(name,{}).get('custom','')
        if op=='inspect-rules':
            g.require(old,'线路不存在')
            return policytools.inspect_rules(data,self.config(name),self.binary)
        if op=='source':
            g.require(old and not following,'来源线路错误')
            return policytools.save_source(self,name,data)
        if op in ('preset-save','preset-read','preset-remove'):
            g.require(old,'线路不存在')
            saved=profiles.setdefault(name,{}).setdefault('presets',{})
            key=data['key'].strip()
            g.require(re.fullmatch('[一-鿿A-Za-z0-9 _.-]{1,28}',key),'名称错误')
            if op=='preset-read':
                return saved[key]
            if op=='preset-remove':
                del saved[key]
            else:
                g.require(key in saved or len(saved)<10,'最多十套')
                saved[key]=dict(policy=policy(self.config(name)),custom=custom)
            self.commit({'profiles.json':json.dumps(profiles)})
            return {}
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
        if op=='autostart':
            g.require(old,'无此线路')
            return adminops.set_boot(name,data['enabled'],service)
        if op in ('start','stop'):
            g.require(old,'无此线路')
            adminops.line_power(name,op,service,status)
            return {}
        g.require(op in ('create','edit','delete','rekey','account','egress','dedicated','split','pool','pin','import','share','sync','follow','dns','monitor','balance','hops','rebind'),'未知操作')
        g.require((old is None)==(op=='create'),'线路不存在或重名')
        restarts=[]
        if op in ('sync','rebind') or op=='split' and data.get('restart') is True:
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
            if (self.root/'sources.json').exists():
                sources=json.loads(g.read((self.root/'sources.json')))
                sources.pop(name,None)
                changes['sources.json']=json.dumps(sources)
        elif op in ('hops','rebind'):
            cfg=self.config(name)
            if op=='hops':
                g.require(isinstance(data['hops'],dict),'前置配置无效')
                profiles.setdefault(name,{})['hops']=data['hops']
            changes={jf:json.dumps(cfg),'profiles.json':json.dumps(profiles)}
        elif op=='balance':
            cfg=self.config(name)
            profile=profiles.setdefault(name,{})
            if data['balance'] is None:
                profile.pop('balance',None)
            else:
                g.require(os.access(g.ENGINE,os.X_OK),'请先安装调度核心')
                profile['balance']=balance_options(cfg,data['balance'])
            changes={jf:json.dumps(cfg),'profiles.json':json.dumps(profiles)}
        elif op=='monitor':
            cfg=self.config(name)
            if data['control_port']=='':
                cfg.pop('experimental',None)
            else:
                port=self.free_control_port(nodes,data['control_port'])
                api=dict(external_controller=f'127.0.0.1:{port}',secret=secrets.token_urlsafe(32))
                cfg['experimental']=dict(clash_api=api)
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='dns':
            cfg=self.config(name)
            cfg['dns']=policytools.split_dns(data['resolver'],name,dns_config)
            policytools.route_dns(cfg)
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='follow':
            cfg=self.config(name)
            meta=profiles.setdefault(name,{})
            source=data['source']
            if source:
                g.require(not landings(cfg) and name!=source and any(n['name']==source for n in nodes)
                          and not profiles.get(source,{}).get('follow'),'必须选择独立来源和空线路')
                inherit_landings(cfg,self.config(source),custom)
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
                    g.require(not any(n['server']==remote_host(out) for n in nodes),'地址错误')
                    replacement=dict(out,tag=tag)
                    if pool[tag]!=replacement:
                        pool[tag]=replacement
                        store_pool(cfg,pool.values())
                        added+=1
                    continue
                if any(dict(old,tag='exit')==dict(out,tag='exit') for old in pool.values()):
                    continue
                g.require(len(pool)<16 and not any(n['server']==remote_host(out) for n in nodes),'容量或地址错误')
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
                    pool[tag]=dict(out,tag=tag)
                    store_pool(cfg,pool.values())
                if op=='sync':
                    managed[title]=tag
                added+=1
            if not added:
                return dict(added=0)
            split(cfg,choices,custom)
            changes={jf:json.dumps(cfg,indent=2),'profiles.json':json.dumps(profiles)}
        elif op in ('pool','pin'):
            cfg=self.config(name)
            if op=='pool':
                choices=policy(cfg)
                meta=profiles.setdefault(name,{})
                change_pool(cfg,data,nodes,meta)
                meta['managed']={k:v for k,v in meta.get('managed',{}).items() if v!=data.get('target')}
                split(cfg,choices,custom)
            else:
                fixed_port(cfg,data['target'],data['pin_port'])
            changes={jf:json.dumps(cfg,indent=2),'profiles.json':json.dumps(profiles)}
        elif op=='split':
            cfg=self.config(name)
            custom=data.get('custom',custom).strip()
            split(cfg,data['policy'],custom)
            profiles.setdefault(name,{})['custom']=custom
            changes={jf:json.dumps(cfg,indent=2),'profiles.json':json.dumps(profiles)}
        elif op=='dedicated':
            cfg=self.config(name)
            raw=data['extra_port']
            port=None if raw=='' else g.number(raw,1024,65535)
            dedicated(cfg,port,listener(cfg,'dedicated').get('password'))
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='account':
            fields=dict(s.split('=',1) for s in g.read((self.root/cf)).splitlines() if '=' in s)
            fields.update(name=name,username=data['username'],password=data['password'])
            changes={cf:g.line(fields)}
        elif op=='egress':
            cfg=self.config(name)
            out=make_exit(data)
            if not out:
                g.require(len(landings(cfg))<=1,'请先删除附加落地')
                if landings(cfg):
                    fixed_port(cfg,'exit','')
            choices=policy(cfg)
            set_exit(cfg,out,nodes)
            split(cfg,choices if out else {},custom)
            if not out:
                dedicated(cfg)
            stored=profiles.get(name,{})
            stored.pop('landing',None)
            stored['managed']={k:v for k,v in stored.get('managed',{}).items() if v!='exit'}
            changes={jf:json.dumps(cfg,indent=2)}
        elif op=='rekey':
            cfg=self.config(name)
            for extra in cfg['inbounds'][1:]:
                extra['password']=secrets.token_urlsafe(32)
            cfg['inbounds'][0]['password']=old['password']=secrets.token_urlsafe(32)
            changes={jf:json.dumps(cfg,indent=2)}
        else:
            params={k:data[k] for k in ('name','server','port','mtu','srlinks','encrypt','username','password')}
            if not old:
                for k in ('pipeid','pipeidx','ipv6','gatewayv6','dnsv6'):
                    if k in data:
                        params[k]=data[k]
                g.require(('pipeid' in params)==('pipeidx' in params),'管道参数不完整')
            if data.get('srpassword'):
                params['srpassword']=data['srpassword']
            if old:
                prev=dict(s.split('=',1) for s in g.read((self.root/cf)).splitlines() if '=' in s)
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
                saved=self.config(item['name'])
                if item==node:
                    cfg['dns']=saved['dns']
                    policytools.route_dns(cfg)
                    if control_port(saved):
                        cfg['experimental']=saved['experimental']
                if saved['route']['final']=='exit':
                    pool=landings(saved)
                    g.require(all(remote_host(out)!=public for out in pool.values()),'本机地址与已有落地冲突')
                    if item==node:
                        store_pool(cfg,pool.values())
                        cfg['route']['final']='exit'
                        split(cfg,policy(saved),custom)
                        for extra in saved['inbounds'][1:]:
                            cfg['inbounds'].append(dict(extra,listen=listen))
                            target='via-iwan' if extra['tag']=='dedicated' else extra['tag'].removeprefix('fixed-')
                            cfg['route']['rules'].append(dict(inbound=extra['tag'],action='route',outbound=target))
            if old and cfg['route']['final']=='via-iwan' and custom:
                split(cfg,{},custom)
            changes={cf:g.line(params),jf:json.dumps(cfg,indent=2)}
        if op in ('egress','pool','share','import','sync'):
            for child in followers:
                shadow=self.config(child)
                inherit_landings(shadow,cfg,profiles[child].get('custom',''))
                inherit_names(profiles[child],profiles.get(name,{}))
                state=status(child,'proxy')
                g.require(state in ('inactive','failed') or (op=='sync' and state=='active'),
                          '手动修改共享池前需停止成员代理')
                if state=='active':
                    restarts.append(child)
                changes[child+'.json']=json.dumps(shadow,indent=2)
            changes['profiles.json']=json.dumps(profiles)
        if changes.get(jf):
            wg_keys=set()
            used={18770,18771}
            for u in self.users().values():
                used.update((u['control'],u['node']['port']))
            for item in nodes:
                current=cfg if item['name']==name else self.config(item['name'])
                management=control_port(current)
                if management:
                    g.require(management not in used,'控制端口冲突')
                    used.add(management)
                for peer in current.get('endpoints',[]):
                    g.require(peer['private_key'] not in wg_keys,'每条 WireGuard 落地应使用独立密钥')
                    wg_keys.add(peer['private_key'])
                for inbound in current['inbounds']:
                    p=inbound['listen_port']
                    g.require(p not in used,'监听端口冲突')
                    used.add(p)
            with tempfile.TemporaryDirectory(dir='/dev/shm' if (self.root/'.vault').exists() else self.root) as d:
                for file,content in changes.items():
                    if file.endswith('.json') and file.startswith('iwan'):
                        meta=profiles.get(file[:-5],{})
                        compiled=compile_live(json.loads(content),meta.get('balance'),meta.get('hops'))
                        prior=self.deployed(file[:-5]) if (self.root/file).exists() else {}
                        policytools.bind_sets(compiled,previous=prior,refresh=data.get('only',True) if op=='rebind' else False)
                        changes[file]=json.dumps(compiled,indent=2)
                        tmp=Path(d)/file
                        g.save(tmp,changes[file])
                        g.check_config(g.line_engine(self.binary,tmp),tmp)
        changes.update({'nodes.json':json.dumps(nodes),'Stash.yaml':g.stash(nodes) if nodes else None})
        if restarts:
            previous={f:g.read((self.root/f)) if (self.root/f).exists() else None for f in changes}
        self.commit(changes)
        if restarts:
            try:
                for target in restarts:
                    self.restart_checked(target,'proxy')
            except Exception:
                self.recover_services(previous,restarts,'proxy')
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
        self.send_header('Content-Security-Policy',"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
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
                # A local HTTP client may still be sending the POST body. Drain only bounded
                # requests from the root-only Unix socket so a 401 survives a concurrent write.
                if post and isinstance(self.server,socketserver.ThreadingUnixStreamServer):
                    length=int(self.headers.get('Content-Length','0'))
                    if 0<length<=131072:
                        self.rfile.read(length)
                return self.reply(401,{'error':'管理密钥或动态码无效，或登录已过期'})
            if post and self.path=='/api/logout':
                with LOCK:
                    store.sessions.pop(auth,None)
                return self.reply(200,{})
            if not post and self.path.startswith('/download/'):
                return self.download(self.path[10:])
            if not post or not self.path.startswith('/api/'):
                return self.reply(404,{})
            if self.path in ('/api/sync','/api/user-generation','/api/user-sync','/api/set-feed','/api/set-apply') and not isinstance(self.server,socketserver.ThreadingUnixStreamServer):
                return self.reply(404,{})
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=131072 or self.headers.get_content_type()!='application/json':
                return self.reply(400,{})
            data=json.loads(self.rfile.read(length))
            op=self.path[5:]
            g.require(isinstance(data,dict),'参数错误')
            if op=='job':
                result=store.jobs.request(data['id'])
            elif op in SLOW and '_job' in data:
                result=store.jobs.request(data.pop('_job'),lambda:execute_action(store,op,data))
            else:
                result=execute_action(store,op,data)
            self.reply(200,result)
        except (KeyError,ValueError,TypeError,AttributeError,IndexError,OverflowError,RecursionError,ImportError,OSError,subprocess.SubprocessError) as exc:
            code,message=adminops.failure(exc)
            self.reply(503 if code in ('io','timeout') else 400,
                       dict(error=message,code=code,operation=secrets.token_hex(8)))

    def feed_request(self,post):
        match=re.fullmatch('/sub/u/([a-z][a-z0-9_]{0,23})/([a-z0-9]+)/[0-9a-f]{64}',self.path)
        if match and not post and match[2] in FORMATS:
            store=self.server.store
            def authorized():
                file=store.root/('user-'+match[1]+'.json')
                if not file.exists():
                    return None
                user=json.loads(g.read(file))
                if (secrets.compare_digest(self.path,store.identifier_link(user,match[2]))
                        and relay.valid(user,relay.metrics(user))):
                    return user
                return None
            with LOCK:
                allowed=authorized() is not None
            if not allowed or status(match[1],'user')!='active':
                return self.reply(404,{})
            # Recheck credentials after the unlocked system call, including key rotation.
            with LOCK:
                user=authorized()
            if user is None:
                return self.reply(404,{})
            return self.reply(200,relay.document(user,match[2]),'text/plain',FORMATS[match[2]][1])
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
    state_directory=os.environ.get('STATE_DIRECTORY')
    jobs_path=Path(state_directory)/'admin-jobs.sqlite3' if state_directory else None
    store=Store(args.root,args.binary,jobs_path)
    admin=server(store,False,18770)
    feed=server(store,True,18771)
    cli=cli_server(store)
    threading.Thread(target=cli.serve_forever,daemon=True).start()
    threading.Thread(target=feed.serve_forever,daemon=True).start()
    admin.serve_forever()
