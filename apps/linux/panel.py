#!/usr/bin/env python3
"""Local-only admin API and a separate read-only subscription HTTP listener."""
import argparse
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
    g.require(kind in ('shadowsocks','trojan','vless'),'不支持的落地类型')
    host=g.ip(data['host'])
    addr=ipaddress.ip_address(host)
    g.require(addr.is_global and not addr.is_reserved and not addr.is_loopback
              and not addr.is_link_local and not getattr(addr,'ipv4_mapped',None),'需要公网 IP')
    out=dict(tag='exit',type=kind,server=host,server_port=g.number(data['exit_port'],1,65535),
             detour='via-iwan')
    secret=g.field(data['secret'])
    if kind=='shadowsocks':
        g.require(data['method'] in ('aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305'),'加密方式错误')
        out.update(method=data['method'],password=secret)
    else:
        domain=data['sni'].lower()
        g.require(len(domain)<=253 and '.' in domain and all(
            re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part)
            for part in domain.split('.')),'证书域名错误')
        out['tls']=dict(enabled=True,server_name=domain,insecure=False)
        if kind=='vless':
            import uuid
            out['uuid']=str(uuid.UUID(secret))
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


class Store:
    def __init__(self,root,binary):
        self.root,self.binary=root,binary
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

    def link(self,fmt):
        key=(self.root/'feed.key').read_text().strip().encode()
        g.require(len(key)>=40,'订阅密钥异常')
        return '/sub/'+fmt+'/'+hmac.new(key,fmt.encode(),hashlib.sha256).hexdigest()

    def restore(self):
        pending=self.root/'.pending'
        for name,old in json.loads(pending.read_text()).items():
            g.require(re.fullmatch(r'(iwan[0-9]{1,4}\.(json|conf)|nodes\.json|profiles\.json|Stash\.yaml)',name),'恢复记录错误')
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
        data['extra_port']=listener(cfg,'dedicated').get('listen_port','')
        names=data.pop('names',{})
        data['pool']=[dict(tag=k,kind=v['type'],title=(data.get('landing') or '默认落地')
                          if k=='exit' else names.get(k,k),
                          port=listener(cfg,'fixed-'+k).get('listen_port',''))
                      for k,v in landings(cfg).items()]
        ips=g.tunnel_ips(name)
        data.update(policy=policy(cfg),name=name,public=node['server'],listen_port=node['port'],listen=cfg['inbounds'][0]['listen'],
                    ips=ips,ready=bool(ips),tunnel=status(name,'tunnel'),proxy=status(name,'proxy'),
                    egress=landings(cfg).get('exit',{'type':'direct'})['type'],traffic=counters(name))
        return data

    def act(self,op,data):
        if (self.root/'.pending').exists():
            self.restore()
        nodes=inventory(self.root)
        if op=='state':
            return dict(lines=[self.describe(n) for n in nodes],formats=FORMATS)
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
        if op=='labels':
            g.require(old,'无此线路')
            entry={k:data[k].strip() for k in ('label','landing')}
            for value in entry.values():
                g.require(re.fullmatch(r'[一-鿿A-Za-z0-9 _.-]{0,32}',value),'名称无效')
            profiles.setdefault(name,{}).update(entry)
            self.commit({'profiles.json':json.dumps(profiles)})
            return {}
        if op in ('start','stop'):
            g.require(old,'无此线路')
            order=['tunnel','proxy'] if op=='start' else ['proxy','tunnel']
            for kind in order:
                g.require(service(name,kind,op).returncode==0,'服务操作失败，请检查 systemd 状态')
            return {}
        g.require(op in ('create','edit','delete','rekey','account','egress','dedicated','split','pool','pin'),'未知操作')
        g.require((old is None)==(op=='create'),'线路不存在或重名')
        g.require(all(status(name,k) in ('inactive','failed') for k in ('proxy','tunnel')),
                  '请先停止线路并确认 systemd 状态')
        cf=name+'.conf'
        jf=name+'.json'
        if op=='delete':
            for kind in ('proxy','tunnel'):
                g.require(service(name,kind,'is-enabled').stdout.strip() in ('disabled','not-found'),
                          '请先取消服务开机启动')
            nodes.remove(old)
            profiles.pop(name,None)
            changes={cf:None,jf:None,'profiles.json':json.dumps(profiles)}
        elif op in ('pool','pin'):
            cfg=self.config(name)
            if op=='pool':
                choices=policy(cfg)
                change_pool(cfg,data,nodes,profiles.setdefault(name,{}))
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
            profiles.get(name,{}).pop('landing',None)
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
        if op=='egress':
            changes['profiles.json']=json.dumps(profiles)
        if changes.get(jf):
            used={18770,18771}
            for item in nodes:
                current=cfg if item['name']==name else self.config(item['name'])
                for inbound in current['inbounds']:
                    p=inbound['listen_port']
                    g.require(p not in used,'监听端口冲突')
                    used.add(p)
            with tempfile.TemporaryDirectory(dir=self.root) as d:
                tmp=Path(d)/'check.json'
                g.save(tmp,changes[jf])
                g.check_config(self.binary,tmp)
        changes.update({'nodes.json':json.dumps(nodes),'Stash.yaml':g.stash(nodes) if nodes else None})
        self.commit(changes)
        return {}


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
            if not secrets.compare_digest('Bearer '+store.admin,self.headers.get('Authorization','')):
                return self.reply(401,{'error':'管理密钥无效'})
            if not post and self.path.startswith('/download/'):
                return self.download(self.path[10:])
            if not post or not self.path.startswith('/api/'):
                return self.reply(404,{})
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=8192 or self.headers.get_content_type()!='application/json':
                return self.reply(400,{})
            data=json.loads(self.rfile.read(length))
            with LOCK:
                result=store.act(self.path[5:],data)
            self.reply(200,result)
        except (KeyError,ValueError,TypeError,AttributeError,IndexError,OverflowError):
            self.reply(400,{'error':'操作未完成，请检查必填参数、端口、线路是否已停止及配置校验结果。'})
        except (OSError,subprocess.SubprocessError):
            self.reply(503,{'error':'服务或文件不可用，请检查安装及权限。'})

    def feed_request(self,post):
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
