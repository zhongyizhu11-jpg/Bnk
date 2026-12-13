"""One isolated front listener per user. No direct Internet outbound."""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import gateway as g
import subscriptions as sub


def identity(value):
    g.require(re.fullmatch('[a-z][a-z0-9_]{0,23}',value),'用户标识无效')
    return value


def route_list(text,allowed):
    """First match wins. Never accept client-provided sing-box objects."""
    rules=[]
    seen=set()
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        kind,value,out=(s.strip() for s in line.split(','))
        kind=kind.upper()
        value=value.lower()
        g.require((kind,value) not in seen and len(seen)<128,'重复规则或超过限制')
        seen.add((kind,value))
        if kind in ('DOMAIN','DOMAIN-SUFFIX'):
            g.require(len(value)<=253 and all(re.fullmatch('[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?',s)
                      for s in value.split('.')),'域名无效')
            match={kind.lower().replace('-','_'):value}
        elif kind=='IP-CIDR':
            match=dict(ip_cidr=str(ipaddress.ip_network(value)))
        elif kind=='NETWORK':
            g.require(value in ('tcp','udp'),'网络类型无效')
            match=dict(network=value)
        elif kind=='DST-PORT':
            match=dict(port=g.number(value,1,65535))
        elif kind=='PORT-RANGE':
            start,end=value.split('-')
            a,b=g.number(start,1,65535),g.number(end,1,65535)
            g.require(a<=b,'端口范围错误')
            match=dict(port_range=f'{a}:{b}')
        else:
            raise ValueError('未知规则')
        if out=='REJECT':
            match.update(action='reject')
        else:
            g.require(out in allowed,'出口未授权')
            match.update(action='route',outbound=out)
        rules.append(match)
    return rules


def build(data,lines,prev=None):
    uid=identity(data['uid'])
    paths=data['paths']
    g.require(isinstance(paths,list) and 0<len(paths)<=32 and len(set(paths))==len(paths),'无效线路')
    first=lines[paths[0]]
    port=g.number(data['port'],1024,65535)
    control=g.number(data['control'],1024,65535)
    g.require(port!=control,'端口冲突')
    pw=prev['node']['password'] if prev else secrets.token_urlsafe(32)
    node=dict(first['node'],port=port,password=pw)
    incoming=dict(first['inbound'],tag='customer',listen_port=port,password=pw)
    outs=[]
    for name in paths:
        entry=lines[name]['inbound']
        addr={'0.0.0.0':'127.0.0.1','::':'::1'}.get(entry['listen'],entry['listen'])
        outs.append(dict(type='shadowsocks',tag=name,server=addr,server_port=entry['listen_port'],
                         method=entry['method'],password=entry['password']))
    allowed=set(paths)
    mode=data.get('mode','latency')
    g.require(mode in ('latency','quality'),'模式无效')
    if len(paths)>1:
        outs.append(dict(type='urltest',tag='AUTO',outbounds=paths,
                         url='https://www.gstatic.com/generate_204',interval='2m',
                         tolerance=50,interrupt_exist_connections=False))
        if mode=='quality':
            outs[-1]=dict(type='selector',tag='AUTO',outbounds=paths,default=paths[0],
                          interrupt_exist_connections=False)
        allowed.add('AUTO')
    final=data['final']
    game=data.get('game','')
    g.require(final in allowed and (not game or game in paths),'未授权的出口')
    custom=route_list(data['rules'],allowed)
    rules=[]
    if game or any('domain' in r or 'domain_suffix' in r for r in custom):
        rules.append(dict(action='sniff',timeout='300ms'))
    rules.extend(custom)
    if game:
        rules.append(dict(domain_suffix=sub.BUSINESS['游戏加速'],action='route',outbound=game))
    api=dict(external_controller=f'127.0.0.1:{control}',secret=secrets.token_urlsafe(32))
    cfg=dict(log=dict(disabled=True),inbounds=[incoming],outbounds=outs,
             route=dict(rules=rules,final=final),experimental=dict(clash_api=api))
    return dict(uid=uid,node=node,mode=mode,config=cfg,control=control,paths=paths,game=game,
                rules=data['rules'],expires=g.number(data.get('expires',0),0,4102444800),
                quota=g.number(data.get('quota',0),0,10**7),epoch=prev['epoch'] if prev else secrets.token_hex(8))


def metrics_path(user):
    return Path('/var/lib')/('iwan-user-'+identity(user['uid']))/(user['epoch']+'.json')


def metrics(user):
    try:
        return json.loads(metrics_path(user).read_text())
    except FileNotFoundError:
        return {}


def valid(user,stats):
    return ((not user['expires'] or time.time()<user['expires']) and
            (not user['quota'] or stats.get('used',0)<user['quota']*1048576))


def link(user,fmt,key):
    g.require(fmt in sub.FORMATS,'订阅格式无效')
    partial='/sub/u/'+user['uid']+'/'+fmt+'/'
    return partial+hmac.new(key,(partial+user['node']['password']).encode(),hashlib.sha256).hexdigest()


def document(user,fmt):
    node=user['node']
    return sub.render([node],fmt,{}, {node['name']:user['config']})


def sample(user,base):
    api=user['config']['experimental']['clash_api']
    def read(endpoint):
        c=http.client.HTTPConnection('127.0.0.1',user['control'],timeout=2)
        try:
            c.request('GET',endpoint,headers={'Authorization':'Bearer '+api['secret']})
            res=c.getresponse()
            g.require(res.status==200,'统计不可用')
            return json.loads(res.read(8388608))
        finally:
            c.close()
    data=read('/connections')
    proxies=read('/proxies')['proxies']
    delays={}
    for name in user['paths']:
        history=proxies.get(name,{}).get('history',[])
        if history:
            delays[name]=history[-1]['delay']
    return dict(up=data['uploadTotal'],down=data['downloadTotal'],
                used=base+data['uploadTotal']+data['downloadTotal'],connections=len(data.get('connections') or []),
                delays=delays,selected=proxies.get('AUTO',{}).get('now',''),time=int(time.time()))


class Watch:
    """Fixed HTTPS target through each authorized local SS path, never direct."""
    def __init__(self,user):
        self.user=user
        self.samples={name:[] for name in user['paths']}
        self.selected=user['paths'][0]
        self.changed=0
        self.report={}

    def call(self,method,path,payload=None):
        api=self.user['config']['experimental']['clash_api']
        c=http.client.HTTPConnection('127.0.0.1',self.user['control'],timeout=6)
        try:
            c.request(method,path,None if payload is None else json.dumps(payload),
                      {'Authorization':'Bearer '+api['secret'],'Content-Type':'application/json'})
            result=c.getresponse()
            g.require(result.status in (200,204),'探测失败')
            blob=result.read(16384)
            return json.loads(blob) if blob else {}
        finally:
            c.close()

    def probe(self,name):
        try:
            result=self.call('GET','/proxies/'+name+'/delay?timeout=4000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204')
            delay=result['delay']
            return delay if isinstance(delay,int) and 0<delay<60000 else 0
        except (OSError,ValueError,http.client.HTTPException,KeyError):
            return 0

    def update(self,values,now):
        scores={}
        report={}
        for name,value in values.items():
            history=(self.samples[name]+[value])[-12:]
            self.samples[name]=history
            good=[v for v in history if v]
            avg=good[0] if good else 0
            for v in good[1:]:
                avg=.65*avg+.35*v
            jitter=sum(abs(x-y) for x,y in zip(good,good[1:]))/max(1,len(good)-1)
            misses=len(history)-len(good)
            report[name]=dict(last=value,jitter=round(jitter),failed=misses,count=len(history),history=history)
            if value:
                scores[name]=avg+jitter+500*misses/len(history)
        self.report=report
        if not scores or self.user.get('mode')!='quality' or len(values)<2:
            return
        best=min(scores,key=scores.get)
        failed_twice=self.samples[self.selected][-2:]==[0,0]
        if best!=self.selected and (failed_twice or (now-self.changed>=180 and
                self.selected in scores and scores[best]+30<scores[self.selected])):
            self.call('PUT','/proxies/AUTO',{'name':best})
            self.selected,self.changed=best,now

    def run(self):
        import concurrent.futures
        time.sleep(3)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            while True:
                paths=self.user['paths']
                try:
                    self.update(dict(zip(paths,pool.map(self.probe,paths))),time.monotonic())
                except (OSError,ValueError,http.client.HTTPException):
                    pass
                time.sleep(60)


def supervise(user,binary):
    path=metrics_path(user)
    base=metrics(user).get('used',0)
    if not valid(user,dict(used=base)):
        return
    with tempfile.TemporaryDirectory() as d:
        cfg=Path(d)/'config.json'
        g.save(cfg,json.dumps(user['config']))
        p=subprocess.Popen([binary,'run','-c',str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
        try:
            import threading
            watch=Watch(user)
            if user.get('mode')=='quality':
                threading.Thread(target=watch.run,daemon=True).start()
            previous=None
            failures=0
            while p.poll() is None:
                time.sleep(2)
                try:
                    current=sample(user,base)
                    current["health"]=watch.report
                except (OSError,http.client.HTTPException,ValueError,KeyError):
                    failures+=1
                    if failures>=3 or not valid(user,dict(used=base)):
                        raise RuntimeError('统计不可用')
                    continue
                failures=0
                if previous and current['time']>previous['time']:
                    for name in ('up','down'):
                        current[name+'Rate']=round((current[name]-previous[name])/(current['time']-previous['time']))
                previous=current
                tmp=path.with_suffix('.tmp')
                tmp.write_text(json.dumps(current))
                os.replace(tmp,path)
                if not valid(user,current):
                    return
            raise RuntimeError('核心已停止')
        finally:
            g.terminate(p)


if __name__=='__main__':
    os.umask(0o077)
    supervise(json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/'relay.json').read_text()),
              '/usr/local/bin/sing-box')
