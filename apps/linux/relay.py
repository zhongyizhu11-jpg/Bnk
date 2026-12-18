"""One isolated front listener per user. No direct Internet outbound."""
import codecs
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


def condition(kind,value,logical=True):
    kind=kind.upper()
    g.require(0<len(value)<=512 and value.isprintable(),'匹配值无效')
    if kind in ('AND','OR','NOT') and logical:
        parts=value.split(';')
        g.require(len(parts)==1 if kind=='NOT' else 2<=len(parts)<=8,'条件数无效')
        rules=[]
        for item in parts:
            field,arg=item.split('=',1)
            rules.append(condition(field.strip(),arg.strip(),False))
        return dict(type='logical',mode='or' if kind=='OR' else 'and',invert=kind=='NOT',rules=rules)
    if kind=='DOMAIN-REGEX':
        return dict(domain_regex=value)  # Go RE2 is checked by sing-box before commit.
    value=value.lower()
    if kind in ('RULE-SET','GEOIP','GEOSITE','IP-ASN'):
        if kind=='IP-ASN':
            value=str(g.number(value.removeprefix('as'),1,4294967295))
        tag={'RULE-SET':'','GEOIP':'geoip-','GEOSITE':'geosite-','IP-ASN':'asn-'}[kind]+value
        g.require(re.fullmatch('[a-z0-9][a-z0-9_-]{0,62}',tag),'规则集名称错误')
        return dict(rule_set=tag)
    if kind=='DOMAIN-KEYWORD':
        return dict(domain_keyword=value)
    if kind in ('DOMAIN','DOMAIN-SUFFIX'):
        g.require(len(value)<=253 and all(re.fullmatch('[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?',s)
                  for s in value.split('.')),'域名无效')
        return {kind.lower().replace('-','_'):value}
    if kind in ('IP-CIDR','IP-CIDR6','SRC-IP-CIDR'):
        net=ipaddress.ip_network(value)
        g.require(kind!='IP-CIDR6' or net.version==6,'IPv6 网段无效')
        return {'source_ip_cidr' if kind=='SRC-IP-CIDR' else 'ip_cidr':str(net)}
    if kind=='NETWORK':
        g.require(value in ('tcp','udp'),'网络类型无效')
        return dict(network=value)
    if kind=='PROTOCOL':
        g.require(value in ('http','tls','dns','quic','stun','ssh','bittorrent','ntp'),'协议无效')
        return dict(protocol=value)
    if kind in ('SRC-PORT','DST-PORT'):
        return {'source_port' if kind=='SRC-PORT' else 'port':g.number(value,1,65535)}
    if kind in ('PORT-RANGE','SRC-PORT-RANGE'):
        start,end=value.split('-')
        a,b=g.number(start,1,65535),g.number(end,1,65535)
        g.require(a<=b,'端口范围错误')
        return {'source_port_range' if kind=='SRC-PORT-RANGE' else 'port_range':f'{a}:{b}'}
    raise ValueError('未知规则')


def needs_sniff(rule):
    return 'rule_set' in rule or any(k.startswith('domain') or k=='protocol' for k in rule) or any(
        needs_sniff(child) for child in rule.get('rules',[]))


def route_list(text,allowed):
    """First match wins. Never accept client-provided sing-box objects."""
    rules=[]
    seen=set()
    g.require(len(text.encode())<=65536,'规则过大')
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        expression,out=line.rsplit(',',1)
        kind,value=expression.split(',',1)
        match=condition(kind.strip(),value.strip())
        token=json.dumps(match,sort_keys=True)
        g.require(token not in seen and len(seen)<512,'重复规则或超过限制')
        seen.add(token)
        out=out.strip()
        if out in ('REJECT','REJECT-DROP'):
            match.update(action='reject',method='drop' if out=='REJECT-DROP' else 'default')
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
    mode='standby' if data.get('mode')=='standby' else 'manual'
    primary=data.get('primary',paths[0]) if mode=='standby' else paths[0]
    g.require(primary in paths and (mode=='manual' or len(paths)>1),'主备线路错误')
    if len(paths)>1:
        outs.append(dict(type='selector',tag='AUTO',outbounds=paths,default=primary,
                         interrupt_exist_connections=False))
        allowed.add('AUTO')
    final=data['final']
    game=data.get('game','')
    g.require(final in allowed and (not game or game in paths),'未授权的出口')
    remote=prev.get('remote','') if prev else ''
    custom=route_list(data['rules']+'\n'+remote,allowed)
    if mode=='standby':
        g.require(final=='AUTO' or any(r.get('outbound')=='AUTO' for r in custom),'没有规则使用主备组')
    allow=data.get('allow','').strip()
    rules=[]
    if allow:
        ranges=[str(ipaddress.ip_network(entry.strip())) for entry in allow.split(',')]
        g.require(len(ranges)<=32,'来源过多')
        rules.append(dict(source_ip_cidr=ranges,invert=True,action='reject',method='drop'))
    if game or any(needs_sniff(r) for r in custom):
        rules.append(dict(action='sniff',timeout='300ms'))
    rules.extend(custom)
    if game:
        rules.append(dict(domain_suffix=sub.BUSINESS['游戏加速'],action='route',outbound=game))
    api=dict(external_controller=f'127.0.0.1:{control}',secret=secrets.token_urlsafe(32))
    cfg=dict(log=dict(disabled=True),inbounds=[incoming],outbounds=outs,
             route=dict(rules=rules,final=final),experimental=dict(clash_api=api))
    import policytools
    policytools.bind_sets(cfg)
    return dict(uid=uid,node=node,allow=allow,remote=remote,mode=mode,primary=primary,config=cfg,control=control,paths=paths,game=game,
                rules=data['rules'],expires=g.number(data.get('expires',0),0,4102444800),
                quota=g.number(data.get('quota',0),0,10**7),epoch=prev['epoch'] if prev else secrets.token_hex(8))


def metrics_path(user):
    return Path('/var/lib')/('iwan-user-'+identity(user['uid']))/(user['epoch']+'.json')


def metrics(user):
    try:
        return json.loads(metrics_path(user).read_text())
    except FileNotFoundError:
        return {}


def track_usage(previous,current):
    """UTC daily aggregates, including the restart boundary but no double counting."""
    today=time.strftime('%Y-%m-%d',time.gmtime(current['time']))
    days=dict(previous.get('days',{}))
    delta=max(0,current['used']-previous.get('used',0))
    days[today]=days.get(today,0)+delta
    current['days']={key:days[key] for key in sorted(days)[-93:]}


def totals(stats):
    now=time.time()
    today=time.strftime('%Y-%m-%d',time.gmtime(now))
    week=time.strftime('%Y-%m-%d',time.gmtime(now-6*86400))
    days=stats.get('days',{})
    return dict(today=days.get(today,0),week=sum(n for k,n in days.items() if week<=k<=today),
                month=sum(n for k,n in days.items() if k[:7]==today[:7]))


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


DISPLAY_LIMIT=8*1024*1024
SAMPLE_ERRORS=(OSError,http.client.HTTPException,ValueError,KeyError,TypeError,RecursionError)


class SnapshotReader:
    """Stream the top-level object and discard each connection after counting it."""
    def __init__(self,response):
        self.response=response
        self.decoder=codecs.getincrementaldecoder('utf-8')()
        self.json=json.JSONDecoder()
        self.text=''
        self.pos=0
        self.eof=False
        self.deadline=time.monotonic()+12

    def more(self):
        g.require(time.monotonic()<self.deadline,'累计统计读取超时')
        chunk=self.response.read(65536)
        self.eof=not chunk
        if self.eof and getattr(self.response,'length',None):
            raise ValueError('累计统计响应不完整')
        self.text=self.text[self.pos:]+self.decoder.decode(chunk,final=self.eof)
        self.pos=0

    def peek(self):
        while True:
            self.pos=re.compile(r'[ \t\r\n]*').match(self.text,self.pos).end()
            if self.pos<len(self.text) or self.eof:
                return self.text[self.pos:self.pos+1]
            self.more()

    def take(self,char):
        g.require(self.peek()==char,'累计统计格式错误')
        self.pos+=1

    def value(self):
        self.peek()
        while True:
            try:
                value,end=self.json.raw_decode(self.text,self.pos)
            except json.JSONDecodeError:
                if self.eof:
                    raise
            else:
                # A number can span a read boundary.
                if end<len(self.text) or self.eof:
                    self.pos=end
                    return value
            g.require(len(self.text)-self.pos<16*1024*1024,'单条统计记录过大')
            self.more()

    def snapshot(self):
        # sing-box 1.12 /traffic reports interval deltas, not process totals.
        self.take('{')
        totals={}
        count=0
        while True:
            key=self.value()
            g.require(isinstance(key,str),'累计统计字段错误')
            self.take(':')
            if key=='connections' and self.peek()=='[':
                self.take('[')
                if self.peek()!=']':
                    while True:
                        self.value()
                        count+=1
                        if self.peek()==']':
                            break
                        self.take(',')
                self.take(']')
            else:
                value=self.value()
                if key in ('uploadTotal','downloadTotal'):
                    g.require(key not in totals and type(value) is int and value>=0,'累计统计值无效')
                    totals[key]=value
            if self.peek()=='}':
                break
            self.take(',')
        self.take('}')
        g.require(not self.peek() and len(totals)==2,'累计统计不完整')
        return dict(totals,count=count)


def control(user,method,path,*,meter=False):
    api=user['config']['experimental']['clash_api']
    conn=http.client.HTTPConnection('127.0.0.1',user['control'],timeout=3)
    try:
        conn.request(method,path,headers={'Authorization':'Bearer '+api['secret']})
        response=conn.getresponse()
        g.require(response.status in (200,204),'控制接口不可用')
        if method=='GET':
            if meter:
                return SnapshotReader(response).snapshot()
            body=response.read(DISPLAY_LIMIT+1)
            g.require(len(body)<=DISPLAY_LIMIT,'控制接口展示数据超过 8 MiB 上限')
            return json.loads(body)
    finally:
        conn.close()


def sessions(user):
    # Active samples are returned only to the authenticated administrator, never persisted.
    records=control(user,'GET','/connections').get('connections') or []
    rows=[]
    counts={}
    for item in records:
        chain=' → '.join(item.get('chains') or []) or '未标记'
        counts[chain]=counts.get(chain,0)+1
    for item in records[:512]:
        m=item['metadata']
        rows.append(dict(id=item['id'],network=m['network'],inbound=m.get('type',''),host=m.get('host',''),
                         src=m.get('sourceIP') or '',sport=m.get('sourcePort',''),
                         dst=m.get('destinationIP') or '',port=m.get('destinationPort',''),
                         up=item['upload'],down=item['download'],start=item['start'],
                         chain=item.get('chains') or [],rule=item.get('rule','')[:300]))
    return dict(total=len(records),rows=rows,counts=counts)


def close_sessions(user,identifier):
    g.require(identifier=='all' or re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',identifier),
              '无效的连接标识')
    control(user,'DELETE','/connections'+('' if identifier=='all' else '/'+identifier))


def sample(user,base):
    current=meter_sample(user,base)
    try:
        current['selected']=control(user,'GET','/proxies')['proxies']['AUTO']['now']
    except SAMPLE_ERRORS:
        current['selected']=''
    return current


def meter_sample(user,base):
    data=control(user,'GET','/connections',meter=True)
    return dict(up=data['uploadTotal'],down=data['downloadTotal'],
                used=base+data['uploadTotal']+data['downloadTotal'],connections=data['count'],
                time=int(time.time()))


def store_sample(path,initial,previous,current):
    if previous and current['time']>previous['time']:
        for name in ('up','down'):
            current[name+'Rate']=round((current[name]-previous[name])/(current['time']-previous['time']))
    track_usage(previous or initial,current)
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(current))
    os.replace(tmp,path)


def manual_config(user):
    """Adapt Beta 3 AUTO references without allowing a probe on service start."""
    cfg=user['config']
    paths=user['paths']
    primary=user['primary'] if user.get('mode')=='standby' else paths[0]
    if len(paths)>1:
        for index,out in enumerate(cfg['outbounds']):
            if out['tag']=='AUTO':
                cfg['outbounds'][index]=dict(type='selector',tag='AUTO',outbounds=paths,
                    default=primary,interrupt_exist_connections=False)
    return cfg


def select(user,name):
    g.require(len(user['paths'])>1 and name in user['paths'],'未授权的出口')
    choose(user,'AUTO',name)


def choose(user,group,name):
    g.require(re.fullmatch('AUTO|live-[a-z-]+',group),'无效选择器')
    api=user['config']['experimental']['clash_api']
    c=http.client.HTTPConnection('127.0.0.1',user['control'],timeout=5)
    try:
        c.request('PUT','/proxies/'+group,json.dumps({'name':name}),
                  {'Authorization':'Bearer '+api['secret'],'Content-Type':'application/json'})
        res=c.getresponse()
        g.require(res.status in (200,204),'切换失败')
    finally:
        c.close()


def local_interface(name):
    """Read only local Linux interface flags/address. No packets, DNS or latency tests."""
    import fcntl
    import socket
    import struct
    g.require(re.fullmatch('iwan[0-9]{1,4}',name),'未知接口')
    request=struct.pack('256s',name.encode())
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            flags=struct.unpack_from('H',fcntl.ioctl(sock,0x8913,request),16)[0]  # SIOCGIFFLAGS
            if flags & 0x11 != 0x11:  # IFF_UP and IFF_POINTOPOINT
                return False
            ip=ipaddress.ip_address(fcntl.ioctl(sock,0x8915,request)[20:24])  # SIOCGIFADDR
            return not (ip.is_unspecified or ip.is_loopback or ip.is_link_local)
    except OSError:
        return False


class Standby:
    """Fail over AUTO after two misses. Prefer higher priority only after 30s of stability."""
    def __init__(self,user):
        self.user=user
        self.order=[user['primary']]+[p for p in user['paths'] if p!=user['primary']]
        self.since={}
        self.misses=0
        self.last=None

    def step(self,stats):
        now=time.monotonic()
        self.since={path:self.since.get(path,now) for path in self.order if local_interface(path)}
        current=stats['selected']
        g.require(current in self.order,'当前线路不可用')
        if self.last!=current:
            self.misses=0
            self.last=current
        self.misses=0 if current in self.since else self.misses+1
        stats['available']=list(self.since)
        for candidate,started in self.since.items():
            if candidate==current:
                break
            if self.misses>=2 or (not self.misses and now-started>=30):
                select(self.user,candidate)
                stats['selected']=candidate
                break


def supervise(user,binary):
    path=metrics_path(user)
    initial=metrics(user)
    base=initial.get('used',0)
    if not valid(user,dict(used=base)):
        return
    with tempfile.TemporaryDirectory(dir='/dev/shm' if os.environ.get('IWAN_USER_FILE') else None) as d:
        cfg=Path(d)/'config.json'
        g.save(cfg,json.dumps(manual_config(user)))
        stopping=False
        def stop(*_):
            nonlocal stopping
            stopping=True

        old_handler=signal.signal(signal.SIGTERM,stop)
        p=None
        try:
            p=subprocess.Popen([binary,'run','-c',str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            previous=None
            standby=Standby(user) if user.get('mode')=='standby' else None
            failures=0
            while not stopping and p.poll() is None:
                time.sleep(2)
                if stopping:
                    break
                try:
                    current=sample(user,base)
                    if previous:
                        g.require(all(current[k]>=previous[k] for k in ('up','down')),'累计统计回退')
                except SAMPLE_ERRORS:
                    failures+=1
                    if failures>=3 or not valid(user,previous or initial):
                        raise RuntimeError('统计不可用')
                    continue
                failures=0
                try:
                    if standby and current['selected']:
                        standby.step(current)
                except SAMPLE_ERRORS:
                    pass  # Selector availability must not invalidate byte counters.
                store_sample(path,initial,previous,current)
                previous=current
                if not valid(user,current):
                    return
            if not stopping:
                raise RuntimeError('核心已停止')

            # Drain active sessions before the last snapshot. The API cannot
            # atomically stop new accepts and return counters, or recover a crash.
            try:
                close_sessions(user,'all')
            except SAMPLE_ERRORS:
                pass
            for attempt in range(3):
                try:
                    current=meter_sample(user,base)
                    if previous:
                        g.require(all(current[k]>=previous[k] for k in ('up','down')),'累计统计回退')
                    break
                except SAMPLE_ERRORS:
                    if attempt==2 or p.poll() is not None:
                        raise RuntimeError('停止前统计不可用')
                    time.sleep(0.2)
            current['selected']=(previous or initial).get('selected','')
            store_sample(path,initial,previous,current)
        finally:
            try:
                if p is not None:
                    g.terminate(p)
            finally:
                signal.signal(signal.SIGTERM,old_handler)


if __name__=='__main__':
    os.umask(0o077)
    supervise(json.loads((Path(os.environ['CREDENTIALS_DIRECTORY'])/os.environ.get('IWAN_USER_FILE','relay.json')).read_text()),
              '/usr/local/bin/sing-box')
