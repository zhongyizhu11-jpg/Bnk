"""Validated gateway policy extensions. Never pass raw outbound objects from a client."""
import hashlib
import ipaddress
import json
from pathlib import Path
import os
import re
import subprocess
import tempfile
from urllib.parse import urlsplit
import gateway as g
import landing
import relay

SETS=Path('/var/lib/iwan-rules')


def label(out):
    if out['type']=='socks':
        return 'socks'+out.get('version','5')
    if out['type']=='http' and out.get('tls',{}).get('enabled'):
        return 'https'
    return out['type']


def tcp_only(out):
    return label(out) in ('socks4','http','https','ssh')


def apply_hops(pool,hops,balance):
    g.require(isinstance(hops,dict) and set(hops)<=set(pool),'有链路仍引用该节点')
    for tag,out in pool.items():
        visited=set()
        current=tag
        while current!='via-iwan':
            g.require(current in pool and current not in visited,'链路循环或落地不存在')
            visited.add(current)
            parent=hops.get(current,'via-iwan')
            if parent!='via-iwan':
                g.require(parent in pool and not tcp_only(pool[parent]),'前置必须支持双协议')
            current=parent
        g.require(not balance or not tcp_only(out),'双协议调度不接受仅 TCP 落地')
        out['detour']=hops.get(tag,'via-iwan')


def split_dns(data,name,factory):
    cfg=factory(data,name)
    hosts={}
    for row in data.get('hosts','').splitlines():
        if not row.strip():
            continue
        host,addr=row.lower().split()
        g.require(landing.domain(host) and host not in hosts and len(hosts)<128,'域名重复或错误')
        ip=ipaddress.ip_address(g.ip(addr))
        g.require(ip.is_global and not ip.is_reserved and not getattr(ip,'ipv4_mapped',None),'只允许公网地址')
        hosts[host]=[str(ip)]
    rules=[]
    if hosts:
        cfg['servers'].append(dict(type='hosts',tag='static',predefined=hosts))
        rules.append(dict(domain=list(hosts),action='route',server='static'))
    special=data.get('secondary')
    if special:
        other=factory(special,name)['servers'][0]
        domains=list(dict.fromkeys(special['suffix'].lower().replace(',',' ').split()))
        g.require(0<len(domains)<=128 and all(landing.domain(d) for d in domains),'分流域名错误')
        cfg['servers'].append(dict(other,tag='regional'))
        rules.append(dict(domain_suffix=domains,action='route',server='regional'))
    if rules:
        cfg.update(rules=rules,independent_cache=True)
    return cfg


def describe_dns(cfg):
    result={}
    for server in cfg['servers']:
        if server['tag']=='static':
            result['hosts']='\n'.join(k+' '+v[0] for k,v in server['predefined'].items())
        if server['tag']=='regional':
            rule=next(r for r in cfg['rules'] if r['server']=='regional')
            result['secondary']=dict(type=server['type'],server=server['server'],sni=server['tls']['server_name'],
                port=server['server_port'],path=server.get('path','/dns-query'),suffix=' '.join(rule['domain_suffix']))
    return result


def route_dns(cfg):
    for rule in cfg['route']['rules']:
        if rule.get('action')=='resolve':
            if cfg['dns'].get('rules'):
                rule.pop('server',None)
            else:
                rule['server']='secure'


def source_status(root,name):
    file=root/'sources.json'
    return file.exists() and name in json.loads(g.read(file))


def save_source(store,name,data):
    file=store.root/'sources.json'
    sources=json.loads(g.read(file)) if file.exists() else {}
    url=data['url'].strip()
    if url:
        u=urlsplit(url)
        g.require(len(url)<=4096 and url.isascii() and url.isprintable() and u.scheme=='https'
                  and landing.domain(u.hostname) and u.port in (None,443) and u.username is None
                  and not u.fragment,'需要 HTTPS 订阅')
        sources[name]=url
    else:
        sources.pop(name,None)
    store.commit({'sources.json':json.dumps(sources)})
    return {}


def references(rule):
    if 'rule_set' in rule:
        yield rule['rule_set']
    for sub in rule.get('rules',[]):
        yield from references(sub)


def catalog():
    f=SETS/'catalog.json'
    return json.loads(f.read_text()) if f.exists() else {}


def bind_sets(cfg,previous=None,refresh=False):
    route=cfg['route']
    tags=sorted(set(t for rule in route['rules'] for t in references(rule)))
    if not tags:
        route.pop('rule_set',None)
        return
    index=catalog()
    if previous and refresh is not True:
        for old in previous['route'].get('rule_set',[]):
            if old['tag']!=refresh:
                index[old['tag']]=Path(old['path']).stem
    g.require(len(tags)<=32,'最多引用 32 个规则集')
    entries=[]
    for tag in tags:
        digest=index.get(tag,'')
        g.require(re.fullmatch('[0-9a-f]{64}',digest),'未安装规则集')
        path=SETS/(digest+'.srs')
        g.require(path.is_file() and not path.is_symlink(),'规则集文件不存在')
        entries.append(dict(tag=tag,type='local',format='binary',path=str(path)))
    route['rule_set']=entries


def install_set(tag,source,binary,publish=True):
    """Root CLI only. Publish immutable public data. Old configs keep their exact object."""
    g.require(re.fullmatch('[a-z0-9][a-z0-9_-]{0,62}',tag),'规则集名称错误')
    g.require(source.is_file() and 0<source.stat().st_size<=32*1024**2,'规则集最大 32 MiB')
    SETS.mkdir(exist_ok=True,parents=True)
    g.require(not SETS.is_symlink() and SETS.stat().st_uid==os.geteuid(),'规则目录不安全')
    SETS.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=SETS) as tmp:
        path=Path(tmp)/'rules.srs'
        def run(args):
            subprocess.run([binary,'rule-set',*args],check=True,timeout=45,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if source.suffix=='.srs':
            path.write_bytes(source.read_bytes())
        else:
            doc=source
            if source.suffix!='.json':
                buckets={}
                for line in source.read_text().splitlines():
                    if line.strip() and not line.lstrip().startswith('#'):
                        kind,value=line.split(',',1)
                        field,arg=next(iter(relay.condition(kind.strip(),value.strip(),False).items()))
                        g.require(field in ('ip_cidr','domain','domain_keyword','domain_suffix','domain_regex'),'仅限域名和网段')
                        buckets.setdefault(field,set()).add(arg)
                g.require(buckets,'空规则集')
                doc=Path(tmp)/'rules.json'
                doc.write_text(json.dumps(dict(version=3,rules=[{k:sorted(v)} for k,v in buckets.items()])))
            run(['compile',str(doc.resolve()),'-o',str(path)])
        run(['match','-f','binary',str(path),'check.invalid'])
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        path.chmod(0o644)
        path.replace(SETS/(digest+'.srs'))
        if publish:
            publish_set(tag,digest)
    return digest


def inspect_rules(data,cfg,binary):
    """Simulate only supplied attributes. Use sing-box for Go regex and SRS semantics."""
    text=data['custom']
    g.require(len(text.encode())<=65536,'规则过大')
    allowed={o['tag'] for o in cfg['outbounds']+cfg.get('endpoints',[])}
    if data.get('balance'):
        allowed.add('balance')
    host=data.get('domain','').strip().lower()
    if host:
        g.require(landing.domain(host),'域名无效')
    ip=g.ip(data['ip']) if data.get('ip') else ''
    src=g.ip(data['src']) if data.get('src') else ''
    port=g.number(data['port'],1,65535) if data.get('port') else None
    sport=g.number(data['sport'],1,65535) if data.get('sport') else None
    matches=[]
    warnings=[]
    seen={}
    prior=[]
    unknown=[]
    count=0
    cache={}
    def query(field,value,target):
        if not target:
            return False
        key=(field,value,target)
        if key not in cache:
            g.require(len(cache)<24,'本次测试涉及的规则集过多')
            if field=='rule_set':
                settings={'route':{'rules':[{field:value}]}}
                bind_sets(settings)
                args=['-f','binary',settings['route']['rule_set'][0]['path']]
                raw=b''
            else:
                args=['stdin']
                raw=json.dumps(dict(version=3,rules=[{field:value}])).encode()
            result=subprocess.run([binary,'rule-set','match',*args,target],capture_output=True,input=raw,timeout=3)
            g.require(result.returncode==0,'表达式或规则集无效')
            cache[key]=b'match rules.[' in result.stderr+result.stdout
        return cache[key]
    def check(rule):
        if rule.get('type')=='logical':
            values=[check(r) for r in rule['rules']]
            yes=rule['mode']=='or'
            res=yes if yes in values else None if None in values else not yes
            return not res if rule['invert'] and res is not None else res
        k,v=next(iter(rule.items()))
        if k=='rule_set':
            return (query(k,v,host) or query(k,v,ip)) if host or ip else None
        if k.startswith('domain'):
            if not host:
                return None
            if k=='domain_regex':
                return query(k,v,host)
            if k=='domain_suffix':
                return host==v or host.endswith('.'+v)
            return v in host if k=='domain_keyword' else v==host
        if k.endswith('ip_cidr'):
            addr=src if k.startswith('source') else ip
            return ipaddress.ip_address(addr) in ipaddress.ip_network(v) if addr else None
        if 'port' in k:
            n=sport if k.startswith('source') else port
            if n is None:
                return None
            if k.endswith('range'):
                a,b=map(int,v.split(':'))
                return a<=n<=b
            return n==v
        return data[k]==v if data.get(k) else None
    for i,line in enumerate(text.splitlines(),1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        count+=1
        g.require(count<=512,'超过规则上限')
        try:
            rule=relay.route_list(line,allowed)[0]
        except (ValueError,IndexError):
            warnings.append(f'第 {i} 行格式或目标无效')
            continue
        action=rule.pop('outbound',None) or ('REJECT-DROP' if rule.get('method')=='drop' else 'REJECT')
        rule.pop('method',None)
        rule.pop('action')
        token=json.dumps(rule,sort_keys=True)
        if token in seen:
            prev,other=seen[token]
            warnings.append(f'第 {i} 行与第 {prev} 行'+('重复' if action==other else '冲突'))
        else:
            seen[token]=(i,action)
            for j,prev in prior:
                domain=rule.get('domain',rule.get('domain_suffix'))
                if (domain and 'domain_suffix' in prev and (domain==prev['domain_suffix'] or domain.endswith('.'+prev['domain_suffix']))) or (
                   'ip_cidr' in rule and 'ip_cidr' in prev and
                   ipaddress.ip_network(rule['ip_cidr']).version==ipaddress.ip_network(prev['ip_cidr']).version and
                   ipaddress.ip_network(rule['ip_cidr']).subnet_of(ipaddress.ip_network(prev['ip_cidr']))):
                    warnings.append(f'第 {i} 行被第 {j} 行覆盖')
                    break
            if 'domain_suffix' in rule or 'ip_cidr' in rule:
                prior.append((i,rule))
        hit=check(rule)
        if hit is True:
            matches.append(dict(line=i,target=action))
        elif hit is None:
            unknown.append(i)
    return dict(matches=matches,unknown=unknown,warnings=warnings,count=count)


def publish_set(tag,digest):
    import fcntl
    g.require(re.fullmatch('[a-z0-9][a-z0-9_-]{0,62}',tag) and re.fullmatch('[a-f0-9]{64}',digest),'标识错误')
    path=SETS/(digest+'.srs')
    g.require(path.is_file() and not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==digest,'文件校验失败')
    with (SETS/'.lock').open('a') as guard,tempfile.TemporaryDirectory(dir=SETS) as tmp:
        fcntl.flock(guard,fcntl.LOCK_EX)
        index=catalog()
        index[tag]=digest
        file=Path(tmp)/'catalog.json'
        g.save(file,json.dumps(index))
        file.replace(SETS/file.name)
