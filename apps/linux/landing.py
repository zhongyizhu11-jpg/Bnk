"""Bounded import of the explicitly supported subset of third-party formats."""
import base64
import json
import re
from urllib.parse import urlsplit,parse_qs,unquote
import gateway as g


def decode(text):
    compact=''.join(text.split())
    return base64.b64decode(compact+'='*(-len(compact)%4),altchars=b'-_',validate=True).decode()


def domain(name):
    return isinstance(name,str) and len(name)<=253 and '.' in name and all(
        re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in name.lower().split('.'))


def transport(kind,path='',host='',service=''):
    if kind in (None,'','tcp'):
        g.require(not (path or host or service),'传输参数与 TCP 冲突')
        return None
    if kind=='grpc':
        g.require(not path and not host and re.fullmatch('[A-Za-z0-9_.-]{1,128}',service),'gRPC 服务名错误')
        return dict(type='grpc',service_name=service)
    g.require(kind in ('ws','httpupgrade') and not service and (not host or domain(host)),'传输参数错误')
    path=path or '/'
    g.require(len(path)<=512 and path.startswith('/') and path.isprintable() and ' ' not in path,
              '路径不合法')
    out=dict(type=kind,path=path)
    if host:
        if kind=='ws':
            out['headers']={'Host':host}
        else:
            out['host']=host
    return out


def vmess(body):
    raw=json.loads(decode(body))
    g.require(raw.get('tls')=='tls' and raw.get('type','none') in ('none','') and not raw.get('allowInsecure'),
              'VMess 需要 TLS')
    net=raw.get('net','tcp')
    item=dict(kind='vmess',host=raw['add'],exit_port=raw['port'],title=raw.get('ps',''),
              secret=raw['id'],sni=raw.get('sni') or raw.get('host',''),aid=raw.get('aid',0),
              security=raw.get('scy') or 'auto')
    if net=='grpc':
        item['transport']=transport(net,service=raw.get('path',''))
    else:
        item['transport']=transport(net,raw.get('path',''),raw.get('host','') if net!='tcp' else '')
    return item


def uri(text):
    scheme,body=text.split('://',1)
    if scheme=='vmess':
        return vmess(body)
    if scheme=='ss' and '@' not in body:
        raw,_,label=body.partition('#')
        body=decode(raw)+'#'+label
    u=urlsplit(scheme+'://'+body)
    q=parse_qs(u.query,strict_parsing=True,keep_blank_values=True)
    g.require(not (set(q)-{'security','type','sni','allowInsecure','insecure','serverName','host','path','serviceName','flow','encryption','pbk','sid','fp'})
              and all(len(v)==1 for v in q.values()) and q.get('encryption',['none'])==['none']
              and q.get('security',['tls'])[0] in ('tls','reality') and u.path in ('','/'),'不支持的传输')
    for key in ('insecure','allowInsecure'):
        g.require(q.get(key,['0'])[0] in ('0','false'),'禁止跳过证书校验')
    item=dict(kind=scheme,host=u.hostname,exit_port=u.port,title=unquote(u.fragment),
              sni=q.get('sni',q.get('serverName',['']))[0],secret=unquote(u.username or ''))
    item['transport']=transport(*(q.get(k,[''])[0] for k in ('type','path','host','serviceName')))
    item['flow']=q.get('flow',[''])[0]
    if q.get('security')==['reality']:
        g.require(scheme=='vless','仅支持 VLESS REALITY')
        item['reality']=dict(public_key=q['pbk'][0],short_id=q.get('sid',[''])[0],fingerprint=q.get('fp',['chrome'])[0])
    else:
        g.require(not set(q).intersection({'pbk','sid','fp'}),'传输参数不匹配')
    if scheme=='ss':
        auth=unquote(u.netloc.rsplit('@',1)[0])
        if ':' not in auth:
            auth=decode(auth)
        item['method'],item['secret']=auth.split(':',1)
        item['kind']='shadowsocks'
    elif scheme=='tuic':
        item.update(uuid=item['secret'],secret=unquote(u.password or ''))
    elif scheme in ('socks4','socks5','http','https'):
        g.require(scheme!='socks4' or not u.password,'SOCKS4 不支持密码')
        item.update(user=item['secret'],secret=unquote(u.password or ''))
    elif scheme=='hy2':
        item['kind']='hysteria2'
    else:
        g.require(scheme in ('vless','trojan','hysteria2','anytls'),'协议不支持')
    return item


def mapped(n):
    kind=n['type']
    if kind=='socks':
        g.require(str(n.get('version','5')) in ('4','5'),'SOCKS 版本错误')
        kind='socks'+str(n.get('version','5'))
    g.require(kind in ('http','https','ssh','socks4','hysteria','ss','shadowsocks','vless','trojan','hysteria2','tuic','socks5','vmess','anytls'),'协议不支持')
    tls=n.get('tls',{})
    if isinstance(tls,bool):
        tls={'enabled':tls}
    g.require(isinstance(tls,dict) and not any(n.get(k) for k in
              ('skip-cert-verify','plugin','detour','multiplex','obfs','reality-opts','client-fingerprint'))
              and not any(tls.get(k) for k in ('insecure','reality','utls','ech'))
              and n.get('udp',True) is not False,'节点参数不兼容')
    if kind in ('vless','trojan','tuic','hysteria2','vmess','anytls'):
        g.require(tls.get('enabled',kind not in ('vmess','vless')) is True,'需要 TLS')
    if kind=='http' and tls.get('enabled'):
        kind='https'
    t=n.get('transport',{})
    net=t.get('type',n.get('network','tcp'))
    opts=n.get(net+'-opts',{})
    headers=t.get('headers',opts.get('headers',{}))
    g.require(not set(headers)-{'Host','host'} and not set(t)-{'type','headers','path','host','service_name'}
              and not set(opts)-{'path','headers','host','grpc-service-name'},'传输选项不支持')
    trans=transport(net,t.get('path',opts.get('path','')),
                    t.get('host') or opts.get('host') or headers.get('Host') or headers.get('host',''),
                    t.get('service_name',opts.get('grpc-service-name','')))
    key=n.get('host_key','')
    if isinstance(key,list):
        g.require(len(key)==1,'仅允许一个主机公钥')
        key=key[0]
    return dict(up=n.get('up_mbps'),down=n.get('down_mbps'),host_key=key,transport=trans,flow=n.get('flow',''),aid=n.get('alter_id',n.get('alterId',0)),
                security=n.get('security',n.get('cipher','auto')),kind='shadowsocks' if kind=='ss' else kind,host=n['server'],
                exit_port=n.get('server_port',n.get('port')),secret=n.get('uuid') if kind in ('vless','vmess') else n.get('password',n.get('auth_str','')),
                uuid=n.get('uuid'),user=n.get('username',n.get('user','')),method=n.get('cipher',n.get('method')),
                sni=tls.get('server_name') or n.get('sni') or n.get('servername') or '',
                title=n.get('tag',n.get('name','')))


def parse(text):
    text=text.strip()
    g.require(0<len(text.encode())<=65536,'订阅大小错误')
    if re.fullmatch('[A-Za-z0-9+/=_\\s-]+',text):
        text=decode(text).strip()
    if text.startswith(('[','{')):
        data=json.loads(text)
    elif re.search(r'(?m)^proxies\s*:',text):
        import yaml
        try:
            for token in yaml.scan(text,Loader=yaml.SafeLoader):
                g.require(not isinstance(token,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)),'禁止 YAML 引用')
            data=yaml.safe_load(text)
        except yaml.YAMLError:
            raise ValueError('YAML 格式错误') from None
    else:
        data=[l.strip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith('#')]
    if isinstance(data,dict):
        data=data.get('proxies',data.get('outbounds'))
    g.require(isinstance(data,list) and 0<len(data)<=256,'订阅节点数量无效')
    for row in data:
        if isinstance(row,dict) and row.get('type') in ('selector','urltest','direct','block','dns'):
            continue
        item=uri(row) if isinstance(row,str) else mapped(row)
        item['title']=re.sub('[^一-鿿A-Za-z0-9 _.-]','',item['title']).strip()[:28]
        yield item
