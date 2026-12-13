"""Bounded import of the explicitly supported subset of third-party formats."""
import base64
import json
import re
from urllib.parse import urlsplit,parse_qs,unquote
import gateway as g


def decode(text):
    compact=''.join(text.split())
    return base64.b64decode(compact+'='*(-len(compact)%4),altchars=b'-_',validate=True).decode()


def uri(text):
    scheme,body=text.split('://',1)
    if scheme=='ss' and '@' not in body:
        raw,_,label=body.partition('#')
        body=decode(raw)+'#'+label
    u=urlsplit(scheme+'://'+body)
    q=parse_qs(u.query,strict_parsing=True)
    g.require(not (set(q)-{'security','type','sni','allowInsecure','insecure','serverName'})
              and all(len(v)==1 for v in q.values()) and q.get('type',['tcp'])==['tcp']
              and q.get('security',['tls'])==['tls'] and u.path in ('','/'),'不支持的传输')
    for key in ('insecure','allowInsecure'):
        g.require(q.get(key,['0'])[0] in ('0','false'),'禁止跳过证书校验')
    item=dict(kind=scheme,host=u.hostname,exit_port=u.port,title=unquote(u.fragment),
              sni=q.get('sni',q.get('serverName',['']))[0],secret=unquote(u.username or ''))
    if scheme=='ss':
        auth=unquote(u.netloc.rsplit('@',1)[0])
        if ':' not in auth:
            auth=decode(auth)
        item['method'],item['secret']=auth.split(':',1)
        item['kind']='shadowsocks'
    elif scheme=='tuic':
        item.update(uuid=item['secret'],secret=unquote(u.password or ''))
    elif scheme=='socks5':
        item.update(user=item['secret'],secret=unquote(u.password or ''))
    elif scheme=='hy2':
        item['kind']='hysteria2'
    else:
        g.require(scheme in ('vless','trojan','hysteria2'),'协议不支持')
    return item


def mapped(n):
    kind=n['type']
    g.require(kind in ('ss','shadowsocks','vless','trojan','hysteria2','tuic','socks5'),'协议不支持')
    tls=n.get('tls',{})
    if isinstance(tls,bool):
        tls={'enabled':tls}
    g.require(isinstance(tls,dict) and not any(n.get(k) for k in
              ('skip-cert-verify','flow','plugin','transport','detour','multiplex','obfs','reality-opts','ws-opts'))
              and not any(tls.get(k) for k in ('insecure','reality','utls','ech'))
              and n.get('network') in (None,'tcp') and n.get('udp',True) is not False,'节点参数不兼容')
    if kind in ('vless','trojan','tuic','hysteria2'):
        g.require(tls.get('enabled',kind!='vless') is True,'需要 TLS')
    return dict(kind='shadowsocks' if kind=='ss' else kind,host=n['server'],
                exit_port=n.get('server_port',n.get('port')),secret=n.get('uuid') if kind=='vless' else n['password'],
                uuid=n.get('uuid'),user=n.get('username',''),method=n.get('cipher',n.get('method')),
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
