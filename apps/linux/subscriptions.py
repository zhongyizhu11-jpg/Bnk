"""Render client-specific subscriptions from the same SS node inventory."""
import base64
import json
import re
from urllib.parse import quote

import gateway

FORMATS = {
    'stash': ('Stash', 'Stash.yaml', '默认走出口，DNS 由客户端管理'),
    'mihomo': ('Clash Meta / Mihomo', 'Mihomo.yaml', '默认走出口，DNS 由客户端管理'),
    'stashrules': ('Stash · 业务分流','Stash-Rules.yaml','国内默认直连，游戏默认第一主节点。请核对客户端 DNS 和 GeoIP。'),
    'mihomorules': ('Mihomo · 业务分流','Mihomo-Rules.yaml','国内默认直连，游戏默认第一主节点。请核对客户端 DNS 和 GeoIP。'),
    'provider': ('Clash 代理集', 'proxies.yaml', '仅节点，用于 proxy-providers'),
    'singbox': ('sing-box', 'sing-box.json', 'TUN、加密 DNS 与出口选择'),
    'singfake': ('sing-box · Fake-IP','sing-fake.json','适用 1.12 系列，自动路由与 DNS 接管。请勿与其他占用虚拟地址池的 VPN 并用。'),
    'outbounds': ('sing-box 出站', 'outbounds.json', '用于合并到已有配置'),
    'base64': ('Shadowrocket / 通用订阅', 'nodes.txt', 'Base64 编码的 SS 链接列表'),
    'links': ('通用 SS 链接', 'links.txt', '每行一条 SIP002 链接'),
    'surge': ('Surge', 'surge.conf', '代理列表与手动选择'),
    'qx': ('Quantumult X', 'nodes.list', '远程节点资源'),
}


def authority(host):
    return '['+host+']' if ':' in host else host


def render(nodes, fmt, profiles=None, configs=None):
    gateway.require(fmt in FORMATS and 0 < len(nodes) <= 32, '没有可导出的线路')
    for n in nodes:
        gateway.ip(n['server'])
        gateway.number(n['port'], 1024, 65535)
        gateway.require(n['type']=='ss' and n['cipher']=='aes-256-gcm' and
                        re.fullmatch('iwan[0-9]{1,4}',n['name']) and
                        re.fullmatch('[A-Za-z0-9_-]{32,64}',n['password']), '节点格式无效')
    names=[n['name'] for n in nodes]
    if fmt in ('stashrules','mihomorules'):
        gateway.require(configs,'缺少线路配置')
        return mobile(nodes,profiles or {},configs)
    if fmt in ('stash','mihomo'):
        return gateway.stash(nodes)
    if fmt=='provider':
        return 'proxies: '+json.dumps(nodes)+'\n'
    if fmt in ('singbox','singfake','outbounds'):
        outs=[dict(type='shadowsocks',tag=n['name'],server=n['server'],server_port=n['port'],
                   method=n['cipher'],password=n['password']) for n in nodes]
        config={'outbounds':outs}
        if fmt in ('singbox','singfake'):
            outs.insert(0,dict(type='selector',tag='gateway',outbounds=names,default=names[0],
                               interrupt_exist_connections=False))
            config['inbounds']=[dict(type='tun',address=['172.19.0.1/30','fdfe:dcba:9876::1/126'],auto_route=True)]
            config['dns']=dict(servers=[dict(type='https',tag='secure',server='1.1.1.1',
                                  tls=dict(server_name='cloudflare-dns.com'),detour='gateway')],final='secure')
            config['route']=dict(auto_detect_interface=True,rules=[dict(port=53,action='hijack-dns')],final='gateway')
            if fmt=='singfake':
                config['dns']['servers'].append(dict(type='fakeip',tag='virtual',
                    inet4_range='198.18.0.0/15',inet6_range='2001:2::/48'))
                config['dns']['rules']=[dict(query_type=['A','AAAA'],action='route',server='virtual')]
                config['route']['rules'].insert(0,dict(action='sniff',timeout='300ms'))
                config['route']['rules'].append(dict(protocol='dns',action='hijack-dns'))
                config['experimental']=dict(cache_file=dict(enabled=True,store_fakeip=True))
            else:
                config['route']['rules'].insert(0,dict(network='udp',port=53,action='sniff',sniffer=['dns'],timeout='300ms'))
        return json.dumps(config,indent=2)+'\n'
    if fmt=='surge':
        proxies=[f"{n['name']} = ss, {n['server']}, {n['port']}, encrypt-method={n['cipher']}, password={n['password']}, udp-relay=true" for n in nodes]
        return '[Proxy]\n'+'\n'.join(proxies)+'\n\n[Proxy Group]\nGateway = select, '+', '.join(names)+'\n\n[Rule]\nFINAL,Gateway\n'
    if fmt=='qx':
        return ''.join(f"shadowsocks={authority(n['server'])}:{n['port']}, method={n['cipher']}, password={n['password']}, udp-relay=true, tag={n['name']}\n" for n in nodes)
    links=[]
    for n in nodes:
        user=base64.urlsafe_b64encode((n['cipher']+':'+n['password']).encode()).decode().rstrip('=')
        links.append(f"ss://{user}@{authority(n['server'])}:{n['port']}#{quote(n['name'])}")
    text='\n'.join(links)+'\n'
    return base64.b64encode(text.encode()).decode() if fmt=='base64' else text


def inventory(root):
    if (root/'nodes.json').exists():
        return json.loads(gateway.read((root/'nodes.json')))
    file=root/'Stash.yaml'
    if not file.exists():
        gateway.require(not any(root.glob('iwan*.conf')), '缺少已生成的节点清单')
        return []
    for line in gateway.read(file).splitlines():
        if line.startswith('proxies: '):
            return json.loads(line[9:])
    raise ValueError('原有清单格式不兼容')


BUSINESS = {
    '游戏加速': ['steampowered.com','steamserver.net','steamcontent.com','steamcommunity.com',
               'epicgames.com','riotgames.com','leagueoflegends.com','battle.net'],
    '流媒体': ['youtube.com','youtu.be','ytimg.com','googlevideo.com','netflix.com',
             'nflxvideo.net','nflximg.net','nflxso.net','disneyplus.com'],
    'AI 服务': ['openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com',
              'claude.ai','anthropic.com','gemini.google.com','aistudio.google.com'],
}


def mobile(nodes, profiles, configs):
    """Keep additional unchained listeners out of all automatic groups."""
    proxies, direct, chain, primary, pinned = [], [], [], [], []
    for n in nodes:
        name=n['name']
        cfg=configs[name]
        profile=profiles.get(name,{})
        title=(profile.get('label') or '专线')+' · '+name
        landed=cfg['route']['final']=='exit'
        label=title+' → '+(profile.get('landing') or '落地') if landed else title
        if any(r.get('inbound') in ('phone',['phone']) and r.get('action')=='route' for r in cfg['route']['rules']):
            label=title+' · VPS 分流'
        proxies.append(dict(n,name=label))
        primary.append(label)
        (chain if landed else direct).append(label)
        for extra in cfg['inbounds'][1:]:
            gateway.require(landed,'独立入口配置无效')
            if extra['tag']=='dedicated':
                display=title
                direct.append(display)
            else:
                tag=extra['tag'].removeprefix('fixed-')
                gateway.require(extra['tag'].startswith('fixed-') and any(
                    rule.get('inbound')==extra['tag'] and rule.get('outbound')==tag
                    for rule in cfg['route']['rules']),'固定入口配置无效')
                target=(profile.get('landing') or '默认落地') if tag=='exit' else profile['names'][tag]
                display=f"{title} → {target} · 固定 {extra['listen_port']}"
                pinned.append(display)
            proxies.append(dict(n,name=display,port=extra['listen_port'],password=extra['password']))
    groups=[]
    def add(title,items,kind='select',**params):
        if items:
            groups.append(dict(name=title,type=kind,proxies=items,**params))
    add('专线直出',direct)
    add('链式代理',chain)
    add('固定落地',pinned)
    add('手动线路',primary)
    choices=['手动线路']+[g['name'] for g in groups if g['name']!='手动线路']
    add('出口',choices)
    add('国内网络',['DIRECT','出口'])
    rules=[]
    for group,domains in BUSINESS.items():
        # A fixed node is the initial gaming choice, independent of load balancing.
        options=primary+['出口'] if group=='游戏加速' else ['出口']+primary
        add(group,options+pinned+choices+['DIRECT'])
        rules.extend('DOMAIN-SUFFIX,'+domain+','+group for domain in domains)
    rules.extend(['DOMAIN-SUFFIX,cn,国内网络','GEOIP,CN,国内网络','MATCH,出口'])
    doc={'mode':'rule','proxies':proxies,'proxy-groups':groups,'rules':rules}
    return ''.join(f'{k}: '+json.dumps(v,ensure_ascii=False)+'\n' for k,v in doc.items())

def export(root,fmt):
    gateway.require(not (root/'.pending').exists(),'配置写入或恢复中，请稍后重试')
    nodes=inventory(root)
    if fmt not in ('stashrules','mihomorules'):
        return render(nodes,fmt)
    path=root/'profiles.json'
    profiles=json.loads(gateway.read(path)) if path.exists() else {}
    configs={}
    for n in nodes:
        name=n['name']
        gateway.require(re.fullmatch('iwan[0-9]{1,4}',name),'网卡名错误')
        cfg=json.loads(gateway.read((root/(name+'.json'))))
        primary=cfg['inbounds'][0]
        gateway.require(primary['listen_port']==n['port'] and primary['password']==n['password'],
                        '入口清单与核心配置不一致')
        configs[name]=cfg
    return render(nodes,fmt,profiles,configs)
