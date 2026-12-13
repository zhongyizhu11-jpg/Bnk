"""Render client-specific subscriptions from the same SS node inventory."""
import base64
import json
import re
from urllib.parse import quote

import gateway

FORMATS = {
    'stash': ('Stash', 'Stash.yaml', '策略组与默认出口'),
    'mihomo': ('Clash Meta / Mihomo', 'Mihomo.yaml', '策略组与默认出口'),
    'provider': ('Clash 代理集', 'proxies.yaml', '仅节点，用于 proxy-providers'),
    'singbox': ('sing-box', 'sing-box.json', 'TUN、加密 DNS 与出口选择'),
    'outbounds': ('sing-box 出站', 'outbounds.json', '用于合并到已有配置'),
    'base64': ('Shadowrocket / 通用订阅', 'nodes.txt', 'Base64 编码的 SS 链接列表'),
    'links': ('通用 SS 链接', 'links.txt', '每行一条 SIP002 链接'),
    'surge': ('Surge', 'surge.conf', '代理列表与手动选择'),
    'qx': ('Quantumult X', 'nodes.list', '远程节点资源'),
}


def authority(host):
    return '['+host+']' if ':' in host else host


def render(nodes, fmt):
    gateway.require(fmt in FORMATS and 0 < len(nodes) <= 32, '没有可导出的线路')
    for n in nodes:
        gateway.ip(n['server'])
        gateway.number(n['port'], 1024, 65535)
        gateway.require(n['type']=='ss' and n['cipher']=='aes-256-gcm' and
                        re.fullmatch('iwan[0-9]{1,4}',n['name']) and
                        re.fullmatch('[A-Za-z0-9_-]{32,64}',n['password']), '节点格式无效')
    names=[n['name'] for n in nodes]
    if fmt in ('stash','mihomo'):
        return gateway.stash(nodes)
    if fmt=='provider':
        return 'proxies: '+json.dumps(nodes)+'\n'
    if fmt in ('singbox','outbounds'):
        outs=[dict(type='shadowsocks',tag=n['name'],server=n['server'],server_port=n['port'],
                   method=n['cipher'],password=n['password']) for n in nodes]
        config={'outbounds':outs}
        if fmt=='singbox':
            outs.insert(0,dict(type='selector',tag='gateway',outbounds=names,default=names[0],
                               interrupt_exist_connections=False))
            config['inbounds']=[dict(type='tun',address=['172.19.0.1/30','fdfe:dcba:9876::1/126'],auto_route=True)]
            config['dns']=dict(servers=[dict(type='https',tag='secure',server='1.1.1.1',
                                  tls=dict(server_name='cloudflare-dns.com'),detour='gateway')],final='secure')
            config['route']=dict(rules=[dict(port=53,action='hijack-dns')],final='gateway')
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
        return json.loads((root/'nodes.json').read_text())
    file=root/'Stash.yaml'
    if not file.exists():
        gateway.require(not any(root.glob('iwan*.conf')), '缺少已生成的节点清单')
        return []
    for line in file.read_text().splitlines():
        if line.startswith('proxies: '):
            return json.loads(line[9:])
    raise ValueError('原有清单格式不兼容')
