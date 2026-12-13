#!/usr/bin/python3 -I
"""Local interactive setup. Credentials only enter the authenticated local Unix socket."""
import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import re
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import gateway as g

OFFICIAL=Path('/etc/sdwan/iwan.conf')
SITE=Path('/etc/iwan-site.json')
NAME='iwan0'


class LocalConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(g.ROOT/'admin.sock'))


def request(path,body=None):
    key=(g.ROOT/'admin.key').read_text().strip()
    conn=LocalConnection('127.0.0.1',18770,timeout=65)
    try:
        conn.request('GET' if body is None else 'POST',path,
                     None if body is None else json.dumps(body),
                     {'Authorization':'Bearer '+key,'Content-Type':'application/json'})
        response=conn.getresponse()
        data=response.read().decode()
        g.require(response.status==200,'面板操作失败，请核对线路参数、服务状态和端口')
        return data if body is None else json.loads(data)
    finally:
        conn.close()


def state():
    for _ in range(20):
        try:
            return request('/api/state',{})['lines']
        except (FileNotFoundError,ConnectionRefusedError):
            time.sleep(.25)
    raise ValueError('本机面板未就绪，请检查 iwan-panel')


def addresses():
    rows=json.loads(subprocess.check_output(['ip','-j','-4','addr','show','scope','global']))
    return [a['local'] for row in rows for a in row.get('addr_info',[])
            if a['family']=='inet' and 'POINTOPOINT' not in row.get('flags',[])]


def first_line():
    if SITE.exists():
        st=SITE.lstat()
        g.require(SITE.is_file() and not SITE.is_symlink() and st.st_uid==0
                  and not st.st_mode&0o077 and st.st_size<=4096,'预设文件须为 root 所有、权限 600')
        data=json.loads(SITE.read_text())
        g.require(isinstance(data,dict) and set(data)<=set(
            'server port mtu srlinks encrypt srpassword public listen listen_port'.split()),'预设包含不支持的字段')
    elif OFFICIAL.exists():
        import configparser
        st=OFFICIAL.lstat()
        g.require(OFFICIAL.is_file() and not OFFICIAL.is_symlink() and st.st_uid==0
                  and not st.st_mode&0o077 and st.st_size<65536,'官方预设权限错误')
        parser=configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(OFFICIAL.read_text())
        except configparser.Error:
            raise ValueError('官方预设格式错误') from None
        entries=parser.sections()
        g.require(1<=len(entries)<=32 and not parser.defaults() and
                  all(re.fullmatch(r'iwan[0-9a-zA-Z_一-鿿-]{1,40}',x) for x in entries),'官方预设线路段错误')
        selected=entries[0]
        if len(entries)>1:
            for i,name in enumerate(entries,1):
                print(i,name)
            selected=entries[g.number(input('选择要接入的线路序号：'),1,len(entries))-1]
        section=parser[selected]
        data={k:v for k,v in section.items() if k in ('server','port','mtu','srlinks','encrypt','ipv6','gatewayv6','dnsv6')}
        data.setdefault('encrypt','0')
        if g.number(section.get('srencryptmode','0'),0,1):
            data['srpassword']=g.field(section.get('srpassword',''))
        if g.number(section.get('pipeid','0'),0,1024):
            data.update(pipeid=section['pipeid'],pipeidx=section['pipeidx'])
        print('已读取官方线路',selected,'并映射到 iwan0，不沿用旧账号和密码。')
    else:
        print('尚无入口预设。首次需核对派网 Linux 拨号参数。回车可退出，安装结果会保留。')
        host=input('派网入口 IP：').strip()
        if not host:
            return None
        data=dict(server=host,port=input('派网 UDP 端口：'),mtu=input('对端 MTU：'),
                  srlinks=input('SR 路径标签：'),encrypt=input('隧道加密（1 开启，0 关闭）：'))
        secret=getpass.getpass('SR 密钥（没有则回车）：')
        if secret:
            data['srpassword']=secret
    data['name']=NAME
    missing=set(('server','port','mtu','srlinks','encrypt'))-data.keys()
    if missing:
        sys.exit('入口预设缺少 '+', '.join(sorted(missing)))
    g.line(dict(data,username='check',password='check'))
    local=addresses()
    if 'listen' not in data:
        data['listen']=local[0] if len(local)==1 else input('VPS 本地监听 IP：').strip()
    data['listen']=g.ip(data['listen'])
    g.require(data['listen'] in local,'监听地址未分配到本机 IPv4 网卡')
    if 'public' not in data:
        data['public']=data['listen'] if ipaddress.ip_address(data['listen']).is_global else input('VPS 公网 IP：').strip()
    data['public']=g.ip(data['public'])
    data['listen_port']=g.number(data.get('listen_port',8388),1024,65535)
    return data


def enable():
    subprocess.run(['systemctl','enable','iwan-tunnel@iwan0.service','iwan-proxy@iwan0.service'],check=True)


def run():
    lines=state()
    old=next((item for item in lines if item['name']==NAME),None)
    if old:
        if any(old[k] not in ('inactive','failed') for k in ('tunnel','proxy')):
            print('iwan0 服务运行中或状态未知。修改账号前请先在面板停止该线路。')
            return
        data={'name':NAME}
    else:
        data=first_line()
        if data is None:
            return
    line=old or data
    print('入口',line['server'],'端口',line['port'],'| SS 监听',line['listen'],line['listen_port'])
    if int(line['encrypt'])==0:
        print('注意：当前派网预设未启用隧道加密，请先确认符合线路要求。')
    print('接口就绪后将启用该线路开机启动。')
    print('确认入口可信，并已用防火墙限制代理端口来源后再输入账号。密码保存在 root 专用配置。')
    data['username']=g.field(input('iWAN 账号：'))
    data['password']=g.field(getpass.getpass('iWAN 密码：'))
    request('/api/account' if old else '/api/create',data)
    request('/api/start',{'name':NAME})
    for _ in range(20):
        row=next(x for x in state() if x['name']==NAME)
        if row['ready'] and row['tunnel']=='active' and row['proxy']=='active':
            enable()
            print('隧道接口已分配 IPv4。未验证公网转发、游戏或 UDP。')
            print('通过本机面板导出订阅，或执行 sudo python3 -I /usr/local/lib/iwan-gateway/gateway.py export links /root/iwan-links.txt')
            return
        time.sleep(1)
    sys.exit('等待接口超时，未确认连接。服务可能继续重试，请检查面板与后台。')


if __name__=='__main__':
    try:
        g.require(os.geteuid()==0 and sys.stdin.isatty(),'请使用 root 交互终端')
        run()
    except (EOFError,KeyboardInterrupt):
        sys.exit('已取消')
    except (OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError,http.client.HTTPException):
        sys.exit('未确认接入。请核对本机面板、预设文件权限和参数、账号及端口。')
