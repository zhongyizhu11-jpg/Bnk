#!/usr/bin/env python3
"""Linux iWAN gateway. No secrets on command line or in Stash except the SS key."""
import argparse
import contextlib
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

ZIP_SHA = '80072e5edacbb96fc0b82a74f34e9b2f4728576c3f395ed827e9c0626dc28876'
ARCH = {'x86_64':'x86','aarch64':'arm'}
ROOT = Path('/etc/iwan-gateway')


def otp(secret,counter):
    import base64
    import hmac
    data=hmac.digest(base64.b32decode(secret),counter.to_bytes(8,'big'),'sha1')
    offset=data[-1]&15
    number=int.from_bytes(data[offset:offset+4],'big')&0x7fffffff
    return str(number%1000000).zfill(6)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ip(value):
    addr = ipaddress.ip_address(value)
    require(not addr.is_multicast and not addr.is_unspecified and '%' not in value, '地址无效')
    return str(addr)


def number(value, low, high):
    n = int(value)
    require(low <= n <= high, f'取值应为 {low}–{high}')
    return n


def field(value):
    require(0 < len(value.encode()) <= 127 and value.isprintable() and value.strip()==value,
            '凭据为空、过长或包含控制字符或首尾空格')
    return value


def line(conf):
    name = conf['name']
    require(re.fullmatch('iwan[0-9]{1,4}', name), '网卡名应为 iwan 加数字')
    data = dict(server=ip(conf['server']), username=field(conf['username']),
                password=field(conf['password']), port=number(conf['port'],1,65535),
                mtu=number(conf['mtu'],1280,1500), srlinks=number(conf['srlinks'],1,65535),
                encrypt=number(conf['encrypt'],0,1))
    if 'srpassword' in conf:
        data.update(srencryptmode=1, srpassword=field(conf['srpassword']))
    if 'pipeid' in conf:
        data.update(pipeid=number(conf['pipeid'],1,1024), pipeidx=number(conf['pipeidx'],0,1))
    for key in ['ipv6','gatewayv6','dnsv6']:
        if key in conf:
            data[key] = str(ipaddress.IPv6Address(ip(conf[key])))
    return '['+name+']\n'+''.join(f'{k}={v}\n' for k,v in data.items())


def pair(public, listen, name, port):
    password = secrets.token_urlsafe(32)
    ss = dict(type='shadowsocks', tag='phone', listen=listen, listen_port=port,
              method='aes-256-gcm', password=password)
    node = dict(name=name, type='ss', server=public, port=port, cipher=ss['method'],
                password=password, udp=True)
    resolver = dict(type='https',tag='secure',server='1.1.1.1',
                    tls={'server_name':'cloudflare-dns.com'},bind_interface=name)
    out = dict(type='direct',tag='via-iwan',bind_interface=name,domain_resolver='secure')
    rules = [dict(action='resolve',server='secure'),dict(ip_is_private=True,action='reject'),
             dict(ip_cidr=['169.254.0.0/16','100.64.0.0/10','fe80::/10','127.0.0.0/8','::1/128'],action='reject')]
    cfg = dict(log={'disabled':True},inbounds=[ss],outbounds=[out],
               dns=dict(servers=[resolver],final='secure'),route=dict(rules=rules,final='via-iwan'))
    return node,cfg


def stash(nodes):
    # JSON flow values are also valid YAML.
    tags = [n['name'] for n in nodes]
    groups = [dict(name='手动线路',type='select',proxies=tags)]
    groups.insert(0,dict(name='出口',type='select',proxies=[g['name'] for g in groups]))
    obj = {'mode':'rule','proxies':nodes,'proxy-groups':groups,'rules':['MATCH,出口']}
    return ''.join(f'{k}: '+json.dumps(v,ensure_ascii=False)+'\n' for k,v in obj.items())


PROTECTED=r'(?:iwan[0-9]{1,4}\.(?:conf|json)|user-[a-z][a-z0-9_]{0,23}\.json|nodes\.json|Stash\.yaml|sources\.json|profiles\.json|\.pending|feed\.key|otp\.key)'


def credential(name,content,encrypt):
    require(re.fullmatch(PROTECTED,name),'未知凭据类型')
    label='transaction' if name=='.pending' else name
    args=['systemd-creds','--name='+label]
    args+=['--with-key=host','encrypt'] if encrypt else ['decrypt']
    proc=subprocess.run(args+['-','-'],input=content.encode(),capture_output=True,timeout=15)
    require(proc.returncode==0 and proc.stdout,'系统凭据操作失败')
    return proc.stdout.decode()


def protected(path):
    return bool(re.fullmatch(PROTECTED,path.name)) and (path.parent/'.vault').exists()


def encode(path,value):
    return credential(path.name,value,True) if protected(path) else value


def verification_fingerprint(cfg):
    """Identify the complete deployed JSON configuration for a local verification receipt."""
    canonical = json.dumps(cfg, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def read(path):
    raw=path.read_text()
    return credential(path.name,raw,False) if protected(path) else raw


@contextlib.contextmanager
def config_lock(root):
    # Lock the directory itself so backups never include a lock file.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def sync_dir(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_replace(path, text):
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temp = Path(directory) / 'value'
        save(temp, text)
        os.replace(temp, path)
        sync_dir(path.parent)


def save(file, text):
    with file.open('x',encoding='utf-8') as f:
        os.fchmod(f.fileno(),0o600)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def generate(target, public, listen, lines, binary):
    require(not target.exists(), '输出目录已存在，请选择新目录')
    require(1 <= len(lines) <= 32, '支持 1–32 条独立线路')
    public = ip(public)
    listen = str(ipaddress.ip_address(listen))
    nodes = []
    with tempfile.TemporaryDirectory(dir=target.parent) as td:
        stage = Path(td)
        for item in lines:
            text = line(item)
            name = item['name']
            port = number(item['listen_port'],1024,65535)
            require(not any(n['port']==port or n['name']==name for n in nodes),'网卡名或入站端口重复')
            node,cfg = pair(public,listen,name,port)
            nodes.append(node)
            save(stage/(name+'.conf'),text)
            path = stage/(name+'.json')
            save(path,json.dumps(cfg,indent=2))
            check_config(binary,path)
        save(stage/'nodes.json',json.dumps(nodes))
        save(stage/'Stash.yaml',stash(nodes))
        stage.rename(target)


ENGINE=Path(__file__).resolve().with_name('iwan-engine')


def line_engine(default,path):
    if not any(o.get('type')=='iwan_pool' for o in json.loads(path.read_text()).get('outbounds',[])):
        return default
    require(os.access(ENGINE,os.X_OK),'未安装调度核心，请升级网关')
    return str(ENGINE)


def check_config(binary,path):
    result=subprocess.run([binary,'check','-c',path],capture_output=True,timeout=20)
    require(result.returncode==0, f'sing-box 配置校验失败，退出码 {result.returncode}')


def extract(archive, dst, arch):
    require(arch in ARCH, '仅支持 x86_64 和 aarch64')
    require(hashlib.sha256(archive.read_bytes()).hexdigest()==ZIP_SHA, '派网客户端包摘要不匹配')
    with zipfile.ZipFile(archive) as z:
        entry, = [n for n in z.namelist() if n.endswith('/linux_sdwand_'+ARCH[arch])]
        with dst.open('xb') as f:
            f.write(z.read(entry))
            os.fchmod(f.fileno(),0o700)


def tunnel_ips(name):
    try:
        info=json.loads(subprocess.check_output(['ip','-j','addr','show','dev',name],
                                                 stderr=subprocess.DEVNULL,timeout=4))[0]
        if 'UP' in info['flags'] and 'POINTOPOINT' in info['flags']:
            return [str(ipaddress.IPv4Address(a['local'])) for a in info['addr_info']
                    if a['scope']=='global' and a['family']=='inet']
    except (subprocess.SubprocessError, OSError, ValueError, KeyError,IndexError,TypeError):
        pass
    return []


def ready(name):
    return bool(tunnel_ips(name))


def serve(name, binary):
    require(re.fullmatch('iwan[0-9]{1,4}',name),'网卡名不合法')
    config=Path(os.environ.get('CREDENTIALS_DIRECTORY',str(ROOT)))/(name+'.json')
    binary=line_engine(binary,config)
    check_config(binary,config)
    stopped=False
    def stop(*_):
        nonlocal stopped
        stopped=True
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)
    child=None
    try:
        while not stopped:
            if child and child.poll() is not None:
                raise RuntimeError(f'代理核心已退出，退出码 {child.returncode}')
            if ready(name):
                if child is None:
                    child=subprocess.Popen([binary,'run','-c',config],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    print(name,'接口已就绪，启动转发进程',flush=True)
            elif child:
                terminate(child)
                child=None
                print(name,'接口不可用，停止转发',flush=True)
            time.sleep(2)
    finally:
        if child:
            terminate(child)


def terminate(child):
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def prompt(index):
    print('线路',index+1)
    result=dict(name='iwan'+str(index), server=input('派网服务器 IP：'),
                port=input('派网 UDP 端口：'), username=input('隧道用户名：'),
                password=getpass.getpass('隧道密码：'), mtu=input('对端 MTU：'),
                srlinks=input('SR 路径标签：'),encrypt=input('隧道加密 0 或 1：'),
                listen_port=input('本机 SS 端口（每条不同）：'))
    sr=getpass.getpass('SR AES128 密钥（未启用时留空）：')
    if sr:
        result['srpassword']=sr
    return result


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description='iWAN Linux 网关与 Stash 配置')
    parser.add_argument('--binary',default='sing-box')
    sub=parser.add_subparsers(dest='command',required=True)
    init=sub.add_parser('init')
    init.add_argument('--public',required=True)
    init.add_argument('--listen',default='127.0.0.1')
    export=sub.add_parser('export')
    export.add_argument('format')
    export.add_argument('output',type=Path)
    export.add_argument('--root',type=Path,default=ROOT)
    init.add_argument('--count',type=int,default=1)
    init.add_argument('--output',type=Path,default=ROOT)
    unpack=sub.add_parser('extract')
    unpack.add_argument('archive',type=Path)
    unpack.add_argument('destination',type=Path)
    for action in ('serve','status'):
        sub.add_parser(action).add_argument('name')
    a=parser.parse_args()
    if a.command=='init':
        require(sys.stdin.isatty(),'请从交互终端运行，不通过命令行传递密码')
        generate(a.output,a.public,a.listen,[prompt(i) for i in range(number(a.count,1,32))],a.binary)
        print('已生成配置：',a.output,'。仅将 Stash.yaml 安全传到手机。')
    elif a.command=='export':
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        from subscriptions import export as document
        save(a.output,document(a.root,a.format))
    elif a.command=='extract':
        extract(a.archive,a.destination,platform.machine())
    elif a.command=='serve':
        serve(a.name,a.binary)
    else:
        print('网卡已就绪，未验证公网出口' if ready(a.name) else '未检测到可用的 IPv4 隧道接口')


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
