#!/usr/bin/python3 -I
"""Root-only maintenance. Usage counters are opt-in. Live sockets are never archived."""
import ctypes
import errno
import getpass
import hashlib
import ipaddress
import socket
import queue
import threading
import ssl
import stat
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from cryptography.fernet import Fernet

sys.path.insert(0,str(Path(__file__).resolve().parent))
import gateway as g
import login
import policytools

KEY=Path('/etc/iwan-backup.key')
DEST=Path('/var/backups/iwan-gateway')
FILES=r'(admin\.key|otp\.key|feed\.key|sources\.json|profiles\.json|nodes\.json|Stash\.yaml|iwan[0-9]{1,4}\.(conf|json)|user-[a-z][a-z0-9_]{0,23}\.json)'


def read_private(path):
    st=path.lstat()
    g.require(path.is_file() and not path.is_symlink() and st.st_uid==os.geteuid() and not st.st_mode&0o077,'权限错误')
    return g.read(path)


SING_BOX=Path('/usr/local/bin/sing-box')
STATE=Path('/var/lib')
RUN=Path('/run')


class PreflightError(ValueError):
    pass


def write(path,content):
    g.durable_replace(path,g.encode(path,content))


def _snapshot_locked():
    g.require(not (g.ROOT/'.pending').exists(),'写入中')
    obj={p.name:read_private(p) for p in g.ROOT.iterdir() if re.fullmatch(FILES,p.name)}
    g.require('admin.key' in obj and 'feed.key' in obj,'缺少凭据')
    return obj


def snapshot():
    with g.config_lock(g.ROOT):
        return _snapshot_locked()


def dependencies(files):
    rules={}
    users={}
    cores=set()
    for name,text in files.items():
        if name.startswith('user-'):
            user=json.loads(text)
            uid=name[5:-5]
            g.require(user['uid']==uid and re.fullmatch('[0-9a-f]{16}',user['epoch']),'计量标识错误')
            users[uid]=user['epoch']
            cfg=user['config']
            cores.add(SING_BOX)
        elif re.fullmatch(r'iwan[0-9]+\.json',name):
            cfg=json.loads(text)
            cores.add(g.ENGINE if any(o.get('type')=='iwan_pool' for o in cfg.get('outbounds',[])) else SING_BOX)
        else:
            continue
        for entry in cfg.get('route',{}).get('rule_set',[]):
            path=Path(entry['path'])
            g.require(path.parent==policytools.SETS and re.fullmatch(r'[a-f0-9]{64}\.srs',path.name),'规则集路径错误')
            rules.setdefault(path.stem,[]).append([name,entry['tag']])
    return {k:sorted(v) for k,v in rules.items()},users,cores


def digest(path):
    sha=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024**2),b''):
            sha.update(chunk)
    return sha.hexdigest()


def enabled_units():
    try:
        text=subprocess.check_output(['systemctl','list-unit-files','--no-legend','--no-pager',
            'iwan-*.service','iwan-*.timer'],stderr=subprocess.DEVNULL,text=True,timeout=5)
    except (OSError,subprocess.SubprocessError):
        return None
    return sorted(row[0] for row in map(str.split,text.splitlines()) if len(row)>=2 and row[1]=='enabled')


def usage_path(uid,epoch):
    # DynamicUser StateDirectory is normally a link into /var/lib/private.
    folder=STATE/('iwan-user-'+uid)
    private=STATE/'private'/folder.name
    if folder.is_symlink():
        g.require(not private.parent.is_symlink() and folder.resolve()==private,'计量目录异常')
        folder=private
    elif not folder.exists():
        g.require(not private.parent.is_symlink(),'计量目录异常')
        folder=private
    g.require(not folder.is_symlink(),'计量目录异常')
    return folder/(epoch+'.json')


def validate_usage(stats):
    g.require(isinstance(stats,dict) and type(stats.get('used')) is int and stats['used']>=0,'计量数据异常')
    return stats


def read_usage(path):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(fd)
        g.require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=1024**2,'计量文件异常')
        return validate_usage(json.loads(stream.read(1024**2+1)))


def backup(include_usage=False):
    enabled=enabled_units()
    with g.config_lock(g.ROOT):
        DEST.mkdir(parents=True,mode=0o700,exist_ok=True)
        if not KEY.exists():
            g.durable_replace(KEY,Fernet.generate_key().decode())
        files=_snapshot_locked()
        rules,users,cores=dependencies(files)
        usage={} if include_usage else None
        if include_usage:
            for uid,epoch in users.items():
                stats=read_usage(usage_path(uid,epoch))
                if stats is not None:
                    usage[uid]=stats
        manifest=dict(version=2,time=int(time.time()),rules=rules,enabled=enabled,
            cores={p.name:digest(p) if p.is_file() else None for p in cores},include_usage=include_usage)
        payload=dict(manifest=manifest,files=files,usage=usage)
        encrypted=Fernet(read_private(KEY).encode()).encrypt(json.dumps(payload).encode())
        file=DEST/('backup-'+str(time.time_ns())+'.enc')
        g.durable_replace(file,encrypted.decode())
        for p in sorted(DEST.glob('backup-*.enc'))[:-14]:
            p.unlink()
    if enabled is None:
        print('无法读取开机自启项，请另行记录')
    print('加密备份',file,'含计量' if include_usage else '不含计量')
    return file


def archive(file):
    data=json.loads(Fernet(read_private(KEY).encode()).decrypt(file.read_bytes()))
    g.require(isinstance(data,dict),'备份格式错误')
    if 'manifest' not in data:
        data=dict(files=data,manifest=dict(version=1),usage=None)
    else:
        g.require(data['manifest'].get('version')==2,'备份版本不支持')
    files=data['files']
    g.require(isinstance(files,dict) and 'admin.key' in files and 'feed.key' in files and all(
        re.fullmatch(FILES,k) and isinstance(v,str) for k,v in files.items()),'备份文件格式错误')
    return data


def unpack(file):
    return archive(file)['files']


def preflight(data,include_usage=False):
    manifest=data['manifest']
    rules,users,cores=dependencies(data['files'])
    if manifest['version']==2:
        g.require(manifest['rules']==rules,'规则依赖清单不一致')
    problems=[]
    for key in sorted(rules):
        path=policytools.SETS/(key+'.srs')
        if policytools.SETS.is_symlink() or path.is_symlink() or not path.is_file() or digest(path)!=key:
            problems.append('缺失或损坏的规则集 '+str(path))
    for path in sorted(cores):
        if not path.is_file() or not os.access(path,os.X_OK):
            problems.append('缺少可执行核心 '+str(path))
        elif manifest.get('cores',{}).get(path.name) not in (None,digest(path)):
            print('核心摘要已变化，将重新校验配置',path.name)
    pending={}
    if include_usage:
        usage=data['usage']
        if not isinstance(usage,dict) or not usage.keys()<=users.keys():
            raise PreflightError('备份没有可恢复的计量数据')
        for uid,stats in usage.items():
            path=usage_path(uid,users[uid])
            current=read_usage(path)
            validate_usage(stats)
            if current is None or stats['used']>current['used']:
                pending[path]=stats
    if problems:
        raise PreflightError('\n'.join(problems))
    enabled=manifest.get('enabled')
    print('备份时自启项（仅供核对）', '未知' if enabled is None else ', '.join(enabled) or '无')
    print('合并计量，保留较高累计值' if include_usage else '保留本机计量，不导入备份计量')
    return pending


def _exchange_dirs(first, second):
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2 = libc.renameat2
    except AttributeError:
        raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS)) from None
    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    at_fdcwd = -100
    rename_exchange = 2
    if renameat2(at_fdcwd, os.fsencode(first), at_fdcwd, os.fsencode(second), rename_exchange) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def restore(file,include_usage=False):
    data=archive(file)
    files=data['files']
    active=subprocess.check_output(['systemctl','list-units','--state=active,activating,deactivating',
        '--no-legend','iwan-*.service','iwan-*.timer'],text=True)
    g.require(not active.strip(),'请先停止网关相关服务和定时器')
    pending=preflight(data,include_usage)
    g.require(input('将恢复配置及历史密钥，确认请输入 RESTORE：')=='RESTORE','已取消')
    # After exchange this sibling is the original tree at its permanent backup path.
    previous = Path(tempfile.mkdtemp(prefix='iwan-before-', dir=g.ROOT.parent))
    staged_info = previous.lstat()
    try:
        if (g.ROOT/'.vault').exists():
            g.save(previous/'.vault','systemd-host-v1')
        for name,value in files.items():
            g.save(previous/name,g.encode(previous/name,value))
            if re.fullmatch(r'iwan[0-9]+\.json',name):
                with tempfile.TemporaryDirectory(dir='/dev/shm') as td:
                    test=Path(td)/name
                    g.save(test,value)
                    g.check_config(g.line_engine(str(SING_BOX),test),test)
            if name.startswith('user-'):
                with tempfile.TemporaryDirectory(dir='/dev/shm') as td:
                    test=Path(td)/name
                    g.save(test,json.dumps(json.loads(value)['config']))
                    g.check_config(str(SING_BOX),test)
        g.sync_dir(previous)
        g.sync_dir(previous.parent)
        backup(include_usage)
        # Services are stopped. Import only monotonic counters, before activating the new tree.
        for path,stats in pending.items():
            if path.parent.parent==STATE/'private':
                path.parent.parent.mkdir(mode=0o700,exist_ok=True)
            path.parent.mkdir(mode=0o700,exist_ok=True)
            g.durable_replace(path,json.dumps(stats))
            owner=path.parent.stat()
            os.chown(path,owner.st_uid,owner.st_gid,follow_symlinks=False)
        try:
            _exchange_dirs(previous, g.ROOT)
        except OSError as exc:
            raise PreflightError(f'无法原子切换配置目录 {g.ROOT}（{exc.strerror}）') from exc
        g.sync_dir(g.ROOT.parent)
        print('原目录保留在',previous,'请核对密钥、用户额度和自启项再启动服务。')
    finally:
        # An exception can arrive after the syscall succeeds. Only remove our staged inode.
        if os.path.samestat(previous.lstat(), staged_info):
            shutil.rmtree(previous)


def validate(url):
    u=urlsplit(url)
    g.require(u.scheme=='https' and u.hostname and not u.username and not u.password
              and not u.fragment and u.port in (None,443) and url.isascii() and url.isprintable(),'需要可信 HTTPS 地址')
    return u


class DownloadError(ValueError):
    pass


def fetch(url,limit=65536,timeout=30):
    # Socket timeouts alone do not bound getaddrinfo, TLS or trickled HTTP headers.
    deadline=time.monotonic()+timeout
    result=queue.Queue(maxsize=1)
    live=[]

    def remaining():
        left=deadline-time.monotonic()
        if left<=0:
            raise DownloadError('下载超时')
        return left

    def worker():
        try:
            result.put(_download(url,limit,remaining,live))
        except DownloadError as exc:
            result.put(exc)
        except TimeoutError:
            result.put(DownloadError('下载超时'))
        except socket.gaierror:
            result.put(DownloadError('域名解析失败'))
        except ssl.SSLError:
            result.put(DownloadError('TLS 校验或握手失败'))
        except (OSError,http.client.HTTPException):
            result.put(DownloadError('网络或 HTTP 协议错误'))
        except (ValueError,TypeError,AttributeError):
            result.put(DownloadError('来源地址或内容格式错误'))
        except Exception:
            result.put(DownloadError('下载异常'))

    threading.Thread(target=worker,daemon=True).start()
    try:
        value=result.get(timeout=remaining())
        remaining()
    except (queue.Empty,DownloadError):
        for sock in live[:]:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        raise DownloadError('下载超时') from None
    if isinstance(value,DownloadError):
        raise value
    return value


def _download(url,limit,remaining,live):
    u=validate(url)
    addresses=socket.getaddrinfo(u.hostname,443,type=socket.SOCK_STREAM)
    remaining()
    for item in addresses:
        ip=ipaddress.ip_address(item[4][0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip,'ipv4_mapped',None):
            raise DownloadError('订阅域名须解析至公网')
    c=http.client.HTTPSConnection(u.hostname,timeout=min(15,remaining()))
    # Connect only to a validated address. Preserve the original SNI and Host.
    def connect(addr,timeout,source_address):
        last=OSError()
        for family,kind,proto,_,peer in addresses[:4]:
            budget=min(timeout,remaining())
            sock=socket.socket(family,kind,proto)
            live[:]=[sock]
            try:
                sock.settimeout(budget)
                sock.connect(peer)
                return sock
            except OSError as exc:
                last=exc
                sock.close()
        raise last
    c._create_connection=connect
    try:
        c.request('GET',(u.path or '/')+('?'+u.query if u.query else ''))
        if c.sock is not None:
            live[:]=[c.sock]
            c.sock.settimeout(min(15,remaining()))
        res=c.getresponse()
        try:
            if res.status!=200:
                raise DownloadError('HTTP 状态错误')
            if res.length is not None and res.length>limit:
                raise DownloadError('下载大小超限')
            data=bytearray()
            while True:
                remaining()
                chunk=res.read1(min(16384,limit+1-len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data)>limit:
                    raise DownloadError('下载大小超限')
            if res.length:
                raise DownloadError('下载内容不完整')
            text=data.decode('utf-8-sig')
            if not text.strip():
                raise DownloadError('下载内容为空')
            return text
        finally:
            res.close()
    finally:
        c.close()


def sync():
    file=g.ROOT/'sources.json'
    if not file.exists():
        return
    failed=False
    for name,url in json.loads(read_private(file)).items():
        if not re.fullmatch(r'iwan[0-9]{1,4}|rules:[a-z][a-z0-9_]{0,23}|set:[a-z0-9][a-z0-9_-]{0,62}',name):
            print('跳过标识格式错误的来源')
            failed=True
            continue
        try:
            if name.startswith('set:'):
                tag=name[4:]
                text=fetch(url,8*1024**2)
                with tempfile.TemporaryDirectory() as temp:
                    source=Path(temp)/'public.txt'
                    source.write_text(text)
                    digest=policytools.install_set(tag,source,'/usr/local/bin/sing-box',publish=False)
                result=login.request('/api/set-apply',dict(tag=tag,digest=digest,
                    source_id=hashlib.sha256(url.encode()).hexdigest()))
            elif name.startswith('rules:'):
                text=fetch(url['url'])
                g.require(text.strip(),'拒绝空规则文件')
                result=login.request('/api/user-sync',dict(uid=name[6:],epoch=url['epoch'],text=text,source_id=hashlib.sha256(url['url'].encode()).hexdigest()))
            else:
                result=login.request('/api/sync',dict(name=name,text=fetch(url),source_id=hashlib.sha256(url.encode()).hexdigest()))
            print(name,'新增或更新',result['added'])
        except DownloadError as exc:
            print(name,'更新失败',str(exc))
            failed=True
        except (ValueError,KeyError,TypeError):
            print(name,'更新失败，格式错误或面板拒绝更新')
            failed=True
        except Exception:
            print(name,'更新失败，请检查服务状态与容量')
            failed=True
    g.require(not failed,'部分失败')


def source():
    name=input('接口编号（如 iwan0）：').strip()
    g.require(name in [n['name'] for n in login.state()],'接口不存在')
    url=getpass.getpass('可信 HTTPS 订阅（更新可能重启代理，留空取消此来源）：')
    login.request('/api/source',dict(name=name,url=url))


def rules():
    uid=input('用户标识：').strip()
    info=login.request('/api/user-generation',dict(uid=uid))
    name='rules:'+uid
    path=g.ROOT/'sources.json'
    url=getpass.getpass('可信 HTTPS 规则文件，更新会重启该用户入口。留空解除来源并清除远程规则：')
    if url:
        validate(url)
    else:
        login.request('/api/user-sync',dict(uid=uid,epoch=info['epoch'],text=''))
    # Panel requests may take the same lock. Keep them outside the read-modify-write.
    with g.config_lock(g.ROOT):
        g.require(not (g.ROOT/'.pending').exists(),'写入中')
        sources=json.loads(read_private(path)) if path.exists() else {}
        if url:
            sources[name]=dict(url=url,epoch=info['epoch'])
        else:
            sources.pop(name,None)
        write(path,json.dumps(sources))


def subscription_site(domain):
    g.require(len(domain)<=253 and '.' in domain and all(
        re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',v) for v in domain.split('.'))
        and domain.split('.')[-1].isalpha(),'域名无效')
    return domain+""" {
    @feed {
        method GET
        path /sub/*
    }
    handle @feed {
        reverse_proxy 127.0.0.1:18771
    }
    handle {
        respond 404
    }
}
"""


def https():
    domain=input('订阅域名（请先完成 DNS 解析和 80/443 放行）：').strip().lower()
    site=subscription_site(domain)
    file=Path('/etc/caddy/Caddyfile')
    g.require(not file.exists() and not shutil.which('caddy'),'已有 Caddy 请使用手动合并')
    active=subprocess.check_output(['ss','-H','-ltn','sport = :80 or sport = :443'],text=True)
    g.require(not active,'端口占用')
    g.require(input('将安装 Caddy 并向证书机构申请公开证书，确认请输入 HTTPS：')=='HTTPS','已取消')
    os.umask(0o022)
    subprocess.run(['apt-get','update'],check=True)
    subprocess.run(['apt-get','install','-y','--no-install-recommends','caddy'],check=True)
    os.umask(0o077)
    previous=file.read_bytes()
    write(file,site)
    file.chmod(0o644)
    try:
        subprocess.run(['caddy','validate','--config',str(file)],check=True)
        subprocess.run(['systemctl','enable','caddy'],check=True)
        subprocess.run(['systemctl','restart','caddy'],check=True)
    except Exception:
        file.write_bytes(previous)
        subprocess.run(['systemctl','restart','caddy'])
        raise
    print('已启动证书申请。确认 TLS 签发成功后再使用 https://'+domain)


def mtu_search(ceiling,probe):
    # ICMP filtering and congestion can cause false negatives. Never rewrite the peer MTU.
    low=1280
    if not probe(low):
        return None
    while low<ceiling:
        mid=(low+ceiling+1)//2
        if probe(mid):
            low=mid
        else:
            ceiling=mid-1
    return low


def test_path(entry,addr,port,binary):
    """Fixed target via a single existing SS listener. No local fallback outbound."""
    import secrets,statistics
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        local=listener.getsockname()
    inbound=dict(type='direct',listen=local[0],listen_port=local[1],override_address=addr,override_port=port)
    server={'0.0.0.0':'127.0.0.1','::':'::1'}.get(entry['listen'],entry['listen'])
    outbound=dict(type='shadowsocks',server=server,server_port=entry['listen_port'],
                  password=entry['password'],method=entry['method'])
    cfg=dict(log=dict(disabled=True),inbounds=[inbound],outbounds=[outbound])
    result={'tcp_echo':False,'udp_sent':10,'udp_replies':0,'udp_mean_ms':None,'udp_jitter_ms':None}
    with tempfile.TemporaryDirectory(dir='/dev/shm') as d:
        path=Path(d)/'verify.json'
        g.save(path,json.dumps(cfg))
        g.check_config(binary,path)
        proc=subprocess.Popen([binary,'run','-c',path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                g.require(proc.poll() is None,'检测进程退出')
                try:
                    client=socket.create_connection(local,timeout=3)
                    break
                except ConnectionRefusedError:
                    time.sleep(.03)
            else:
                raise ValueError('本机代理启动失败')
            with client:
                nonce=secrets.token_bytes(32)
                try:
                    client.sendall(nonce)
                    data=b''
                    while len(data)<32:
                        more=client.recv(32-len(data))
                        if not more:
                            break
                        data+=more
                    result['tcp_echo']=data==nonce
                except OSError:
                    pass
            samples=[]
            with socket.socket(type=socket.SOCK_DGRAM) as udp:
                udp.connect(local)
                for _ in range(result['udp_sent']):
                    nonce=secrets.token_bytes(32)
                    started=time.monotonic()
                    try:
                        udp.send(nonce)
                        while True:
                            remain=1-(time.monotonic()-started)
                            if remain<=0:
                                break
                            udp.settimeout(remain)
                            if udp.recv(256)==nonce:
                                samples.append((time.monotonic()-started)*1000)
                                break
                    except OSError:
                        pass
                    time.sleep(.1)
            g.require(proc.poll() is None,'检测进程退出')
            result['udp_replies']=len(samples)
            if samples:
                result['udp_mean_ms']=round(statistics.mean(samples),2)
            if len(samples)>1:
                result['udp_jitter_ms']=round(statistics.mean(abs(a-b) for a,b in zip(samples,samples[1:])),2)
            return result
        finally:
            g.terminate(proc)


def verify_path():
    name=input('选择一条已就绪的线路，如 iwan0：').strip()
    g.require(re.fullmatch(r'iwan[0-9]{1,4}',name) and g.ready(name),'专线接口未就绪')
    cfg=json.loads(read_private(g.ROOT/(name+'.json')))
    choices=[i for i in cfg['inbounds'] if i['type']=='shadowsocks']
    for i,entry in enumerate(choices):
        print(i+1,entry['tag'],entry['listen_port'])
    chosen=choices[g.number(input('选择主入口或固定出口对应的序号：'),1,len(choices))-1]
    dest=ipaddress.ip_address(input('自有 TCP 和 UDP 原样回显服务的公网 IP：').strip())
    g.require(dest.is_global and not dest.is_multicast and not dest.is_reserved and
              not getattr(dest,'ipv4_mapped',None) and '%' not in str(dest),'需要公网 IP')
    port=g.number(input('回显端口（两种协议共用）：'),1024,65535)
    ok=False
    try:
        result=test_path(chosen,str(dest),port,'/usr/local/bin/sing-box')
        ok=bool(result['tcp_echo'] and result['udp_replies']==result['udp_sent']>0)
    finally:
        status=dict(time=int(time.time()),ok=ok,port=int(chosen['listen_port']),
                    fingerprint=g.verification_fingerprint(cfg))
        g.durable_replace(RUN/('iwan-verify-'+name+'.json'),json.dumps(status))
    print(json.dumps(result))
    print('回显仅反映本次所选端口与目标的往返情况。超时也可能由服务或防火墙造成。')
    g.require(ok,'回显不完整')


def diagnose():
    import ipaddress
    name=input('选择一条已就绪专线，如 iwan0：').strip()
    line=next((x for x in login.state() if x['name']==name and x['ready']),None)
    g.require(line and re.fullmatch('iwan[0-9]{1,4}',name) and g.ready(name),'接口未就绪')
    g.require(shutil.which('ping'),'请先安装 iputils-ping')
    addr=ipaddress.ip_address(input('请输入自己有权测试且响应 ICMP 的对端 IP：').strip())
    g.require(addr.is_global and not addr.is_multicast,'需要公网地址')
    base=['ping','-'+str(addr.version),'-n','-I',name,'-M','do','-W','1']
    def probe(size):
        header=28 if addr.version==4 else 48
        return subprocess.run(base+['-s',str(size-header),'-c','2',str(addr)],timeout=6,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    subprocess.run(base+['-c','5',str(addr)],timeout=10)
    result=mtu_search(g.number(line['mtu'],1280,1500),probe)
    print(f'本次可达 IP 包大小上限估计为 {result} 字节。未修改 MTU。' if result else '未取得有效样本，可能存在 ICMP 过滤。')


ALERTS=Path('/etc/iwan-alerts.json')
LAST=Path('/var/lib/iwan-alerts/last.json')


def configure_alerts():
    token=getpass.getpass('可选 Telegram Bot Token。通知仅含异常计数。留空停止通知：').strip()
    if not token:
        subprocess.run(['systemctl','disable','--now','iwan-alerts.timer'],check=True)
        subprocess.run(['systemctl','stop','iwan-alerts.service'],check=True)
        ALERTS.unlink(missing_ok=True)
        LAST.unlink(missing_ok=True)
        return
    chat=input('接收通知的 Chat ID：').strip()
    g.require(re.fullmatch(r'[0-9]{5,16}:[a-zA-Z0-9_-]{24,96}',token)
              and re.fullmatch('-?[0-9]{1,20}',chat),'通知参数错误')
    write(ALERTS,json.dumps(dict(token=token,chat=chat)))
    LAST.unlink(missing_ok=True)
    subprocess.run(['systemctl','enable','--now','iwan-alerts.timer'],check=True)


def alert_counts(state):
    faults=sum(1 for x in state['lines'] if 'failed' in (x['tunnel'],x['proxy'])
               or ('active' in (x['tunnel'],x['proxy']) and
                   (not x['ready'] or x['proxy']!='active' or x['tunnel']!='active')))
    failed=sum(x['service']=='failed' for x in state['users'])
    invalid=sum(not x['valid'] for x in state['users'])
    return [faults,failed,invalid]


def check_alerts():
    if not ALERTS.exists():
        return
    settings=json.loads(read_private(ALERTS))
    try:
        counts=alert_counts(login.request('/api/state',{}))
        message='网关状态 · 异常线路 %s · 异常用户服务 %s · 已到期或超额 %s'%tuple(counts)
    except (ValueError,OSError,http.client.HTTPException):
        counts=[-1]
        message='网关管理服务暂不可用'
    if LAST.exists() and json.loads(read_private(LAST))==counts:
        return
    conn=http.client.HTTPSConnection('api.telegram.org',timeout=10)
    try:
        body=json.dumps(dict(chat_id=settings['chat'],text=message))
        conn.request('POST','/bot'+settings['token']+'/sendMessage',body,{'Content-Type':'application/json'})
        resp=conn.getresponse()
        g.require(resp.status==200 and json.loads(resp.read(65536))['ok'] is True,'通知失败')
    finally:
        conn.close()
    write(LAST,json.dumps(counts))


def uninstall():
    g.require(input('将停止网关并移除网关程序，保留凭据、备份及第三方服务。输入 REMOVE 继续：')=='REMOVE','已取消')
    system=['systemctl']
    subprocess.run(system+['disable','--now','iwan-alerts.timer'],check=True)
    subprocess.run(system+['stop','iwan-alerts.service'],check=True)
    subprocess.run(system+['disable','--now','iwan-maintenance.timer'],check=True)
    subprocess.run(system+['stop','iwan-maintenance.service'],check=True)
    subprocess.run(system+['disable','--now','iwan-panel.service'],check=True)
    backup()
    for pattern,prefix in [('user-*.json','user'),('iwan*.conf','proxy'),('iwan*.conf','tunnel')]:
        for item in g.ROOT.glob(pattern):
            ident=item.stem.removeprefix('user-')
            g.require(re.fullmatch('[a-z][a-z0-9_]{0,23}',ident),'名称错误')
            subprocess.run(system+['disable','--now','iwan-'+prefix+'@'+ident+'.service'],check=True)
    for name in ('tunnel@.service','proxy@.service','user@.service','panel.service',
                 'maintenance.timer','maintenance.service','alerts.service','alerts.timer'):
        (Path('/etc/systemd/system')/('iwan-'+name)).unlink(missing_ok=True)
    for name in ('login','ops'):
        link=Path('/usr/local/sbin/iwan-'+name)
        if link.is_symlink() and str(link.resolve())=='/usr/local/lib/iwan-gateway/'+name+'.py':
            link.unlink()
    for name in ('gateway.py','subscriptions.py','panel.py','landing.py','policytools.py','relay.py','login.py','ops.py','panel.html','sdwand','iwan-engine'):
        (Path('/usr/local/lib/iwan-gateway')/name).unlink(missing_ok=True)
    subprocess.run(system+['daemon-reload'],check=True)
    print('网关已停用。继续保留 /etc/iwan-gateway、备份、密钥、sing-box 与独立反向代理，请自行核对。')


def vault():
    """Opt in only during maintenance. Validate the encrypted copy before replacing the store."""
    version=subprocess.check_output(['systemd-creds','--version'],text=True).split()[1]
    g.require(int(version)>=252 and not (g.ROOT/'.vault').exists(),'需要 systemd 252+ 且未加密')
    g.require(not subprocess.check_output(['systemctl','list-units','--state=active,activating,deactivating',
        '--no-legend','iwan-*.service','iwan-*.timer'],text=True).strip(),'请先停止网关服务和定时器')
    g.require(not any(p.is_symlink() or not p.is_file() or not re.fullmatch(FILES,p.name)
                      for p in g.ROOT.iterdir() if not (p.name=='admin.sock' and p.is_socket() and not p.is_symlink())),'配置目录有未识别文件或正在写入')
    print('将用本机 systemd 密钥加密配置。请离线保存备份和独立备份密钥。')
    g.require(input('输入 ENCRYPT 确认：')=='ENCRYPT','已取消')
    backup()
    subprocess.run(['systemd-creds','setup'],check=True,capture_output=True)
    dropins={
        'proxy':'LoadCredential=\nLoadCredentialEncrypted=%i.json:/etc/iwan-gateway/%i.json',
        'user':'LoadCredential=\nLoadCredentialEncrypted=user-%i.json:/etc/iwan-gateway/user-%i.json\nEnvironment=IWAN_USER_FILE=user-%i.json',
        'tunnel':'LoadCredentialEncrypted=%i.conf:/etc/iwan-gateway/%i.conf\nExecStart=\nExecStart=/usr/local/lib/iwan-gateway/sdwand -f %d/%i.conf'}
    paths=[]
    with tempfile.TemporaryDirectory(dir=g.ROOT.parent) as tmp:
        tmp=Path(tmp)
        stage=tmp/'sealed'
        stage.mkdir(mode=0o700)
        g.save(stage/'.vault','systemd-host-v1')
        original=snapshot()
        for name,value in original.items():
            target=stage/name
            g.save(target,g.encode(target,value))
            g.require(g.read(target)==value,'加密校验失败')
        g.require(snapshot()==original,'配置发生变动')

        try:
            for kind,settings in dropins.items():
                folder=Path('/etc/systemd/system')/('iwan-'+kind+'@.service.d')
                folder.mkdir(exist_ok=True,mode=0o755)
                path=folder/'70-iwan-credentials.conf'
                g.save(path,'[Service]\n'+settings+'\n')
                paths.append(path)
            subprocess.run(['systemctl','daemon-reload'],check=True)
            # Rename the two already-populated directories in one operation, even on interruption.
            import ctypes
            libc=ctypes.CDLL(None,use_errno=True)
            if libc.renameat2(-100,os.fsencode(stage),-100,os.fsencode(g.ROOT),2)!=0:
                raise OSError(ctypes.get_errno(),'无法原子切换目录')
        except BaseException:
            if not (g.ROOT/'.vault').exists():
                for path in paths:
                    path.unlink(missing_ok=True)
                subprocess.run(['systemctl','daemon-reload'],check=True)
            raise
    print('已加密。请启动面板并检查线路。管理员登录密钥仍由 root 独立保管。')


def main():
    os.umask(0o077)
    g.require(os.geteuid()==0,'仅限管理员')
    action=sys.argv[1] if len(sys.argv)>1 else input('login 登录 / status 状态 / verify 单线回显 / diagnose 单线 MTU / alerts 通知 / source 配订阅 / rules 远程规则 / sync 更新 / backup 备份 / restore 恢复（两者可加 --include-usage 包含计量） / otp 二次验证 / timer 开启定时 / off 关闭定时 / https 配置证书 / uninstall 停用卸载\n选择：').strip()
    if action=='vault':
        vault()
    elif action=='set-feed':
        tag=sys.argv[2]
        url=getpass.getpass('仅限公开域名和网段，每行一项。更新会重启引用此规则集的线路代理。可信 HTTPS 地址（留空解绑）：')
        if url:
            validate(url)
        login.request('/api/set-feed',dict(tag=tag,url=url))
    elif action=='ruleset':
        tag,path=sys.argv[2:]
        print(policytools.install_set(tag,Path(path),'/usr/local/bin/sing-box'))
    elif action=='login':
        login.run()
    elif action=='verify':
        verify_path()
    elif action=='diagnose':
        diagnose()
    elif action=='alerts':
        configure_alerts()
    elif action=='check-alerts':
        check_alerts()
    elif action=='https':
        https()
    elif action=='uninstall':
        uninstall()
    elif action=='otp':
        import base64,secrets
        path=g.ROOT/'otp.key'
        if path.exists():
            g.require(input('输入 OFF 关闭动态码：')=='OFF','已取消')
            with g.config_lock(g.ROOT):
                path.unlink()
                g.sync_dir(g.ROOT)
        else:
            key=base64.b32encode(secrets.token_bytes(20)).decode()
            print('请将密钥录入验证器，SHA1，6 位，30 秒。不要截图或分享。')
            print(key)
            g.require(secrets.compare_digest(getpass.getpass('当前动态码：'),g.otp(key,int(time.time()//30))),'动态码错误')
            with g.config_lock(g.ROOT):
                g.require(not path.exists(),'密钥已变更')
                write(path,key)
        subprocess.run(['systemctl','restart','iwan-panel'],check=True)
    elif action=='status':
        for row in login.state():
            print(row['name'],row['tunnel'],row['proxy'],row['traffic'])
    elif action=='backup':
        g.require(sys.argv[2:] in ([],['--include-usage']),'参数错误')
        backup('--include-usage' in sys.argv[2:])
    elif action=='maintain':
        stamp=Path('/run/iwan-maintenance.result')
        write(stamp,'working')
        try:
            backup()
            sync()
        except BaseException:
            write(stamp,'failed')
            raise
        write(stamp,'success')
    elif action=='restore':
        args=[arg for arg in sys.argv[2:] if arg!='--include-usage']
        g.require(len(args)<=1,'参数错误')
        restore(Path(args[0] if args else input('备份路径：')),'--include-usage' in sys.argv[2:])
    elif action=='rules':
        rules()
    elif action=='source':
        source()
    elif action=='sync':
        sync()
    elif action in ('timer','off'):
        subprocess.run(['systemctl','enable' if action=='timer' else 'disable','--now','iwan-maintenance.timer'],check=True)
    else:
        raise ValueError()


if __name__=='__main__':
    try:
        main()
    except PreflightError as exc:
        sys.exit(str(exc))
    except Exception:
        sys.exit('操作失败，请检查参数、服务、密钥和文件权限。')
