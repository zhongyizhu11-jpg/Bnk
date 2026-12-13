#!/usr/bin/python3 -I
"""Root-only maintenance. Backups exclude live sockets and usage counters."""
import getpass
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

KEY=Path('/etc/iwan-backup.key')
DEST=Path('/var/backups/iwan-gateway')
FILES=r'(admin\.key|feed\.key|sources\.json|profiles\.json|nodes\.json|Stash\.yaml|iwan[0-9]{1,4}\.(conf|json)|user-[a-z][a-z0-9_]{0,23}\.json)'


def read_private(path):
    st=path.lstat()
    g.require(path.is_file() and not path.is_symlink() and st.st_uid==os.geteuid() and not st.st_mode&0o077,'权限错误')
    return path.read_text()


def write(path,content):
    with tempfile.TemporaryDirectory(dir=path.parent) as d:
        tmp=Path(d)/'value'
        g.save(tmp,content)
        os.replace(tmp,path)


def snapshot():
    g.require(not (g.ROOT/'.pending').exists(),'写入中')
    obj={p.name:read_private(p) for p in g.ROOT.iterdir() if re.fullmatch(FILES,p.name)}
    g.require('admin.key' in obj and 'feed.key' in obj,'缺少凭据')
    return obj


def backup():
    DEST.mkdir(parents=True,mode=0o700,exist_ok=True)
    if not KEY.exists():
        g.save(KEY,Fernet.generate_key().decode())
    files=snapshot()
    g.require(files==snapshot(),'配置变更中')
    encrypted=Fernet(read_private(KEY).encode()).encrypt(json.dumps(files).encode())
    file=DEST/('backup-'+str(time.time_ns())+'.enc')
    write(file,encrypted.decode())
    for p in sorted(DEST.glob('backup-*.enc'))[:-14]:
        p.unlink()
    print('加密备份',file)
    return file


def unpack(file):
    files=json.loads(Fernet(read_private(KEY).encode()).decrypt(file.read_bytes()))
    g.require('admin.key' in files and 'feed.key' in files and all(
        re.fullmatch(FILES,k) and isinstance(v,str) for k,v in files.items()),'备份文件格式错误')
    return files


def restore(file):
    files=unpack(file)
    active=subprocess.check_output(['systemctl','list-units','--state=active,activating,deactivating',
        '--no-legend','iwan-*.service'],text=True)
    g.require(not active.strip(),'请先停止网关相关服务')
    g.require(input('将恢复配置及历史密钥，确认请输入 RESTORE：')=='RESTORE','已取消')
    backup()
    with tempfile.TemporaryDirectory(dir=g.ROOT.parent) as d:
        staged=Path(d)/'config'
        staged.mkdir(mode=0o700)
        for name,value in files.items():
            g.save(staged/name,value)
            if re.fullmatch('iwan[0-9]+.json',name):
                g.check_config('/usr/local/bin/sing-box',staged/name)
            if name.startswith('user-'):
                test=Path(d)/name
                g.save(test,json.dumps(json.loads(value)['config']))
                g.check_config('/usr/local/bin/sing-box',test)
        previous=g.ROOT.with_name('iwan-before-'+str(time.time_ns()))
        os.rename(g.ROOT,previous)
        try:
            os.rename(staged,g.ROOT)
        except BaseException:
            os.rename(previous,g.ROOT)
            raise
        print('原目录保留在',previous,'请核对密钥、用户额度和自启项再启动服务。')


def validate(url):
    u=urlsplit(url)
    g.require(u.scheme=='https' and u.hostname and not u.username and not u.password
              and not u.fragment and u.port in (None,443) and url.isascii() and url.isprintable(),'需要可信 HTTPS 地址')
    return u


def fetch(url):
    u=validate(url)
    c=http.client.HTTPSConnection(u.hostname,timeout=15)
    try:
        c.request('GET',(u.path or '/')+('?'+u.query if u.query else ''))
        res=c.getresponse()
        g.require(res.status==200,'下载失败')
        data=res.read(65537)
        g.require(0<len(data)<=65536,'订阅大小错误')
        return data.decode('utf-8-sig')
    finally:
        c.close()


def sync():
    file=g.ROOT/'sources.json'
    if not file.exists():
        return
    failed=False
    for name,url in json.loads(read_private(file)).items():
        g.require(re.fullmatch('iwan[0-9]{1,4}',name),'标识错误')
        try:
            result=login.request('/api/sync',dict(name=name,text=fetch(url)))
            print(name,'新增或更新',result['added'])
        except Exception:
            print(name,'更新失败，请检查来源、节点格式、服务状态与容量')
            failed=True
    g.require(not failed,'部分失败')


def source():
    name=input('接口编号（如 iwan0）：').strip()
    g.require(name in [n['name'] for n in login.state()],'接口不存在')
    url=getpass.getpass('可信 HTTPS 订阅（更新可能重启代理，留空取消此来源）：')
    path=g.ROOT/'sources.json'
    sources=json.loads(read_private(path)) if path.exists() else {}
    if url:
        validate(url)
        sources[name]=url
    else:
        sources.pop(name,None)
    write(path,json.dumps(sources))


def main():
    os.umask(0o077)
    g.require(os.geteuid()==0,'仅限管理员')
    action=sys.argv[1] if len(sys.argv)>1 else input('login 登录 / status 状态 / source 配订阅 / sync 更新 / backup 备份 / restore 恢复 / timer 开启定时 / off 关闭定时\n选择：').strip()
    if action=='login':
        login.run()
    elif action=='status':
        for row in login.state():
            print(row['name'],row['tunnel'],row['proxy'],row['traffic'])
    elif action in ('backup','maintain'):
        backup()
        if action=='maintain':
            sync()
    elif action=='restore':
        restore(Path(sys.argv[2] if len(sys.argv)>2 else input('备份路径：')))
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
    except Exception:
        sys.exit('操作失败，请检查参数、服务、密钥和文件权限。')
