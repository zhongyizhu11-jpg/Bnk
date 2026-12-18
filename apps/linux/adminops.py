"""Bounded administrative jobs, service snapshots and safe operator messages."""
import concurrent.futures
import json
from pathlib import Path
import re
import socket
import subprocess
import threading
import time


class RecoveryError(ValueError):
    pass


def failure(exc):
    # Do not pass arbitrary parser errors, URLs or process output to the browser.
    if isinstance(exc, RecoveryError):
        return 'rollback_failed', '恢复旧配置或服务失败，请检查服务状态后再试'
    if isinstance(exc, subprocess.TimeoutExpired):
        return 'timeout', '系统操作超时，请检查实际状态'
    if isinstance(exc, OSError):
        return 'io', '服务或文件不可用，请检查安装及权限'
    if isinstance(exc, ValueError):
        for marker, code, message in (
            ('版本冲突','conflict','配置已变更，请刷新后再提交'),
            ('端口', 'port', '请核对端口是否占用、重复或保留'),
            ('配置校验失败','config','核心拒绝配置，请核对协议参数与版本'),
            ('请先停止','running','请先停止相关服务'),
            ('就绪','not_ready','核心或监听端口未就绪'),
            ('启动','start','服务启动失败，请检查系统服务状态'),
            ('重启','restart','服务重启失败，请检查系统服务状态'),
            ('自启','autostart','开机启动设置失败，请核对两个服务'),
            ('展示数据超过','oversize','连接列表过大，请稍后重试')):
            if marker in str(exc):
                return code, message
    return 'invalid', '操作未完成，请检查参数、服务状态及配置'


class Jobs:
    # One writer also covers operations touching several shared pools.
    def __init__(self):
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.lock = threading.Lock()
        self.entries = {}

    def request(self, key, submit=None):
        if not re.fullmatch('[a-f0-9]{32}', key):
            raise ValueError('操作编号无效')
        with self.lock:
            now = time.monotonic()
            self.entries = {k:v for k,v in self.entries.items()
                            if not v.done() or now-v.result()[0] < 600}
            if key not in self.entries:
                if submit is None:
                    return dict(job=key, status='unknown')
                if len(self.entries)>=256 or sum(not v.done() for v in self.entries.values())>=16:
                    raise ValueError('操作队列已满')
                self.entries[key] = self.executor.submit(self.run, submit)
            f = self.entries[key]
            if f.done():
                return dict(job=key, **f.result()[1])
            return dict(job=key, status='running' if f.running() else 'queued')

    @staticmethod
    def run(fn):
        try:
            result = dict(status='success', result=fn())
        except Exception as exc:
            code, message = failure(exc)
            result = dict(status='failed', code=code, error=message)
        return time.monotonic(), result


def services(names, users):
    units = ['iwan-'+kind+'@'+name+'.service' for name in names for kind in ('tunnel','proxy')]
    units += ['iwan-user@'+uid+'.service' for uid in users]
    if not units:
        return {}
    try:
        proc = subprocess.run(['systemctl','show','-p','Id,ActiveState,UnitFileState,ExecMainStatus,NRestarts',*units],
                              text=True,capture_output=True,timeout=4)
        rows = [dict(line.split('=',1) for line in block.splitlines() if '=' in line)
                for block in proc.stdout.strip().split('\n\n')]
        return {r['Id']:r for r in rows if r.get('Id') in units}
    except (OSError, subprocess.TimeoutExpired):
        return {}


def boot_state(rows, name):
    flags=[rows.get('iwan-'+k+'@'+name+'.service',{}).get('UnitFileState') for k in ('tunnel','proxy')]
    if all(v=='enabled' for v in flags):
        return 'enabled'
    if all(v=='disabled' for v in flags):
        return 'disabled'
    return 'mixed' if all(flags) else 'unknown'


def set_boot(name, enabled, service):
    if type(enabled) is not bool:
        raise ValueError('自启设置无效')
    kinds=('tunnel','proxy')
    old={k:service(name,k,'is-enabled').stdout.strip() for k in kinds}
    if any(v not in ('enabled','disabled') for v in old.values()):
        raise ValueError('自启状态未知')
    wanted='enabled' if enabled else 'disabled'
    changes=[]
    try:
        for k in kinds:
            if old[k]!=wanted:
                changes.append(k)
                if service(name,k,wanted[:-1]).returncode:
                    raise ValueError('自启变更失败')
        if any(service(name,k,'is-enabled').stdout.strip()!=wanted for k in kinds):
            raise ValueError('自启校验失败')
    except Exception:
        for k in reversed(changes):
            if service(name,k,old[k][:-1]).returncode:
                raise RecoveryError('自启恢复失败')
        raise
    return dict(boot=wanted)


def verification(name, cfg):
    try:
        record=json.loads(Path('/run/iwan-verify-'+name+'.json').read_text())
        age=time.time()-record['time']
        if (record['port'] in [x['listen_port'] for x in cfg['inbounds']]
                and type(record['ok']) is bool and age>=0):
            return dict(time=record['time'], port=record['port'], ok=record['ok'], stale=age>900)
    except (OSError, KeyError, ValueError, TypeError):
        pass
    return None


def wait_core(name, kind, cfg, status, control=None, timeout=10):
    # Require two consecutive observations. A supervisor alone can be active
    # indefinitely while waiting for its tunnel.
    deadline=time.monotonic()+timeout
    consecutive=0
    while time.monotonic()<deadline:
        try:
            if status(name,kind)!='active':
                raise OSError()
            for item in cfg['inbounds']:
                with socket.create_connection((item['listen'],item['listen_port']),timeout=.4):
                    pass
            if control:
                control()
            consecutive+=1
            if consecutive>=2:
                return
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            consecutive=0
        time.sleep(.25)
    raise ValueError('核心未就绪')


def interfaces():
    try:
        output=subprocess.check_output(['ip','-j','-4','addr','show'],timeout=4,stderr=subprocess.DEVNULL)
        return {r['ifname']:[a['local'] for a in r['addr_info'] if a['family']=='inet' and a['scope']=='global']
                for r in json.loads(output) if {'UP','POINTOPOINT'}<=set(r['flags'])}
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError):
        return None


def upgrade_check():
    import gateway as g
    import login
    import panel
    import relay
    import tempfile
    lines=login.state()
    binary='/usr/local/bin/sing-box'
    with tempfile.TemporaryDirectory(dir='/dev/shm') as d:
        for row in lines:
            name=row['name']
            g.require(re.fullmatch('iwan[0-9]{1,4}',name),'线路无效')
            cfg=json.loads(g.read(g.ROOT/(name+'.json')))
            path=Path(d)/(name+'.json')
            g.save(path,json.dumps(cfg))
            g.check_config(g.line_engine(binary,path),path)
            if row['proxy']=='active' and row['ready']:
                port=panel.control_port(cfg)
                probe=(lambda:relay.control(dict(config=cfg,control=port),'GET','/version')) if port else None
                wait_core(name,'proxy',cfg,panel.status,probe)
        for file in g.ROOT.glob('user-*.json'):
            user=json.loads(g.read(file))
            uid=relay.identity(user['uid'])
            path=Path(d)/('user-'+uid+'.json')
            g.save(path,json.dumps(user['config']))
            g.check_config(binary,path)
            if panel.status(uid,'user')=='active':
                wait_core(uid,'user',user['config'],panel.status,lambda:relay.control(user,'GET','/version'))
