"""Bounded administrative jobs, service snapshots and safe operator messages."""
import concurrent.futures
from contextlib import closing
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import threading
import time

import gateway as g


PROC = Path('/proc')
CGROUP = Path('/sys/fs/cgroup')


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
    # Keep full results in memory briefly. Durable receipts contain only IDs and outcomes.
    def __init__(self, path):
        self.path = path
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.lock = threading.Lock()
        self.entries = {}

    def open(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL)')
        except sqlite3.Error:
            db.close()
            raise
        return db

    def request(self, key, submit=None):
        if not re.fullmatch('[a-f0-9]{32}', key):
            raise ValueError('操作编号无效')
        with self.lock:
            now = time.monotonic()
            self.entries = {k: v for k, v in self.entries.items()
                            if not v.done() or now-v.result()[0] < 600}
            if key not in self.entries:
                try:
                    with closing(self.open()) as db, db:
                        receipt = db.execute('SELECT status FROM jobs WHERE id = ?', (key,)).fetchone()
                        if receipt is None and submit is not None:
                            if len(self.entries) >= 256 or sum(not v.done() for v in self.entries.values()) >= 16:
                                raise ValueError('操作队列已满')
                            change = db.execute('INSERT OR IGNORE INTO jobs VALUES (?, ?)', (key, 'pending'))
                            if not change.rowcount:
                                receipt = db.execute('SELECT status FROM jobs WHERE id = ?', (key,)).fetchone()
                except sqlite3.Error as exc:
                    raise OSError('操作记录不可用') from exc
                if receipt is not None:
                    outcome, = receipt
                    if outcome == 'pending':
                        return dict(job=key, status='interrupted')
                    return dict(job=key, status='archived', outcome=outcome)
                if submit is None:
                    return dict(job=key, status='unknown')
                self.entries[key] = self.executor.submit(self.run, key, submit)
            future = self.entries[key]
            if future.done():
                return dict(job=key, **future.result()[1])
            return dict(job=key, status='running' if future.running() else 'queued')

    def run(self, key, fn):
        try:
            result = dict(status='success', result=fn())
        except Exception as exc:
            code, message = failure(exc)
            result = dict(status='failed', code=code, error=message)
        try:
            with closing(self.open()) as db, db:
                db.execute('UPDATE jobs SET status = ? WHERE id = ?', (result['status'], key))
        except sqlite3.Error:
            # The committed receipt still prevents replay after a storage failure.
            pass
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


def change_units(order, wanted, read, apply, error):
    previous = {kind: read(kind) for kind in order}
    if None in previous.values():
        raise ValueError(error)
    attempted = []
    try:
        for kind in order:
            if previous[kind] != wanted:
                attempted.append(kind)
                if apply(kind, wanted).returncode:
                    raise ValueError(error)
        actual = {kind: read(kind) for kind in order}
        if any(state != wanted for state in actual.values()):
            raise ValueError(error)
    except Exception:
        restored = True
        for kind in reversed(attempted):
            try:
                if apply(kind, previous[kind]).returncode:
                    restored = False
            except Exception:
                restored = False
        for kind in order:
            try:
                if read(kind) != previous[kind]:
                    restored = False
            except Exception:
                restored = False
        if not restored:
            raise RecoveryError(error)
        raise


def set_boot(name, enabled, service):
    if type(enabled) is not bool:
        raise ValueError('自启设置无效')

    def read(kind):
        state = service(name, kind, 'is-enabled').stdout.strip()
        return state if state in ('enabled', 'disabled') else None

    wanted = 'enabled' if enabled else 'disabled'
    change_units(('tunnel', 'proxy'), wanted, read,
                 lambda kind, state: service(name, kind, state[:-1]), '自启变更或校验失败')
    return dict(boot=wanted)


def line_power(name, op, service, status):
    def read(kind):
        state = status(name, kind)
        return {'active': 'start', 'inactive': 'stop', 'failed': 'stop'}.get(state)

    order = ('tunnel', 'proxy') if op == 'start' else ('proxy', 'tunnel')
    error = '服务启动或校验失败' if op == 'start' else '服务停止或校验失败'
    change_units(order, op, read, lambda kind, state: service(name, kind, state), error)


def verification(name, cfg):
    try:
        record = json.loads(Path('/run/iwan-verify-'+name+'.json').read_text())
        age = time.time()-record['time']
        if (record['port'] in [item['listen_port'] for item in cfg['inbounds']]
                and record['fingerprint'] == g.verification_fingerprint(cfg)
                and type(record['ok']) is bool and age >= 0):
            return dict(time=record['time'], port=record['port'], ok=record['ok'], stale=age > 900)
    except (OSError, KeyError, ValueError, TypeError):
        pass
    return None


def unit_processes(name, kind):
    unit = f'iwan-{kind}@{name}.service'
    output = subprocess.check_output(
        ['systemctl', 'show', '-p', 'MainPID,ControlGroup', '--', unit], text=True, timeout=2)
    properties = dict(line.split('=', 1) for line in output.splitlines())
    group = properties['ControlGroup']
    main_pid = int(properties['MainPID'])
    if main_pid <= 0 or not group.startswith('/') or Path(group).name != unit:
        raise ValueError('核心服务未就绪')
    relative = group.lstrip('/')
    try:
        members = (CGROUP / relative / 'cgroup.procs').read_text()
    except FileNotFoundError:
        members = (CGROUP / 'systemd' / relative / 'cgroup.procs').read_text()
    pids = set(map(int, members.split()))
    if main_pid not in pids:
        raise ValueError('核心服务未就绪')
    return pids - {main_pid}


def tcp_listeners(process, inodes):
    listeners = set()
    for table, words in (('tcp', 1), ('tcp6', 4)):
        try:
            rows = (process / 'net' / table).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue  # IPv6 may be disabled.
        for row in rows:
            fields = row.split()
            if fields[3] != '0A' or fields[9] not in inodes:
                continue
            address, port = fields[1].split(':')
            packed = struct.pack('=' + 'I'*words, *(int(address[i:i+8], 16) for i in range(0, len(address), 8)))
            ip = ipaddress.ip_address(packed)
            port = int(port, 16)
            listeners.add((ip, port))
            if isinstance(ip, ipaddress.IPv6Address):
                # Go may use a single dual-stack socket for an IPv4 wildcard.
                ipv4 = ip.ipv4_mapped or (ipaddress.IPv4Address(0) if ip.is_unspecified else None)
                if ipv4 is not None:
                    listeners.add((ipv4, port))
    return listeners


def listening_core(name, kind, expected, endpoints):
    for pid in unit_processes(name, kind):
        process = PROC / str(pid)
        try:
            # An upgrade can replace an executable while the old core is still running.
            executable = str((process / 'exe').readlink()).removesuffix(' (deleted)')
            if executable not in expected:
                continue
            sockets = set()
            for fd in (process / 'fd').iterdir():
                try:
                    target = str(fd.readlink())
                except FileNotFoundError:
                    continue
                if target.startswith('socket:['):
                    sockets.add(target[8:-1])
            if endpoints <= tcp_listeners(process, sockets):
                return pid
        except FileNotFoundError:
            continue
    return None


def wait_core(name, kind, cfg, status, control=None, timeout=10, *, control_port=None,
              binary='/usr/local/bin/sing-box'):
    endpoints = {(ipaddress.ip_address(item['listen']), item['listen_port']) for item in cfg['inbounds']}
    if control_port:
        endpoints.add((ipaddress.ip_address('127.0.0.1'), control_port))
    binaries = {str(Path(binary).resolve())}
    if kind == 'proxy':
        binaries.add(str(Path(g.ENGINE).resolve()))
    deadline = time.monotonic() + timeout
    previous = None
    while time.monotonic() < deadline:
        try:
            pid = listening_core(name, kind, binaries, endpoints) if status(name, kind) == 'active' else None
            if pid is not None:
                if control:
                    control()
                if pid == previous:
                    return
            previous = pid
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            previous = None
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
                wait_core(name,'proxy',cfg,panel.status,probe,control_port=port)
        for file in g.ROOT.glob('user-*.json'):
            user=json.loads(g.read(file))
            uid=relay.identity(user['uid'])
            path=Path(d)/('user-'+uid+'.json')
            g.save(path,json.dumps(user['config']))
            g.check_config(binary,path)
            if panel.status(uid,'user')=='active':
                wait_core(uid,'user',user['config'],panel.status,lambda:relay.control(user,'GET','/version'),
                          control_port=user['control'])
