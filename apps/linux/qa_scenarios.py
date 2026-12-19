"""Characterization tests against v0.4.0. No real services or live credentials."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from unittest.mock import Mock, patch

import adminops
import gateway
import ops
import panel


def run(label, probe):
    print(f'SCENARIO {label}: {probe()}', flush=True)


def unrelated_listener():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        sock.listen()
        cfg = {'inbounds': [dict(listen='127.0.0.1', listen_port=sock.getsockname()[1])]}
        try:
            adminops.wait_core('iwan0', 'proxy', cfg, lambda *_: 'active', timeout=1)
        except ValueError:
            return 'unrelated listener rejected'
        return 'readiness accepted an unrelated TCP listener with no core'


def boot_rollback():
    state = dict(tunnel='disabled', proxy='disabled')

    def service(name, kind, action):
        if action == 'is-enabled':
            return Mock(stdout=state[kind])
        if kind == 'proxy' and action == 'enable':
            raise subprocess.TimeoutExpired('systemctl enable', 25)
        if kind == 'proxy' and action == 'disable':
            return Mock(returncode=1)
        state[kind] = action + 'd'
        return Mock(returncode=0)

    try:
        adminops.set_boot('iwan0', True, service)
    except (ValueError, subprocess.SubprocessError) as exc:
        return f'{type(exc).__name__}; final tunnel={state["tunnel"]}, proxy={state["proxy"]}'
    return 'unexpected success'


def stale_verification():
    with tempfile.TemporaryDirectory() as directory:
        record = Path(directory) / 'record.json'
        record.write_text(json.dumps(dict(time=1000, port=12345, ok=True)))
        with patch('adminops.Path', return_value=record), patch('adminops.time.time', return_value=1001):
            old = adminops.verification('iwan0', dict(inbounds=[dict(listen_port=12345)], outbounds=[dict(tag='old')]))
            new = adminops.verification('iwan0', dict(inbounds=[dict(listen_port=12345)], outbounds=[dict(tag='new')]))
        return f'old and changed route share successful record: {old == new and bool(new and new["ok"])}'


def start_partial_failure():
    with tempfile.TemporaryDirectory() as directory:
        store = panel.Store(Path(directory), 'unused')
        calls = []

        def service(name, kind, action):
            calls.append((kind, action))
            return Mock(returncode=int((kind, action) == ('proxy', 'start')))

        with patch('panel.inventory', return_value=[dict(name='iwan0')]), patch('panel.service', side_effect=service):
            try:
                store.act('start', dict(name='iwan0'))
            except ValueError:
                return f'proxy start failed; calls={calls}'
        return f'treatment changed; calls={calls}'


def restore_crash_between_renames():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / 'config'
        root.mkdir(mode=0o700)
        (root / 'old-marker').write_text('old')
        pid = os.fork()
        if pid == 0:
            real_rename = os.rename

            def cut_power(src, dst):
                if dst == root:
                    os._exit(71)
                real_rename(src, dst)

            with patch.object(gateway, 'ROOT', root), patch.object(ops, 'archive', return_value={'files': {'new-marker': 'new'}}), patch.object(ops, 'preflight', return_value={}), patch.object(ops, 'backup'), patch.object(ops.subprocess, 'check_output', return_value=''), patch('builtins.input', return_value='RESTORE'), patch.object(ops.os, 'rename', side_effect=cut_power):
                ops.restore(Path('unused'))
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 71, status
        old = list(Path(directory).glob('iwan-before-*/old-marker'))
        return f'after process death live configuration exists={root.exists()}; old configuration recoverable={bool(old)}'


def expired_job_id():
    jobs = adminops.Jobs()
    key = 'a' * 32
    try:
        jobs.request(key, lambda: 'once')
        stamp, _ = jobs.entries[key].result(timeout=2)
        with patch('adminops.time.monotonic', return_value=stamp+601):
            return f'expired result status={jobs.request(key)["status"]}; same key can be submitted again={jobs.request(key, lambda: "second")["status"] != "unknown"}'
    finally:
        jobs.executor.shutdown()


if __name__ == '__main__':
    run('unrelated-listener', unrelated_listener)
    run('boot-rollback-failure', boot_rollback)
    run('verification-after-route-change', stale_verification)
    run('partial-line-start', start_partial_failure)
    run('restore-interrupted-by-process-death', restore_crash_between_renames)
    run('job-result-expiry', expired_job_id)
