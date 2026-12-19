import json
import os
import socket
from pathlib import Path
import tempfile
import threading
from subprocess import TimeoutExpired
import time
import unittest
from unittest.mock import Mock, patch

import adminops
import gateway as g
import panel
import subscriptions


class Review(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.store=panel.Store(self.root,'unused')

    def test_jobs_are_idempotent_and_do_not_block_reads(self):
        jobs=self.store.jobs
        gate=threading.Event()
        entered=threading.Event()
        def write():
            with panel.WRITER:
                entered.set()
                gate.wait(25)
                return {'ok':True}
        task=Mock(side_effect=write)
        try:
            jobs.request('a'*32,task)
            self.assertTrue(entered.wait(2))
            self.assertEqual(jobs.request('a'*32,task)['status'],'running')
            before=time.monotonic()
            self.assertEqual(panel.execute_action(self.store,'state',{})['lines'],[])
            self.assertLess(time.monotonic()-before,2)
            task.assert_called_once()
        finally:
            gate.set()
            jobs.executor.shutdown()
        self.assertTrue(jobs.request('a'*32)['result']['ok'])

    def test_stale_form(self):
        rev=self.store.revision
        self.store.commit({'profiles.json':'{}'})
        with self.assertRaisesRegex(ValueError,'版本冲突'):
            panel.execute_action(self.store,'rotate',{'_revision':rev})

    def test_interrupted_writes(self):
        real=panel.atomic
        for cut in range(1,4):
            self.store.commit({'nodes.json':'[]','profiles.json':'{}'})
            calls=[]
            def crash(path,data):
                real(path,data)
                calls.append(path)
                if len(calls)==cut:
                    raise KeyboardInterrupt()
            with patch('panel.atomic',side_effect=crash),self.assertRaises(KeyboardInterrupt):
                self.store.commit({'nodes.json':'[1]','profiles.json':'{"a":1}'})
            self.store=panel.Store(self.root,'unused')
            self.assertEqual((self.root/'nodes.json').read_text(),'[]')
            self.assertEqual(self.store.profiles(),{})
            self.assertFalse((self.root/'.pending').exists())

    def test_boot_rollback(self):
        flags={'proxy':'disabled','tunnel':'disabled'}
        def service(name,kind,op):
            if op=='is-enabled':
                return Mock(stdout=flags[kind])
            if op=='enable' and kind=='proxy':
                return Mock(returncode=1)
            flags[kind]=op+'d'
            return Mock(returncode=0)
        with self.assertRaises(ValueError):
            adminops.set_boot('iwan0',True,service)
        self.assertEqual(set(flags.values()),{'disabled'})

    def test_batch(self):
        for count in (1,16,32):
            names=['iwan'+str(i) for i in range(count)]
            with patch('adminops.subprocess.run',return_value=Mock(stdout='Id=iwan-tunnel@iwan0.service\nActiveState=active\n')) as show:
                self.assertEqual(adminops.services(names,[])['iwan-tunnel@iwan0.service']['ActiveState'],'active')
                show.assert_called_once()

    def test_readiness_and_errors(self):
        cfg={'inbounds':[dict(listen='127.0.0.1',listen_port=31000)]}
        with patch('adminops.unit_processes',return_value=set()),self.assertRaises(ValueError):
            adminops.wait_core('iwan0','proxy',cfg,lambda *a:'active',timeout=.05)
        self.assertNotIn('private-token',str(adminops.failure(ValueError('端口 private-token'))))
        self.assertEqual(adminops.failure(adminops.RecoveryError())[0],'rollback_failed')

    def test_owned_loopback_listener(self):
        binary = str(Path('/proc/self/exe').resolve())
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            address, port = listener.getsockname()
            cfg = {'inbounds': [dict(listen=address, listen_port=port)]}
            unit = 'iwan-proxy@iwan0.service'
            cg = self.root / 'system.slice' / unit
            cg.mkdir(parents=True)
            members = cg / 'cgroup.procs'
            members.write_text('1\n')
            with patch('adminops.CGROUP', self.root), patch('adminops.subprocess.check_output',
                    return_value=f'MainPID=1\nControlGroup=/system.slice/{unit}\n'):
                with self.assertRaisesRegex(ValueError, '未就绪'):
                    adminops.wait_core('iwan0', 'proxy', cfg, lambda *a: 'active', timeout=.1, binary=binary)
                members.write_text(f'1\n{os.getpid()}\n')
                adminops.wait_core('iwan0', 'proxy', cfg, lambda *a: 'active', timeout=2, binary=binary)
                with self.assertRaisesRegex(ValueError, '未就绪'):
                    adminops.wait_core('iwan0', 'proxy', cfg, lambda *a: 'active', timeout=.1,
                                       binary=binary, control_port=port+1)

    def test_line_power_restores_partial_start_and_stop(self):
        for op, first, second, starting, changed in (
                ('start', 'tunnel', 'proxy', 'inactive', 'active'),
                ('stop', 'proxy', 'tunnel', 'active', 'inactive')):
            for preserve_first in (False, True):
                with self.subTest(op=op, preserve_first=preserve_first):
                    states = {first: changed if preserve_first else starting, second: starting}
                    previous = states.copy()
                    calls = []

                    def service(name, kind, action):
                        calls.append((kind, action))
                        states[kind] = 'active' if action == 'start' else 'inactive'
                        if (kind, action) == (second, op):
                            raise TimeoutExpired(action, 25)
                        return Mock(returncode=0)

                    with self.assertRaises(TimeoutExpired):
                        adminops.line_power('iwan0', op, service, lambda name, kind: states[kind])
                    self.assertEqual(states, previous)
                    if preserve_first:
                        self.assertEqual([kind for kind, _ in calls], [second, second])

    def test_boot_rollback_continues_and_checks_both_units(self):
        flags = {'tunnel': 'disabled', 'proxy': 'disabled'}
        calls = []

        def service(name, kind, op):
            calls.append((kind, op))
            if op == 'is-enabled':
                return Mock(stdout=flags[kind])
            if kind == 'proxy' and op == 'disable':
                raise TimeoutExpired(op, 25)
            flags[kind] = op + 'd'
            return Mock(returncode=int(kind == 'proxy' and op == 'enable'))

        with self.assertRaises(adminops.RecoveryError):
            adminops.set_boot('iwan0', True, service)
        self.assertEqual(flags, {'tunnel': 'disabled', 'proxy': 'enabled'})
        self.assertEqual(calls[-4:], [('proxy', 'disable'), ('tunnel', 'disable'),
                                      ('tunnel', 'is-enabled'), ('proxy', 'is-enabled')])

    def test_verification_binds_deployed_configuration(self):
        _, cfg = g.pair('203.0.113.1', '127.0.0.1', 'iwan0', 31080)
        record = dict(port=31080, time=time.time(), ok=True, fingerprint=g.verification_fingerprint(cfg))
        with patch('adminops.Path') as path:
            path.return_value.read_text.return_value = json.dumps(record)
            reordered = json.loads(json.dumps(cfg, sort_keys=True))
            result = adminops.verification('iwan0', reordered)
            self.assertTrue(result['ok'])
            self.assertNotIn('fingerprint', result)
            cfg['dns']['final'] = 'changed'
            self.assertIsNone(adminops.verification('iwan0', cfg))
            del record['fingerprint']
            path.return_value.read_text.return_value = json.dumps(record)
            self.assertIsNone(adminops.verification('iwan0', reordered))

    def test_job_receipts_survive_expiry_and_restart(self):
        jobs = self.store.jobs
        callback = Mock(return_value=dict(private='success payload'))
        key = 'e'*32
        jobs.request(key, callback)
        jobs.executor.shutdown()
        self.assertEqual(jobs.request(key)['status'], 'success')
        with patch('adminops.time.monotonic', return_value=time.monotonic()+601):
            self.assertEqual(jobs.request(key, callback), dict(job=key, status='archived', outcome='success'))
        restarted = adminops.Jobs(jobs.path)
        self.addCleanup(restarted.executor.shutdown)
        self.assertEqual(restarted.request(key, callback), dict(job=key, status='archived', outcome='success'))
        pending = 'f'*32
        with adminops.closing(jobs.open()) as db, db:
            db.execute('INSERT INTO jobs VALUES (?, ?)', (pending, 'pending'))
        self.assertEqual(restarted.request(pending, callback), dict(job=pending, status='interrupted'))
        callback.assert_called_once()

    def test_export_contracts(self):
        node,cfg=g.pair('203.0.113.1','127.0.0.1','iwan0',31080)
        for fmt in subscriptions.FORMATS:
            self.assertTrue(subscriptions.render([node],fmt,{},dict(iwan0=cfg)))
        for fmt in ('singbox','singfake'):
            doc=json.loads(subscriptions.render([node],fmt))
            self.assertEqual(doc['dns']['servers'][0]['detour'],'gateway')
            self.assertEqual(doc['route']['final'],'gateway')
            self.assertEqual(len(doc['inbounds'][0]['address']),2)
        self.assertNotIn('DIRECT',subscriptions.render([node],'stash'))
        self.assertIn('GEOIP,CN,国内网络',subscriptions.render([node],'stashrules',{},dict(iwan0=cfg)))
