import json
import os
from pathlib import Path
import tempfile
import threading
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
        jobs=adminops.Jobs()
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
        with patch('adminops.socket.create_connection',side_effect=OSError()),self.assertRaises(ValueError):
            adminops.wait_core('iwan0','proxy',cfg,lambda *a:'active',timeout=.05)
        self.assertNotIn('private-token',str(adminops.failure(ValueError('端口 private-token'))))
        self.assertEqual(adminops.failure(adminops.RecoveryError())[0],'rollback_failed')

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
