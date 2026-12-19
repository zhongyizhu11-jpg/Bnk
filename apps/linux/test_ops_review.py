"""Regression coverage for root-only operations with no live network or services."""
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
from cryptography.fernet import Fernet

import gateway as g
import ops
import policytools


class OpsReview(unittest.TestCase):
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        tmp=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        root=tmp/'config'
        root.mkdir(mode=0o700)
        stack.enter_context(patch.object(g,'ROOT',root))
        stack.enter_context(patch.object(policytools,'SETS',tmp/'rules'))
        stack.enter_context(patch.multiple(ops,KEY=tmp/'key',DEST=tmp/'archives',RUN=tmp,
            STATE=tmp,SING_BOX=Path('/bin/true')))
        stack.enter_context(patch('subprocess.check_output',return_value=''))
        stack.enter_context(patch.object(g,'check_config'))
        for key in ('admin.key','feed.key'):
            g.save(root/key,'private')

    def test_single_lock_and_legacy(self):
        held=[]
        calls=[]
        @contextlib.contextmanager
        def lock(root):
            self.assertFalse(held)
            held.append(root)
            calls.append(root)
            try:
                yield
            finally:
                held.pop()
        def read(path):
            self.assertEqual(held,[g.ROOT])
            return path.read_text()
        with patch.object(g,'config_lock',lock),patch.object(g,'read',read):
            files=ops.snapshot()
            saved=ops.backup()
        self.assertEqual(calls,[g.ROOT,g.ROOT])
        self.assertEqual(ops.unpack(saved),files)
        old=saved.with_name('old.enc')
        old.write_bytes(Fernet(ops.KEY.read_bytes()).encrypt(json.dumps(files).encode()))
        self.assertEqual(ops.unpack(old),files)
        with self.assertRaises(ops.PreflightError):
            ops.preflight(ops.archive(old),True)
        (g.ROOT/'feed.key').write_text('changed')
        with patch('builtins.input',return_value='RESTORE'):
            ops.restore(old)
        self.assertEqual(ops.snapshot(),files)

    def _restore_fixture(self):
        restored = {'admin.key': 'new admin', 'feed.key': 'new feed'}
        for name, content in restored.items():
            (g.ROOT/name).write_text(content)
        saved = ops.backup()
        original = {'admin.key': 'old admin', 'feed.key': 'old feed', 'local-only': 'keep'}
        for name, content in original.items():
            (g.ROOT/name).write_text(content)
        return saved, restored, original

    def _assert_restore_trees(self, live, retained):
        backups = list(g.ROOT.parent.glob('iwan-before-*'))
        self.assertEqual(len(backups), 1)
        self.assertEqual({p.name: p.read_text() for p in g.ROOT.iterdir()}, live)
        self.assertEqual({p.name: p.read_text() for p in backups[0].iterdir()}, retained)
        self.assertEqual(backups[0].stat().st_mode & 0o077, 0)
        return backups[0]

    def _kill_restore_at_exchange(self, after_exchange):
        saved, restored, original = self._restore_fixture()
        original_inode = g.ROOT.stat()
        exchange = ops._exchange_dirs

        def interrupt(staged, root):
            if after_exchange:
                exchange(staged, root)
            os.kill(os.getpid(), signal.SIGKILL)

        with patch('builtins.input', return_value='RESTORE'), patch.object(ops, '_exchange_dirs', interrupt):
            pid = os.fork()
            if pid == 0:
                try:
                    ops.restore(saved)
                finally:
                    os._exit(99)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
        if after_exchange:
            backup = self._assert_restore_trees(restored, original)
            self.assertTrue(os.path.samestat(backup.stat(), original_inode))
        else:
            self._assert_restore_trees(original, restored)
            self.assertTrue(os.path.samestat(g.ROOT.stat(), original_inode))

    def test_restore_killed_before_exchange_keeps_live_config(self):
        self._kill_restore_at_exchange(after_exchange=False)

    def test_restore_killed_after_exchange_keeps_both_trees(self):
        self._kill_restore_at_exchange(after_exchange=True)

    def test_restore_interrupt_after_exchange_preserves_original(self):
        saved, restored, original = self._restore_fixture()
        exchange = ops._exchange_dirs

        def interrupt(staged, root):
            exchange(staged, root)
            raise KeyboardInterrupt

        with patch('builtins.input', return_value='RESTORE'), patch.object(ops, '_exchange_dirs', interrupt):
            with self.assertRaises(KeyboardInterrupt):
                ops.restore(saved)
        self._assert_restore_trees(restored, original)

    def test_restore_exchange_unavailable_leaves_original_in_place(self):
        saved, _, original = self._restore_fixture()
        original_inode = g.ROOT.stat()
        for error in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EXDEV):
            with self.subTest(error=error), patch('builtins.input', return_value='RESTORE'), \
                 patch.object(ops, '_exchange_dirs', side_effect=OSError(error, os.strerror(error))):
                with self.assertRaisesRegex(ops.PreflightError, '无法原子切换配置目录'):
                    ops.restore(saved)
                self.assertTrue(os.path.samestat(g.ROOT.stat(), original_inode))
                self.assertEqual({p.name: p.read_text() for p in g.ROOT.iterdir()}, original)
                self.assertEqual(list(g.ROOT.parent.glob('iwan-before-*')), [])

    def test_rules_and_usage(self):
        policytools.SETS.mkdir()
        key=hashlib.sha256(b'public').hexdigest()
        rule=policytools.SETS/(key+'.srs')
        cfg=dict(route=dict(rule_set=[dict(tag='public',path=str(rule))]))
        user=dict(uid='alice',epoch='b'*16,config=cfg)
        g.save(g.ROOT/'user-alice.json',json.dumps(user))
        g.save(g.ROOT/'iwan0.json',json.dumps(cfg))
        folder=ops.STATE/'private'/'iwan-user-alice'
        folder.mkdir(parents=True)
        (ops.STATE/folder.name).symlink_to(folder)
        meter=folder/(user['epoch']+'.json')
        meter.write_text('{"used":42}')
        self.assertIsNone(ops.archive(ops.backup())['usage'])
        with patch('subprocess.check_output',return_value='iwan-panel.service enabled disabled\niwan-alerts.timer disabled enabled'):
            saved=ops.backup(True)
        data=ops.archive(saved)
        manifest=data['manifest']
        self.assertEqual(manifest['enabled'],['iwan-panel.service'])
        self.assertEqual(manifest['version'],2)
        self.assertEqual(manifest['cores']['true'],ops.digest(ops.SING_BOX))
        self.assertEqual(len(manifest['rules'][key]),2)
        with patch('builtins.input') as confirm:
            with self.assertRaisesRegex(ops.PreflightError,key):
                ops.restore(saved)
            confirm.assert_not_called()
        rule.write_bytes(b'corrupt')
        with self.assertRaises(ops.PreflightError):
            ops.preflight(data)
        rule.write_bytes(b'public')
        meter.write_text('{"used":99}')
        self.assertEqual(ops.preflight(data,True),{})
        meter.unlink()
        self.assertEqual(ops.preflight(data),{})
        with patch('builtins.input',return_value='RESTORE'):
            ops.restore(saved,True)
        self.assertEqual(json.loads(meter.read_text()),{'used':42})
        meter.unlink()
        meter.symlink_to(g.ROOT/'admin.key')
        with self.assertRaises(OSError):
            ops.backup(True)

    def test_verify_records_listener_outcome_and_tested_config(self):
        entry=dict(type='shadowsocks',tag='private',listen_port=3456,password='private')
        cfg=dict(inbounds=[entry],outbounds=[dict(type='direct',tag='original')])
        path=g.ROOT/'iwan0.json'
        for ok in (True,False):
            g.durable_replace(path,json.dumps(cfg))
            result=dict(tcp_echo=True,udp_sent=10,udp_replies=10 if ok else 9)

            def probe(*args):
                updated=dict(cfg,outbounds=[dict(type='direct',tag='modified')])
                g.durable_replace(path,json.dumps(updated))
                return result

            with patch.object(g,'ready',return_value=True),patch('ops.test_path',side_effect=probe),\
                 patch('builtins.input',side_effect=['iwan0','1','8.8.8.8','7000']),patch('time.time',return_value=123.9):
                if ok:
                    ops.verify_path()
                else:
                    with self.assertRaises(ValueError):
                        ops.verify_path()
            saved=json.loads((ops.RUN/'iwan-verify-iwan0.json').read_text())
            self.assertEqual(saved,dict(ok=ok,time=123,port=3456,fingerprint=g.verification_fingerprint(cfg)))

    def test_download_deadline_and_categories(self):
        url='https://example.org/token'
        peer=[(socket.AF_INET,1,6,'',('8.8.8.8',443))]
        block=threading.Event()
        def slow(*args,**kwargs):
            block.wait(2)
            return []
        try:
            with patch('socket.getaddrinfo',side_effect=slow),self.assertRaisesRegex(ops.DownloadError,'超时'):
                ops.fetch(url,timeout=.05)
        finally:
            block.set()
        with patch('socket.getaddrinfo',return_value=peer),patch('http.client.HTTPSConnection') as ctor:
            res=ctor.return_value.getresponse.return_value
            res.status=200
            res.length=None
            for chunks,category in [([b'ab',b'cd'],'大小超限'),([b'\xff',b''],'格式'),([b''],'为空')]:
                res.read1.side_effect=chunks
                with self.assertRaisesRegex(ops.DownloadError,category):
                    ops.fetch(url,3)
            res.read1.side_effect=[b'ab',b'c',b'']
            self.assertEqual(ops.fetch(url,3),'abc')
            res.read1.side_effect=lambda size:b'a'
            with self.assertRaisesRegex(ops.DownloadError,'超时'):
                ops.fetch(url,10**8,timeout=.04)
            res.status=302
            with self.assertRaisesRegex(ops.DownloadError,'HTTP'):
                ops.fetch(url)

    def test_sync_continues_without_logging_urls(self):
        g.save(g.ROOT/'sources.json',json.dumps({'private0':'bad','iwan1':'private1','iwan2':'private2'}))
        out=io.StringIO()
        with patch('ops.fetch',side_effect=[ops.DownloadError('下载超时'),'abc']),\
             patch('ops.login.request',return_value=dict(added=1)) as apply,\
             contextlib.redirect_stdout(out),self.assertRaisesRegex(ValueError,'部分失败'):
            ops.sync()
        self.assertEqual(apply.call_count,1)
        self.assertEqual(apply.call_args.args[1]['name'],'iwan2')
        self.assertIn('下载超时',out.getvalue())
        self.assertNotIn('private',out.getvalue())


if __name__=='__main__':
    unittest.main()
