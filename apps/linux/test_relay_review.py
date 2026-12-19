import io
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

import relay


class RelayReview(unittest.TestCase):
    def setUp(self):
        self.user=dict(control=12345,config={'experimental':{'clash_api':{'secret':'test'}}},
                       quota=1,expires=0)
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path=Path(folder.name)/'metrics.json'
        self.path.write_text(json.dumps(dict(used=100)))
        metrics_path=patch.object(relay,'metrics_path',return_value=self.path)
        metrics_path.start()
        self.addCleanup(metrics_path.stop)

    def test_large_list_and_cumulative_meter(self):
        item=json.dumps({'metadata':{'host':'界'*180},'uploadTotal':999},ensure_ascii=False).encode()
        body=(b'{"connections":['+b','.join([item]*16000)+
              b'],"downloadTotal":23,"uploadTotal":42}')
        self.assertGreater(len(body),8*1024*1024)
        def response():
            stream=io.BytesIO(body)
            stream.status=200
            return stream
        with patch.object(relay.http.client,'HTTPConnection') as client:
            client.return_value.getresponse.side_effect=response
            with self.assertRaisesRegex(ValueError,'8 MiB'):
                relay.sessions(self.user)
            stats=relay.sample(self.user,100)
            self.assertEqual((stats['connections'],stats['used']),(16000,165))

    def test_version_and_selected_path(self):
        def reply(body):
            stream=io.BytesIO(body)
            stream.status=200
            return stream
        with patch.object(relay.http.client,'HTTPConnection') as client:
            client.return_value.getresponse.side_effect=[
                reply(b'{"version":"1.12.12"}'),
                reply(b'{"uploadTotal":2,"downloadTotal":3,"connections":null}'),
                reply(b'{"proxies":{"AUTO":{"now":"iwan1"}}}')]
            self.assertEqual(relay.control(self.user,'GET','/version'),{'version':'1.12.12'})
            self.assertEqual(relay.sample(self.user,0)['selected'],'iwan1')

    def test_invalid_snapshots(self):
        for body in (b'{"uploadTotal":5}',b'{"uploadTotal":-1,"downloadTotal":1}',
                     b'{"uploadTotal":true,"downloadTotal":1}',
                     b'{"uploadTotal":1,"downloadTotal":2,"connections":[{}',
                     b'{"uploadTotal":1,"downloadTotal":2}junk'):
            with self.subTest(body=body),self.assertRaises(ValueError):
                relay.SnapshotReader(io.BytesIO(body)).snapshot()

    def supervise(self,values,stop_after=None):
        calls=[]
        def control(user,method,path,**kwargs):
            if method=='DELETE':
                calls.append('drain')
                return
            if path=='/proxies':
                raise ValueError('display unavailable')
            calls.append('meter')
            value=next(values)
            if value is None:
                raise OSError('missing stats')
            return dict(uploadTotal=value,downloadTotal=0,count=0)
        def sleep(seconds):
            if stop_after is not None and len(calls)==stop_after:
                signal.raise_signal(signal.SIGTERM)
        with patch.object(relay,'manual_config',return_value={}), \
             patch.object(relay.g,'save'),patch.object(relay.g,'terminate') as terminate, \
             patch.object(relay.subprocess,'Popen') as process, \
             patch.object(relay.time,'sleep',side_effect=sleep), \
             patch.object(relay,'control',side_effect=control):
            process.return_value.poll.return_value=None
            try:
                relay.supervise(self.user,'sing-box')
            finally:
                terminate.assert_called_once_with(process.return_value)
        return calls

    def test_stop_before_first_poll_and_across_restart(self):
        self.assertEqual(self.supervise(iter([20]),0),['drain','meter'])
        self.assertEqual(relay.metrics(self.user)['used'],120)
        self.assertEqual(self.supervise(iter([8,15]),1),['meter','drain','meter'])
        stats=relay.metrics(self.user)
        self.assertEqual(stats['used'],135)
        self.assertEqual(sum(stats['days'].values()),35)

    def test_quota_despite_proxy_failure(self):
        self.assertEqual(self.supervise(iter([1048576])),['meter'])
        self.assertFalse(relay.valid(self.user,relay.metrics(self.user)))

    def test_meter_failure_stops_and_preserves_last_sample(self):
        with self.assertRaisesRegex(RuntimeError,'统计不可用'):
            self.supervise(iter([10,9,None,None]))
        self.assertEqual(relay.metrics(self.user)['used'],110)
