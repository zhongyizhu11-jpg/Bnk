"""Compile, reference and query a 100k-entry domain set. No remote fetch."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import gateway
import policytools


def main():
    binary=os.environ['SING_BOX']
    with TemporaryDirectory() as folder:
        root=Path(folder)
        policytools.SETS=root/'sets'
        source=root/'names.txt'
        source.write_text(''.join(f'DOMAIN,host{n}.example.org\n' for n in range(100000)))
        start=perf_counter()
        digest=policytools.install_set('sample',source,binary)
        elapsed=perf_counter()-start
        _,cfg=gateway.pair('127.0.0.1','127.0.0.1','lo',30000)
        cfg['route']['rules'].append(dict(rule_set='sample',action='reject'))
        policytools.bind_sets(cfg)
        gateway.save(root/'config.json',json.dumps(cfg))
        gateway.check_config(binary,root/'config.json')
        for i in (0,50000,99999,100000):
            query=dict(domain=f'host{i}.example.org',custom='RULE-SET,sample,REJECT')
            result=policytools.inspect_rules(query,cfg,binary)
            if bool(result['matches']) != (i<100000):
                raise AssertionError(i)
        print('100000 domains, 3 matches and 1 miss. SRS bytes:',(policytools.SETS/(digest+'.srs')).stat().st_size,
              'compile and validate seconds:',round(elapsed,3))


if __name__=='__main__':
    main()
