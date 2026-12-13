import itertools, json, subprocess, tempfile, sys
from pathlib import Path
src=next(Path('ApplicationLibrary').rglob('NewProfileViewModel.swift')).read_text()
raw=src.split('let template = #"""')[1].split('"""#')[0]
for dns,lan in itertools.product(['https','tls'],[False,True]):
    obj=json.loads(raw)
    obj['dns']['servers'][0]['type']=dns
    obj['outbounds']=[dict(type='shadowsocks',tag=t,server='127.0.0.1',server_port=p,method='aes-128-gcm',password='test') for t,p in [('entry',31701),('exit',31702)]]
    obj['outbounds'][1]['detour']='entry'
    obj['outbounds'].append(dict(type='direct',tag='local'))
    if lan: obj['route']['rules'].append(dict(ip_is_private=True,action='route',outbound='local'))
    with tempfile.NamedTemporaryFile(suffix='.json',mode='w') as f:
        json.dump(obj,f)
        f.flush()
        subprocess.run([sys.argv[1],'check','-c',f.name],check=True)
        print(dns,lan,'PASS')
