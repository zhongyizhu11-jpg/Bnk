from export import validate,datetime
key='com.apple.developer.networking.networkextension'
team='ABCDEFGHIJ'
e={key:['packet-tunnel-provider'],'application-identifier':team+'.demo','com.apple.developer.team-identifier':team}
p=dict(Entitlements=e,TeamIdentifier=[team],ApplicationIdentifierPrefix=[team],ProvisionedDevices=['A'],ExpirationDate=datetime.datetime.max)
validate(p,e,team,'demo','a')
for profile,ent in [(dict(p,ExpirationDate=datetime.datetime.min),e),(dict(p,ProvisionedDevices=[]),e),(p,{**e,key:[]}),(dict(p,Entitlements={**e,key:[]}),e),(p,{**e,'application-identifier':'other'})]:
    try: validate(profile,ent,team,'demo','A')
    except ValueError: continue
    raise AssertionError()
print('6 profile validation cases passed')

from resign import entitlements, rewrite, GROUP, VPN, TEAM, BASE, SUFFIXES
import hashlib
base='com.example.iwan'
cert=b'fixture'
identity=hashlib.sha1(cert).hexdigest().upper()
for suffix in SUFFIXES:
    allowed={TEAM:team,'application-identifier':team+'.'+base+suffix,
             GROUP:['group.'+base], 'get-task-allow':True}
    if suffix in ('','.extension'):
        allowed[VPN]=['packet-tunnel-provider']
    if suffix in ('','.intents'):
        allowed.update({'com.apple.developer.icloud-services':['CloudDocuments'],
                        'com.apple.developer.icloud-container-identifiers':['iCloud.'+base],
                        'com.apple.developer.ubiquity-container-identifiers':['iCloud.'+base]})
    if suffix=='.extension':
        allowed['com.apple.developer.networking.wifi-info']=True
        allowed['com.apple.developer.networking.multicast']=True
    profile=dict(p,Entitlements=allowed,DeveloperCertificates=[cert])
    def check_profile(pr):
        return entitlements(pr,suffix,base,team,'A',identity)
    assert check_profile(profile)==allowed
    for key in allowed:
        if key.endswith(('wifi-info','multicast')): continue
        try: check_profile(dict(profile,Entitlements={**allowed,key:[]}))
        except ValueError: pass
        else: raise AssertionError((suffix,key))
    try: check_profile(dict(profile,DeveloperCertificates=[b'other']))
    except ValueError: pass
    else: raise AssertionError('certificate mismatch')
assert rewrite({'iCloud.'+BASE:[BASE+'.profile','group.'+BASE]},base)=={
    'iCloud.'+base:[base+'.profile','group.'+base]}
print('All seven target profiles, negative cases and identifier rewriting passed')


from pathlib import Path
import plistlib
import tempfile
import zipfile
from resign import inventory

with tempfile.TemporaryDirectory() as root:
    ipa=Path(root)/'test.ipa'
    with zipfile.ZipFile(ipa,'w') as archive:
        for suffix in SUFFIXES:
            folder='Payload/iWAN.app'+('/PlugIns/'+suffix[1:]+'.appex' if suffix else '')
            archive.writestr(folder+'/Info.plist',plistlib.dumps(dict(CFBundleIdentifier=BASE+suffix,AppGroupIdentifier='group.'+BASE,CFBundleExecutable='sample')))
            archive.writestr(folder+'/sample',bytes.fromhex('cffaedfe0c000001'))
    digest=hashlib.sha256(ipa.read_bytes()).hexdigest()
    assert set(inventory(ipa,digest.upper()))==set(SUFFIXES)
    for bad in (None,'invalid','0'*64):
        try: inventory(ipa,bad)
        except ValueError: pass
        else: raise AssertionError('unverified build accepted')
print('IPA manifest digest and target layout cases passed')
