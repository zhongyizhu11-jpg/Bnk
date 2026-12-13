"""Run on a Mac with Xcode 16+, Python 3 and a configured Apple Developer team."""
import os
import argparse, datetime, pathlib, plistlib, subprocess, tempfile, re, sys, shutil
P = pathlib.Path

def run(*args):
    subprocess.run(args,check=True)

def check(ok,message):
    if not ok: raise ValueError(message)

def validate(profile, ent, team, bundle, device):
    check(profile['ExpirationDate'] > datetime.datetime.utcnow(),'描述文件已过期')
    check(team in profile['TeamIdentifier'] and device.lower() in
          [x.lower() for x in profile.get('ProvisionedDevices',[])], '团队或设备不匹配')
    allowed = profile['Entitlements']
    key = 'com.apple.developer.networking.networkextension'
    for obj in (allowed,ent):
        check('packet-tunnel-provider' in obj.get(key,[]),'缺少 Packet Tunnel 权限')
        check(obj.get('com.apple.developer.team-identifier')==team,'签名团队不匹配')
    appid=ent.get('application-identifier')
    check(appid == allowed.get('application-identifier') and
          appid in [prefix+'.'+bundle for prefix in profile['ApplicationIdentifierPrefix']],
          '应用标识不匹配')

def inspect(app,team,device):
    run('codesign','--verify','--deep','--strict',app)
    found=False
    for target in [app,*list((app/'PlugIns').glob('*.appex'))]:
        info=plistlib.loads((target/'Info.plist').read_bytes())
        tunnel=info.get('NSExtension',{}).get('NSExtensionPointIdentifier')=='com.apple.networkextension.packet-tunnel'
        if not tunnel and target!=app: continue
        found |= tunnel
        profile=plistlib.loads(subprocess.check_output(['security','cms','-D','-i',target/'embedded.mobileprovision']))
        ent=plistlib.loads(subprocess.check_output(['codesign','-d','--entitlements',':-',target]))
        validate(profile,ent,team,info['CFBundleIdentifier'],device)
    check(found,'没有嵌入 Packet Tunnel 扩展')

def main():
    p=argparse.ArgumentParser(description='导出指定测试设备的开发签名 IPA')
    p.add_argument('project',type=P)
    p.add_argument('scheme')
    p.add_argument('team')
    p.add_argument('udid')
    a=p.parse_args()
    check(a.project.is_dir() and a.project.suffix in ('.xcworkspace','.xcodeproj'),'需要 Xcode 工程或工作区')
    check(sys.platform=='darwin' and shutil.which('xcodebuild'),'需要安装 Xcode 的 Mac')
    check(re.fullmatch('[A-Z0-9]{10}',a.team),'Team ID 格式错误')
    out=P('iWAN-development.ipa')
    check(not out.exists(),'请先移走已有的同名 IPA')
    with tempfile.TemporaryDirectory() as d:
        root=P(d)
        archive=root/'iWAN.xcarchive'
        options=root/'export.plist'
        options.write_bytes(plistlib.dumps(dict(method='debugging',teamID=a.team,
            signingStyle='automatic',manageAppVersionAndBuildNumber=False)))
        run('xcodebuild','-workspace' if a.project.suffix=='.xcworkspace' else '-project',
            a.project.resolve(),'-scheme',a.scheme,'-configuration','Release',
            '-destination','generic/platform=iOS','-archivePath',archive,
            'DEVELOPMENT_TEAM='+a.team,'CODE_SIGN_STYLE=Automatic', 'BASE_PACKAGE_IDENTIFIER='+os.environ['BUNDLE_BASE'], 'archive')
        run('xcodebuild','-exportArchive','-archivePath',archive,'-exportOptionsPlist',
            options,'-exportPath',root/'export')
        ipa,=(root/'export').glob('*.ipa')
        run('ditto','-x','-k',ipa,root/'unpacked')
        app,=(root/'unpacked/Payload').glob('*.app')
        inspect(app,a.team,a.udid)
        with out.open('xb') as dst,ipa.open('rb') as src:
            shutil.copyfileobj(src,dst)
        print(out.resolve())
if __name__=='__main__': main()
