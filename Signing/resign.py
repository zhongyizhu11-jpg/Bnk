"""Offline signing for verified iWAN builds. No account or key upload."""
import argparse
import hashlib
import pathlib
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from export import check, inspect, validate

P = pathlib.Path
SHA = 'a6fe542f06969e3b010e9401a52865dbeb0250da601fd3cec92d0025461614e1'
SHA_BETA6 = 'b900cf0312fb2f862ffd665046f58276b619c3d6c21e36cf85442affe137356c'
BASE = 'org.local.iwanmobile'
SUFFIXES = ('', '.extension', '.action', '.widget', '.fileprovider', '.share', '.intents')
GROUP = 'com.apple.security.application-groups'
VPN = 'com.apple.developer.networking.networkextension'
TEAM = 'com.apple.developer.team-identifier'


def inventory(ipa, expected_sha256=None):
    if expected_sha256 is not None:
        check(re.fullmatch('[0-9a-fA-F]{64}', expected_sha256), 'SHA-256 格式错误')
    allowed=(expected_sha256.lower(),) if expected_sha256 else (SHA,SHA_BETA6)
    with ipa.open('rb') as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    check(digest.hexdigest() in allowed, 'IPA 与可信构建的 SHA-256 不一致')
    with zipfile.ZipFile(ipa) as z:
        check(z.testzip() is None, '压缩包损坏')
        targets = {}
        for path in z.namelist():
            if not re.fullmatch(r'Payload/[^/]+\.app/(?:(?:PlugIns|Extensions)/[^/]+\.appex/)?Info.plist', path):
                continue
            info = plistlib.loads(z.read(path))
            bundle = info['CFBundleIdentifier']
            check(bundle.startswith(BASE) and bundle not in targets, '标识不匹配或重复')
            check(info['AppGroupIdentifier'] == 'group.' + BASE, '共享组错误')
            folder = path.rsplit('/', 1)[0]
            with z.open(folder + '/' + info['CFBundleExecutable']) as executable:
                check(executable.read(8).hex() == 'cffaedfe0c000001', '缺少 arm64 程序')
            targets[bundle[len(BASE):]] = folder
        check(set(targets) == set(SUFFIXES), '缺少应用或扩展')
        return targets


def rewrite(value, base):
    if isinstance(value, str):
        return value.replace(BASE, base)
    if isinstance(value, list):
        return [rewrite(item, base) for item in value]
    if isinstance(value, dict):
        return {rewrite(k, base): rewrite(v, base) for k, v in value.items()}
    return value


def entitlements(profile, suffix, base, team, device, identity):
    allowed = profile['Entitlements']
    certs = {hashlib.sha1(der).hexdigest().upper() for der in profile['DeveloperCertificates']}
    check(identity in certs, '签名证书与描述文件不匹配')
    check(allowed.get('get-task-allow') is True, '需要开发描述文件')
    e = {'application-identifier': allowed['application-identifier'], TEAM: team,
         GROUP: ['group.' + base], 'get-task-allow': True}
    vpn = suffix in ('', '.extension')
    if vpn:
        e[VPN] = ['packet-tunnel-provider']
    if suffix in ('', '.intents'):
        for kind in ('icloud-container-identifiers', 'ubiquity-container-identifiers'):
            e['com.apple.developer.' + kind] = ['iCloud.' + base]
        e['com.apple.developer.icloud-services'] = ['CloudDocuments']
    if suffix == '.extension':
        for kind in ('multicast', 'wifi-info'):
            name = 'com.apple.developer.networking.' + kind
            if allowed.get(name) is True:
                e[name] = True
            else:
                print('描述文件未授权，将不启用', kind)
    validate(profile, e, team, base + suffix, device, vpn, 'group.' + base)
    return e


def sign(args, targets, tmp):
    check(sys.platform == 'darwin', '需要 macOS 钥匙串及 codesign')
    check(re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', args.base), '标识格式错误')
    identity = args.identity.upper()
    check(re.fullmatch('[0-9A-F]{40}', identity), '需要签名证书 SHA-1 指纹')
    check(not args.output.exists(), '输出路径已存在')
    subprocess.run(['ditto', '-x', '-k', args.ipa, tmp], check=True)
    app = tmp / targets['']
    for suffix, folder in targets.items():
        target = tmp / folder
        profile_path = args.profiles / (args.base + suffix + '.mobileprovision')
        dst = target / 'embedded.mobileprovision'
        shutil.copyfile(profile_path, dst)
        profile = plistlib.loads(subprocess.check_output(['security', 'cms', '-D', '-i', dst]))
        print('检查', args.base + suffix)
        ent = entitlements(profile, suffix, args.base, args.team, args.udid, identity)
        (tmp / ('ent' + suffix + '.plist')).write_bytes(plistlib.dumps(ent))
        path = target / 'Info.plist'
        info = rewrite(plistlib.loads(path.read_bytes()), args.base)
        path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    codesign = ['codesign', '--force', '--sign', identity, '--timestamp=none']
    for lib in app.rglob('*.framework'):
        subprocess.run([*codesign, lib], check=True)
    for suffix in sorted(targets, key=lambda s: not s):
        subprocess.run([*codesign, '--entitlements', tmp / ('ent' + suffix + '.plist'),
                        tmp / targets[suffix]], check=True)
    inspect(app, args.team, args.udid)
    archive = tmp / 'signed.ipa'
    subprocess.run(['ditto', '-c', '-k', '--keepParent', 'Payload', archive], cwd=tmp, check=True)
    with zipfile.ZipFile(archive) as z:
        check(z.testzip() is None, '导出文件损坏')
    with args.output.open('xb') as output, archive.open('rb') as src:
        shutil.copyfileobj(src, output)
    print(args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ipa', type=P)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--sha256', help='来自可信发布清单的 IPA SHA-256')
    parser.add_argument('--output', type=P, default=P('iWAN-development.ipa'))
    for key in ('profiles', 'base', 'team', 'udid', 'identity'):
        parser.add_argument('--' + key, type=P if key == 'profiles' else str)
    args = parser.parse_args()
    targets = inventory(args.ipa, args.sha256)
    if args.check:
        for suffix in SUFFIXES:
            print(BASE + suffix, targets[suffix])
        return
    if not all([args.profiles, args.team, args.base, args.udid, args.identity]):
        parser.error('需要 --profiles --team --base --udid --identity')
    with tempfile.TemporaryDirectory() as tmp:
        sign(args, targets, P(tmp))


if __name__ == '__main__':
    main()
