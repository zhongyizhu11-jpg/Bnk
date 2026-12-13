"""Exercise the Mac signing tools without an Apple identity. Discard all output."""
import pathlib
import subprocess
import sys
import tempfile
import plistlib
from resign import inventory, rewrite, BASE, GROUP, VPN

ipa = pathlib.Path(sys.argv[1]).resolve()
targets = inventory(ipa)
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    subprocess.run(['ditto', '-x', '-k', ipa, root], check=True)
    app = root / targets['']
    base = 'com.example.offlinecheck'
    for lib in app.rglob('*.framework'):
        subprocess.run(['codesign', '--force', '--sign', '-', lib], check=True)
    for suffix in sorted(targets, key=lambda s: not s):
        target = root / targets[suffix]
        path = target / 'Info.plist'
        info = rewrite(plistlib.loads(path.read_bytes()), base)
        assert info['CFBundleIdentifier'] == base + suffix
        assert BASE not in str(info)
        path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        ent = {GROUP: ['group.' + base]}
        if suffix in ('', '.extension'):
            ent[VPN] = ['packet-tunnel-provider']
        tmp = root / 'fixture.plist'
        tmp.write_bytes(plistlib.dumps(ent))
        subprocess.run(['codesign','--force','--sign','-','--entitlements',tmp,target],check=True)
        actual = plistlib.loads(subprocess.check_output(['codesign','-d','--entitlements',':-',target]))
        assert actual == ent
    subprocess.run(['codesign','--verify','--deep','--strict',app], check=True)
    print('Local signature structure verified. No Apple provisioning or installation tested.')
