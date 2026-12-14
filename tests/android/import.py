"""Use a throwaway emulator and documentation-only address. No VPN authorization or public proxy."""
import base64
import re
import subprocess
import time
import xml.etree.ElementTree as ET

PACKAGE='io.github.zhongyizhu11.bnk'

def adb(*args):
    return subprocess.check_output(['adb','shell',*args],text=True,timeout=30)

def find(key,tap=True):
    for _ in range(5):
        time.sleep(1)
        adb('uiautomator','dump','/sdcard/window.xml')
        tree=ET.fromstring(adb('cat','/sdcard/window.xml'))
        for n in tree.iter('node'):
            if n.get('resource-id','').endswith(':id/'+key) or n.get('text')==key or (key=='remoteURL' and n.get('password')=='true'):
                if tap:
                    x,y,u,v=map(int,re.findall(r'\d+',n.get('bounds')))
                    adb('input','tap',str((x+u)//2),str((y+v)//2))
                return
    print([(n.get('resource-id'),n.get('class'),n.get('text','')[:70]) for n in tree.iter('node')][-28:])
    print(adb('logcat','-b','crash','-d')[-1800:])
    raise RuntimeError('Missing control: '+key)

print(adb('am','start','-W','-n',PACKAGE+'/io.nekohasekai.sfa.ui.MainActivity'))
find('navigation_configuration')
find('fab')
find('create_manually')
find('remoteURL')
auth=base64.urlsafe_b64encode(b'aes-256-gcm:'+b't'*43).decode().rstrip('=')
adb('input','text','ss://'+auth+'@192.0.2.11:8388')
if 'mInputShown=true' in adb('dumpsys','input_method'):
    adb('input','keyevent','BACK')
find('createProfile')
find('iWAN 网关',False)
find('navigation_configuration',False)
print('Created a local gateway profile in signed dual-ABI app.')
