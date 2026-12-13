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
