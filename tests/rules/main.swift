import Foundation
let input = """
# priorities
DOMAIN,Example.org,CHAIN
DOMAIN-SUFFIX,test.example,ENTRY
DOMAIN-KEYWORD,ads,REJECT-DROP
IP-CIDR,192.0.2.0/24,DIRECT
IP-CIDR6,2001:db8::/32,REJECT
SRC-IP-CIDR,10.0.0.0/8,CHAIN
SRC-PORT,8000,ENTRY
DST-PORT,443,REJECT
NETWORK,UDP,CHAIN
"""
let rules = try ChainRules.parse(input)
precondition(rules.count == 9)
precondition(rules[0]["domain"] as? String == "example.org")
precondition(rules[1]["outbound"] as? String == "entry")
precondition(rules[2]["method"] as? String == "drop")
precondition(rules[3]["outbound"] as? String == "local")
precondition(rules[4]["action"] as? String == "reject")
precondition(rules[5]["source_ip_cidr"] as? String == "10.0.0.0/8")
precondition(rules[6]["source_port"] as? Int == 8000)
precondition(rules[7]["port"] as? Int == 443)
precondition(rules[8]["network"] as? String == "udp")
for bad in ["NETWORK,udp,IWAN", "DOMAIN,*,DIRECT", "DST-PORT,0,CHAIN",
            "NETWORK,udp,ENTRY\nnetwork,UDP,DIRECT", "NETWORK,foo,CHAIN",
            "IP-CIDR6,10.0.0.0/8,DIRECT", "SRC-PORT,65536,CHAIN", "foo", String(repeating:"a", count:262145)] {
    if (try? ChainRules.parse(bad)) != nil { fatalError("invalid rule accepted") }
}
print(String(decoding: try JSONSerialization.data(withJSONObject: rules), as: UTF8.self))

let extra = try ChainRules.parse("PORT-RANGE,8000-9000,CHAIN\nSRC-PORT-RANGE,1024-65535,DIRECT\nPROTOCOL,quic,REJECT")
precondition(extra[0]["port_range"] as? String == "8000:9000")
precondition(extra[1]["source_port_range"] as? String == "1024:65535")
precondition(extra[2]["protocol"] as? String == "quic")
let auth = Data("aes-256-gcm:fixture:only".utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
let a = "ss://\(auth)@127.0.0.1:31701#A"
let b = "ss://\(auth)@[::1]:31702/"
let c = "ss://\(auth)@127.0.0.1:31703"
let inputLinks = [a,b,c].joined(separator: "\n")
for mode in 0...2 {
    let encoded = Data(inputLinks.utf8).base64EncodedString()
    let result = try ChainImport.build(encoded, mode: mode)
    precondition(result[1]["server"] as? String == "::1")
    precondition(result[0]["password"] as? String == "fixture:only")
    if mode == 0 {
        precondition(result[1]["detour"] as? String == "entry")
        precondition(result[2]["detour"] as? String == "node-2")
    } else {
        precondition(result.count == 4)
        precondition(result[3]["type"] as? String == (mode == 1 ? "selector" : "urltest"))
        precondition(result[1]["detour"] == nil)
    }
    let sample: [String:Any] = ["outbounds":result + [["type":"direct","tag":"local"]],
                                "route":["final":"exit","rules":extra] as [String:Any]]
    print("FIXTURE " + String(decoding: try JSONSerialization.data(withJSONObject: sample), as: UTF8.self))
}
let unique = try ChainImport.build(a+"\n"+a, mode: 1)
precondition(unique.count == 2)
let single = try ChainImport.build(a, mode: 0)
precondition(single[0]["tag"] as? String == "exit")
for invalid in ["",a+"\n"+a,"ss://bad@127.0.0.1:443",c+"?plugin=no", c+"\ninvalid", "ss://\(auth)@host:443"] {
    do {
        _ = try ChainImport.build(invalid, mode: 0)
        fatalError("invalid input accepted")
    } catch {
        precondition(!error.localizedDescription.contains(auth))
    }
}
