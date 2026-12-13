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

let id = "12345678-1234-4234-8234-123456789abc"
let vless = "vless://\(id)@127.0.0.1:31801?security=tls&encryption=none&flow=xtls-rprx-vision&sni=test.example"
let trojan = "trojan://sample%3Aonly@[::1]:31802?security=tls&type=ws&host=test.example&path=%2Fws&sni=test.example"
let vmJSON: [String:Any] = ["v":"2","add":"127.0.0.1","port":31803,"id":id,"aid":"0",
                            "net":"ws","type":"none","path":"/vm","host":"test.example","tls":"tls","sni":"test.example"]
func vmLink(_ obj: [String:Any]) throws -> String {
    "vmess://" + (try JSONSerialization.data(withJSONObject: obj)).base64EncodedString()
}
let vmess = try vmLink(vmJSON)
let mixed = Data([a,vless,trojan,vmess].joined(separator:"\n").utf8).base64EncodedString()
for mode in 0...2 {
    let nodes = try ChainImport.build(mixed,mode:mode)
    precondition(nodes[1]["flow"] as? String == "xtls-rprx-vision")
    precondition(nodes[2]["password"] as? String == "sample:only")
    precondition((nodes[2]["transport"] as? [String:Any])?["path"] as? String == "/ws")
    precondition(nodes[3]["uuid"] as? String == id)
    for index in 1...3 {
        precondition((nodes[index]["tls"] as? [String:Any])?["insecure"] as? Bool == false)
    }
    for dot in [false,true] {
        for fake in [false,true] {
            let server: [String:Any] = ["type":"https","tag":"secure","server":"1.1.1.1","tls":["server_name":"cloudflare-dns.com"],"detour":"exit"]
            var cfg: [String:Any] = ["dns":["servers":[server],"final":"secure"] as [String:Any],
                                      "outbounds":nodes, "route":["final":"exit"]]
            try ChainDNS.apply(to:&cfg,dot:dot,fakeIP:fake)
            let dns = cfg["dns"] as! [String:Any]
            let servers = dns["servers"] as! [[String:Any]]
            precondition(servers.count == (fake ? 2 : 1))
            precondition(servers[0]["type"] as? String == (dot ? "tls" : "https"))
            print("MIXED " + String(decoding:try JSONSerialization.data(withJSONObject:cfg),as:UTF8.self))
        }
    }
}
var brokenVM = vmJSON
brokenVM["aid"] = 2
let badVM = try vmLink(brokenVM)
for line in [badVM, "vmess://@@", vless+"&security=tls", vless+"&type=ws", trojan+"&allowInsecure=1",
             trojan+"&fp=chrome",vless.replacingOccurrences(of:id,with:"invalid"),
             vless.replacingOccurrences(of:"tls",with:"none"),trojan+"&path=/other",trojan+"&unknown=1"] {
    do {
        _ = try ChainImport.build(a+"\n"+line, mode:1)
        fatalError("invalid mixed input accepted")
    } catch {
        precondition(!error.localizedDescription.contains("sample"))
    }
}
