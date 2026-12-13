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
