import Foundation
import Network

enum ChainImport {
    struct Node: Hashable {
        let host: String
        let port: Int
        let method: String
        let password: String
        let kind: String
        let transport: String
        let sni: String
        let wsHost: String
        let path: String
        let flow: String
    }

    private static func error(_ message: String) -> NSError {
        NSError(domain: "ChainImport", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private static func decoded(_ input: String) -> String? {
        var base = input.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base += String(repeating: "=", count: (4 - base.count % 4) % 4)
        guard let data = Data(base64Encoded: base) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func parseNode(_ line: String, failure: NSError) throws -> Node {
        guard line.utf8.count <= 8192 else { throw failure }
        var kind = ""
        var host = ""
        var port = 0
        var secret = ""
        var method = ""
        var transport = "tcp"
        var sni = ""
        var wsHost = ""
        var path = ""
        var flow = ""
        if line.hasPrefix("vmess://") {
            guard let data = decoded(String(line.dropFirst(8))),
                  let object = try? JSONSerialization.jsonObject(with: Data(data.utf8)) as? [String: Any],
                  Set(object.keys).isSubset(of: ["v","ps","add","port","id","aid","scy","net","type","host","path","tls","sni"]) else { throw failure }
            var fields = [String: String]()
            for (key, value) in object {
                if let str = value as? String { fields[key] = str }
                else if ["v","port","aid"].contains(key), let number = value as? Int { fields[key] = String(number) }
                else { throw failure }
            }
            guard fields["tls"] == "tls", (fields["aid"] ?? "0") == "0",
                  ["", "none"].contains(fields["type"] ?? ""),
                  (fields["v"] ?? "2") == "2" else { throw failure }
            kind = "vmess"
            host = fields["add"] ?? ""
            port = Int(fields["port"] ?? "") ?? 0
            secret = fields["id"] ?? ""
            method = fields["scy"] ?? "auto"
            if method.isEmpty { method = "auto" }
            guard ["auto","aes-128-gcm","chacha20-poly1305"].contains(method) else { throw failure }
            transport = fields["net"] ?? "tcp"
            sni = fields["sni"] ?? ""
            wsHost = fields["host"] ?? ""
            path = fields["path"] ?? ""
        } else {
            guard let url = URLComponents(string: line), let scheme = url.scheme,
                  ["ss","vless","trojan"].contains(scheme), url.password == nil,
                  url.path == "" || url.path == "/", let user = url.user else { throw failure }
            host = url.host ?? ""
            port = url.port ?? 0
            if scheme == "ss" {
                guard url.query == nil, let auth = decoded(user), let colon = auth.firstIndex(of: ":") else { throw failure }
                kind = "shadowsocks"
                method = String(auth[..<colon])
                secret = String(auth[auth.index(after: colon)...])
                guard ["aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305"].contains(method) else { throw failure }
            } else {
                kind = scheme
                secret = user
                var params = [String: String]()
                let common = ["security","type","sni","host","path"]
                for pair in url.queryItems ?? [] {
                    guard common.contains(pair.name) || (scheme == "vless" && ["encryption","flow"].contains(pair.name)),
                          params[pair.name] == nil, let value = pair.value else { throw failure }
                    params[pair.name] = value
                }
                guard (params["security"] ?? (scheme == "trojan" ? "tls" : "")) == "tls",
                      (params["encryption"] ?? "none") == "none" else { throw failure }
                transport = params["type"] ?? "tcp"
                flow = params["flow"] ?? ""
                sni = params["sni"] ?? ""
                wsHost = params["host"] ?? ""
                path = params["path"] ?? ""
            }
        }
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard !host.contains("%"), (1...65535).contains(port), !secret.isEmpty,
              [secret,sni,wsHost,path].allSatisfy({ $0.rangeOfCharacter(from: .controlCharacters) == nil }),
              ["tcp","ws"].contains(transport),
              flow.isEmpty || (flow == "xtls-rprx-vision" && transport == "tcp"),
              sni.utf8.count <= 253, wsHost.utf8.count <= 253 else { throw failure }
        if let v4 = IPv4Address(host) { host = v4.debugDescription }
        else if let v6 = IPv6Address(host) { host = v6.debugDescription }
        else { throw failure }
        if kind == "vmess" || kind == "vless" {
            guard let id = UUID(uuidString: secret) else { throw failure }
            secret = id.uuidString.lowercased()
        }
        if transport == "ws" {
            if path.isEmpty { path = "/" }
            guard path.hasPrefix("/") else { throw failure }
        } else if !path.isEmpty || !wsHost.isEmpty { throw failure }
        for name in [sni,wsHost] where !name.isEmpty {
            guard name.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 46 }) else { throw failure }
        }
        return Node(host: host, port: port, method: method, password: secret, kind: kind,
                    transport: transport, sni: sni, wsHost: wsHost, path: path, flow: flow)
    }

    private static func outbound(_ node: Node, tag: String) -> [String: Any] {
        var item: [String: Any] = ["type":node.kind, "tag":tag, "server":node.host, "server_port":node.port]
        if node.kind == "shadowsocks" {
            item["method"] = node.method
            item["password"] = node.password
            return item
        }
        item[node.kind == "trojan" ? "password" : "uuid"] = node.password
        if node.kind == "vmess" { item["security"] = node.method }
        if !node.flow.isEmpty { item["flow"] = node.flow }
        var tls: [String: Any] = ["enabled":true, "insecure":false]
        if !node.sni.isEmpty { tls["server_name"] = node.sni }
        item["tls"] = tls
        if node.transport == "ws" {
            var ws: [String: Any] = ["type":"ws", "path":node.path]
            if !node.wsHost.isEmpty { ws["headers"] = ["Host":node.wsHost] }
            item["transport"] = ws
        }
        return item
    }

    static func parse(_ input: String, serial: Bool) throws -> [Node] {
        guard input.utf8.count <= 524288 else { throw error("节点文本超过 512 KiB") }
        var text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.contains("://"), let plain = decoded(text.filter { !$0.isWhitespace }) {
            text = plain
        }
        var result = [Node]()
        var seen = Set<Node>()
        for (i, raw) in text.split(omittingEmptySubsequences: false, whereSeparator: { $0.isNewline }).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let failure = error("第 \(i + 1) 行无法导入，请检查 IP、协议、TLS 和传输参数。")
            let node = try parseNode(line, failure: failure)
            if serial && result.contains(where: { $0.host == node.host && $0.port == node.port }) {
                throw error("第 \(i + 1) 行重复使用同一地址和端口，请检查链路。")
            }
            if seen.insert(node).inserted { result.append(node) }
            if result.count > (serial ? 8 : 256) { throw error("串联最多 8 跳，策略组最多 256 个节点。") }
        }
        guard !result.isEmpty else { throw error("请填写节点链接") }
        return result
    }

    static func build(_ input: String, mode: Int) throws -> [[String: Any]] {
        guard (0...2).contains(mode) else { throw error("节点模式无效") }
        let nodes = try parse(input, serial: mode == 0)
        var out = [[String: Any]]()
        var tags = [String]()
        for (i, node) in nodes.enumerated() {
            var tag = "node-\(i + 1)"
            if mode == 0 {
                if i == nodes.count - 1 { tag = "exit" }
                else if i == 0 { tag = "entry" }
            }
            var item = outbound(node, tag: tag)
            if mode == 0, let prior = tags.last { item["detour"] = prior }
            out.append(item)
            tags.append(tag)
        }
        if mode == 1 {
            out.append(["type": "selector", "tag": "exit", "outbounds": tags,
                        "default": tags[0], "interrupt_exist_connections": false])
        } else if mode == 2 {
            out.append(["type": "urltest", "tag": "exit", "outbounds": tags,
                        "url": "https://www.gstatic.com/generate_204", "interval": "5m",
                        "tolerance": 50, "interrupt_exist_connections": false])
        }
        return out
    }
}

enum ChainDNS {
    static func apply(to config: inout [String: Any], dot: Bool, fakeIP: Bool) throws {
        guard var dns = config["dns"] as? [String: Any],
              var servers = dns["servers"] as? [[String: Any]], servers.count == 1 else {
            throw NSError(domain: "ChainDNS", code: 1, userInfo: [NSLocalizedDescriptionKey: "DNS 模板无效"])
        }
        if dot { servers[0]["type"] = "tls" }
        if fakeIP {
            servers.append(["type":"fakeip", "tag":"virtual", "inet4_range":"198.18.0.0/15",
                            "inet6_range":"fc00::/18"])
            let address: [String: Any] = ["query_type":["A","AAAA"],"action":"route","server":"virtual"]
            dns["rules"] = [address]
        }
        dns["servers"] = servers
        config["dns"] = dns
    }
}
