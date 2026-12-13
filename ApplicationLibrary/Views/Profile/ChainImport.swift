import Foundation
import Network

enum ChainImport {
    struct Node: Hashable {
        let host: String
        let port: Int
        let method: String
        let password: String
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
            let failure = error("第 \(i + 1) 行无效。请使用无插件、IP 地址形式的 SS 链接。")
            guard line.utf8.count <= 4096, line.hasPrefix("ss://"),
                  let url = URLComponents(string: line), url.password == nil,
                  url.query == nil, url.path == "" || url.path == "/",
                  var host = url.host, let port = url.port, (1...65535).contains(port),
                  let user = url.user, let auth = decoded(user),
                  let colon = auth.firstIndex(of: ":") else { throw failure }
            if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
            guard !host.contains("%") else { throw failure }
            if let v4 = IPv4Address(host) { host = v4.debugDescription }
            else if let v6 = IPv6Address(host) { host = v6.debugDescription }
            else { throw failure }
            let method = String(auth[..<colon])
            let password = String(auth[auth.index(after: colon)...])
            guard ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"].contains(method),
                  !password.isEmpty, password.rangeOfCharacter(from: .controlCharacters) == nil else { throw failure }
            let node = Node(host: host, port: port, method: method, password: password)
            if serial && result.contains(where: { $0.host == host && $0.port == port }) {
                throw error("第 \(i + 1) 行重复使用同一地址和端口，请检查链路。")
            }
            if seen.insert(node).inserted { result.append(node) }
            if result.count > (serial ? 8 : 256) { throw error("串联最多 8 跳，策略组最多 256 个节点。") }
        }
        guard !result.isEmpty else { throw error("请填写 SS 节点链接") }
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
            var item: [String: Any] = ["type": "shadowsocks", "tag": tag, "server": node.host,
                "server_port": node.port, "method": node.method, "password": node.password]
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
