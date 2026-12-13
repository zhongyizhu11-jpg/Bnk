import Foundation

enum ChainRules {
    static func parse(_ text: String) throws -> [[String: Any]] {
        func invalid(_ line: Int, _ reason: String) -> NSError {
            NSError(domain: "ChainRules", code: line, userInfo: [
                NSLocalizedDescriptionKey: "分流规则第 \(line) 行：\(reason)"
            ])
        }
        guard text.utf8.count <= 262144 else { throw invalid(1, "快速导入上限为 256 KiB") }
        var result = [[String: Any]]()
        var seen = Set<String>()
        for (index, raw) in text.split(omittingEmptySubsequences: false, whereSeparator: { $0.isNewline }).enumerated() {
            let line = index + 1
            let body = raw.trimmingCharacters(in: .whitespaces)
            if body.isEmpty || body.hasPrefix("#") { continue }
            let fields = body.split(separator: ",", omittingEmptySubsequences: false).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard fields.count == 3, !fields[1].isEmpty else { throw invalid(line, "需要 类型,条件,动作") }
            let kind = fields[0].uppercased()
            let value = fields[1].lowercased()
            var rule: [String: Any] = [:]
            switch kind {
            case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD":
                guard !value.contains(where: { $0.isWhitespace }), !value.hasPrefix("."),
                      !value.hasSuffix("."), !value.contains(".."), !value.contains("*") else {
                    throw invalid(line, "域名格式错误")
                }
                rule[kind.lowercased().replacingOccurrences(of: "-", with: "_")] = value
            case "PORT-RANGE", "SRC-PORT-RANGE":
                let bounds = value.split(separator: "-", omittingEmptySubsequences: false)
                guard bounds.count == 2, let start = UInt16(bounds[0]), let end = UInt16(bounds[1]),
                      start > 0, start < end else { throw invalid(line, "端口范围示例 1000-2000") }
                rule[kind == "PORT-RANGE" ? "port_range" : "source_port_range"] = "\(start):\(end)"
            case "PROTOCOL":
                guard ["http","tls","quic","stun","ssh","bittorrent"].contains(value) else {
                    throw invalid(line, "不支持的嗅探协议")
                }
                rule["protocol"] = value
            case "NETWORK":
                guard ["tcp", "udp"].contains(value) else { throw invalid(line, "网络只能为 TCP 或 UDP") }
                rule["network"] = value
            case "DST-PORT", "SRC-PORT":
                guard let port = UInt16(value), port > 0, String(port) == value else {
                    throw invalid(line, "端口范围为 1–65535")
                }
                rule[kind == "DST-PORT" ? "port" : "source_port"] = Int(port)
            case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
                guard value.contains("/"), kind == "SRC-IP-CIDR" || (kind == "IP-CIDR6") == value.contains(":") else {
                    throw invalid(line, "请核对网段类型与前缀")
                }
                rule[kind == "SRC-IP-CIDR" ? "source_ip_cidr" : "ip_cidr"] = value
            default: throw invalid(line, "不支持的条件类型")
            }
            let action = fields[2].uppercased()
            switch action {
            case "DIRECT", "ENTRY", "CHAIN":
                rule["action"] = "route"
                rule["outbound"] = action == "DIRECT" ? "local" : (action == "ENTRY" ? "entry" : "exit")
            case "REJECT", "REJECT-DROP":
                rule["action"] = "reject"
                if action == "REJECT-DROP" { rule["method"] = "drop" }
            default: throw invalid(line, "不支持的动作")
            }
            guard seen.insert(kind + "," + value).inserted else { throw invalid(line, "条件重复或动作冲突") }
            result.append(rule)
        }
        return result
    }
}
