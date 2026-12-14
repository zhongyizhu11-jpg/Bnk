package io.nekohasekai.sfa.ui.profile

import android.util.Base64
import java.net.URI
import org.json.JSONObject

// Only the gateway's SIP002 subset, no plugins, DNS bootstrap or direct fallback.
internal fun gatewayProfile(link: String): String {
    require(link.length in 16..2048)
    val uri = URI(link)
    require(uri.scheme == "ss" && uri.port in 1..65535 && uri.rawQuery == null &&
        uri.path.isNullOrEmpty())
    val host = requireNotNull(uri.host).removeSurrounding("[", "]")
    require(if (host.contains(':')) host.matches(Regex("[a-fA-F0-9:.]+")) else
        host.split('.').let { it.size == 4 && it.all { n -> (n.toIntOrNull() ?: -1) in 0..255 } })
    val auth = String(Base64.decode(uri.rawUserInfo, Base64.URL_SAFE or Base64.NO_WRAP), Charsets.UTF_8)
    require(auth.matches(Regex("aes-256-gcm:[a-zA-Z0-9_-]{32,64}")))
    return """{
      "log":{"disabled":true},
      "inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"auto_route":true}],
      "dns":{"servers":[{"type":"https","tag":"secure","server":"1.1.1.1","tls":{"server_name":"cloudflare-dns.com"},"detour":"gateway"}],"final":"secure"},
      "outbounds":[{"type":"shadowsocks","tag":"gateway","server":${JSONObject.quote(host)},"server_port":${uri.port},"method":"aes-256-gcm","password":${JSONObject.quote(auth.substringAfter(':'))}}],
      "route":{"auto_detect_interface":true,"rules":[{"port":53,"action":"hijack-dns"}],"final":"gateway"}
    }"""
}
