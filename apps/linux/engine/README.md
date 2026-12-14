# Linux scheduled landing engine

GPL-3.0-or-later. Based on sing-box v1.12.12 by nekohasekai and contributors. This program registers a new outbound and uses the unmodified sing-box runtime. The source archive contains the application, vendored dependencies including the shared Bnk scheduler, upstream notices and license. Local changes dated 2026-12-13. Run `bash build.sh` with Go 1.24.6. In a checkout the local scheduler is at ../../../core. With the standalone source archive use the included vendor directory. The optional local socket is restricted to the Linux service runtime directory. No credentials, vendor client or third-party executable is included in the engine source.

The scheduler samples actual sessions. First request to first received byte approximates latency, open to first received byte measures response, differences drive jitter and session receive rate estimates bandwidth. Failures and unanswered closed flows approximate responsiveness, not packet loss. Load is concurrent sessions relative to configured weight. No synthetic network traffic is generated.

2026-12-14. The per-protocol socket snapshot includes application bytes and UDP datagram totals, sample counts, request latency and jitter. response_timeout, in seconds, is opt-in. Silent flows can count toward suspension while open. No traffic is replayed and no loss ratio is inferred from datagram counts.
