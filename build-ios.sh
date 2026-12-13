#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ "$(uname -s)" == Darwin ]] || { echo "需要 macOS 和 Xcode"; exit 1; }
if [[ "${1:-}" != --check && "${1:-}" != --core ]]; then
: "${TEAM_ID:?需要 TEAM_ID}" "${DEVICE_UDID:?需要 DEVICE_UDID}" "${BUNDLE_BASE:?需要 BUNDLE_BASE}"
[[ "$BUNDLE_BASE" =~ ^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$ ]] || exit 2
fi
if [[ ! -d Libbox.xcframework ]]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL https://codeload.github.com/SagerNet/sing-box/tar.gz/f2f39e661e5cdc0afa08e5b5a35a2b8a0b736798 -o "$tmp/core.tar.gz"
    mkdir "$tmp/core"
    tar xzf "$tmp/core.tar.gz" -C "$tmp/core" --strip-components=1
    export PATH="$(go env GOPATH)/bin:$PATH"
    (cd "$tmp/core"; make lib_install; go run ./cmd/internal/build_libbox -target apple -platform ios)
    cp -R "$tmp/core/Libbox.xcframework" .
fi
if [[ "${1:-}" == --core ]]; then exit 0; fi
if [[ "${1:-}" == --check ]]; then
    export DISABLE_SWIFTLINT=1
    xcodebuild -version
    macro_args=()
    if [[ "${GITHUB_ACTIONS:-}" == true ]]; then macro_args+=(-skipMacroValidation); fi
    xcodebuild ${macro_args[@]+"${macro_args[@]}"} -project sing-box.xcodeproj -scheme SFI -configuration Release \
      -destination 'generic/platform=iOS' -derivedDataPath build/DerivedData \
      CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
    app=$(find build/DerivedData/Build/Products/Release-iphoneos -maxdepth 1 -name '*.app' -print -quit)
    test -n "$app"
    for info in "$app"/PlugIns/*.appex/Info.plist; do
        if [[ "$(plutil -extract NSExtension.NSExtensionPointIdentifier raw "$info")" == com.apple.networkextension.packet-tunnel ]]; then
            echo "Packet Tunnel 扩展已嵌入"
            if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
                mkdir -p build/package/Payload
                ditto "$app" "build/package/Payload/$(basename "$app")"
                (cd build/package && ditto -c -k --keepParent Payload ../iWAN-unsigned.ipa)
                unzip -tq build/iWAN-unsigned.ipa
            fi
            exit 0
        fi
    done
    echo "缺少 Packet Tunnel 扩展" >&2
    exit 1
fi
python3 Signing/export.py sing-box.xcodeproj SFI "$TEAM_ID" "$DEVICE_UDID"
