#!/bin/sh
set -e
# $1 is Docker's TARGETARCH and $2 its TARGETVARIANT (v6/v7 on arm). The
# platform names distinguish the arm revisions used by the bundled binaries.
case $1 in
    amd64 | "")
        PLATFORM="amd64"
        ;;
    arm64 | armv8 | aarch64)
        PLATFORM="arm64"
        ;;
    arm | arm32 | armv7)
        PLATFORM="armv7"
        if [ "$2" = "v6" ]; then
            PLATFORM="armv6"
        fi
        ;;
    armv6)
        PLATFORM="armv6"
        ;;
    386 | i386)
        PLATFORM="386"
        ;;
    *)
        echo "DockerInit: unsupported architecture '$1'" >&2
        exit 1
        ;;
esac
# The panel looks binaries up by GOARCH; on arm Xray's is "arm32"
# (internal/xray/process.go) and mtg's plain "arm", as install.sh renames them.
case $PLATFORM in
    armv7 | armv6)
        XRAY_BIN="xray-linux-arm32"
        MTG_BIN="mtg-linux-arm"
        ;;
    *)
        XRAY_BIN="xray-linux-${PLATFORM}"
        MTG_BIN="mtg-linux-${PLATFORM}"
        ;;
esac
mkdir -p build/bin
sh scripts/build-mtg-multi.sh "$PLATFORM" "build/bin/${MTG_BIN}"
case $PLATFORM in
    armv6) GOARCH=arm; GOARM=6 ;;
    armv7) GOARCH=arm; GOARM=7 ;;
    *) GOARCH=$PLATFORM; GOARM= ;;
esac
CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" GOARM="$GOARM" sh scripts/build-patched-xray.sh \
    build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "build/bin/$XRAY_BIN" github.com/xtls/xray-core/main
cd build/bin
curl -sfLRO https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
curl -sfLRO https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat
curl -sfLRo geoip_IR.dat https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat
curl -sfLRo geosite_IR.dat https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat
ru_releases=https://github.com/runetfreedom/russia-v2ray-rules-dat/releases
for rule in geoip geosite; do
    status=$(curl -sSLR --retry 3 -o "${rule}_RU.dat" -w '%{http_code}' "$ru_releases/latest/download/$rule.dat")
    case "$status" in
        200) test -s "${rule}_RU.dat" ;;
        404)
            # A release can become latest before its assets are attached.
            # Replace both files together to avoid mixing rule versions.
            echo "Missing $rule.dat in latest RU release, using verified release 202612180054" >&2
            for asset in geoip geosite; do
                curl -fsSLR --retry 3 -o "${asset}_RU.dat" "$ru_releases/download/202612180054/$asset.dat"
            done
            sha256sum -c - <<'EOF'
3684766ecd83b36feec0ec31726c96fa9187ed7170e94c5859d561b35b485487  geoip_RU.dat
70d6f8a30b8f73307b799c0380c46c6faa077bd9d7260d3986239b352f845b5b  geosite_RU.dat
EOF
            break
            ;;
        *) echo "Could not download RU $rule.dat (HTTP $status)" >&2; exit 1 ;;
    esac
done
cd ../../
