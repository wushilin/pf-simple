#!/bin/bash
# Builds the app, signs it with your Apple ID and installs it on an iPhone
# connected to this Mac. A free Apple ID will do; the app then runs for 7
# days, and running this again renews it and keeps your tunnels.
#
# Once, before the first time:
#   - Xcode > Settings > Accounts: add your Apple ID, then choose Manage
#     Certificates > + > Apple Development.
#   - iPhone: Settings > Privacy & Security > Developer Mode: on.
#
#   ./install.sh                     the only team and iPhone there are
#   TEAM=AB12CD34EF DEVICE=<id> ./install.sh
#   BUNDLE_ID=com.example.tunnels ./install.sh    if Apple says it is taken
set -euo pipefail
cd "$(dirname "$0")"
die() { echo "install.sh: $*" >&2; exit 1; }

if [ -z "${TEAM:-}" ]; then
    # The team is in the subject of the signing certificate.
    teams=$(security find-certificate -a -c "Apple Development" -p |
        awk '/BEGIN/{c=""} {c=c $0 "\n"} /END/{print c | "openssl x509 -noout -subject -nameopt multiline"; close("openssl x509 -noout -subject -nameopt multiline")}' |
        sed -n 's/^ *organizationalUnitName *= *//p' | sort -u)
    [ -n "$teams" ] || die "no signing certificate: see the steps at the top of this file"
    [ "$(echo "$teams" | wc -l)" -eq 1 ] || die "several teams; give one as TEAM=...: $(echo $teams)"
    TEAM=$teams
fi

if [ -z "${DEVICE:-}" ]; then
    list=$(mktemp)
    xcrun devicectl list devices --json-output "$list" >/dev/null
    devices=$(/usr/bin/plutil -extract result.devices json -o - "$list" |
        /usr/bin/python3 -c 'import json, sys
for d in json.load(sys.stdin):
    if d["hardwareProperties"].get("platform") == "iOS" and d["connectionProperties"].get("pairingState") == "paired":
        print(d["identifier"], d["deviceProperties"].get("name", ""))')
    rm -f "$list"
    [ -n "$devices" ] || die "no iPhone found: connect it by cable, unlock it and trust this Mac"
    [ "$(echo "$devices" | wc -l)" -eq 1 ] || die "several devices; give one as DEVICE=<id>:
$devices"
    DEVICE=${devices%% *}
fi

VERSION=${VERSION:-$(sed -n 's/^var version = "\([0-9.]*\).*/\1/p' ../version.go)}
[ -d ../sdk/swift/PFRelayFFI.xcframework ] || ../sdk/swift/build-xcframework.sh
xcodebuild -project PFTunnels.xcodeproj -scheme PFTunnels -configuration Release \
    -destination 'generic/platform=iOS' -derivedDataPath build/signed \
    -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
    MARKETING_VERSION="$VERSION" DEVELOPMENT_TEAM="$TEAM" PRODUCT_BUNDLE_IDENTIFIER="${BUNDLE_ID:-net.wushilin.pftunnels}" \
    -quiet build
xcrun devicectl device install app --device "$DEVICE" build/signed/Build/Products/Release-iphoneos/PFTunnels.app
echo "Installed. The first time, allow it on the iPhone: Settings > General > VPN & Device Management > your Apple ID > Trust."
