#!/bin/bash
# Builds the app, release version, as build/PFTunnels-unsigned.ipa. iPhones
# only run signed apps: install.sh signs it with your Apple ID and installs
# it, and so do tools like Sideloadly.
#
# Needs a Mac with Xcode 16 or later, and Rust (https://rustup.rs) unless
# ../sdk/swift/PFRelayFFI.xcframework is there already.
#
# The app has pf-simple's version, from ../version.go, unless $VERSION says
# otherwise.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=${VERSION:-$(sed -n 's/^var version = "\([0-9.]*\).*/\1/p' ../version.go)}
[ -d ../sdk/swift/PFRelayFFI.xcframework ] || ../sdk/swift/build-xcframework.sh

xcodebuild -project PFTunnels.xcodeproj -scheme PFTunnels -configuration Release \
    -destination 'generic/platform=iOS' -derivedDataPath build/unsigned \
    MARKETING_VERSION="$VERSION" CODE_SIGNING_ALLOWED=NO -quiet build

rm -rf build/ipa && mkdir -p build/ipa/Payload
cp -R build/unsigned/Build/Products/Release-iphoneos/PFTunnels.app build/ipa/Payload/
(cd build/ipa && zip -qry ../PFTunnels-unsigned.ipa.new Payload)
mv build/PFTunnels-unsigned.ipa.new build/PFTunnels-unsigned.ipa
echo "built PF Tunnels $VERSION: iOS/build/PFTunnels-unsigned.ipa"
