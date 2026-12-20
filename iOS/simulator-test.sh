#!/bin/bash
# Runs the app in the iPhone simulator against a real hub on this Mac, and
# fetches a page through its tunnels: over QUIC and WebSocket, after the hub
# was away, and with the app in the background. Needs Xcode and Go. Leaves
# screenshots and logs in build/simulator-test.
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD/build/simulator-test
rm -rf "$out" && mkdir -p "$out/www"
app_id=net.wushilin.pftunnels
word=k3f9-x2mq-7hpa token=serve-token-0123456789abcdefghijkl
hub=https://127.0.0.1:18931/

[ -d ../sdk/swift/PFRelayFFI.xcframework ] || ../sdk/swift/build-xcframework.sh
xcodebuild -project PFTunnels.xcodeproj -scheme PFTunnels -configuration Release \
    -destination 'generic/platform=iOS Simulator' -derivedDataPath build/simulator \
    ARCHS=arm64 CODE_SIGN_IDENTITY=- -quiet build
(cd .. && go build -o "$out/" . ./cmd/pf-client)

cd "$out"
cat > hub.toml <<TOML
[console]
listen = "127.0.0.1:18931"
password = "only-for-this-test"
tls = "self_signed"
[tunnel]
enabled = true
[[tunnel.tenant]]
name = "test"
token_sha256 = "$(printf %s "$token" | shasum -a 256 | cut -d' ' -f1)"
[tunnel.quic]
enabled = true
listen = "127.0.0.1:18932"
advertise_host = "127.0.0.1"
TOML
head -c 5000000 /dev/urandom > www/file
hub_pid=
start_hub() { ./pf-simple -c hub.toml >> hub.log 2>&1 & hub_pid=$!; }
trap 'kill $(jobs -p) 2>/dev/null || true; [ -z "${sim:-}" ] || { xcrun simctl spawn "$sim" log show --last 5m --predicate "process == \"PFTunnels\"" > app.log 2>/dev/null || true; xcrun simctl delete "$sim" || true; }' EXIT
start_hub
python3 -m http.server 18933 --bind 127.0.0.1 -d www > web.log 2>&1 &
sleep 2
PF_SERVE_TOKEN=$token ./pf-client serve $hub $word 18933 --name test --client-token open-sesame -k > serve.log 2>&1 &

runtime=$(xcrun simctl list runtimes iOS -j | python3 -c 'import json,sys; print([r["identifier"] for r in json.load(sys.stdin)["runtimes"] if r["isAvailable"]][-1])')
type=$(xcrun simctl list runtimes iOS -j | python3 -c 'import json,sys; print([t["identifier"] for t in [r for r in json.load(sys.stdin)["runtimes"] if r["isAvailable"]][-1]["supportedDeviceTypes"] if t["productFamily"] == "iPhone"][-1])')
sim=$(xcrun simctl create pf-test "$type" "$runtime")
xcrun simctl bootstatus "$sim" -b > /dev/null
xcrun simctl keychain "$sim" add-root-cert certs/ca.pem
xcrun simctl install "$sim" "$OLDPWD/build/simulator/Build/Products/Release-iphonesimulator/PFTunnels.app"
xcrun simctl privacy "$sim" grant location-always $app_id
xcrun simctl location "$sim" set 1.30,103.80
data=$(xcrun simctl get_app_container "$sim" $app_id data)
mkdir -p "$data/Library/Application Support"
profile() { printf '{"id":"%s","name":"%s","url":"%s","word":"%s","clientToken":"open-sesame","bind":"%s","transport":"%s","enabled":%s}' "$(uuidgen)" "$@"; }
echo "[$(profile "Over QUIC" $hub $word 18941 quic true),$(profile "Over WebSocket" $hub $word 127.0.0.1:18942 websocket true),$(profile "Not started" $hub $word 18943 quic false)]" \
    > "$data/Library/Application Support/profiles.json"
xcrun simctl launch "$sim" $app_id
failed=0
# fetch <what> <seconds to keep trying>: the file, whole, through both.
fetch() {
    for port in 18941 18942; do
        ok=no
        for _ in $(seq "$2"); do
            if curl -sf -m 20 "http://127.0.0.1:$port/file" -o got && cmp -s got www/file; then ok=yes; break; fi
            sleep 1
        done
        echo "$1, port $port: $ok"
        [ $ok = yes ] || failed=1
    done
}
fetch "at the start" 30
if nc -z 127.0.0.1 18943; then echo "the stopped tunnel listens"; failed=1; fi
sleep 2; xcrun simctl io "$sim" screenshot list.png
kill $hub_pid; sleep 8; xcrun simctl io "$sim" screenshot down.png
start_hub
fetch "after the hub came back" 60
xcrun simctl launch "$sim" com.apple.Preferences
sleep 60; xcrun simctl io "$sim" screenshot background.png
fetch "after a minute in the background" 1
exit $failed
