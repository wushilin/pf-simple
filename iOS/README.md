# PF Tunnels for iPhone

Opens pf-simple tunnels on an iPhone, as `pf-client connect` does on a
computer: other apps on the phone connect to a local address, such as
`127.0.0.1:1194`, and come out at the other end of the tunnel. It is built on
the [Swift SDK](../sdk/swift).

Each tunnel has a server URL, a word, a client token if the tunnel asks for
one, a transport (QUIC or WebSocket) and a local address, and is started and
stopped on its own. A started tunnel keeps trying whatever goes wrong, and
starts again with the app.

## Installing it

An iPhone only runs signed apps. A free Apple ID is enough, but then the app
stops opening after 7 days until it is installed again; your tunnels stay.
Turn on Developer Mode on the phone once: Settings > Privacy & Security >
Developer Mode (it appears there after a first attempt to install).

**With a Mac and Xcode 16 or later:** add your Apple ID in Xcode > Settings >
Accounts, create an Apple Development certificate under Manage Certificates,
connect the phone, and run

```sh
iOS/install.sh
```

It also needs [Rust](https://rustup.rs). `compile.sh` only builds the app.

**Without building it:** download `PFTunnels-unsigned.ipa` from the
[latest release](https://github.com/wushilin/pf-simple/releases/latest) (it
is added some minutes after the rest), and install it with a tool that signs with your
Apple ID, such as [Sideloadly](https://sideloadly.io) (Mac or Windows).

For a build newer than the release, take the `PFTunnels` artifact of a run of
the [iOS workflow](https://github.com/wushilin/pf-simple/actions/workflows/ios.yml);
that needs a GitHub login.

Either way, the first time, trust yourself on the phone: Settings > General >
VPN & Device Management > your Apple ID > Trust.

## In the background

iOS suspends an app seconds after it leaves the screen, and its tunnels with
it. The only way around that for an app like this is to follow the location,
so with "Keep running in the background" on it asks for the location
permission: choose "Always". The location is thrown away. It uses some
battery, and iOS shows its location mark.

This is not a promise: iOS may still end the app, for instance when memory is
short, and swiping it away ends it. When the app runs again, the started
tunnels start again.

## With a VPN on top

A VPN app can use a tunnel as its server, for example OpenVPN over TCP with
`remote 127.0.0.1 1194 tcp-client`. If the VPN takes all the phone's traffic,
keep the hub itself out of it, or the tunnel would run through the VPN that
runs through the tunnel:

```
route <the hub's IP address> 255.255.255.255 net_gateway
```

## Testing

`simulator-test.sh` runs the app in the iPhone simulator against a hub on the
Mac and fetches a file through it, also after the hub was away and with the
app in the background.
