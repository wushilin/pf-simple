# The HTTPS tunnel

One HTTPS request that turns into a raw TCP connection from the pf-simple
server to a target, as `CONNECT` does on a proxy. A client that can only
get out over https reaches, say, an OpenVPN server this way.

This is a protocol of its own, `pf-tunnel/1`. It is **not** part of the relay
hub's tunnel protocol ([PROTOCOL.md](PROTOCOL.md)): it shares no endpoint,
header or token with it, and changes nothing in its versions 0 to 3.

- Server: [`httpstunnel.go`](../httpstunnel.go)
- Wire, both ends: [`internal/httptunnel`](../internal/httptunnel/httptunnel.go)
- Client: `pf-client connect-raw`,
  [`internal/clientcli/connectraw.go`](../internal/clientcli/connectraw.go)

## Request

```
PUT <prefix>/tunnel?host=vpn.example.com&port=1194&address=10.0.0.5 HTTP/1.1
Host: relay.example.com
X-Tunnel-Token: <token>
Connection: Upgrade
Upgrade: pf-tunnel/1
```

`<prefix>` is the server's path: `/pf`, or the one in `[console] path`.

| Part | Meaning |
| --- | --- |
| `host` | Required. A host name or an IP address. IPv6 may be in brackets. |
| `port` | Required. 1 to 65535. |
| `address` | Optional. An IP address: the server connects there instead of looking `host` up. `host` is then only matched against the token's targets. |
| `X-Tunnel-Token` | Required. In a header because proxies log URLs. |

The request has no body, and is HTTP/1.1: HTTP/2 has no `Upgrade`.

## Answer

The server connects to the target first, and then answers

```
HTTP/1.1 101 Switching Protocols
Connection: Upgrade
Upgrade: pf-tunnel/1
```

Everything after the empty line, in both directions, is the TCP stream,
without any framing. Bytes a client sends right behind its request go to the
target.

| Status | Meaning |
| --- | --- |
| 404 | No valid token, too many wrong tokens from this address within a minute, or the tunnel is off. The answer is exactly the one an unknown path gets. |
| 400 | A bad `host`, `port` or `address`, a request body, or a request that did not come over https. |
| 403 | The token may not reach this target, or the server's own fences do not allow it. |
| 426 | `Connection: Upgrade` and `Upgrade: pf-tunnel/1` are missing. Often a reverse proxy that does not pass them on. |
| 502 | The target could not be found or reached. |

Only 404 is given to a client without a valid token. The others carry
`{"error": "..."}`. A wrong token is answered after a second; a missing one at
once.

## The end of a connection

- A side that has finished sending half-closes: a TCP FIN, or over TLS a
  `close_notify`. The other direction stays open, for up to 30 idle seconds.
  A reverse proxy in between may end both directions instead.
- A connection that breaks is reset, so that it does not look finished.
- **Nothing is resumed.** When a link breaks, neither side knows which bytes
  the other received; carrying on could lose or repeat some. There is no
  session id. Whatever used the connection connects again and gets a fresh
  one. (A resume would need byte offsets, acknowledgements and buffers on
  both ends, and so a new version of this protocol.)
- There are no pings. TCP keepalive finds a dead link between neighbours; a
  reverse proxy with an idle timeout ends a quiet connection, unless what
  runs inside keeps it busy, as OpenVPN's `keepalive` does.

## What a token may reach

A token belongs to a group, and reaches the group's targets. A target has a
host, ports, and optionally an address:

| Target | Matches |
| --- | --- |
| `host` a name | A request for that name, ignoring case. |
| `host` an IP or CIDR | A request whose `host` is such an address. Never a name, whatever it resolves to. |
| `host` `*` | Any request. |
| `ports` | `1194`, or `443, 8000-8100`. |
| `address` an IP or CIDR | The connection must really go there, wherever the address came from: DNS, `host` or `address`. With a single IP, a request for a name is connected to it without a lookup. |

Without an `address` in the target, a request may not bring one either: the
allowed name would be a mere label on a connection to anywhere.

A name is looked up once, and only addresses that a target permits are
dialed. `allow_target_hosts` and `allow_target_ports` in `[console]` limit
every request on top of that: they are checked against the address when the
client or the target gave one, and against the name when DNS did.

A change in the console holds for open connections too: those that could not
be opened any more are reset.

## Who can see what

Everything above is inside TLS. A network in between sees the server's
address and name, and how much is sent when, but not the path, the token or
the target. Whoever terminates TLS sees all of it: a reverse proxy or CDN in
front of the server, or a network that inspects TLS with a CA of its own
installed on the client.

pf-simple itself sees the bytes it carries, so use the tunnel for protocols
that bring their own encryption.

## Versions

The `Upgrade` token names the version. A change to the request's meaning, or
to what follows the 101, is `pf-tunnel/2`, and a server goes on accepting
`pf-tunnel/1`.
