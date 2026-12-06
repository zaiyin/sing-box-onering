# OneRing for sing-box

Port of the recovered OneRing WebSocket method to sing-box v1.14.7.

## Configuration

Set `server` to your cover domain. Set TLS `server_name` to
`onering:<origin>:<cover>` and enable uTLS. Both names must be DNS names,
not IP addresses, wildcards, URLs or names with ports.

Complete example config below uses placeholder domains and UUID. Replace them
with your own server values before connecting:

```json
{
  "inbounds": [
    {
      "type": "mixed",
      "listen": "127.0.0.1",
      "listen_port": 1080
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "onering",
      "server": "cover.example.com",
      "server_port": 443,
      "uuid": "00000000-0000-4000-8000-000000000001",
      "tls": {
        "enabled": true,
        "server_name": "onering:origin.example.com:cover.example.com",
        "utls": {
          "enabled": true,
          "fingerprint": "chrome"
        }
      },
      "transport": {
        "type": "ws",
        "path": "/ws"
      }
    }
  ]
}
```

The WebSocket Host defaults to the origin. An explicit `transport.headers.Host`
(case-insensitive) overrides that default. The TCP dial destination is still
`server:server_port`; the marker does not redirect the dial automatically.
Use matching cover names in `server` and the marker.

## Wire behavior and security

- Outer TLS SNI and certificate hostname verification use the origin.
- Private extension `0xff00` carries the cover in SNI-list encoding.
- Extension order: `ff00 0000 000a 000b 000d 002b 0033 0010 0017 0023`.
- Cipher order: `1301 1303 1302 c02b c02f c030 cca8`.
- Groups: X25519, P-256, P-384. Key share: X25519. ALPN: `http/1.1`.

Neither name is hidden or encrypted. This is not ECH. The cover is in the
private extension; the origin is in the ordinary SNI extension. Successful
routing still depends on your server/CDN configuration.

Certificate verification stays enabled by default. This port does not copy
the original binary's unconditional certificate-verification bypass. Existing
sing-box certificate trust and public-key pinning behavior stays intact;
explicit `insecure: true` still disables normal verification. Leave it unset.

OneRing requires the Go TLS engine with `utls.enabled: true` and a binary built
with `with_utls`. It rejects `disable_sni`, Reality, ECH, custom cipher suites,
custom curve preferences, and explicit TLS versions outside 1.2/1.3. The
fingerprint name must be recognized by sing-box, but OneRing replaces its
handshake profile with the fixed profile above. OneRing always offers HTTP/1.1.
The marker is handled by the shared uTLS client; WebSocket adds Host defaulting.
Other transports are not covered by the integration tests.

## Build and verification

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags with_utls \
  -ldflags '-checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.14.7-onering.1 -s -w' \
  -o sing-box-onering-linux-amd64 ./cmd/sing-box
./sing-box-onering-linux-amd64 version
./sing-box-onering-linux-amd64 check -c config.json
```

This focused build includes uTLS, not every optional official-release feature.
The linker option follows upstream `release/LDFLAGS`.

```sh
go test -tags with_utls ./common/tls ./transport/v2raywebsocket -count=1
go vet -tags with_utls ./common/tls ./transport/v2raywebsocket
go test ./common/tls ./transport/v2raywebsocket -count=1
```

Tests use local listeners only. They check parsing, cloned config state, raw
ClientHello bytes, TLS 1.2/1.3, trusted/untrusted certificates, wrong hostnames,
conflicting options, WebSocket Host defaults and overrides, unchanged dial
address, data echo, and early data. No live CDN interoperability test is implied.
