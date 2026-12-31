# Crimson Socks

SOCKS5/SOCKS4 proxy server add-on for [ZAP](https://www.zaproxy.org/) (Zed Attack Proxy) that captures and inspects TCP traffic, optionally intercepts TLS with ZAP's root CA, reassembles HTTP/1.x into ZAP History, and supports upstream proxy chaining for restricted networks.

## Features

- **SOCKS5** (RFC 1928/1929): CONNECT and UDP ASSOCIATE, optional username/password authentication
- **SOCKS4/4a**: CONNECT including SOCKS4a hostnames (rejected when proxy auth is enabled)
- **Pass-through mode** — blind bidirectional relay with backpressure and TCP half-close propagation
- **Inspection mode** — bounded raw capture per direction with live hex/text views
- **TLS MITM** — per-host leaf certificates minted with ZAP's root CA (via the `network` add-on), with ALPN negotiation for HTTP/2 and HTTP/1.1, per-host TLS policies (MITM / no-MITM / SNI-based bypass), mTLS client certificates, configurable upstream trust (trust-all/system/custom CA), SNI override and TLS version/ALPN controls
- **HTTP/1.x and HTTP/2 integration** — paired request/response reassembly (Content-Length, chunked, close-delimited, HEAD, 1xx, keep-alive for HTTP/1.x; HPACK streams for HTTP/2) published to History/Sites as `TYPE_PROXIED`, with Open in History / Send to Requester actions and HAR export
- **WebSocket reassembly** — RFC 6455 (HTTP/1.1 Upgrade and HTTP/2 extended CONNECT) frame parsing/unmasking, fragmented message reassembly and control frames with a dedicated WebSocket tab
- **PCAP export** — reconstructed Ethernet/IPv4-IPv6/TCP/UDP PCAP files from captured payloads (chunk-timestamp-faithful when chunk data is available; UDP/QUIC datagrams preserved). Data that is no longer in memory shows as missing TCP segments
- **Upstream connectivity test** — one-click direct/HTTP CONNECT/SOCKS5 connectivity and authentication check in Options
- **Enterprise egress routing** — HTTP/HTTPS CONNECT and SOCKS5 upstream chains (`http://a:1 > socks5://b:2`), Basic/NTLMv2/Negotiate (SPNEGO/Kerberos) proxy auth, PAC/system proxy discovery, per-host rule routes, route health cache, DNS policy (system/upstream/custom UDP/TCP/DoT/DoH, static hosts, Happy Eyeballs), upstream UDP ASSOCIATE chaining
- **Host rules** — ordered full-host Java regex rules with per-rule TLS mode (default/MITM/no-MITM) and route override, test/reorder/import/export and atomic save/cancel
- **Headless API & Automation** — API works in GUI and daemon/CI modes; Automation Framework job `crimsonsocks` for start/stop/apply/profile; JSON configuration profile import/export; optional JSON-lines audit log with HAR/audit redaction
- **UI** — start/stop/disconnect/pause toolbar, Settings menu for Options/Host Rules/CA export, quick Capture mode and TLS toggles, filter row with reset/Escape, empty states, filterable typed-sort table, structured Summary with onboarding actions, HTTP exchange viewer with History/Requester actions, paged Hex/Text per-direction tabs with find/follow-tail, persistent split/columns/filter/tab/export-dir state, JSON/HAR/raw/hex exports

## Requirements

- ZAP 2.17.0 or later
- The `network` add-on **>= 0.27.0** (TLS interception / ZAP CA service)

## Building

```bash
./gradlew jarZapAddOn
```

Produces `build/zapAddOn/bin/crimsonsocks-beta-1.1.2.zap`.

Run tests with:

```bash
./gradlew test
```

## Usage

1. Download the `.zap` file from the [releases page](https://github.com/crimsonwall/CrimsonSocks/releases) and load it in ZAP via **File > Load Add-on File...**
2. Configure via **Tools → Options → Crimson Socks** (and **Host Rules**)
3. Click **Start** in the Crimson Socks panel (or enable the server in Options and save)
4. Point your application at `127.0.0.1:1080` (SOCKS5/SOCKS4/UDP)
5. View captured streams in the Crimson Socks panel (**View → Show Tab → Crimson Socks**)

Example with curl:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://target.example/
# with authentication:
curl --socks5-hostname --proxy-user alice:secret 127.0.0.1:1080 https://target.example/
```

Use `--socks5-hostname` (not `--socks5`) so DNS is resolved by the proxy/upstream. For proxychains: `socks5 127.0.0.1 1080 [user pass]`.

## Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| Enabled | Off | Desired server state (Start/Stop in the panel or Options) |
| Bind Address | 127.0.0.1 | Non-loopback binds require authentication and show a warning |
| Port | 1080 | TCP port number |
| Authentication | None | None or Username/Password (RFC 1929); credentials stored obfuscated |
| Inspection Mode | Inspect | Pass-through or Inspect (also switchable from the panel status row; applies to new connections) |
| TLS Interception | Off | MITM with ZAP's root CA (requires `network` add-on; also toggleable from the panel status row) |
| Feed History | On | Publish reassembled HTTP/1.x pairs to ZAP History/Sites |
| Max Capture | 1 MiB / direction | Raw bytes captured per direction per stream (0 disables) |
| Max Total Capture | 64 MiB | Aggregate captured memory limit; oldest closed sessions evicted first |
| Max Sessions | 2000 | Retained session history rows |
| Upstream | Direct | Direct, HTTP CONNECT, or SOCKS5 upstream with optional credentials |
| Credential hosts | Empty | PAC and system discovery send the proxy credentials only to these `host` or `host:port` entries (and to the configured proxy host and port) |
| Timeouts | 10s handshake/connect, idle off | Applied to new connections |

### Host rules

Rules are evaluated in order; the first enabled rule whose Java regex matches the **entire** destination host wins. If none match, the global inspection mode applies. Use `.*` for substring matching (e.g. `.*\.example\.com`). The default rule inspects loopback destinations.

## API

Prefix `crimsonsocks`.

- **Views:** `status` (includes route health), `streams` (optional `offset`, `count`), `stream` (`id`), `streamCount`, `streamCapture` (`id`, optional `direction`, `format`), `hostRules`, `webSocketMessages` (`id`)
- **Actions:** `start`, `stop`, `clearStreams`/`disconnectAll`, `clearHistory`, `closeStream` (`id`), `setInspectionMode`, `setTlsInterception`, `setFeedHistory`, `setHostRules`, `exportCaCert`, `exportStream` (raw/hex/text/pcap), `testUpstream` (host, optional port), `probe` (host, port, optional tls/route), `exportProfile`/`importProfile` (path inside ZAP home, `.json`)

`status` always contains: `running`, `enabled`, `bindAddress`, `port`, `activeStreams`, `totalStreams`, `inspectionMode`, `tlsInterception`, `tlsAvailable`, `tlsError`, `feedHistory`, `upstreamMode`, `lastError`.

## Limitations

- SOCKS5 `BIND` is rejected with `COMMAND_UNSUPPORTED`.
- UDP ASSOCIATE datagrams are captured but not decrypted. Fragmented UDP datagrams are dropped.
- HTTP/2 reassembly works over TLS when ALPN selects `h2`. The upstream handshake comes first. The client is offered only the protocol that the upstream selected. Cleartext h2c prior-knowledge is not decoded.
- WebSocket reassembly covers HTTP/1.1 Upgrade and HTTP/2 extended CONNECT. permessage-deflate payload decompression is not supported.
- PCAP export synthesizes TCP packets from captured payloads (decrypted plaintext for TLS-intercepted streams), not raw wire packets; packet boundaries/timestamps are reconstructed.
- Upstream TLS supports trust-all/system/custom CA and client certificates (PEM PKCS#8 or PKCS#12).
- PAC support uses a JS engine when available; otherwise the first proxy directive is used (not full PAC semantics).
- NTLMv2 is implemented natively; Negotiate relies on an available Kerberos/SPNEGO ticket cache.
- HTTPS proxy hops are supported as the first hop only; multi-hop chains use HTTP/SOCKS5 after the first hop.
- UDP chaining is supported through a single upstream SOCKS5 hop; UDP is blocked (not leaked direct) when the selected route cannot carry UDP.
- STARTTLS interception upgrades mid-stream TLS.
- A TLS handshake error marks the stream `ERROR` and closes it. If no certificate can be made, the stream is relayed without interception and is labelled `TLS (not intercepted)`.
- System and custom CA trust modes check the server host name.
- Global upstream credentials are sent only to the configured upstream host and port, and to the listed credential hosts for PAC or system proxies. The stream details show a notice when the credentials are held back. The automation job uses `upstreamAuthHosts`.
- When the total capture limit is full, the add-on removes old data from the streams that hold the most.
- An HTTP/1.x message body over 10 MiB is not recorded. Later messages on the connection are still captured.
- If system proxy or PAC lookup fails, the connection fails. It does not go direct.

## Security Notes

- Binds to `127.0.0.1` by default. Binding to a non-loopback address without authentication is rejected. A running non-loopback server that loses authentication stops; binding to a non-loopback address with authentication is allowed with a warning.
- ZAP's CA private key is never exposed or written by Crimson Socks; only per-host leaf certs are minted in memory via the network add-on. SNI is validated before cert minting.
- Proxy passwords are obfuscated (not encrypted) in ZAP config, never logged. Failed SOCKS5 auth attempts are rate-limited per source IP.
- Capture memory is bounded per direction, per session count and globally.
- API export actions only allow new files inside ZAP home; CA exports require `.pem/.crt/.cer`.

## License

Apache License, Version 2.0
