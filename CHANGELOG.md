# Changelog

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.

## [1.1.2] - 2026-12-31

### Changed

- The add-on display name now reads "Crimson Socks" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title.

### Added

- A credential hosts setting (`upstreamAuthHosts`) names the PAC or system proxies that can receive the proxy credentials.
- The stream details, API and JSON export show a notice when data or credentials are held back.

### Fixed

- The options page is at most 520 px wide under the real ZAP look and feel. It was 615 px and did not fit the 528 px options window.
- The options pages fit the options window. Long text wraps.
- The HAR export reports the installed add-on version.
- The empty stream table text shows as formatted text, not as HTML source.
- The tab icon is 16x16, as for the other add-ons.
- A full capture limit removes old data from the largest streams. New streams keep their capture.
- Slow UDP destinations no longer delay TCP connections. UDP datagrams keep their order, and a closed upstream association is opened again.
- PAC and system proxy modes can authenticate to the listed proxies.
- A running non-loopback server stops if authentication is turned off.
- A chunked or close-delimited body over 10 MiB, or a very large `Content-Length`, no longer ends HTTP capture.
- The HTTP tab keeps exchanges when the History queue is full. History IDs from an old ZAP session are not used.
- Replay in Protected mode checks the scope with the target name.
- HAR export marks a binary request body with `_encoding`, and keeps a cut text body as text.
- TLS interception sends a TLS close_notify when the client half-closes instead of a raw TCP FIN, so HTTP/2 streams close cleanly instead of ending in a `decode_error` alert.
- TLS interception sends the TCP FIN after the close_notify, so a peer that waits for the FIN can close the connection.
- PCAP export works for a stream that has only capture chunks. Removed or unrecorded data shows as missing TCP segments.
- PCAP export no longer writes UDP data as TCP packets.
- The add-on sees when the upstream SOCKS5 proxy closes the control connection of a UDP association.
- A UDP DNS lookup cannot run on a network thread.
- Text protocols such as SMTP no longer show the "HTTP capture stopped" notice.

## [1.1.1] - 2026-12-30

### Fixed

- TLS interception works. The add-on now finds the network extension, can call the certificate service and can open the leaf key store.
- HTTP/2 is captured also when the upstream handshake is slow. Sites with only HTTP/1.1 work when the client offers HTTP/2.
- TLS interception works through an HTTPS upstream proxy.
- System and custom CA trust modes now check the host name.
- UDP relay reaches remote hosts with the default bind address. It accepts datagrams only from the SOCKS client and from known targets.
- UDP uses a route for each destination and no longer goes direct after a route error. Datagrams over 2048 bytes are not cut.
- Request and response pairs stay correct after large messages and unknown methods. Chunk framing is removed from bodies.
- Stored HTTP, WebSocket, UDP and chunk data count against the total capture limit.
- HTTP/2 accepts large header blocks and limits the number of streams.
- A failed PAC or system proxy lookup no longer goes direct. PAC lookup does not block network threads.
- Global upstream credentials are not sent to other proxies.
- The server refuses a non-loopback bind without authentication, also from automation and profiles.
- The API keeps `tlsMode` and `route` of host rules. `testUpstream` needs a `host`.
- IP targets get an IP subject name. Unencrypted PEM and PKCS#12 client certificates work.
- History is written on a separate thread. A session change removes old History links.
- Replay, probe and upstream test follow ZAP Safe and Protected mode.
- Smaller fixes: authentication block time, needless restarts, host rule letter case, `MITM` rules, SNI rules, TLS 1.3 minimum, HAR text encoding and query redaction, custom DNS reply checks, README.

## [1.1.0] - 2026-12-29

### Fixed

- Fixed SOCKS5 handshake never reading from accepted sockets (`AUTO_READ` disabled without `read()` calls).
- Fixed RFC 1929 username/password authentication never installing `Socks5PasswordAuthRequestDecoder`.
- Fixed enabling the server from Options doing nothing; start/stop/restart now follows desired state and surfaces bind errors.
- Fixed global INSPECT mode ignoring TLS interception and misleading `INSPECT_TLS` labels before TLS is seen.
- Fixed TLS MITM pipeline (ClientHello delivery to the SSL handler, read continuation, upstream SNI host/port, fragmented TCP header handling, handshake metadata, visible failures).
- Wired HTTP/1.x reassembly into InspectionPipeline when Feed History is enabled; paired requests/responses published as `HistoryReference.TYPE_PROXIED` with proper absolute request URI, chunked/close-delimited/HEAD/keep-alive support.
- Replaced pre-formatted StringBuffer capture with bounded raw byte buffers and continuous lazy hex formatting; continuous offsets; aggregate capture/session eviction; capture no longer formatted on I/O threads.
- Moved session history out of the Swing table into SocksServer so headless/API runs work; closed sessions remain fetchable; API no longer races with EDT.
- Fixed Clear semantics: Clear History keeps active streams visible; Disconnect All closes active channels and clears; server clear closes channels.
- Fixed detail views never refreshing for selected active streams; added coalesced live refresh, typed column sorting, filter/state filter, and selection preservation.
- Fixed host-rule draft/save/cancel behavior (live mutations before Save), matchedRule never recorded, unanchored regex surprises, HostRule compilation race, and dialog input loss on validation errors.
- Fixed blocking DNS on the event loop; added async resolver pool and proper SOCKS failure status mapping and BND.ADDR handling.
- Fixed half-close truncation and channel/error handling for relay and inspection; ERROR state and messages are now recorded; idle/handshake/connect timeouts added.
- Hardened credentials: obfuscated storage, non-empty validation, timing-safe comparisons, per-IP auth failure rate limiting, no username logging.
- Hardened CA/cert provider: eager initialization, retry, availability/error surfaced to UI/API, reset on unload, SNI validation, cleanup; fixed initialization during unload.
- Fixed API contract: optional params declared optional, consistent status keys, typed id errors, path/extension/overwrite safety, more views/actions.
- Fixed build drift: consolidated Gradle config, wired `apiClientGen`, removed build-time network JAR requirement, raised network add-on minimum to >= 0.27.0, added JUnit 5 tests.
- Fixed Help anchors/context help and updated README/CHANGELOG/help to match actual behavior and limitations.

### UI/usability follow-up

- Main panel: separate filter row with Reset, empty-state cards, selection preservation during filtering, localized filter matching, filter refresh on state/mode changes, visible paused status, contextual export menu enablement, extension auto-append on export, onboarding copy now copies snippet instead of HTML.
- HTTP tab: exchange selector with separate Request/Response panes and copy buttons; follows latest exchange unless earlier exchange is selected.
- Hex/Text viewers: 32 KiB paging with Prev/Next and page info, cross-page Find, Follow tail toggle, scroll/caret preservation on live updates, full-capture Copy/Export, runtime theme updates.
- Options: wrapping hints, tooltips, upstream password show toggle, theme-aware warning colours, settings-scope hint, scroll reset on open.
- Host Rules: selection-aware button enabling, duplicate-name validation, two-row toolbar, import append/replace prompt, export extension handling, wrapped semantics hint and tooltips.

### Ease-of-use follow-up

- Default inspection mode changed to Inspect so captures work out of the box (TLS remains off by default); existing saved configurations are unchanged.
- Added quick Capture mode selector and TLS MITM checkbox in the panel status row for switching new connections without opening Options; TLS disables itself with an explanation when ZAP CA is unavailable.
- Added Settings menu in the toolbar to jump directly to CrimsonSocks Options, Host Rules, or Export ZAP CA.
- Onboarding Summary now includes direct Options, Host Rules and Export ZAP CA buttons and a working Copy connection snippet button.
- Filter field clears with Escape; Reset button reuses the same action.
- Status row shows a shorter listening summary (mode/TLS live in the quick controls).
- Bind failures translate common causes into actionable messages (port already in use, permission denied).
- Host Rules duplicate names prevented; selection-aware buttons; import append/replace prompt; wrapped hints and tooltips.
- Paged Hex/Text viewers with Follow tail, cross-page Find, preserved scroll on live updates, runtime theme refresh.
- HTTP exchange viewer with request/response panes and copy buttons; tab titles show exchange/capture counts.
- Options: upstream password Show toggle, wrapping hints/tooltips, theme-aware warning colours, scroll reset.

### Workflow follow-up

- HTTP exchange viewer and row context menu now include **Open in History** and **Send to Requester** actions for exchanges published to ZAP History (enabled only when a History ID exists).
- Row context menu can add an exact-match host rule at the top of the list in one click: **Always inspect this host**, **Pass through this host**, or open **Manage host rules**.
- UI state persistence (`<zapHome>/crimsonsocks/ui-state.xml`): split-pane divider, table column order/widths, text/state filters, selected detail tab, and last export directories for panel, CA export and host-rule import/export.
- Added merge-based atomic UI state writes so multiple panels save different keys safely.

### Feature additions (follow-up)

- **PCAP export**: selected stream or all streams from the Export menu and row context menu; API `exportStream` supports `format=pcap`. Reconstructs Ethernet/IPv4 or IPv6/TCP packets (SYN/data/FIN, sequence numbers, checksums) from captured payloads so Wireshark Follow TCP Stream works.
- **Upstream connectivity testing**: Options > Upstream proxy chaining now has a test target host/port and background **Test** button for Direct, HTTP CONNECT (Basic auth) and SOCKS5 (RFC 1929) routes, showing elapsed time and actionable errors.
- **HTTP/2 reassembly**: TLS MITM negotiates ALPN (h2/http1.1) symmetrically; HTTP/2 frames + HPACK are reassembled per stream into HTTP/1.1-style request/response pairs for History, HTTP tab, HAR and API; ALPN mismatch is reported and closes the stream cleanly.
- **WebSocket reassembly**: detects HTTP/1.1 Upgrade/101, unmasks client frames, reassembles fragmented text/binary messages and records control frames; new WebSocket tab with message table, Auto/Text/Hex payload preview and copy; API view `webSocketMessages` and JSON/API message counts.
- HTTP tab now available even when Feed History is disabled (exchanges still recorded on the session without creating History entries).

### Hardened-network capabilities (items 1-8)

- **TLS policy**: per-rule TLS modes (default/MITM/no-MITM) and SNI-based MITM bypass; configurable upstream trust (trust-all/system/custom CA); mTLS client certificate/key (PEM PKCS#8 or PKCS#12); SNI override; ALPN mode and TLS min/max versions; STARTTLS mid-stream interception.
- **Enterprise proxy auth & discovery**: Basic, NTLMv2 and Negotiate/Kerberos (SPNEGO) proxy authentication; HTTPS CONNECT proxy as first hop; system proxy and PAC discovery; multi-hop upstream chains; per-rule route overrides; route health cache.
- **DNS layer**: system/upstream/custom DNS; custom UDP, TCP, DoT and DoH servers; static host overrides; timeout; Happy Eyeballs staggered all-address connection attempts.
- **Replay/probe**: HTTP replay through the selected route/TLS policy from the HTTP tab; connectivity probe dialog and API `probe` / `testUpstream`; TLS/ALPN/certificate metadata.
- **UDP/QUIC**: UDP datagram capture and PCAP UDP export; QUIC detection; upstream SOCKS5 UDP ASSOCIATE chaining; UDP blocked rather than leaked direct when route cannot carry UDP.
- **Protocol coverage**: HTTP/2 WebSocket extended CONNECT (RFC 8441), HTTP/2 trailers/gRPC headers preserved, protocol fingerprinting (SSH/SMTP/IMAP/POP3/SMB/RDP/PostgreSQL/Redis/LDAP/QUIC), protocol details in summary/API/audit.
- **PCAP fidelity**: chunk-timestamp-faithful TCP PCAP when chunk records exist plus UDP packet generation.
- **Operations**: optional JSON-lines audit log; HAR/audit redaction with configurable regexes; portable configuration profile import/export; Automation Framework job `crimsonsocks`; UI options for all new settings, host-rule TLS/route columns/editing, replay/probe/profile menu items.

### Added

- SOCKS4/4a CONNECT support.
- SOCKS5 UDP ASSOCIATE pass-through relay (fragmented datagrams dropped).
- Upstream proxy chaining via HTTP CONNECT (Basic auth) or SOCKS5 (RFC 1929) with remote DNS.
- UI redesign: Start/Stop, Clear History, Disconnect All, Pause, Export menu, filter field/state filter, typed sorting, status/error row, context menu, onboarding instructions with copyable curl/proxychains snippet, structured Summary tab with TLS metadata, HTTP tab, Hex/Text direction viewers with find/copy/export/truncation banners, theme-aware renderer.
- Options redesign: grouped scrollable sections, dynamic field enabling, CA availability line, password show toggle, non-loopback warnings, upstream/timeout/capture/retention controls, validation, status line, overwrite-confirmed CA export with path feedback.
- Host Rules redesign: draft editing with atomic save, Edit/Duplicate/Remove/Move Up/Down/Restore Defaults/Import/Export, hostname tester, explicit action column, localized messages.
- Live session updates, per-session close, JSON/HAR/raw/hex exports, HTTP exchange text view, audit log summary per finished session.
- Tests for hex formatting, host rules, SNI parsing, HTTP reassembly and parameter validation.

## [1.0.0] - 2026-06-01

### Added

- Initial scaffold: SOCKS5 server, pass-through/inspect routing, host rules, TLS interception, HTTP reassembly, hex views, auth, API, options panels, French messages, help.
