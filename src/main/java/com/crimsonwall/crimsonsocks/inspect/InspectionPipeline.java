/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonsocks.inspect;

import com.crimsonwall.crimsonsocks.cert.ZapCertProvider;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.config.HostRule;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import io.netty.channel.socket.SocketChannel;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLSession;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Taps relayed bytes for raw capture, optional TLS MITM interception and optional HTTP reassembly
 * into ZAP History. Uses read-driven backpressure and supports TCP half-close.
 */
public class InspectionPipeline {

    private static final Logger LOGGER = LogManager.getLogger(InspectionPipeline.class);

    private InspectionPipeline() {
    }

    public static void install(Channel clientChannel, Channel upstreamChannel,
            StreamSession session, SocksServer server, CrimsonSocksParam param) {
        clientChannel.config().setAutoRead(false);
        upstreamChannel.config().setAutoRead(false);

        int idleMs = param.getIdleTimeoutMs();
        if (idleMs > 0) {
            if (clientChannel.pipeline().get("idleTimeout") == null) {
                clientChannel.pipeline().addLast("idleTimeout",
                        new IdleStateHandler(0, 0, idleMs, TimeUnit.MILLISECONDS));
            }
            if (upstreamChannel.pipeline().get("idleTimeout") == null) {
                upstreamChannel.pipeline().addLast("idleTimeout",
                        new IdleStateHandler(0, 0, idleMs, TimeUnit.MILLISECONDS));
            }
        }

        InspectionState state = new InspectionState(
                clientChannel, upstreamChannel, session, server, param);
        clientChannel.pipeline().addLast("inspectClient",
                new InspectionHandler(state, true));
        upstreamChannel.pipeline().addLast("inspectUpstream",
                new InspectionHandler(state, false));

        clientChannel.read();
        upstreamChannel.read();
    }

    /** Shared state for both directions of one inspected stream. */
    private static final class InspectionState {
        final Channel client;
        final Channel upstream;
        final StreamSession session;
        final SocksServer server;
        final CrimsonSocksParam param;
        final AtomicBoolean closed = new AtomicBoolean(false);
        final AtomicBoolean clientInputClosed = new AtomicBoolean(false);
        final AtomicBoolean upstreamInputClosed = new AtomicBoolean(false);
        final String host;
        volatile HttpReassembler http1Reassembler;
        volatile Http2Reassembler http2Reassembler;
        volatile WebSocketReassembler webSocketReassembler;
        volatile boolean tlsActive;
        volatile boolean http2Active;

        InspectionState(Channel client, Channel upstream, StreamSession session,
                SocksServer server, CrimsonSocksParam param) {
            this.client = client;
            this.upstream = upstream;
            this.session = session;
            this.server = server;
            this.param = param;
            this.host = session.getTarget() != null
                    ? session.getTarget().getHostString() : "unknown";
            this.http1Reassembler = new HttpReassembler(host, this::onHttp1Exchange);
            this.http1Reassembler.setNoticeListener(session::addNotice);
        }

        /** A rule overrides the global TLS interception setting. */
        boolean wantsMitm() {
            String policy = session.getTlsPolicy();
            if (HostRule.TLS_NO_MITM.equals(policy)) {
                return false;
            }
            return param.isTlsInterception() || HostRule.TLS_MITM.equals(policy);
        }

        private String scheme() {
            return tlsActive ? "https" : "http";
        }

        void activateHttp2() {
            if (http2Active) {
                return;
            }
            http2Active = true;
            http1Reassembler = null;
            http2Reassembler = new Http2Reassembler(
                    this::onHttp2Exchange, this::onWebSocketMessage);
            session.setDetectedProtocol("HTTP/2");
        }

        private void sessionChanged() {
            if (server != null) {
                server.updateSession(session);
            }
        }

        void onHttp2Exchange(byte[] request, byte[] response) {
            HistoryPublisher.publish(request, response, host, scheme(), session,
                    param.isFeedHistory(), this::sessionChanged);
        }

        void onHttp1Exchange(byte[] request, byte[] response) {
            if (WebSocketReassembler.isUpgrade(request, response)) {
                HttpReassembler h1 = http1Reassembler;
                byte[] leftoverRequest = h1 != null ? h1.stopAndDrainRequest() : new byte[0];
                byte[] leftoverResponse = h1 != null ? h1.stopAndDrainResponse() : new byte[0];
                http1Reassembler = null;
                WebSocketReassembler ws = new WebSocketReassembler(this::onWebSocketMessage);
                webSocketReassembler = ws;
                session.setDetectedProtocol("WebSocket");
                HistoryPublisher.publish(request, response, host, scheme(), session,
                        param.isFeedHistory(), this::sessionChanged);
                if (leftoverRequest.length > 0) {
                    ws.feedRequestBytes(leftoverRequest, 0, leftoverRequest.length);
                }
                if (leftoverResponse.length > 0) {
                    ws.feedResponseBytes(leftoverResponse, 0, leftoverResponse.length);
                }
                return;
            }
            session.setDetectedProtocol(http2Active ? "HTTP/2" : (tlsActive ? "HTTP/TLS" : "HTTP"));
            HistoryPublisher.publish(request, response, host, scheme(), session,
                    param.isFeedHistory(), this::sessionChanged);
        }

        void onWebSocketMessage(boolean clientToServer, String type, byte[] payload,
                boolean control) {
            if ("HTTP/2".equals(session.getDetectedProtocol())) {
                session.setDetectedProtocol("HTTP/2 WebSocket");
            }
            session.addWebSocketMessage(clientToServer, type, payload, control);
            if (server != null) {
                server.updateSession(session);
            }
        }

        void feedHttp(boolean clientSide, byte[] data, int offset, int length) {
            WebSocketReassembler ws = webSocketReassembler;
            if (ws != null) {
                if (clientSide) {
                    ws.feedRequestBytes(data, offset, length);
                } else {
                    ws.feedResponseBytes(data, offset, length);
                }
                return;
            }
            if (http2Active) {
                Http2Reassembler h2 = http2Reassembler;
                if (h2 != null) {
                    if (clientSide) {
                        h2.feedRequestBytes(data, offset, length);
                    } else {
                        h2.feedResponseBytes(data, offset, length);
                    }
                }
                return;
            }
            HttpReassembler r = http1Reassembler;
            if (r == null) {
                return;
            }
            if (clientSide) {
                r.feedRequestBytes(data, offset, length);
            } else {
                r.feedResponseBytes(data, offset, length);
            }
        }

        private void flushReassemblers() {
            HttpReassembler h1 = http1Reassembler;
            if (h1 != null) {
                try {
                    h1.onStreamClosed();
                } catch (RuntimeException e) {
                    LOGGER.debug("Error flushing HTTP reassembler", e);
                }
            }
            Http2Reassembler h2 = http2Reassembler;
            if (h2 != null) {
                try {
                    h2.onStreamClosed();
                } catch (RuntimeException e) {
                    LOGGER.debug("Error flushing HTTP/2 reassembler", e);
                }
            }
            WebSocketReassembler ws = webSocketReassembler;
            if (ws != null) {
                try {
                    ws.onStreamClosed();
                } catch (RuntimeException e) {
                    LOGGER.debug("Error flushing WebSocket reassembler", e);
                }
            }
        }

        void fail(String message) {
            finish(StreamSession.State.ERROR, message);
        }

        void fullClose() {
            finish(StreamSession.State.CLOSED, null);
        }

        void inputShutdown(boolean clientSide, Channel peer) {
            if (closed.get()) {
                return;
            }
            if (clientSide) {
                clientInputClosed.set(true);
            } else {
                upstreamInputClosed.set(true);
            }
            if (peer instanceof SocketChannel && peer.isActive()) {
                SslHandler ssl = null;
                if (tlsActive) {
                    String name = clientSide ? "sslClient" : "sslServer";
                    if (peer.pipeline().get(name) instanceof SslHandler handler) {
                        ssl = handler;
                    }
                }
                if (ssl != null) {
                    // Send a TLS close_notify first. Then send the TCP FIN.
                    // A peer can wait for the FIN before it closes.
                    ssl.closeOutbound()
                            .addListener(f -> ((SocketChannel) peer).shutdownOutput());
                } else {
                    ((SocketChannel) peer).shutdownOutput();
                }
            } else {
                fullClose();
                return;
            }
            if (clientInputClosed.get() && upstreamInputClosed.get()) {
                finish(StreamSession.State.CLOSED, null);
            }
        }

        void finish(StreamSession.State state, String error) {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            flushReassemblers();
            if (server != null) {
                server.finishSession(session, state, error);
            } else {
                session.finish(state, error);
            }
            if (client.isActive()) {
                client.close();
            }
            if (upstream.isActive()) {
                upstream.close();
            }
        }

        void updateSessionPeriodically(AtomicLong counter) {
            if (server != null && counter.incrementAndGet() % 16 == 0) {
                server.updateSession(session);
            }
        }
    }

    /** Per-direction inspection handler. */
    private static final class InspectionHandler extends ChannelInboundHandlerAdapter {
        private enum SniffState {
            UNDECIDED,
            RAW,
            WAIT_UPSTREAM,
            TLS
        }

        private static final int MAX_HELD_BYTES = 64 * 1024;

        private final InspectionState state;
        private final boolean isClientSide;
        private final AtomicLong updateCounter = new AtomicLong(0);
        private final ByteArrayOutputStream sniffBuffer = new ByteArrayOutputStream();
        private SniffState sniffState;

        InspectionHandler(InspectionState state, boolean isClientSide) {
            this.state = state;
            this.isClientSide = isClientSide;
            this.sniffState = isClientSide && state.wantsMitm()
                    ? SniffState.UNDECIDED : SniffState.RAW;
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof ByteBuf)) {
                ctx.fireChannelRead(msg);
                if (ctx.channel().isActive()) {
                    ctx.channel().read();
                }
                return;
            }
            ByteBuf buf = (ByteBuf) msg;
            if (state.closed.get()) {
                buf.release();
                return;
            }
            if (sniffState == SniffState.UNDECIDED) {
                handleSniffing(ctx, buf);
                return;
            }
            if (sniffState == SniffState.WAIT_UPSTREAM) {
                if (sniffBuffer.size() + buf.readableBytes() > MAX_HELD_BYTES) {
                    buf.release();
                    state.fail("Too much client data before the TLS handshake");
                    return;
                }
                byte[] held = new byte[buf.readableBytes()];
                buf.readBytes(held);
                buf.release();
                sniffBuffer.writeBytes(held);
                return;
            }
            if (isClientSide && sniffState == SniffState.RAW && !state.tlsActive
                    && state.wantsMitm()
                    && buf.isReadable() && buf.getUnsignedByte(buf.readerIndex()) == 22) {
                sniffState = SniffState.UNDECIDED;
                sniffBuffer.reset();
                handleSniffing(ctx, buf);
                return;
            }
            processData(ctx, buf);
        }

        private void handleSniffing(ChannelHandlerContext ctx, ByteBuf buf) {
            byte[] bytes = new byte[buf.readableBytes()];
            buf.readBytes(bytes);
            buf.release();
            sniffBuffer.write(bytes, 0, bytes.length);
            byte[] data = sniffBuffer.toByteArray();
            if (data.length == 0) {
                if (ctx.channel().isActive()) {
                    ctx.channel().read();
                }
                return;
            }
            if (data.length < 5) {
                int first = data[0] & 0xFF;
                if (first != 22) {
                    forwardRaw(ctx, data);
                    return;
                }
                if (data.length >= 3) {
                    int version = ((data[1] & 0xFF) << 8) | (data[2] & 0xFF);
                    if (version < 0x0300 || version > 0x0303) {
                        forwardRaw(ctx, data);
                        return;
                    }
                }
                ctx.channel().read();
                return;
            }
            if (!TlsInterceptor.looksLikeTls(data, 0, data.length)) {
                // Not a TLS handshake record; relay raw bytes.
                forwardRaw(ctx, data);
                return;
            }
            int recordLen = ((data[3] & 0xFF) << 8) | (data[4] & 0xFF);
            if (recordLen <= 0 || recordLen > 18432) {
                forwardRaw(ctx, data);
                return;
            }
            int needed = 5 + recordLen;
            if (data.length < needed) {
                if (data.length >= 64 * 1024) {
                    forwardRaw(ctx, data);
                } else {
                    ctx.channel().read();
                }
                return;
            }
            byte[] record = new byte[needed];
            System.arraycopy(data, 0, record, 0, needed);
            // If there are extra bytes beyond the first record, keep them for after TLS setup.
            byte[] leftover = new byte[data.length - needed];
            if (leftover.length > 0) {
                System.arraycopy(data, needed, leftover, 0, leftover.length);
            }
            installTls(ctx, record, leftover);
        }

        private void installTls(ChannelHandlerContext ctx, byte[] clientHello, byte[] leftover) {
            String targetHost = state.session.getTarget() != null
                    ? state.session.getTarget().getHostString() : "localhost";
            String sni = TlsInterceptor.extractSni(clientHello, 0, clientHello.length);
            String hostForCert = sni != null ? sni : stripBrackets(targetHost);
            LOGGER.debug("TLS ClientHello detected for session {} (SNI={})",
                    state.session.getId(), sni);

            if (HostRule.TLS_NO_MITM.equals(state.session.getTlsPolicy())) {
                state.session.setDetectedProtocol("TLS (MITM disabled by rule)");
                forwardRaw(ctx, concat(clientHello, leftover));
                return;
            }
            if (sni != null && state.server != null) {
                SocksServer.Routing sniRouting = state.server.resolveRouting(sni);
                // Only a matching rule overrides the decision for the target address.
                if (sniRouting.getRuleName() != null
                        && (sniRouting.getMode() == StreamSession.Mode.PASS_THROUGH
                                || HostRule.TLS_NO_MITM.equals(sniRouting.getTlsMode()))) {
                    state.session.setDetectedProtocol("TLS (MITM bypassed for SNI)");
                    forwardRaw(ctx, concat(clientHello, leftover));
                    return;
                }
            }

            ZapCertProvider provider = ZapCertProvider.getInstance();
            provider.configureClientTls(state.param);
            if (!provider.isAvailable() && !provider.initialize()) {
                LOGGER.debug("TLS interception unavailable ({}); relaying raw", provider.getLastError());
                state.session.setDetectedProtocol("TLS (not intercepted)");
                forwardRaw(ctx, concat(clientHello, leftover));
                return;
            }
            List<String> offeredAlpn = TlsInterceptor.extractAlpn(
                    clientHello, 0, clientHello.length);
            List<String> alpnProtocols = chooseAlpnProtocols(
                    offeredAlpn, state.param.getTlsAlpnMode());
            // Mint the certificate now. A failure still lets us relay the raw bytes.
            SslContext probeCtx = provider.getServerSslContext(hostForCert);
            SslContext clientCtx = provider.getClientSslContext(alpnProtocols);
            if (probeCtx == null || clientCtx == null) {
                LOGGER.debug("Could not create SSL contexts; relaying raw");
                state.session.setDetectedProtocol("TLS (not intercepted)");
                forwardRaw(ctx, concat(clientHello, leftover));
                return;
            }

            try {
                int targetPort = state.session.getTarget() != null
                        ? state.session.getTarget().getPort() : 443;
                String upstreamHost = state.param.getUpstreamSniOverride();
                if (upstreamHost == null || upstreamHost.isEmpty()) {
                    upstreamHost = hostForCert;
                }
                SslHandler clientSsl = provider.newClientHandler(
                        clientCtx, state.upstream.alloc(), upstreamHost, targetPort);
                int timeout = Math.max(500, state.param.getHandshakeTimeoutMs());
                clientSsl.setHandshakeTimeoutMillis(timeout);

                // Hold client bytes until the upstream handshake selects the protocol.
                sniffState = SniffState.WAIT_UPSTREAM;
                sniffBuffer.reset();
                sniffBuffer.writeBytes(concat(clientHello, leftover));
                state.tlsActive = true;
                state.session.setMode(StreamSession.Mode.INSPECT_TLS);
                if (sni != null) {
                    state.session.setTlsSni(sni);
                }
                HttpReassembler http1 = state.http1Reassembler;
                if (http1 != null) {
                    http1.setScheme("https");
                }
                state.session.setDetectedProtocol("TLS");

                clientSsl.handshakeFuture().addListener(f -> {
                    if (f.isSuccess()) {
                        startClientTls(provider, hostForCert, clientSsl, timeout, sni);
                    } else {
                        state.fail("Upstream TLS handshake failed: " + describeCause(f.cause()));
                    }
                });
                // The TLS handler must be nearest to the socket, but behind any proxy TLS layer.
                if (state.upstream.pipeline().get("proxySsl") != null) {
                    state.upstream.pipeline().addAfter("proxySsl", "sslClient", clientSsl);
                } else {
                    state.upstream.pipeline().addFirst("sslClient", clientSsl);
                }
                state.upstream.config().setAutoRead(true);
                state.server.updateSession(state.session);
            } catch (RuntimeException e) {
                LOGGER.warn("Failed to install TLS MITM for session {}: {}",
                        state.session.getId(), e.toString());
                state.fail("TLS interception failed: " + describeCause(e));
            }
        }

        /** Starts the client handshake and offers only the protocol that upstream selected. */
        private void startClientTls(ZapCertProvider provider, String hostForCert,
                SslHandler clientSsl, int timeout, String sni) {
            if (state.closed.get()) {
                return;
            }
            try {
                state.upstream.config().setAutoRead(false);
                String selected = clientSsl.engine().getApplicationProtocol();
                SslContext serverCtx = provider.getServerSslContext(hostForCert,
                        selected == null || selected.isEmpty()
                                ? Collections.emptyList()
                                : Collections.singletonList(selected));
                if (serverCtx == null) {
                    state.fail("TLS certificate unavailable: " + provider.getLastError());
                    return;
                }
                SslHandler serverSsl = serverCtx.newHandler(state.client.alloc());
                serverSsl.setHandshakeTimeoutMillis(timeout);
                // Activate HTTP/2 before the first client byte reaches the parser.
                if ("h2".equals(selected)) {
                    state.activateHttp2();
                }
                serverSsl.handshakeFuture().addListener(f -> {
                    if (f.isSuccess()) {
                        onHandshakeComplete(serverSsl, clientSsl, sni);
                    } else {
                        state.fail("TLS handshake failed: " + describeCause(f.cause()));
                    }
                });
                state.client.pipeline().addFirst("sslServer", serverSsl);
                byte[] held = sniffBuffer.toByteArray();
                sniffBuffer.reset();
                sniffState = SniffState.TLS;
                state.client.config().setAutoRead(true);
                // Feed the held bytes through the pipeline head, then let sslServer flush.
                state.client.pipeline().fireChannelRead(Unpooled.wrappedBuffer(held));
                state.client.pipeline().fireChannelReadComplete();
                state.server.updateSession(state.session);
            } catch (RuntimeException e) {
                LOGGER.warn("Failed to start client TLS for session {}: {}",
                        state.session.getId(), e.toString());
                state.fail("TLS interception failed: " + describeCause(e));
            }
        }

        private static List<String> chooseAlpnProtocols(List<String> offered, String mode) {
            if (offered == null || offered.isEmpty()) {
                return Collections.emptyList();
            }
            boolean h2 = offered.contains("h2") && !"HTTP1_1".equals(mode);
            boolean h1 = offered.contains("http/1.1") && !(h2 && "HTTP2".equals(mode));
            if (h2 && h1) {
                return Arrays.asList("h2", "http/1.1");
            }
            if (h2) {
                return Collections.singletonList("h2");
            }
            return h1 ? Collections.singletonList("http/1.1") : Collections.emptyList();
        }

        private void onHandshakeComplete(SslHandler serverSsl, SslHandler clientSsl, String sni) {
            if (state.closed.get()) {
                return;
            }
            state.client.config().setAutoRead(false);
            state.upstream.config().setAutoRead(false);
            String clientProtocol = normalizeAlpn(serverSsl.engine().getApplicationProtocol());
            String upstreamProtocol = normalizeAlpn(clientSsl.engine().getApplicationProtocol());
            if (!clientProtocol.equals(upstreamProtocol)) {
                state.fail("TLS ALPN mismatch: client negotiated " + clientProtocol
                        + " but upstream negotiated " + upstreamProtocol
                        + " (upstream may not support HTTP/2)");
                return;
            }
            try {
                SSLSession sslSession = serverSsl.engine().getSession();
                state.session.setTlsProtocol(sslSession.getProtocol());
                state.session.setTlsCipher(sslSession.getCipherSuite());
                if (!clientProtocol.isEmpty() && !"http/1.1".equals(clientProtocol)) {
                    state.session.setTlsAlpn(clientProtocol);
                }
                Certificate[] certs = sslSession.getLocalCertificates();
                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                    state.session.setTlsCertSubject(
                            ((X509Certificate) certs[0]).getSubjectX500Principal().getName());
                }
            } catch (RuntimeException e) {
                LOGGER.debug("Could not read TLS session metadata", e);
            }
            if (!"h2".equals(clientProtocol)) {
                String existing = state.session.getDetectedProtocol();
                boolean plainTls = existing == null || "TCP".equals(existing)
                        || "TLS".equals(existing) || existing.startsWith("HTTP");
                if (plainTls) {
                    state.session.setDetectedProtocol("TLS");
                } else {
                    String tlsInfo = "TLS " + state.session.getTlsProtocol() + " / "
                            + state.session.getTlsCipher();
                    state.session.setProtocolDetails(tlsInfo);
                }
            }
            // Restart the read-driven loops for application data.
            if (state.client.isActive()) {
                state.client.read();
            }
            if (state.upstream.isActive()) {
                state.upstream.read();
            }
            state.server.updateSession(state.session);
        }

        private static String normalizeAlpn(String protocol) {
            if (protocol == null || protocol.isEmpty()) {
                return "http/1.1";
            }
            return protocol;
        }

        private static String describeCause(Throwable cause) {
            if (cause == null) {
                return "unknown error";
            }
            return cause.getMessage() != null ? cause.getMessage() : cause.getClass().getSimpleName();
        }

        private static String stripBrackets(String host) {
            if (host != null && host.startsWith("[") && host.endsWith("]")) {
                return host.substring(1, host.length() - 1);
            }
            return host == null ? "localhost" : host;
        }

        private void forwardRaw(ChannelHandlerContext ctx, byte[] data) {
            sniffState = SniffState.RAW;
            sniffBuffer.reset();
            processData(ctx, Unpooled.wrappedBuffer(data));
        }

        private static byte[] concat(byte[] a, byte[] b) {
            if (b == null || b.length == 0) {
                return a;
            }
            byte[] out = new byte[a.length + b.length];
            System.arraycopy(a, 0, out, 0, a.length);
            System.arraycopy(b, 0, out, a.length, b.length);
            return out;
        }

        private void processData(ChannelHandlerContext ctx, ByteBuf buf) {
            Channel self = ctx.channel();
            Channel peer = isClientSide ? state.upstream : state.client;
            int readable = buf.readableBytes();
            if (readable == 0) {
                buf.release();
                if (self.isActive()) {
                    self.read();
                }
                return;
            }
            if (!peer.isActive()) {
                buf.release();
                state.fail("Peer connection closed");
                return;
            }

            byte[] data = new byte[readable];
            buf.getBytes(buf.readerIndex(), data);

            if (isClientSide) {
                state.session.addBytesUp(readable);
                state.session.captureUp(data, 0, readable);
            } else {
                state.session.addBytesDown(readable);
                state.session.captureDown(data, 0, readable);
            }
            state.session.addCaptureChunk(isClientSide, data, 0, readable);

            state.feedHttp(isClientSide, data, 0, readable);
            if (state.session.getDetectedProtocol() == null
                    || "TCP".equals(state.session.getDetectedProtocol())) {
                ProtocolSniffer.Info info = ProtocolSniffer.detect(data);
                if (info != null) {
                    state.session.setDetectedProtocol(info.getProtocol());
                    if (!info.getDetails().isEmpty()) {
                        state.session.setProtocolDetails(info.getDetails());
                    }
                }
            }

            peer.writeAndFlush(buf).addListener(future -> {
                if (future.isSuccess()) {
                    if (self.isActive()) {
                        self.read();
                    }
                } else {
                    state.fail("Write to peer failed: "
                            + (future.cause() != null ? future.cause().getMessage() : "unknown"));
                }
            });
            state.updateSessionPeriodically(updateCounter);
        }

        private static String guessProtocol(byte[] data) {
            if (data.length == 0) {
                return "TCP";
            }
            String preview = new String(data, 0, Math.min(data.length, 16),
                    StandardCharsets.ISO_8859_1).toUpperCase(Locale.ROOT);
            if (preview.startsWith("GET ") || preview.startsWith("POST ")
                    || preview.startsWith("PUT ") || preview.startsWith("DELETE ")
                    || preview.startsWith("HEAD ") || preview.startsWith("OPTIONS ")
                    || preview.startsWith("PATCH ") || preview.startsWith("CONNECT ")
                    || preview.startsWith("TRACE ")) {
                return "HTTP";
            }
            if (preview.startsWith("SSH-")) {
                return "SSH";
            }
            return "TCP";
        }

        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
            if (evt instanceof ChannelInputShutdownEvent) {
                Channel peer = isClientSide ? state.upstream : state.client;
                state.inputShutdown(isClientSide, peer);
                return;
            }
            if (evt instanceof IdleStateEvent) {
                state.fail("Connection idle timeout");
                return;
            }
            super.userEventTriggered(ctx, evt);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            state.fullClose();
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            if (cause instanceof IOException) {
                LOGGER.debug("Inspection I/O error (clientSide={}): {}",
                        isClientSide, cause.getMessage());
            } else {
                LOGGER.warn("Inspection error (clientSide={}): {}", isClientSide, cause.toString());
            }
            state.fail("Inspection error: " + describeCause(cause));
        }
    }
}
