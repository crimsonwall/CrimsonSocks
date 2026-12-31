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
package com.crimsonwall.crimsonsocks.socks;

import com.crimsonwall.crimsonsocks.cert.ZapCertProvider;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoop;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.socksx.v5.Socks5CommandStatus;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslHandler;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Opens upstream connections through a resolved {@link EgressRoute}: direct (with DNS policy and
 * Happy Eyeballs) or a chain of HTTP/HTTPS CONNECT/SOCKS5 proxy hops with Basic/NTLM/Negotiate or
 * RFC 1929 authentication.
 */
public final class UpstreamConnector {

    private static final Logger LOGGER = LogManager.getLogger(UpstreamConnector.class);

    public interface Callback {
        void onSuccess(Channel upstreamChannel, InetSocketAddress resolvedTarget);

        void onFailure(Throwable cause, Socks5CommandStatus status);

        /** Gives the selected route, before the connection starts. */
        default void onRoute(String description) {}

        /** Gives a message about the route for the user. */
        default void onNotice(String notice) {}
    }

    private UpstreamConnector() {
    }

    public static void connect(Channel clientChannel, SocksServer server, CrimsonSocksParam param,
            String targetHost, int targetPort, Callback callback) {
        connect(clientChannel, server, param, targetHost, targetPort, "", callback);
    }

    public static void connect(Channel clientChannel, SocksServer server, CrimsonSocksParam param,
            String targetHost, int targetPort, String ruleRoute, Callback callback) {
        if (targetHost == null || targetHost.isEmpty() || targetPort < 1 || targetPort > 65535) {
            callback.onFailure(new IllegalArgumentException("Invalid target address"),
                    Socks5CommandStatus.ADDRESS_UNSUPPORTED);
            return;
        }
        BiConsumer<EgressRoute, Throwable> connectOnLoop = (route, error) -> {
            if (error != null) {
                callback.onFailure(unwrap(error), Socks5CommandStatus.FAILURE);
                return;
            }
            callback.onRoute(route.getDescription());
            if (route.getNotice() != null) {
                callback.onNotice(route.getNotice());
            }
            connectRoute(clientChannel, server, param, targetHost, targetPort, route, callback);
        };
        if (EgressRoute.needsDiscovery(param, ruleRoute)) {
            // PAC and system proxy lookup can block, so do not run them on the event loop.
            CompletableFuture
                    .supplyAsync(
                            () -> EgressRoute.fromConfig(param, ruleRoute, targetHost, targetPort),
                            server.getResolverExecutor())
                    .whenComplete((route, error) -> clientChannel.eventLoop()
                            .execute(() -> connectOnLoop.accept(route, error)));
            return;
        }
        // Manual and rule routes do not block. They must not wait for the lookup threads.
        clientChannel.eventLoop().execute(() -> {
            EgressRoute route;
            try {
                route = EgressRoute.fromConfig(param, ruleRoute, targetHost, targetPort);
            } catch (RuntimeException e) {
                connectOnLoop.accept(null, e);
                return;
            }
            connectOnLoop.accept(route, null);
        });
    }

    private static void connectRoute(Channel clientChannel, SocksServer server,
            CrimsonSocksParam param, String targetHost, int targetPort, EgressRoute route,
            Callback callback) {
        List<EgressRoute.Hop> hops = route.getHops();
        for (int i = 1; i < hops.size(); i++) {
            if (hops.get(i).getType() == EgressRoute.HopType.HTTPS) {
                callback.onFailure(new IllegalArgumentException(
                        "HTTPS proxy hops are only supported as the first hop"),
                        Socks5CommandStatus.FAILURE);
                return;
            }
        }
        String routeDesc = route.getDescription();
        if (route.isDirect()) {
            resolveAsync(server, param, targetHost).whenComplete((addresses, error) -> {
                if (error != null || addresses == null || addresses.isEmpty()) {
                    Throwable cause = unwrap(error != null ? error
                            : new UnknownHostException(targetHost));
                    RouteHealth.record(routeDesc, false, 0, cause.getMessage());
                    clientChannel.eventLoop().execute(() -> callback.onFailure(
                            cause, mapStatus(cause)));
                    return;
                }
                clientChannel.eventLoop().execute(() -> connectDirectAttempts(
                        clientChannel, param, addresses, targetPort, routeDesc, callback));
            });
            return;
        }

        EgressRoute.Hop firstHop = hops.get(0);
        if (firstHop.getHost() == null || firstHop.getHost().isEmpty()) {
            callback.onFailure(new IllegalArgumentException("Upstream proxy host is empty"),
                    Socks5CommandStatus.NETWORK_UNREACHABLE);
            return;
        }
        SslContext proxyTlsContext = null;
        if (firstHop.getType() == EgressRoute.HopType.HTTPS) {
            ZapCertProvider provider = ZapCertProvider.getInstance();
            provider.configureClientTls(param);
            proxyTlsContext = provider.getClientSslContext(Collections.emptyList());
            if (proxyTlsContext == null) {
                callback.onFailure(new IllegalStateException("HTTPS proxy TLS context unavailable: "
                        + provider.getLastError()), Socks5CommandStatus.NETWORK_UNREACHABLE);
                return;
            }
        }
        final SslContext tlsContext = proxyTlsContext;
        resolveAsync(server, param, firstHop.getHost()).whenComplete((addresses, error) -> {
            if (error != null || addresses == null || addresses.isEmpty()) {
                Throwable cause = unwrap(error != null ? error
                        : new UnknownHostException(firstHop.getHost()));
                RouteHealth.record(routeDesc, false, 0, cause.getMessage());
                clientChannel.eventLoop().execute(() -> callback.onFailure(
                        cause, mapStatus(cause)));
                return;
            }
            clientChannel.eventLoop().execute(() -> connectProxyAttempts(
                    clientChannel, param, addresses, firstHop, hops, targetHost, targetPort,
                    routeDesc, tlsContext, callback));
        });
    }

    private static CompletableFuture<List<InetAddress>> resolveAsync(
            SocksServer server, CrimsonSocksParam param, String host) {
        ExecutorService executor = server.getResolverExecutor();
        return CompletableFuture.supplyAsync(() -> {
            try {
                return DnsResolver.resolveAll(param, host);
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }, executor);
    }

    private static Throwable unwrap(Throwable t) {
        Throwable current = t;
        while (current != null && current.getCause() != null && current.getCause() != current
                && !(current instanceof ConnectException)
                && !(current instanceof UnknownHostException)
                && !(current instanceof NoRouteToHostException)
                && !(current instanceof SocketTimeoutException)) {
            current = current.getCause();
        }
        return current != null ? current : new IOException("Unknown error");
    }

    static Socks5CommandStatus mapStatus(Throwable cause) {
        if (cause instanceof ConnectException) {
            return Socks5CommandStatus.CONNECTION_REFUSED;
        }
        if (cause instanceof NoRouteToHostException) {
            return Socks5CommandStatus.HOST_UNREACHABLE;
        }
        if (cause instanceof UnknownHostException) {
            return Socks5CommandStatus.HOST_UNREACHABLE;
        }
        if (cause instanceof SocketTimeoutException || cause instanceof TimeoutException) {
            return Socks5CommandStatus.TTL_EXPIRED;
        }
        return Socks5CommandStatus.FAILURE;
    }

    /** Shared attempt coordination for Happy Eyeballs / failover across resolved addresses. */
    private static final class AttemptCoordinator {
        private final Callback callback;
        private final String routeDesc;
        private final long startNanos = System.nanoTime();
        private final AtomicBoolean done = new AtomicBoolean(false);
        private final AtomicInteger pending;
        private final List<Channel> channels = new ArrayList<>();
        private volatile Throwable lastFailure;

        AttemptCoordinator(int attempts, Callback callback, String routeDesc) {
            this.pending = new AtomicInteger(attempts);
            this.callback = callback;
            this.routeDesc = routeDesc;
        }

        boolean isDone() {
            return done.get();
        }

        void register(Channel channel) {
            synchronized (channels) {
                channels.add(channel);
            }
        }

        void success(Channel channel, InetSocketAddress resolved) {
            if (!done.compareAndSet(false, true)) {
                channel.close();
                return;
            }
            closeOthers(channel);
            long elapsed = (System.nanoTime() - startNanos) / 1_000_000L;
            RouteHealth.record(routeDesc, true, elapsed, "connected");
            callback.onSuccess(channel, resolved);
        }

        void attemptFailed(Throwable cause) {
            lastFailure = cause;
            if (pending.decrementAndGet() <= 0 && done.compareAndSet(false, true)) {
                Throwable finalCause = lastFailure != null ? lastFailure
                        : new ConnectException("Connection failed");
                long elapsed = (System.nanoTime() - startNanos) / 1_000_000L;
                RouteHealth.record(routeDesc, false, elapsed, finalCause.getMessage());
                callback.onFailure(finalCause, mapStatus(finalCause));
            }
        }

        void fail(Throwable cause, Socks5CommandStatus status) {
            if (!done.compareAndSet(false, true)) {
                return;
            }
            long elapsed = (System.nanoTime() - startNanos) / 1_000_000L;
            RouteHealth.record(routeDesc, false, elapsed,
                    cause != null ? cause.getMessage() : status.toString());
            closeOthers(null);
            callback.onFailure(cause != null ? cause : new IOException(status.toString()), status);
        }

        private void closeOthers(Channel winner) {
            List<Channel> copy;
            synchronized (channels) {
                copy = new ArrayList<>(channels);
                channels.clear();
            }
            for (Channel ch : copy) {
                if (ch != winner) {
                    ch.close();
                }
            }
        }
    }

    private static void connectDirectAttempts(Channel clientChannel, CrimsonSocksParam param,
            List<InetAddress> addresses, int port, String routeDesc, Callback callback) {
        EventLoop loop = clientChannel.eventLoop();
        AttemptCoordinator coord = new AttemptCoordinator(addresses.size(), callback, routeDesc);
        long delayMs = 0;
        for (InetAddress address : addresses) {
            final InetAddress addr = address;
            loop.schedule(() -> {
                if (coord.isDone()) {
                    return;
                }
                InetSocketAddress socketAddress =
                        new InetSocketAddress(addr, port);
                Bootstrap bootstrap = new Bootstrap()
                        .group(loop)
                        .channel(NioSocketChannel.class)
                        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS,
                                Math.max(500, param.getConnectTimeoutMs()))
                        .option(ChannelOption.AUTO_READ, false)
                        .option(ChannelOption.TCP_NODELAY, true)
                        .option(ChannelOption.SO_KEEPALIVE, true)
                        .option(ChannelOption.ALLOW_HALF_CLOSURE, true)
                        .handler(new ChannelInboundHandlerAdapter());
                ChannelFuture future;
                try {
                    future = bootstrap.connect(socketAddress);
                } catch (RuntimeException e) {
                    coord.attemptFailed(e);
                    return;
                }
                future.addListener((ChannelFutureListener) f -> {
                    if (!f.isSuccess()) {
                        Throwable cause = f.cause() != null ? f.cause()
                                : new ConnectException("Connect failed");
                        coord.attemptFailed(cause);
                        return;
                    }
                    Channel ch = f.channel();
                    coord.register(ch);
                    coord.success(ch, socketAddress);
                });
            }, delayMs, TimeUnit.MILLISECONDS);
            delayMs += param.isDnsHappyEyeballs() ? 250 : 0;
        }
    }

    private static void connectProxyAttempts(Channel clientChannel, CrimsonSocksParam param,
            List<InetAddress> addresses, EgressRoute.Hop firstHop, List<EgressRoute.Hop> hops,
            String targetHost, int targetPort, String routeDesc, SslContext tlsContext,
            Callback callback) {
        EventLoop loop = clientChannel.eventLoop();
        AttemptCoordinator coord = new AttemptCoordinator(addresses.size(), callback, routeDesc);
        long delayMs = 0;
        for (InetAddress address : addresses) {
            final InetAddress addr = address;
            loop.schedule(() -> {
                if (coord.isDone()) {
                    return;
                }
                ProxyChainHandshakeHandler handler = new ProxyChainHandshakeHandler(
                        hops, targetHost, targetPort, coord);
                Bootstrap bootstrap = new Bootstrap()
                        .group(loop)
                        .channel(NioSocketChannel.class)
                        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS,
                                Math.max(500, param.getConnectTimeoutMs()))
                        .option(ChannelOption.AUTO_READ, false)
                        .option(ChannelOption.TCP_NODELAY, true)
                        .option(ChannelOption.SO_KEEPALIVE, true)
                        .option(ChannelOption.ALLOW_HALF_CLOSURE, true);
                if (tlsContext != null) {
                    final String sni = firstHop.getHost();
                    final int proxyPort = firstHop.getPort();
                    bootstrap.handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            SslHandler ssl = ZapCertProvider.getInstance()
                                    .newClientHandler(tlsContext, ch.alloc(), sni, proxyPort);
                            ch.pipeline().addLast("proxySsl", ssl);
                            ch.pipeline().addLast(handler);
                        }
                    });
                } else {
                    bootstrap.handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(handler);
                        }
                    });
                }
                InetSocketAddress socketAddress = new InetSocketAddress(addr, firstHop.getPort());
                ChannelFuture future;
                try {
                    future = bootstrap.connect(socketAddress);
                } catch (RuntimeException e) {
                    coord.attemptFailed(e);
                    return;
                }
                future.addListener((ChannelFutureListener) f -> {
                    if (!f.isSuccess()) {
                        Throwable cause = f.cause() != null ? f.cause()
                                : new ConnectException("Proxy connect failed");
                        coord.attemptFailed(cause);
                        return;
                    }
                    Channel ch = f.channel();
                    coord.register(ch);
                    if (coord.isDone()) {
                        ch.close();
                        return;
                    }
                    handler.activate();
                });
            }, delayMs, TimeUnit.MILLISECONDS);
            delayMs += param.isDnsHappyEyeballs() ? 250 : 0;
        }
    }

    /** Handles sequential proxy handshakes for each hop and finally the target host. */
    private static final class ProxyChainHandshakeHandler extends ChannelInboundHandlerAdapter {
        private enum State {
            HTTP_RESPONSE,
            SOCKS_METHOD,
            SOCKS_AUTH,
            SOCKS_CONNECT_REPLY
        }

        private final List<EgressRoute.Hop> hops;
        private final String targetHost;
        private final int targetPort;
        private final AttemptCoordinator coordinator;
        private final ByteCursor incoming = new ByteCursor();
        private ChannelHandlerContext ctx;
        private boolean started;
        private boolean finished;
        private int hopIndex;
        private State state;
        private ProxyAuth.Session authSession;
        private int httpAuthAttempts;

        ProxyChainHandshakeHandler(List<EgressRoute.Hop> hops, String targetHost, int targetPort,
                AttemptCoordinator coordinator) {
            this.hops = hops;
            this.targetHost = targetHost;
            this.targetPort = targetPort;
            this.coordinator = coordinator;
        }

        @Override
        public void handlerAdded(ChannelHandlerContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) {
            this.ctx = ctx;
        }

        void activate() {
            if (started || finished || ctx == null) {
                return;
            }
            started = true;
            ctx.channel().config().setAutoRead(true);
            startHop(0);
        }

        private void startHop(int index) {
            hopIndex = index;
            incoming.clear();
            EgressRoute.Hop hop = hops.get(index);
            String nextHost = index < hops.size() - 1
                    ? hops.get(index + 1).getHost() : targetHost;
            int nextPort = index < hops.size() - 1
                    ? hops.get(index + 1).getPort() : targetPort;
            try {
                if (hop.getType() == EgressRoute.HopType.SOCKS5) {
                    state = State.SOCKS_METHOD;
                    sendSocksGreeting(hop);
                } else {
                    authSession = ProxyAuth.createSession(hop.getAuthMode(), hop.getUsername(),
                            hop.getPassword(), hop.getHost());
                    httpAuthAttempts = 0;
                    state = State.HTTP_RESPONSE;
                    String auth = authSession.initialAuthorization();
                    sendHttpConnect(hop, nextHost, nextPort, auth);
                }
            } catch (Exception e) {
                fail(e, Socks5CommandStatus.FAILURE);
            }
        }

        private void sendHttpConnect(EgressRoute.Hop hop, String host, int port, String auth)
                throws IOException {
            String authority = formatAuthority(host, port);
            StringBuilder sb = new StringBuilder();
            sb.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
            sb.append("Host: ").append(authority).append("\r\n");
            sb.append("Proxy-Connection: Keep-Alive\r\n");
            if (auth != null && !auth.isEmpty()) {
                sb.append("Proxy-Authorization: ").append(auth).append("\r\n");
            }
            sb.append("\r\n");
            ctx.writeAndFlush(Unpooled.copiedBuffer(sb.toString(), StandardCharsets.US_ASCII));
        }

        private void sendSocksGreeting(EgressRoute.Hop hop) {
            boolean hasCreds = !hop.getUsername().isEmpty() || !hop.getPassword().isEmpty();
            byte[] greeting = hasCreds
                    ? new byte[] {0x05, 0x02, 0x00, 0x02}
                    : new byte[] {0x05, 0x01, 0x00};
            ctx.writeAndFlush(Unpooled.wrappedBuffer(greeting));
        }

        private void sendSocksAuth(EgressRoute.Hop hop) {
            byte[] user = hop.getUsername().getBytes(StandardCharsets.UTF_8);
            byte[] pass = hop.getPassword().getBytes(StandardCharsets.UTF_8);
            int ulen = Math.min(user.length, 255);
            int plen = Math.min(pass.length, 255);
            byte[] msg = new byte[3 + ulen + plen];
            msg[0] = 0x01;
            msg[1] = (byte) ulen;
            System.arraycopy(user, 0, msg, 2, ulen);
            msg[2 + ulen] = (byte) plen;
            System.arraycopy(pass, 0, msg, 3 + ulen, plen);
            ctx.writeAndFlush(Unpooled.wrappedBuffer(msg));
        }

        private void sendSocksConnect(String host, int port) {
            byte[] hostBytes = host.getBytes(StandardCharsets.US_ASCII);
            byte[] address;
            byte atyp;
            byte[] literalV4 = parseIpv4(host);
            byte[] literalV6 = literalV4 == null ? parseIpv6(host) : null;
            if (literalV4 != null) {
                atyp = 0x01;
                address = literalV4;
            } else if (literalV6 != null) {
                atyp = 0x04;
                address = literalV6;
            } else {
                atyp = 0x03;
                int len = Math.min(hostBytes.length, 255);
                address = new byte[1 + len];
                address[0] = (byte) len;
                System.arraycopy(hostBytes, 0, address, 1, len);
            }
            byte[] msg = new byte[4 + address.length + 2];
            msg[0] = 0x05;
            msg[1] = 0x01;
            msg[2] = 0x00;
            msg[3] = atyp;
            System.arraycopy(address, 0, msg, 4, address.length);
            msg[4 + address.length] = (byte) ((port >> 8) & 0xFF);
            msg[5 + address.length] = (byte) (port & 0xFF);
            ctx.writeAndFlush(Unpooled.wrappedBuffer(msg));
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof ByteBuf)) {
                ctx.fireChannelRead(msg);
                return;
            }
            ByteBuf buf = (ByteBuf) msg;
            try {
                byte[] bytes = new byte[buf.readableBytes()];
                buf.readBytes(bytes);
                incoming.append(bytes);
            } finally {
                buf.release();
            }
            if (!started || finished) {
                return;
            }
            try {
                parseLoop();
            } catch (RuntimeException e) {
                fail(e, Socks5CommandStatus.FAILURE);
            }
        }

        private void parseLoop() {
            boolean progress = true;
            while (progress && !finished) {
                progress = false;
                switch (state) {
                    case HTTP_RESPONSE: {
                        int headerEnd = incoming.indexOf(
                                "\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                        if (headerEnd < 0) {
                            return;
                        }
                        byte[] headerBytes = incoming.peek(headerEnd + 4);
                        String headers = new String(headerBytes, StandardCharsets.ISO_8859_1);
                        int contentLength = parseContentLength(headers);
                        int totalLen = headerEnd + 4 + Math.max(0, contentLength);
                        if (incoming.length() < totalLen) {
                            return;
                        }
                        incoming.readAndConsume(totalLen);
                        String firstLine = headers.substring(0, headers.indexOf("\r\n"));
                        String[] parts = firstLine.split(" ");
                        int status = 0;
                        if (parts.length >= 2) {
                            try {
                                status = Integer.parseInt(parts[1]);
                            } catch (NumberFormatException ignored) {
                                status = 0;
                            }
                        }
                        if (status >= 200 && status < 300) {
                            hopComplete();
                            return;
                        }
                        if (status == 407) {
                            List<String> challenges = parseChallenges(headers);
                            String nextAuth;
                            try {
                                if (authSession == null) {
                                    throw new ProxyAuth.AuthException(
                                            "Proxy requested authentication");
                                }
                                nextAuth = authSession.respondToChallenge(challenges);
                            } catch (ProxyAuth.AuthException e) {
                                fail(e, Socks5CommandStatus.FORBIDDEN);
                                return;
                            }
                            if (nextAuth == null || ++httpAuthAttempts > 5) {
                                fail(new IOException("Proxy authentication failed"), 
                                        Socks5CommandStatus.FORBIDDEN);
                                return;
                            }
                            EgressRoute.Hop hop = hops.get(hopIndex);
                            String nextHost = hopIndex < hops.size() - 1
                                    ? hops.get(hopIndex + 1).getHost() : targetHost;
                            int nextPort = hopIndex < hops.size() - 1
                                    ? hops.get(hopIndex + 1).getPort() : targetPort;
                            try {
                                sendHttpConnect(hop, nextHost, nextPort, nextAuth);
                            } catch (IOException e) {
                                fail(e, Socks5CommandStatus.FAILURE);
                                return;
                            }
                            progress = true;
                            break;
                        }
                        fail(new IOException("Upstream HTTP proxy rejected CONNECT: " + firstLine),
                                status == 403 ? Socks5CommandStatus.FORBIDDEN
                                        : Socks5CommandStatus.NETWORK_UNREACHABLE);
                        return;
                    }
                    case SOCKS_METHOD: {
                        if (incoming.length() < 2) {
                            return;
                        }
                        byte[] resp = incoming.readAndConsume(2);
                        if (resp[0] != 0x05) {
                            fail(new IOException("Invalid SOCKS5 upstream greeting"),
                                    Socks5CommandStatus.FAILURE);
                            return;
                        }
                        int method = resp[1] & 0xFF;
                        EgressRoute.Hop hop = hops.get(hopIndex);
                        if (method == 0x00) {
                            state = State.SOCKS_CONNECT_REPLY;
                            String nextHost = hopIndex < hops.size() - 1
                                    ? hops.get(hopIndex + 1).getHost() : targetHost;
                            int nextPort = hopIndex < hops.size() - 1
                                    ? hops.get(hopIndex + 1).getPort() : targetPort;
                            sendSocksConnect(nextHost, nextPort);
                            progress = true;
                        } else if (method == 0x02) {
                            if (hop.getUsername().isEmpty() && hop.getPassword().isEmpty()) {
                                fail(new IOException(
                                        "Upstream SOCKS5 proxy requires authentication"),
                                        Socks5CommandStatus.FORBIDDEN);
                                return;
                            }
                            state = State.SOCKS_AUTH;
                            sendSocksAuth(hop);
                            progress = true;
                        } else {
                            fail(new IOException(
                                    "Upstream SOCKS5 proxy rejected authentication methods"),
                                    Socks5CommandStatus.FORBIDDEN);
                            return;
                        }
                        break;
                    }
                    case SOCKS_AUTH: {
                        if (incoming.length() < 2) {
                            return;
                        }
                        byte[] resp = incoming.readAndConsume(2);
                        if (resp[1] != 0x00) {
                            fail(new IOException("Upstream SOCKS5 authentication failed"),
                                    Socks5CommandStatus.FORBIDDEN);
                            return;
                        }
                        state = State.SOCKS_CONNECT_REPLY;
                        String nextHost = hopIndex < hops.size() - 1
                                ? hops.get(hopIndex + 1).getHost() : targetHost;
                        int nextPort = hopIndex < hops.size() - 1
                                ? hops.get(hopIndex + 1).getPort() : targetPort;
                        sendSocksConnect(nextHost, nextPort);
                        progress = true;
                        break;
                    }
                    case SOCKS_CONNECT_REPLY: {
                        if (incoming.length() < 4) {
                            return;
                        }
                        byte[] head = incoming.peek(4);
                        int atyp = head[3] & 0xFF;
                        int addressLen;
                        if (atyp == 0x01) {
                            addressLen = 4;
                        } else if (atyp == 0x04) {
                            addressLen = 16;
                        } else if (atyp == 0x03) {
                            if (incoming.length() < 5) {
                                return;
                            }
                            addressLen = 1 + (incoming.peekAt(4) & 0xFF);
                        } else {
                            fail(new IOException("Invalid upstream SOCKS5 address type"),
                                    Socks5CommandStatus.FAILURE);
                            return;
                        }
                        int total = 4 + addressLen + 2;
                        if (incoming.length() < total) {
                            return;
                        }
                        byte[] reply = incoming.readAndConsume(total);
                        int rep = reply[1] & 0xFF;
                        if (rep == 0x00) {
                            hopComplete();
                        } else {
                            Socks5CommandStatus status;
                            try {
                                status = Socks5CommandStatus.valueOf((byte) rep);
                            } catch (RuntimeException e) {
                                status = Socks5CommandStatus.FAILURE;
                            }
                            fail(new IOException("Upstream SOCKS5 CONNECT failed (reply "
                                    + rep + ")"), status);
                        }
                        return;
                    }
                    default:
                        return;
                }
            }
        }

        private void hopComplete() {
            if (hopIndex < hops.size() - 1) {
                startHop(hopIndex + 1);
                return;
            }
            if (finished) {
                return;
            }
            finished = true;
            byte[] leftover = incoming.remaining();
            Channel channel = ctx.channel();
            channel.pipeline().remove(this);
            channel.config().setAutoRead(false);
            coordinator.success(channel,
                    InetSocketAddress.createUnresolved(targetHost, targetPort));
            if (leftover.length > 0 && channel.isActive()) {
                channel.pipeline().fireChannelRead(Unpooled.wrappedBuffer(leftover));
            }
        }

        private void fail(Throwable cause, Socks5CommandStatus status) {
            if (finished) {
                return;
            }
            finished = true;
            LOGGER.debug("Upstream chained proxy handshake failed: {}",
                    cause != null ? cause.getMessage() : status.toString());
            if (ctx != null) {
                ctx.close();
            }
            coordinator.fail(cause, status);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) {
            if (!finished) {
                fail(new EOFException("Upstream proxy closed connection during handshake"),
                        Socks5CommandStatus.FAILURE);
            }
            ctx.fireChannelInactive();
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            if (!finished) {
                fail(cause, mapStatus(cause));
            }
            ctx.close();
        }

        private static int parseContentLength(String headers) {
            String lower = headers.toLowerCase(Locale.ROOT);
            int idx = lower.indexOf("content-length:");
            if (idx < 0) {
                return 0;
            }
            int start = idx + 15;
            while (start < headers.length() && headers.charAt(start) == ' ') {
                start++;
            }
            int end = start;
            while (end < headers.length() && Character.isDigit(headers.charAt(end))) {
                end++;
            }
            try {
                return Integer.parseInt(headers.substring(start, end));
            } catch (NumberFormatException e) {
                return 0;
            }
        }

        private static List<String> parseChallenges(String headers) {
            List<String> list = new ArrayList<>();
            for (String line : headers.split("\r\n")) {
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).trim()
                        .equalsIgnoreCase("proxy-authenticate")) {
                    list.add(line.substring(colon + 1).trim());
                }
            }
            return list;
        }

        private static String formatAuthority(String host, int port) {
            if (host.indexOf(':') >= 0 && !host.startsWith("[")) {
                return "[" + host + "]:" + port;
            }
            return host + ":" + port;
        }

        private static byte[] parseIpv4(String host) {
            String[] parts = host.split("\\.");
            if (parts.length != 4) {
                return null;
            }
            byte[] out = new byte[4];
            for (int i = 0; i < 4; i++) {
                try {
                    int value = Integer.parseInt(parts[i]);
                    if (value < 0 || value > 255) {
                        return null;
                    }
                    out[i] = (byte) value;
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return out;
        }

        private static byte[] parseIpv6(String host) {
            if (host.indexOf(':') < 0) {
                return null;
            }
            String cleaned = host;
            if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
                cleaned = cleaned.substring(1, cleaned.length() - 1);
            }
            try {
                byte[] bytes = InetAddress.getByName(cleaned).getAddress();
                return bytes.length == 16 ? bytes : null;
            } catch (UnknownHostException e) {
                return null;
            }
        }
    }

    /** Minimal growable byte buffer for proxy handshakes. */
    private static final class ByteCursor {
        private byte[] data = new byte[0];
        private int length;

        int length() {
            return length;
        }

        void clear() {
            length = 0;
        }

        void append(byte[] bytes) {
            if (bytes.length == 0) {
                return;
            }
            byte[] next = new byte[length + bytes.length];
            System.arraycopy(data, 0, next, 0, length);
            System.arraycopy(bytes, 0, next, length, bytes.length);
            data = next;
            length = next.length;
        }

        byte peekAt(int index) {
            return data[index];
        }

        byte[] peek(int n) {
            int count = Math.min(n, length);
            byte[] out = new byte[count];
            System.arraycopy(data, 0, out, 0, count);
            return out;
        }

        byte[] readAndConsume(int n) {
            byte[] out = new byte[n];
            System.arraycopy(data, 0, out, 0, n);
            int remaining = length - n;
            if (remaining > 0) {
                System.arraycopy(data, n, data, 0, remaining);
            }
            length = remaining;
            return out;
        }

        byte[] remaining() {
            byte[] out = new byte[length];
            System.arraycopy(data, 0, out, 0, length);
            length = 0;
            return out;
        }

        int indexOf(byte[] pattern) {
            outer:
            for (int i = 0; i <= length - pattern.length; i++) {
                for (int j = 0; j < pattern.length; j++) {
                    if (data[i + j] != pattern[j]) {
                        continue outer;
                    }
                }
                return i;
            }
            return -1;
        }
    }
}
