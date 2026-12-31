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

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.inspect.ProtocolSniffer;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOption;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.nio.NioDatagramChannel;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * SOCKS5 UDP ASSOCIATE relay (RFC 1928 section 7). It uses two sockets. The client socket is bound
 * to the listen address and accepts only the client of the TCP control connection. The remote socket
 * is bound to all addresses, so it can reach remote hosts. It accepts only known targets. Each
 * destination gets its own route. Fragmented datagrams are dropped.
 */
public class UdpRelayHandler extends SimpleChannelInboundHandler<DatagramPacket> {

    private static final Logger LOGGER = LogManager.getLogger(UdpRelayHandler.class);
    private static final int MAX_DESTINATIONS = 1024;
    // Limits for datagrams that wait for a route.
    private static final int MAX_QUEUED_PER_DESTINATION = 32;
    private static final long MAX_QUEUED_BYTES = 1024 * 1024;
    // A failed route is not tried again before this time ends.
    private static final long FAILURE_CACHE_MS = 5000;

    private final SocksServer server;
    private final CrimsonSocksParam param;
    private final StreamSession session;
    private final Channel controlChannel;
    private final String defaultRuleRoute;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    // State per "host:port". It is read and written on the event loop only.
    private final Map<String, Destination> destinations = new HashMap<>();
    private long queuedBytes;
    // Remote addresses that the client has sent to.
    private final Set<String> knownTargets = ConcurrentHashMap.newKeySet();
    // One future per upstream proxy. All destinations of that proxy share it.
    private final Map<String, CompletableFuture<UpstreamSocks5Udp>> upstreams =
            new ConcurrentHashMap<>();
    private volatile InetSocketAddress clientUdpAddress;
    private volatile Channel udpChannel;
    private volatile ChannelFuture remoteBind;

    /** How to send the datagrams of one destination. */
    private static final class Decision {
        final InetSocketAddress direct;
        final UpstreamSocks5Udp upstream;
        final String blocked;

        Decision(InetSocketAddress direct, UpstreamSocks5Udp upstream, String blocked) {
            this.direct = direct;
            this.upstream = upstream;
            this.blocked = blocked;
        }
    }

    /** The route of one destination and the datagrams that wait for it. */
    private static final class Destination {
        final Deque<byte[]> waiting = new ArrayDeque<>();
        Decision decision;
        boolean failed;
    }

    public UdpRelayHandler(SocksServer server, CrimsonSocksParam param, StreamSession session,
            Channel controlChannel) {
        this(server, param, session, controlChannel, "");
    }

    public UdpRelayHandler(SocksServer server, CrimsonSocksParam param, StreamSession session,
            Channel controlChannel, String ruleRoute) {
        this.server = server;
        this.param = param;
        this.session = session;
        this.controlChannel = controlChannel;
        this.defaultRuleRoute = ruleRoute == null ? "" : ruleRoute;
    }

    /** Sets the client socket and opens the socket for remote hosts. */
    public void setUdpChannel(Channel udpChannel) {
        this.udpChannel = udpChannel;
        this.remoteBind = new Bootstrap()
                .group(udpChannel.eventLoop())
                .channel(NioDatagramChannel.class)
                .option(ChannelOption.RCVBUF_ALLOCATOR, new FixedRecvByteBufAllocator(65535))
                .handler(new SimpleChannelInboundHandler<DatagramPacket>() {
                    @Override
                    protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket packet) {
                        InetSocketAddress sender = packet.sender();
                        if (knownTargets.contains(key(sender))) {
                            byte[] payload = new byte[packet.content().readableBytes()];
                            packet.content().readBytes(payload);
                            relayToClient(sender, payload);
                        }
                    }
                })
                .bind(0);
    }

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket packet) {
        if (closed.get() || !isFromClient(packet.sender())) {
            return;
        }
        ByteBuf content = packet.content();
        byte[] bytes = new byte[content.readableBytes()];
        content.readBytes(bytes);
        if (bytes.length < 10 || bytes[0] != 0 || bytes[1] != 0) {
            return;
        }
        clientUdpAddress = packet.sender();
        handleClientDatagram(ctx, packet.sender(), bytes);
    }

    /** The source IP must be the peer of the control connection. The first port stays fixed. */
    private boolean isFromClient(InetSocketAddress sender) {
        if (!(controlChannel.remoteAddress() instanceof InetSocketAddress)) {
            return false;
        }
        InetAddress peer = ((InetSocketAddress) controlChannel.remoteAddress()).getAddress();
        InetSocketAddress known = clientUdpAddress;
        return peer != null && peer.equals(sender.getAddress())
                && (known == null || known.getPort() == sender.getPort());
    }

    private void handleClientDatagram(ChannelHandlerContext ctx, InetSocketAddress client,
            byte[] bytes) {
        int frag = bytes[2] & 0xFF;
        if (frag != 0) {
            return; // fragmentation unsupported
        }
        int atyp = bytes[3] & 0xFF;
        int pos = 4;
        String host;
        if (atyp == 1) {
            if (bytes.length < pos + 4 + 2) {
                return;
            }
            host = (bytes[pos] & 0xFF) + "." + (bytes[pos + 1] & 0xFF) + "."
                    + (bytes[pos + 2] & 0xFF) + "." + (bytes[pos + 3] & 0xFF);
            pos += 4;
        } else if (atyp == 4) {
            if (bytes.length < pos + 16 + 2) {
                return;
            }
            byte[] addr = new byte[16];
            System.arraycopy(bytes, pos, addr, 0, 16);
            try {
                host = InetAddress.getByAddress(addr).getHostAddress();
            } catch (UnknownHostException e) {
                return;
            }
            pos += 16;
        } else if (atyp == 3) {
            if (bytes.length < pos + 1) {
                return;
            }
            int len = bytes[pos] & 0xFF;
            pos++;
            if (bytes.length < pos + len + 2) {
                return;
            }
            host = new String(bytes, pos, len, StandardCharsets.US_ASCII);
            pos += len;
        } else {
            return;
        }
        int port = ((bytes[pos] & 0xFF) << 8) | (bytes[pos + 1] & 0xFF);
        pos += 2;
        byte[] payload = new byte[bytes.length - pos];
        System.arraycopy(bytes, pos, payload, 0, payload.length);

        session.addBytesUp(payload.length);
        session.captureUp(payload, 0, payload.length);
        session.addCaptureChunk(true, payload, 0, payload.length);
        session.addUdpDatagram(true, client,
                InetSocketAddress.createUnresolved(host, port), payload);
        updateUdpProtocol(payload);
        if (server != null) {
            server.updateSession(session);
        }

        forward(ctx, host, port, payload);
    }

    /** Sends a datagram, or holds it in arrival order until the route is known. */
    private void forward(ChannelHandlerContext ctx, String host, int port, byte[] payload) {
        String name = host + ":" + port;
        Destination destination = destinations.get(name);
        // The upstream can close before the route is stored. Make a new route then.
        if (destination != null && destination.decision != null
                && destination.decision.upstream != null
                && destination.decision.upstream.isClosed()) {
            destinations.remove(name);
            destination = null;
        }
        boolean created = destination == null;
        if (created) {
            if (destinations.size() >= MAX_DESTINATIONS) {
                destinations.clear();
                queuedBytes = 0;
            }
            destination = new Destination();
            destinations.put(name, destination);
        }
        if (destination.decision != null) {
            send(destination.decision, host, port, payload);
            return;
        }
        // Drop the datagram if the route failed or the queue is full. UDP permits loss.
        if (!destination.failed && destination.waiting.size() < MAX_QUEUED_PER_DESTINATION
                && queuedBytes + payload.length <= MAX_QUEUED_BYTES) {
            destination.waiting.add(payload);
            queuedBytes += payload.length;
        }
        if (created) {
            Destination pending = destination;
            decide(host, port).whenComplete((result, error) -> ctx.executor()
                    .execute(() -> onDecided(ctx, name, host, port, pending, result, error)));
        }
    }

    private void onDecided(ChannelHandlerContext ctx, String name, String host, int port,
            Destination destination, Decision result, Throwable error) {
        if (destinations.get(name) != destination) {
            return; // The table was cleared.
        }
        if (error != null) {
            destination.failed = true;
            session.setProtocolDetails("UDP blocked: " + error.getMessage());
            ctx.executor().schedule(() -> {
                destinations.remove(name, destination);
            }, FAILURE_CACHE_MS, TimeUnit.MILLISECONDS);
        } else {
            destination.decision = result;
        }
        byte[] payload;
        while ((payload = destination.waiting.poll()) != null) {
            queuedBytes -= payload.length;
            if (result != null) {
                send(result, host, port, payload);
            }
        }
    }

    /** Selects the route for one destination. This can block, so it uses the UDP pool. */
    private CompletableFuture<Decision> decide(String host, int port) {
        Executor executor = udpExecutor();
        return CompletableFuture.supplyAsync(() -> {
            SocksServer.Routing routing = server != null ? server.resolveRouting(host) : null;
            String ruleRoute = routing != null && routing.getRuleName() != null
                    ? routing.getRoute() : defaultRuleRoute;
            EgressRoute route = EgressRoute.fromConfig(param, ruleRoute, host, port);
            if (route.getNotice() != null) {
                session.addNotice(route.getNotice());
            }
            return route;
        // Always use the pool for the second step. The DNS lookup must not run on the event loop.
        }, executor).thenComposeAsync(route -> {
            if (route.isDirect()) {
                try {
                    InetAddress address = DnsResolver.resolveAll(param, host).get(0);
                    return CompletableFuture.completedFuture(
                            new Decision(new InetSocketAddress(address, port), null, null));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
            if (route.getHops().size() == 1
                    && route.getHops().get(0).getType() == EgressRoute.HopType.SOCKS5) {
                return upstream(route.getHops().get(0))
                        .thenApply(udp -> new Decision(null, udp, null));
            }
            return CompletableFuture.completedFuture(
                    new Decision(null, null, "upstream route does not support UDP"));
        }, executor);
    }

    private Executor udpExecutor() {
        return server != null ? server.getUdpExecutor() : ForkJoinPool.commonPool();
    }

    /** Returns the shared association of one upstream proxy. It does not block the caller. */
    private CompletableFuture<UpstreamSocks5Udp> upstream(EgressRoute.Hop hop) {
        String hopKey = hop.getHost() + ":" + hop.getPort() + ":" + hop.getUsername();
        CompletableFuture<UpstreamSocks5Udp> created = new CompletableFuture<>();
        CompletableFuture<UpstreamSocks5Udp> existing = upstreams.putIfAbsent(hopKey, created);
        if (existing != null) {
            return existing;
        }
        udpExecutor().execute(() -> {
            try {
                UpstreamSocks5Udp udp = openUpstream(hop, hopKey, created);
                if (closed.get()) {
                    udp.close();
                    throw new IOException("UDP association closed");
                }
                created.complete(udp);
            } catch (IOException | RuntimeException e) {
                created.completeExceptionally(e);
                // Keep the failure for a short time, so new datagrams do not connect again.
                CompletableFuture.delayedExecutor(FAILURE_CACHE_MS, TimeUnit.MILLISECONDS)
                        .execute(() -> upstreams.remove(hopKey, created));
            }
        });
        return created;
    }

    private UpstreamSocks5Udp openUpstream(EgressRoute.Hop hop, String hopKey,
            CompletableFuture<UpstreamSocks5Udp> future) throws IOException {
        return new UpstreamSocks5Udp(hop.getHost(), hop.getPort(),
                hop.getUsername(), hop.getPassword(),
                Math.max(1000, param.getConnectTimeoutMs()), new UpstreamSocks5Udp.Listener() {
                    @Override
                    public void onDatagram(InetSocketAddress sender, byte[] payload) {
                        Channel ch = udpChannel;
                        if (ch != null && ch.isActive()) {
                            ch.eventLoop().execute(() -> relayToClient(sender, payload));
                        }
                    }

                    @Override
                    public void onClosed(String reason) {
                        upstreams.remove(hopKey, future);
                        Channel ch = udpChannel;
                        if (ch != null) {
                            ch.eventLoop().execute(() -> forgetUpstream(future.getNow(null)));
                        }
                        if (!closed.get()) {
                            session.setProtocolDetails(reason);
                        }
                    }
                });
    }

    /** Removes the routes of a closed association. The next datagram opens a new one. */
    private void forgetUpstream(UpstreamSocks5Udp udp) {
        destinations.values().removeIf(
                d -> d.decision != null && udp != null && d.decision.upstream == udp);
    }

    private void send(Decision decision, String host, int port, byte[] payload) {
        if (closed.get()) {
            return;
        }
        if (decision.blocked != null) {
            session.setProtocolDetails("UDP blocked: " + decision.blocked);
            return;
        }
        if (decision.upstream != null) {
            try {
                decision.upstream.send(host, port, payload);
            } catch (IOException e) {
                LOGGER.debug("Upstream UDP send failed: {}", e.toString());
            }
            return;
        }
        knownTargets.add(key(decision.direct));
        ChannelFuture bind = remoteBind;
        if (bind != null) {
            bind.addListener((ChannelFutureListener) future -> {
                if (future.isSuccess()) {
                    future.channel().writeAndFlush(new DatagramPacket(
                            Unpooled.wrappedBuffer(payload), decision.direct));
                }
            });
        }
    }

    /** Records a reply and sends it to the client with the SOCKS UDP header. */
    private void relayToClient(InetSocketAddress sender, byte[] payload) {
        InetSocketAddress client = clientUdpAddress;
        Channel udp = udpChannel;
        if (closed.get() || client == null || udp == null || !udp.isActive()) {
            return;
        }
        session.addBytesDown(payload.length);
        session.captureDown(payload, 0, payload.length);
        session.addCaptureChunk(false, payload, 0, payload.length);
        session.addUdpDatagram(false, client, sender, payload);
        updateUdpProtocol(payload);
        if (server != null) {
            server.updateSession(session);
        }
        byte[] header = buildUdpHeader(sender);
        ByteBuf out = Unpooled.buffer(header.length + payload.length);
        out.writeBytes(header);
        out.writeBytes(payload);
        udp.writeAndFlush(new DatagramPacket(out, client));
    }

    private void updateUdpProtocol(byte[] payload) {
        if (session.getDetectedProtocol() == null || "UDP".equals(session.getDetectedProtocol())) {
            ProtocolSniffer.Info info = ProtocolSniffer.detect(payload);
            if (info != null) {
                session.setDetectedProtocol("UDP/" + info.getProtocol());
                if (!info.getDetails().isEmpty()) {
                    session.setProtocolDetails(info.getDetails());
                }
            }
        }
    }

    static byte[] buildUdpHeader(InetSocketAddress address) {
        InetAddress inet = address.getAddress();
        byte[] raw = inet != null ? inet.getAddress() : parseLiteral(address.getHostString());
        int atyp;
        if (raw == null) {
            // An upstream proxy can report a domain name. Keep the name.
            byte[] name = address.getHostString().getBytes(StandardCharsets.US_ASCII);
            int length = Math.min(name.length, 255);
            raw = new byte[length + 1];
            raw[0] = (byte) length;
            System.arraycopy(name, 0, raw, 1, length);
            atyp = 3;
        } else {
            atyp = raw.length == 16 ? 4 : 1;
        }
        byte[] header = new byte[4 + raw.length + 2];
        header[3] = (byte) atyp;
        System.arraycopy(raw, 0, header, 4, raw.length);
        header[header.length - 2] = (byte) ((address.getPort() >> 8) & 0xFF);
        header[header.length - 1] = (byte) (address.getPort() & 0xFF);
        return header;
    }

    private static byte[] parseLiteral(String host) {
        String[] parts = host.split("\\.");
        if (parts.length == 4) {
            byte[] out = new byte[4];
            try {
                for (int i = 0; i < 4; i++) {
                    int v = Integer.parseInt(parts[i]);
                    if (v < 0 || v > 255) {
                        return null;
                    }
                    out[i] = (byte) v;
                }
                return out;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        if (host.indexOf(':') >= 0) {
            try {
                byte[] raw = InetAddress.getByName(host).getAddress();
                return raw.length == 16 ? raw : null;
            } catch (UnknownHostException e) {
                return null;
            }
        }
        return null;
    }

    private static String key(InetSocketAddress address) {
        return address.getAddress() != null
                ? address.getAddress().getHostAddress() + ":" + address.getPort()
                : address.getHostString() + ":" + address.getPort();
    }

    public UdpRelayHandler start() {
        controlChannel.closeFuture().addListener(f -> closeAll());
        return this;
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        closeAll();
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        LOGGER.debug("UDP relay error: {}", cause.toString());
        closeAll();
    }

    private void closeAll() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        upstreams.values().forEach(f -> f.thenAccept(UpstreamSocks5Udp::close));
        upstreams.clear();
        ChannelFuture remote = remoteBind;
        if (remote != null) {
            remote.channel().close();
        }
        Channel udp = udpChannel;
        if (udp != null && udp.isActive()) {
            udp.close();
        }
        if (controlChannel.isActive()) {
            controlChannel.close();
        }
        if (server != null) {
            server.finishSession(session, StreamSession.State.CLOSED, null);
        } else {
            session.finish(StreamSession.State.CLOSED, null);
        }
    }
}
