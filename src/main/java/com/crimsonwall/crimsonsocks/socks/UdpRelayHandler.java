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
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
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

    private final SocksServer server;
    private final CrimsonSocksParam param;
    private final StreamSession session;
    private final Channel controlChannel;
    private final String defaultRuleRoute;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    // Decision per "host:port". It is read and written on the event loop only.
    private final Map<String, CompletableFuture<Decision>> decisions = new HashMap<>();
    // Remote addresses that the client has sent to.
    private final Set<String> knownTargets = ConcurrentHashMap.newKeySet();
    private final Map<String, UpstreamSocks5Udp> upstreams = new ConcurrentHashMap<>();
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

        String destination = host + ":" + port;
        if (decisions.size() >= MAX_DESTINATIONS && !decisions.containsKey(destination)) {
            decisions.clear();
        }
        CompletableFuture<Decision> decision =
                decisions.computeIfAbsent(destination, k -> decide(host, port));
        decision.whenComplete((result, error) -> ctx.executor().execute(() -> {
            if (error != null) {
                decisions.remove(destination, decision);
                session.setProtocolDetails("UDP blocked: " + error.getMessage());
            } else {
                send(result, host, port, payload);
            }
        }));
    }

    /** Selects the route for one destination. This can block, so it uses the resolver pool. */
    private CompletableFuture<Decision> decide(String host, int port) {
        ExecutorService resolver = server != null ? server.getResolverExecutor() : null;
        Supplier<Decision> work = () -> {
            SocksServer.Routing routing = server != null ? server.resolveRouting(host) : null;
            String ruleRoute = routing != null && routing.getRuleName() != null
                    ? routing.getRoute() : defaultRuleRoute;
            EgressRoute route = EgressRoute.fromConfig(param, ruleRoute, host, port);
            try {
                if (route.isDirect()) {
                    InetAddress address = DnsResolver.resolveAll(param, host).get(0);
                    return new Decision(new InetSocketAddress(address, port), null, null);
                }
                if (route.getHops().size() == 1
                        && route.getHops().get(0).getType() == EgressRoute.HopType.SOCKS5) {
                    return new Decision(null, upstream(route.getHops().get(0)), null);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return new Decision(null, null, "upstream route does not support UDP");
        };
        return resolver != null
                ? CompletableFuture.supplyAsync(work, resolver)
                : CompletableFuture.supplyAsync(work);
    }

    private synchronized UpstreamSocks5Udp upstream(EgressRoute.Hop hop) throws IOException {
        String hopKey = hop.getHost() + ":" + hop.getPort() + ":" + hop.getUsername();
        UpstreamSocks5Udp existing = upstreams.get(hopKey);
        if (existing != null) {
            return existing;
        }
        UpstreamSocks5Udp udp = new UpstreamSocks5Udp(hop.getHost(), hop.getPort(),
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
                        upstreams.remove(hopKey);
                        if (!closed.get()) {
                            session.setProtocolDetails(reason);
                        }
                    }
                });
        if (closed.get()) {
            udp.close();
            throw new IOException("UDP association closed");
        }
        upstreams.put(hopKey, udp);
        return udp;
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
        upstreams.values().forEach(UpstreamSocks5Udp::close);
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
