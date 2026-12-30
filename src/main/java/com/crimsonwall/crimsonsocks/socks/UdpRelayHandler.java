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
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.DatagramPacket;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * SOCKS5 UDP ASSOCIATE relay (RFC 1928 §7). Fragmented datagrams (FRAG != 0) are dropped. Target
 * names are resolved asynchronously on the shared resolver pool. UDP payloads are relayed without
 * inspection/capture; TCP sessions remain the unit for capture.
 */
public class UdpRelayHandler extends SimpleChannelInboundHandler<DatagramPacket> {

    private static final Logger LOGGER = LogManager.getLogger(UdpRelayHandler.class);

    private final SocksServer server;
    private final CrimsonSocksParam param;
    private final StreamSession session;
    private final Channel controlChannel;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final Map<String, InetSocketAddress> routes = new ConcurrentHashMap<>();
    private final EgressRoute route;
    private volatile InetSocketAddress clientUdpAddress;
    private volatile Channel udpChannel;
    private volatile UpstreamSocks5Udp upstreamUdp;
    private final boolean upstreamUdpMode;
    private final boolean udpBlocked;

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
        EgressRoute resolved;
        try {
            resolved = EgressRoute.fromConfig(param, ruleRoute,
                    session.getTarget() != null ? session.getTarget().getHostString() : "",
                    session.getTarget() != null ? session.getTarget().getPort() : 0);
        } catch (RuntimeException e) {
            resolved = EgressRoute.direct();
        }
        this.route = resolved;
        this.upstreamUdpMode = resolved.getHops().size() == 1
                && resolved.getHops().get(0).getType() == EgressRoute.HopType.SOCKS5;
        this.udpBlocked = !resolved.isDirect() && !upstreamUdpMode;
        if (upstreamUdpMode) {
            initUpstreamUdp();
        }
    }

    private void initUpstreamUdp() {
        EgressRoute.Hop hop = route.getHops().get(0);
        ExecutorService executor = server != null ? server.getResolverExecutor() : null;
        if (executor == null) {
            return;
        }
        executor.execute(() -> {
            try {
                UpstreamSocks5Udp udp = new UpstreamSocks5Udp(hop.getHost(), hop.getPort(),
                        hop.getUsername(), hop.getPassword(),
                        Math.max(1000, param.getConnectTimeoutMs()), new UpstreamSocks5Udp.Listener() {
                            @Override
                            public void onDatagram(InetSocketAddress sender, byte[] payload) {
                                Channel ch = udpChannel;
                                if (ch != null && ch.isActive()) {
                                    ch.eventLoop().execute(() ->
                                            deliverToClient(sender, payload));
                                }
                            }

                            @Override
                            public void onClosed(String reason) {
                                if (!closed.get()) {
                                    session.setProtocolDetails(reason);
                                }
                            }
                        });
                if (closed.get()) {
                    udp.close();
                } else {
                    upstreamUdp = udp;
                }
            } catch (IOException | RuntimeException e) {
                LOGGER.debug("Upstream SOCKS5 UDP setup failed: {}", e.toString());
                session.setProtocolDetails("Upstream UDP unavailable: " + e.getMessage());
            }
        });
    }

    public void setUdpChannel(Channel udpChannel) {
        this.udpChannel = udpChannel;
    }

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket packet) {
        if (closed.get()) {
            return;
        }
        InetSocketAddress sender = packet.sender();
        ByteBuf content = packet.content();
        byte[] bytes = new byte[content.readableBytes()];
        content.readBytes(bytes);
        if (bytes.length < 4) {
            return;
        }
        if (looksLikeClientDatagram(bytes)) {
            clientUdpAddress = sender;
            handleClientDatagram(ctx, sender, bytes);
        } else {
            handleRemoteDatagram(ctx, sender, bytes);
        }
    }

    private static boolean looksLikeClientDatagram(byte[] bytes) {
        if (bytes.length < 10) {
            return false;
        }
        if (bytes[0] != 0 || bytes[1] != 0) {
            return false;
        }
        int frag = bytes[2] & 0xFF;
        int atyp = bytes[3] & 0xFF;
        if (frag != 0) {
            return true; // recognized as a SOCKS UDP datagram, but fragmented; drop it
        }
        return atyp == 1 || atyp == 3 || atyp == 4;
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

        String routeKey = host + ":" + port;
        routes.putIfAbsent(routeKey, client);
        session.addBytesUp(payload.length);
        session.captureUp(payload, 0, payload.length);
        session.addCaptureChunk(true, payload, 0, payload.length);
        session.addUdpDatagram(true, client,
                InetSocketAddress.createUnresolved(host, port), payload);
        updateUdpProtocol(payload);
        if (server != null) {
            server.updateSession(session);
        }
        if (udpBlocked) {
            session.setProtocolDetails("UDP blocked: upstream route does not support UDP");
            return;
        }
        if (upstreamUdpMode) {
            final UpstreamSocks5Udp upstream = upstreamUdp;
            if (upstream != null) {
                ExecutorService exec = server != null ? server.getResolverExecutor() : null;
                Runnable task = () -> {
                    try {
                        upstream.send(host, port, payload);
                    } catch (IOException e) {
                        LOGGER.debug("Upstream UDP send failed: {}", e.toString());
                    }
                };
                if (exec != null) {
                    exec.execute(task);
                } else {
                    task.run();
                }
            }
            return;
        }

        byte[] literal = parseLiteral(host);
        if (literal != null) {
            sendToTarget(ctx, new InetSocketAddress(
                    createAddress(literal), port), payload, routeKey, client);
            return;
        }
        ExecutorService resolver = server != null ? server.getResolverExecutor() : null;
        if (resolver == null) {
            return;
        }
        CompletableFuture.supplyAsync(() -> {
            try {
                return InetAddress.getAllByName(host);
            } catch (UnknownHostException e) {
                throw new RuntimeException(e);
            }
        }, resolver).whenComplete((addresses, error) -> {
            if (error != null || addresses == null || addresses.length == 0) {
                LOGGER.debug("UDP target resolution failed for {}", host);
                return;
            }
            InetSocketAddress target = new InetSocketAddress(addresses[0], port);
            ctx.executor().execute(() -> sendToTarget(ctx, target, payload, routeKey, client));
        });
    }

    private void sendToTarget(ChannelHandlerContext ctx, InetSocketAddress target, byte[] payload,
            String routeKey, InetSocketAddress client) {
        if (closed.get()) {
            return;
        }
        routes.put(routeKey, client);
        String resolvedKey = key(target);
        routes.put(resolvedKey, client);
        ctx.writeAndFlush(new DatagramPacket(Unpooled.wrappedBuffer(payload), target));
    }

    private void handleRemoteDatagram(ChannelHandlerContext ctx, InetSocketAddress sender,
            byte[] payload) {
        InetSocketAddress client = routes.get(key(sender));
        if (client == null) {
            client = routes.get(sender.getHostString() + ":" + sender.getPort());
        }
        if (client == null) {
            client = clientUdpAddress;
        }
        if (client == null) {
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
        deliverToClient(sender, payload);
    }

    private void deliverToClient(InetSocketAddress sender, byte[] payload) {
        InetSocketAddress client = routes.get(key(sender));
        if (client == null) {
            client = clientUdpAddress;
        }
        if (client == null) {
            return;
        }
        Channel udp = udpChannel;
        if (udp == null || !udp.isActive()) {
            return;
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

    private static byte[] buildUdpHeader(InetSocketAddress address) {
        InetAddress inet = address.getAddress();
        if (inet instanceof Inet6Address) {
            byte[] raw = inet.getAddress();
            byte[] header = new byte[4 + 16 + 2];
            header[3] = 4;
            System.arraycopy(raw, 0, header, 4, 16);
            header[20] = (byte) ((address.getPort() >> 8) & 0xFF);
            header[21] = (byte) (address.getPort() & 0xFF);
            return header;
        }
        byte[] raw = inet != null ? inet.getAddress() : new byte[] {0, 0, 0, 0};
        byte[] header = new byte[4 + 4 + 2];
        header[3] = 1;
        System.arraycopy(raw, 0, header, 4, 4);
        header[8] = (byte) ((address.getPort() >> 8) & 0xFF);
        header[9] = (byte) (address.getPort() & 0xFF);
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

    private static InetAddress createAddress(byte[] raw) {
        try {
            return InetAddress.getByAddress(raw);
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String key(InetSocketAddress address) {
        return key(address.getAddress() != null ? address.getAddress() : null, address.getHostString(),
                address.getPort());
    }

    private static String key(InetAddress address, String fallbackHost, int port) {
        if (address instanceof Inet4Address || address instanceof Inet6Address) {
            return address.getHostAddress() + ":" + port;
        }
        return fallbackHost + ":" + port;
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
        UpstreamSocks5Udp up = upstreamUdp;
        if (up != null) {
            up.close();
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
