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
import com.crimsonwall.crimsonsocks.inspect.InspectionPipeline;
import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.FixedRecvByteBufAllocator;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.handler.codec.socksx.v5.DefaultSocks5CommandResponse;
import io.netty.handler.codec.socksx.v5.Socks5AddressType;
import io.netty.handler.codec.socksx.v5.Socks5CommandRequest;
import io.netty.handler.codec.socksx.v5.Socks5CommandRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5CommandStatus;
import io.netty.handler.codec.socksx.v5.Socks5CommandType;
import io.netty.handler.codec.socksx.v5.Socks5Message;
import io.netty.handler.codec.socksx.v5.Socks5ServerEncoder;
import io.netty.handler.timeout.ReadTimeoutHandler;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Handles the SOCKS5 CONNECT command: creates the session, opens the upstream connection (direct
 * or via an upstream proxy), replies to the client and installs the relay or inspection pipeline.
 */
public class Socks5ConnectHandler extends ChannelInboundHandlerAdapter {

    private static final Logger LOGGER = LogManager.getLogger(Socks5ConnectHandler.class);

    private final CrimsonSocksParam param;
    private final SocksServer server;
    private final List<ByteBuf> pendingClientBytes = new ArrayList<>();
    private final AtomicBoolean completed = new AtomicBoolean(false);

    private volatile StreamSession session;
    private volatile Channel upstreamChannel;
    private volatile boolean relayInstalled;

    public Socks5ConnectHandler(CrimsonSocksParam param, SocksServer server) {
        this.param = param;
        this.server = server;
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (msg instanceof Socks5CommandRequest) {
            Socks5Message socksMsg = (Socks5Message) msg;
            Socks5CommandRequest req = (Socks5CommandRequest) msg;
            if (!socksMsg.decoderResult().isSuccess()) {
                LOGGER.debug("Malformed SOCKS5 command from {}", ctx.channel().remoteAddress());
                ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                        Socks5CommandStatus.ADDRESS_UNSUPPORTED, Socks5AddressType.IPv4));
                SocksServer.closeOnFlush(ctx.channel());
                return;
            }
            handleConnect(ctx, req);
        } else if (msg instanceof ByteBuf) {
            if (relayInstalled) {
                ctx.fireChannelRead(msg);
            } else {
                pendingClientBytes.add((ByteBuf) msg);
            }
        } else {
            ctx.fireChannelRead(msg);
        }
    }

    private void handleConnect(ChannelHandlerContext ctx, Socks5CommandRequest req) {
        if (req.type() == Socks5CommandType.UDP_ASSOCIATE) {
            handleUdpAssociate(ctx, req);
            return;
        }
        if (req.type() != Socks5CommandType.CONNECT) {
            LOGGER.debug("Unsupported SOCKS5 command: {}", req.type());
            ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                    Socks5CommandStatus.COMMAND_UNSUPPORTED, Socks5AddressType.IPv4));
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }

        String targetHost = req.dstAddr();
        int targetPort = req.dstPort();
        if (targetHost == null || targetHost.isEmpty() || targetPort < 1 || targetPort > 65535) {
            ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                    Socks5CommandStatus.ADDRESS_UNSUPPORTED, Socks5AddressType.IPv4));
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }

        // Stop further reads until relay/inspection is installed; buffered bytes are preserved.
        ctx.channel().config().setAutoRead(false);

        InetSocketAddress sourceAddr = ctx.channel().remoteAddress() instanceof InetSocketAddress
                ? (InetSocketAddress) ctx.channel().remoteAddress() : null;
        InetSocketAddress targetAddr = InetSocketAddress.createUnresolved(targetHost, targetPort);

        SocksServer.Routing routing = server.resolveRouting(targetHost);
        StreamSession newSession = new StreamSession(
                sourceAddr, targetAddr, routing.getMode(), param.getMaxCaptureBytes());
        newSession.setMatchedRule(routing.getRuleName());
        newSession.setTlsPolicy(routing.getTlsMode());
        newSession.setRuleRoute(routing.getRoute());
        newSession.setEgressRoute(describeRoute(routing.getRoute()));
        this.session = newSession;
        server.registerSession(newSession);

        // If the client disappears while we are connecting, clean up and finish the session.
        ctx.channel().closeFuture().addListener(f -> {
            if (!relayInstalled && completed.compareAndSet(false, true)) {
                releasePending();
                Channel upstream = upstreamChannel;
                if (upstream != null) {
                    upstream.close();
                }
                server.finishSession(newSession, StreamSession.State.CLOSED,
                        "Client disconnected before connection was established");
            }
        });

        LOGGER.debug("SOCKS5 CONNECT from {} to {}:{} (mode={}, rule={})",
                sourceAddr != null ? sourceAddr : ctx.channel().remoteAddress(),
                targetHost, targetPort, routing.getMode(), routing.getRuleName());

        UpstreamConnector.connect(ctx.channel(), server, param, targetHost, targetPort,
                routing.getRoute(), new UpstreamConnector.Callback() {
                    @Override
                    public void onNotice(String notice) {
                        newSession.addNotice(notice);
                    }

                    @Override
                    public void onRoute(String description) {
                        newSession.setEgressRoute(description);
                    }

                    @Override
                    public void onSuccess(Channel upstream, InetSocketAddress resolvedTarget) {
                        if (!completed.compareAndSet(false, true)) {
                            upstream.close();
                            return;
                        }
                        if (!ctx.channel().isActive()) {
                            upstream.close();
                            releasePending();
                            server.finishSession(newSession, StreamSession.State.CLOSED,
                                    "Client disconnected before connection was established");
                            return;
                        }
                        upstreamChannel = upstream;
                        newSession.setResolvedTarget(resolvedTarget);
                        newSession.setChannels(ctx.channel(), upstream);
                        newSession.setState(StreamSession.State.ACTIVE);
                        server.updateSession(newSession);

                        // Reply with the proxy's bound local address (or 0.0.0.0:0 fallback).
                        writeSuccessResponse(ctx, upstream);

                        removeHandshakeHandlers(ctx);
                        installRelayPipeline(ctx.channel(), upstream, newSession,
                                routing.getMode());
                        relayInstalled = true;
                        // Feed any client bytes that arrived pipelined with the CONNECT request.
                        for (ByteBuf buf : pendingClientBytes) {
                            if (ctx.channel().isActive()) {
                                ctx.channel().pipeline().fireChannelRead(buf);
                            } else {
                                buf.release();
                            }
                        }
                        pendingClientBytes.clear();
                    }

                    @Override
                    public void onFailure(Throwable cause, Socks5CommandStatus status) {
                        if (!completed.compareAndSet(false, true)) {
                            return;
                        }
                        String error = cause != null && cause.getMessage() != null
                                ? cause.getMessage() : status.toString();
                        LOGGER.debug("Upstream connection failed for {}:{}: {}",
                                targetHost, targetPort, error);
                        server.finishSession(newSession, StreamSession.State.ERROR,
                                "Connection failed: " + error);
                        releasePending();
                        ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                                status, Socks5AddressType.IPv4));
                        SocksServer.closeOnFlush(ctx.channel());
                    }
                });
    }

    /** A first label for the route. UpstreamConnector reports the real route later. */
    private String describeRoute(String ruleRoute) {
        if (ruleRoute != null && !ruleRoute.isEmpty()) {
            return ruleRoute;
        }
        String discovery = param.getProxyDiscoveryMode();
        if ("PAC".equals(discovery) || "SYSTEM".equals(discovery)) {
            return discovery;
        }
        return param.getUpstreamMode();
    }

    private void handleUdpAssociate(ChannelHandlerContext ctx, Socks5CommandRequest req) {
        ctx.channel().config().setAutoRead(false);
        // The TCP control connection only signals association lifetime; close it on FIN.
        ctx.channel().config().setOption(ChannelOption.ALLOW_HALF_CLOSURE, false);
        InetSocketAddress sourceAddr = ctx.channel().remoteAddress() instanceof InetSocketAddress
                ? (InetSocketAddress) ctx.channel().remoteAddress() : null;
        InetSocketAddress declaredClient = InetSocketAddress.createUnresolved(
                req.dstAddr() == null ? "" : req.dstAddr(), req.dstPort());
        SocksServer.Routing routing = server.resolveRouting(
                req.dstAddr() == null ? "" : req.dstAddr());
        StreamSession newSession = new StreamSession(
                sourceAddr, declaredClient, StreamSession.Mode.PASS_THROUGH,
                param.getMaxCaptureBytes());
        newSession.setDetectedProtocol("UDP");
        newSession.setUdp(true);
        newSession.setMatchedRule(routing.getRuleName());
        newSession.setTlsPolicy(routing.getTlsMode());
        newSession.setRuleRoute(routing.getRoute());
        newSession.setEgressRoute(describeRoute(routing.getRoute()));
        this.session = newSession;
        server.registerSession(newSession);

        UdpRelayHandler relay = new UdpRelayHandler(server, param, newSession, ctx.channel(), routing.getRoute());
        Bootstrap bootstrap = new Bootstrap();
        bootstrap.group(ctx.channel().eventLoop())
                .channel(NioDatagramChannel.class)
                // The default buffer cuts datagrams over 2048 bytes.
                .option(ChannelOption.RCVBUF_ALLOCATOR, new FixedRecvByteBufAllocator(65535))
                .handler(relay);
        ChannelFuture bindFuture;
        try {
            bindFuture = bootstrap.bind(new InetSocketAddress(param.getBindAddress(), 0));
        } catch (RuntimeException e) {
            server.finishSession(newSession, StreamSession.State.ERROR,
                    "UDP bind failed: " + e.getMessage());
            ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                    Socks5CommandStatus.FAILURE, Socks5AddressType.IPv4));
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }
        bindFuture.addListener((ChannelFutureListener) future -> {
            if (!future.isSuccess()) {
                server.finishSession(newSession, StreamSession.State.ERROR,
                        "UDP bind failed: "
                                + (future.cause() != null ? future.cause().getMessage() : "unknown"));
                ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                        Socks5CommandStatus.FAILURE, Socks5AddressType.IPv4));
                SocksServer.closeOnFlush(ctx.channel());
                return;
            }
            Channel udpChannel = future.channel();
            relay.setUdpChannel(udpChannel);
            newSession.setChannels(ctx.channel(), udpChannel);
            newSession.setState(StreamSession.State.ACTIVE);
            server.updateSession(newSession);

            InetSocketAddress udpLocal = (InetSocketAddress) udpChannel.localAddress();
            InetSocketAddress tcpLocal = (InetSocketAddress) ctx.channel().localAddress();
            String replyAddress = tcpLocal != null && tcpLocal.getAddress() != null
                    ? tcpLocal.getAddress().getHostAddress() : "127.0.0.1";
            Socks5AddressType type = replyAddress.indexOf(':') >= 0
                    ? Socks5AddressType.IPv6 : Socks5AddressType.IPv4;
            int replyPort = udpLocal != null ? udpLocal.getPort() : 0;
            ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                    Socks5CommandStatus.SUCCESS, type, replyAddress, replyPort));
            removeHandshakeHandlers(ctx);
            // Keep reading the idle control connection so client FIN/close ends the association.
            ctx.channel().config().setAutoRead(true);
            relay.start();
        });
    }

    private static void writeSuccessResponse(ChannelHandlerContext ctx, Channel upstream) {
        Socks5AddressType type = Socks5AddressType.IPv4;
        String address = "0.0.0.0";
        int port = 0;
        if (upstream.localAddress() instanceof InetSocketAddress) {
            InetSocketAddress local = (InetSocketAddress) upstream.localAddress();
            if (local.getAddress() != null) {
                if (local.getAddress() instanceof Inet6Address) {
                    type = Socks5AddressType.IPv6;
                } else if (local.getAddress() instanceof Inet4Address) {
                    type = Socks5AddressType.IPv4;
                }
                address = local.getAddress().getHostAddress();
                port = local.getPort();
            }
        }
        ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                Socks5CommandStatus.SUCCESS, type, address, port));
    }

    private static void removeHandshakeHandlers(ChannelHandlerContext ctx) {
        ChannelPipeline pipeline = ctx.pipeline();
        removeIfPresent(pipeline, Socks5CommandRequestDecoder.class);
        removeIfPresent(pipeline, Socks5ServerEncoder.class);
        removeIfPresent(pipeline, ReadTimeoutHandler.class);
        removeIfPresent(pipeline, ctx.name());
    }

    private static <T extends io.netty.channel.ChannelHandler> void removeIfPresent(
            ChannelPipeline pipeline, Class<T> type) {
        if (pipeline.get(type) != null) {
            pipeline.remove(type);
        }
    }

    private static void removeIfPresent(ChannelPipeline pipeline, String name) {
        if (name != null && pipeline.get(name) != null) {
            pipeline.remove(name);
        }
    }

    private void releasePending() {
        for (ByteBuf buf : pendingClientBytes) {
            buf.release();
        }
        pendingClientBytes.clear();
    }

    private void installRelayPipeline(Channel clientChannel, Channel upstreamChannel,
            StreamSession streamSession, StreamSession.Mode mode) {
        if (mode == StreamSession.Mode.PASS_THROUGH) {
            RelayHandler.install(clientChannel, upstreamChannel, streamSession, server);
        } else {
            InspectionPipeline.install(clientChannel, upstreamChannel, streamSession, server, param);
        }
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        LOGGER.warn("Error in SOCKS5 connect handler: {}", cause.toString());
        if (completed.compareAndSet(false, true)) {
            releasePending();
            StreamSession s = session;
            if (s != null) {
                server.finishSession(s, StreamSession.State.ERROR,
                        "Handler error: " + cause.getMessage());
            }
            Channel upstream = upstreamChannel;
            if (upstream != null) {
                upstream.close();
            }
            ctx.writeAndFlush(new DefaultSocks5CommandResponse(
                    Socks5CommandStatus.FAILURE, Socks5AddressType.IPv4))
                    .addListener(ChannelFutureListener.CLOSE);
        } else {
            SocksServer.closeOnFlush(ctx.channel());
        }
    }
}
