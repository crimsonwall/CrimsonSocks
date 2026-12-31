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
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelPipeline;
import io.netty.handler.codec.socksx.v4.DefaultSocks4CommandResponse;
import io.netty.handler.codec.socksx.v4.Socks4CommandRequest;
import io.netty.handler.codec.socksx.v4.Socks4CommandStatus;
import io.netty.handler.codec.socksx.v4.Socks4CommandType;
import io.netty.handler.codec.socksx.v4.Socks4Message;
import io.netty.handler.codec.socksx.v4.Socks4ServerDecoder;
import io.netty.handler.codec.socksx.v4.Socks4ServerEncoder;
import io.netty.handler.timeout.ReadTimeoutHandler;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Handles SOCKS4/4a CONNECT requests. Username/password authentication is not part of SOCKS4, so
 * connections are rejected when proxy authentication is enabled.
 */
public class Socks4Handler extends ChannelInboundHandlerAdapter {

    private static final Logger LOGGER = LogManager.getLogger(Socks4Handler.class);

    private final CrimsonSocksParam param;
    private final SocksServer server;
    private final List<ByteBuf> pending = new ArrayList<>();
    private final AtomicBoolean completed = new AtomicBoolean(false);
    private volatile StreamSession session;
    private volatile Channel upstreamChannel;
    private volatile boolean relayInstalled;

    public Socks4Handler(CrimsonSocksParam param, SocksServer server) {
        this.param = param;
        this.server = server;
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (msg instanceof Socks4CommandRequest) {
            Socks4Message socksMsg = (Socks4Message) msg;
            if (!socksMsg.decoderResult().isSuccess()) {
                ctx.writeAndFlush(new DefaultSocks4CommandResponse(
                        Socks4CommandStatus.REJECTED_OR_FAILED));
                SocksServer.closeOnFlush(ctx.channel());
                return;
            }
            handleRequest(ctx, (Socks4CommandRequest) msg);
        } else if (msg instanceof ByteBuf) {
            if (relayInstalled) {
                ctx.fireChannelRead(msg);
            } else {
                pending.add((ByteBuf) msg);
            }
        } else {
            ctx.fireChannelRead(msg);
        }
    }

    private void handleRequest(ChannelHandlerContext ctx, Socks4CommandRequest req) {
        if (param.isAuthRequired()
                || req.type() != Socks4CommandType.CONNECT
                || req.dstAddr() == null || req.dstAddr().isEmpty()
                || req.dstPort() < 1 || req.dstPort() > 65535) {
            ctx.writeAndFlush(new DefaultSocks4CommandResponse(
                    Socks4CommandStatus.REJECTED_OR_FAILED));
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }
        ctx.channel().config().setAutoRead(false);
        String targetHost = req.dstAddr();
        int targetPort = req.dstPort();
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
        newSession.setDetectedProtocol("SOCKS4");
        this.session = newSession;
        server.registerSession(newSession);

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
                        ctx.writeAndFlush(new DefaultSocks4CommandResponse(
                                Socks4CommandStatus.SUCCESS, "0.0.0.0", 0));
                        removeHandshakeHandlers(ctx);
                        if (routing.getMode() == StreamSession.Mode.PASS_THROUGH) {
                            RelayHandler.install(ctx.channel(), upstream, newSession, server);
                        } else {
                            InspectionPipeline.install(ctx.channel(), upstream, newSession,
                                    server, param);
                        }
                        relayInstalled = true;
                        for (ByteBuf buf : pending) {
                            if (ctx.channel().isActive()) {
                                ctx.channel().pipeline().fireChannelRead(buf);
                            } else {
                                buf.release();
                            }
                        }
                        pending.clear();
                    }

                    @Override
                    public void onFailure(Throwable cause, io.netty.handler.codec.socksx.v5.Socks5CommandStatus status) {
                        if (!completed.compareAndSet(false, true)) {
                            return;
                        }
                        String error = cause != null && cause.getMessage() != null
                                ? cause.getMessage() : "connect failed";
                        LOGGER.debug("SOCKS4 upstream connection failed for {}:{}: {}",
                                targetHost, targetPort, error);
                        server.finishSession(newSession, StreamSession.State.ERROR,
                                "Connection failed: " + error);
                        releasePending();
                        ctx.writeAndFlush(new DefaultSocks4CommandResponse(
                                Socks4CommandStatus.REJECTED_OR_FAILED));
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

    private static void removeHandshakeHandlers(ChannelHandlerContext ctx) {
        ChannelPipeline pipeline = ctx.pipeline();
        removeIfPresent(pipeline, Socks4ServerDecoder.class);
        removeIfPresent(pipeline, Socks4ServerEncoder.class);
        removeIfPresent(pipeline, ReadTimeoutHandler.class);
        if (pipeline.get(ctx.name()) != null) {
            pipeline.remove(ctx.name());
        }
    }

    private static <T extends io.netty.channel.ChannelHandler> void removeIfPresent(
            ChannelPipeline pipeline, Class<T> type) {
        if (pipeline.get(type) != null) {
            pipeline.remove(type);
        }
    }

    private void releasePending() {
        for (ByteBuf buf : pending) {
            buf.release();
        }
        pending.clear();
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        LOGGER.debug("SOCKS4 handler error: {}", cause.toString());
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
        }
        SocksServer.closeOnFlush(ctx.channel());
    }
}
