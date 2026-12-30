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

import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import io.netty.channel.socket.SocketChannel;
import io.netty.handler.timeout.IdleStateEvent;
import io.netty.handler.timeout.IdleStateHandler;
import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Bidirectional byte pump for pass-through mode with read-driven backpressure and TCP half-close
 * propagation. No payload data is captured or retained.
 */
public class RelayHandler extends ChannelInboundHandlerAdapter {

    private static final Logger LOGGER = LogManager.getLogger(RelayHandler.class);

    private final Channel peer;
    private final StreamSession session;
    private final SocksServer server;
    private final boolean isClientSide;
    private final SharedRelay relay;
    private final AtomicLong updateCounter = new AtomicLong(0);

    private RelayHandler(Channel peer, StreamSession session, SocksServer server,
            boolean isClientSide, SharedRelay relay) {
        this.peer = peer;
        this.session = session;
        this.server = server;
        this.isClientSide = isClientSide;
        this.relay = relay;
    }

    public static void install(Channel clientChannel, Channel upstreamChannel,
            StreamSession session, SocksServer server) {
        clientChannel.config().setAutoRead(false);
        upstreamChannel.config().setAutoRead(false);

        int idleMs = server != null ? server.getParam().getIdleTimeoutMs() : 0;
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

        SharedRelay shared = new SharedRelay(clientChannel, upstreamChannel, session, server);
        clientChannel.pipeline().addLast("relayClient",
                new RelayHandler(upstreamChannel, session, server, true, shared));
        upstreamChannel.pipeline().addLast("relayUpstream",
                new RelayHandler(clientChannel, session, server, false, shared));

        clientChannel.read();
        upstreamChannel.read();
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (msg instanceof ByteBuf) {
            ByteBuf buf = (ByteBuf) msg;
            int readable = buf.readableBytes();
            if (readable == 0) {
                buf.release();
                if (ctx.channel().isActive()) {
                    ctx.channel().read();
                }
                return;
            }
            if (!peer.isActive()) {
                buf.release();
                relay.error("Peer connection closed", null);
                return;
            }

            if (isClientSide) {
                session.addBytesUp(readable);
            } else {
                session.addBytesDown(readable);
            }

            peer.writeAndFlush(buf).addListener(future -> {
                if (future.isSuccess()) {
                    if (ctx.channel().isActive()) {
                        ctx.channel().read();
                    }
                } else {
                    relay.error("Write to peer failed: "
                            + (future.cause() != null ? future.cause().getMessage() : "unknown"), null);
                }
            });

            if (server != null && updateCounter.incrementAndGet() % 16 == 0) {
                server.updateSession(session);
            }
        } else {
            ctx.fireChannelRead(msg);
            if (ctx.channel().isActive()) {
                ctx.channel().read();
            }
        }
    }

    @Override
    public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
        if (evt instanceof ChannelInputShutdownEvent) {
            relay.inputShutdown(isClientSide, peer);
            return;
        }
        if (evt instanceof IdleStateEvent) {
            relay.error("Connection idle timeout", null);
            return;
        }
        super.userEventTriggered(ctx, evt);
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) {
        relay.fullClose();
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        if (cause instanceof IOException) {
            LOGGER.debug("Relay I/O error (clientSide={}): {}", isClientSide, cause.getMessage());
        } else {
            LOGGER.warn("Relay error (clientSide={})", isClientSide, cause);
        }
        relay.error("Relay error: " + cause.getMessage(), cause);
    }

    /** Shared close/half-close coordination for both directions of one relayed stream. */
    private static final class SharedRelay {
        private final Channel client;
        private final Channel upstream;
        private final StreamSession session;
        private final SocksServer server;
        private final AtomicBoolean closed = new AtomicBoolean(false);
        private final AtomicBoolean clientInputClosed = new AtomicBoolean(false);
        private final AtomicBoolean upstreamInputClosed = new AtomicBoolean(false);

        SharedRelay(Channel client, Channel upstream, StreamSession session, SocksServer server) {
            this.client = client;
            this.upstream = upstream;
            this.session = session;
            this.server = server;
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
                ((SocketChannel) peer).shutdownOutput();
            } else {
                fullClose();
                return;
            }
            if (clientInputClosed.get() && upstreamInputClosed.get()) {
                finish(StreamSession.State.CLOSED, null);
            }
        }

        void fullClose() {
            finish(StreamSession.State.CLOSED, null);
        }

        void error(String message, Throwable cause) {
            if (cause != null) {
                LOGGER.debug("Relay error: {}", message);
            }
            finish(StreamSession.State.ERROR, message);
        }

        private void finish(StreamSession.State state, String error) {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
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
    }
}
