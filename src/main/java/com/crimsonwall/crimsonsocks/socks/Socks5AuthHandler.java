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
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.handler.codec.socksx.v5.DefaultSocks5InitialResponse;
import io.netty.handler.codec.socksx.v5.DefaultSocks5PasswordAuthResponse;
import io.netty.handler.codec.socksx.v5.Socks5AuthMethod;
import io.netty.handler.codec.socksx.v5.Socks5CommandRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5InitialRequest;
import io.netty.handler.codec.socksx.v5.Socks5Message;
import io.netty.handler.codec.socksx.v5.Socks5PasswordAuthRequest;
import io.netty.handler.codec.socksx.v5.Socks5PasswordAuthRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5PasswordAuthStatus;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Handles SOCKS5 authentication method negotiation (RFC 1928) and optional username/password
 * authentication (RFC 1929). On success it swaps the pipeline to the command phase.
 */
public class Socks5AuthHandler extends ChannelInboundHandlerAdapter {

    private static final Logger LOGGER = LogManager.getLogger(Socks5AuthHandler.class);
    private static final int MAX_AUTH_FAILURES_PER_IP = 20;

    private static final long FAILURE_WINDOW_MS = 5 * 60 * 1000L;

    /** Failure count and start time of the current window. */
    private static final class Failures {
        final long start = System.currentTimeMillis();
        final AtomicInteger count = new AtomicInteger();

        boolean expired() {
            return System.currentTimeMillis() - start > FAILURE_WINDOW_MS;
        }
    }

    private static final ConcurrentHashMap<String, Failures> AUTH_FAILURES =
            new ConcurrentHashMap<>();

    private final CrimsonSocksParam param;
    private final SocksServer server;

    public Socks5AuthHandler(CrimsonSocksParam param, SocksServer server) {
        this.param = param;
        this.server = server;
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (msg instanceof Socks5Message && !((Socks5Message) msg).decoderResult().isSuccess()) {
            LOGGER.debug("Malformed SOCKS5 message from {}: {}",
                    clientAddress(ctx), ((Socks5Message) msg).decoderResult().cause().getMessage());
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }
        if (msg instanceof Socks5InitialRequest) {
            handleInitialRequest(ctx, (Socks5InitialRequest) msg);
        } else if (msg instanceof Socks5PasswordAuthRequest) {
            handlePasswordAuth(ctx, (Socks5PasswordAuthRequest) msg);
        } else {
            ctx.fireChannelRead(msg);
        }
    }

    private void handleInitialRequest(ChannelHandlerContext ctx, Socks5InitialRequest req) {
        if (param.isAuthRequired()) {
            if (!req.authMethods().contains(Socks5AuthMethod.PASSWORD)) {
                LOGGER.debug("Client {} does not support PASSWORD auth", clientAddress(ctx));
                ctx.writeAndFlush(new DefaultSocks5InitialResponse(Socks5AuthMethod.UNACCEPTED));
                SocksServer.closeOnFlush(ctx.channel());
                return;
            }
            if (isRateLimited(ctx)) {
                ctx.writeAndFlush(new DefaultSocks5InitialResponse(Socks5AuthMethod.UNACCEPTED));
                SocksServer.closeOnFlush(ctx.channel());
                return;
            }
            ctx.writeAndFlush(new DefaultSocks5InitialResponse(Socks5AuthMethod.PASSWORD));
            // Swap the initial decoder for the RFC 1929 password decoder. Adding before this
            // handler and then removing the initial decoder also forwards any pipelined bytes.
            if (ctx.pipeline().get("socks5PasswordDecoder") == null) {
                ctx.pipeline().addBefore(ctx.name(), "socks5PasswordDecoder",
                        new Socks5PasswordAuthRequestDecoder());
            }
            removeIfPresent(ctx, "socks5InitialDecoder");
            return;
        }

        if (!req.authMethods().contains(Socks5AuthMethod.NO_AUTH)) {
            LOGGER.debug("Client {} did not offer NO_AUTH", clientAddress(ctx));
            ctx.writeAndFlush(new DefaultSocks5InitialResponse(Socks5AuthMethod.UNACCEPTED));
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }
        ctx.writeAndFlush(new DefaultSocks5InitialResponse(Socks5AuthMethod.NO_AUTH));
        installCommandHandlers(ctx);
    }

    private void handlePasswordAuth(ChannelHandlerContext ctx, Socks5PasswordAuthRequest req) {
        String configUser = param.getAuthUsername();
        String configPass = param.getAuthPassword();
        if (configUser == null || configUser.isEmpty() || configPass == null || configPass.isEmpty()) {
            LOGGER.warn("SOCKS5 authentication is enabled but no credentials are configured; "
                    + "rejecting connection from {}", clientAddress(ctx));
            ctx.writeAndFlush(new DefaultSocks5PasswordAuthResponse(
                    Socks5PasswordAuthStatus.FAILURE));
            SocksServer.closeOnFlush(ctx.channel());
            return;
        }

        boolean userOk = MessageDigest.isEqual(
                configUser.getBytes(StandardCharsets.UTF_8),
                req.username().getBytes(StandardCharsets.UTF_8));
        boolean passOk = MessageDigest.isEqual(
                configPass.getBytes(StandardCharsets.UTF_8),
                req.password().getBytes(StandardCharsets.UTF_8));

        if (userOk && passOk) {
            clearFailures(ctx);
            LOGGER.debug("SOCKS5 authentication succeeded for {}", clientAddress(ctx));
            ctx.writeAndFlush(new DefaultSocks5PasswordAuthResponse(
                    Socks5PasswordAuthStatus.SUCCESS));
            installCommandHandlers(ctx);
        } else {
            recordFailure(ctx);
            LOGGER.warn("SOCKS5 authentication failed from {}", clientAddress(ctx));
            ctx.writeAndFlush(new DefaultSocks5PasswordAuthResponse(
                    Socks5PasswordAuthStatus.FAILURE));
            SocksServer.closeOnFlush(ctx.channel());
        }
    }

    private void installCommandHandlers(ChannelHandlerContext ctx) {
        if (ctx.pipeline().get("socks5CommandDecoder") == null) {
            ctx.pipeline().addBefore(ctx.name(), "socks5CommandDecoder",
                    new Socks5CommandRequestDecoder());
        }
        if (ctx.pipeline().get("socks5ConnectHandler") == null) {
            ctx.pipeline().addBefore(ctx.name(), "socks5ConnectHandler",
                    new Socks5ConnectHandler(param, server));
        }
        removeIfPresent(ctx, "socks5InitialDecoder");
        removeIfPresent(ctx, "socks5PasswordDecoder");
        removeIfPresent(ctx, ctx.name());
    }

    private static void removeIfPresent(ChannelHandlerContext ctx, String name) {
        if (name != null && ctx.pipeline().get(name) != null) {
            ctx.pipeline().remove(name);
        }
    }

    private static String clientAddress(ChannelHandlerContext ctx) {
        if (ctx.channel().remoteAddress() instanceof InetSocketAddress) {
            InetSocketAddress a = (InetSocketAddress) ctx.channel().remoteAddress();
            return a.getAddress() != null ? a.getAddress().getHostAddress() : a.getHostString();
        }
        return String.valueOf(ctx.channel().remoteAddress());
    }

    private static boolean isRateLimited(ChannelHandlerContext ctx) {
        Failures failures = AUTH_FAILURES.get(clientAddress(ctx));
        return failures != null && !failures.expired()
                && failures.count.get() >= MAX_AUTH_FAILURES_PER_IP;
    }

    private static void recordFailure(ChannelHandlerContext ctx) {
        AUTH_FAILURES.compute(clientAddress(ctx),
                (k, old) -> old == null || old.expired() ? new Failures() : old)
                .count.incrementAndGet();
    }

    private static void clearFailures(ChannelHandlerContext ctx) {
        AUTH_FAILURES.remove(clientAddress(ctx));
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        LOGGER.debug("SOCKS5 handshake error from {}: {}", clientAddress(ctx), cause.toString());
        SocksServer.closeOnFlush(ctx.channel());
    }
}
