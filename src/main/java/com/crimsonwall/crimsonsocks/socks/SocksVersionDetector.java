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
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelPipeline;
import io.netty.handler.codec.socksx.v4.Socks4ServerDecoder;
import io.netty.handler.codec.socksx.v4.Socks4ServerEncoder;

/**
 * Peeks at the first byte of a connection to dispatch SOCKS4/4a (version 4) to the SOCKS4 handler
 * and leave SOCKS5 traffic on the existing SOCKS5 pipeline.
 */
public class SocksVersionDetector extends ChannelInboundHandlerAdapter {

    private final CrimsonSocksParam param;
    private final SocksServer server;

    public SocksVersionDetector(CrimsonSocksParam param, SocksServer server) {
        this.param = param;
        this.server = server;
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        if (!(msg instanceof ByteBuf)) {
            ctx.fireChannelRead(msg);
            return;
        }
        ByteBuf buf = (ByteBuf) msg;
        if (!buf.isReadable()) {
            buf.release();
            return;
        }
        // The settings can change while the server runs. Never serve an open proxy.
        io.netty.channel.Channel listener = ctx.channel().parent();
        if (listener != null && listener.localAddress() instanceof java.net.InetSocketAddress
                && server.isOpenProxy((java.net.InetSocketAddress) listener.localAddress())) {
            buf.release();
            ctx.close();
            return;
        }
        int version = buf.getUnsignedByte(buf.readerIndex());
        ChannelPipeline pipeline = ctx.pipeline();
        if (version == 4) {
            pipeline.remove("socks5InitialDecoder");
            pipeline.remove("socks5AuthHandler");
            pipeline.remove("socks5Encoder");
            pipeline.addLast("socks4Encoder", Socks4ServerEncoder.INSTANCE);
            pipeline.addLast("socks4Decoder", new Socks4ServerDecoder());
            pipeline.addLast("socks4Handler", new Socks4Handler(param, server));
        }
        pipeline.remove(this);
        pipeline.fireChannelRead(buf);
    }
}
