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
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.socket.SocketChannel;
import io.netty.handler.codec.socksx.v5.Socks5InitialRequestDecoder;
import io.netty.handler.codec.socksx.v5.Socks5ServerEncoder;
import io.netty.handler.timeout.ReadTimeoutHandler;
import java.util.concurrent.TimeUnit;

/**
 * Assembles the Netty channel pipeline for each accepted SOCKS5 connection.
 *
 * <p>Accepted channels start with {@code AUTO_READ=true} so the SOCKS handshake progresses. The
 * pipeline is switched by the auth/connect handlers once CONNECT succeeds.
 */
public class SocksChannelInitializer extends ChannelInitializer<SocketChannel> {

    private final CrimsonSocksParam param;
    private final SocksServer server;

    public SocksChannelInitializer(CrimsonSocksParam param, SocksServer server) {
        this.param = param;
        this.server = server;
    }

    @Override
    protected void initChannel(SocketChannel ch) {
        ChannelPipeline p = ch.pipeline();
        p.addLast("socksVersionDetector", new SocksVersionDetector(param, server));
        p.addLast("socks5Encoder", Socks5ServerEncoder.DEFAULT);
        p.addLast("handshakeTimeout", new ReadTimeoutHandler(
                Math.max(500, param.getHandshakeTimeoutMs()), TimeUnit.MILLISECONDS));
        p.addLast("socks5InitialDecoder", new Socks5InitialRequestDecoder());
        p.addLast("socks5AuthHandler", new Socks5AuthHandler(param, server));
    }
}
