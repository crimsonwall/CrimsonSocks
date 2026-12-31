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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.net.InetSocketAddress;
import org.junit.jupiter.api.Test;

/** Checks that parsed data counts against the total capture limit. */
class CaptureLimitTest {

    private static StreamSession session() {
        return new StreamSession(null, InetSocketAddress.createUnresolved("crimsonwall.com", 443),
                StreamSession.Mode.INSPECT, 1024);
    }

    @Test
    void countsExchangesAndEvictsClosedSessions() {
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.setMaxTotalCaptureBytes(1024 * 1024);
        SocksServer server = new SocksServer(param);
        for (int i = 0; i < 20; i++) {
            StreamSession s = session();
            server.registerSession(s);
            byte[] body = new byte[100 * 1024];
            s.addHttpExchange(body, body, "CW-exchange");
            s.addWebSocketMessage(true, "Binary", body, false);
            server.finishSession(s, StreamSession.State.CLOSED, null);
        }
        assertTrue(server.getRetainedBytes() <= 1024 * 1024, "" + server.getRetainedBytes());
        assertTrue(server.getSessionCount() < 20);
        server.clearHistory();
        assertEquals(0, server.getRetainedBytes());
    }

    @Test
    void limitsOneActiveSession() {
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.setMaxTotalCaptureBytes(1024 * 1024);
        SocksServer server = new SocksServer(param);
        StreamSession s = session();
        server.registerSession(s);
        for (int i = 0; i < 500; i++) {
            s.addWebSocketMessage(true, "Binary", new byte[200 * 1024], false);
        }
        assertTrue(server.getRetainedBytes() <= 1024 * 1024, "" + server.getRetainedBytes());
    }

    @Test
    void dropsRawBuffersOfAnActiveSessionOverTheCap() {
        CrimsonSocksParam param = new CrimsonSocksParam();
        // The per-direction buffer is 256 KiB. The total cap is smaller than two buffers.
        param.setMaxTotalCaptureBytes(300 * 1024);
        SocksServer server = new SocksServer(param);
        StreamSession s = new StreamSession(null,
                InetSocketAddress.createUnresolved("crimsonwall.com", 443),
                StreamSession.Mode.INSPECT, 256 * 1024);
        server.registerSession(s);
        byte[] block = new byte[64 * 1024];
        // Fill both raw directions past the total cap.
        for (int i = 0; i < 8; i++) {
            s.captureUp(block, 0, block.length);
            s.captureDown(block, 0, block.length);
        }
        // The total stays within the cap, and the raw buffers were dropped.
        assertTrue(server.getRetainedBytes() <= 300 * 1024, "" + server.getRetainedBytes());
        assertEquals(0, s.getCaptureUpLength());
        assertTrue(s.isCaptureUpTruncated());
    }

    @Test
    void newStreamsKeepCaptureWhenOldStreamsHoldTheCap() {
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.setMaxTotalCaptureBytes(2 * 1024 * 1024);
        SocksServer server = new SocksServer(param);
        // Old streams stay active, so the server cannot evict them. They leave little room.
        for (int i = 0; i < 4; i++) {
            StreamSession old = session();
            server.registerSession(old);
            byte[] body = new byte[100 * 1024];
            for (int j = 0; j < 2; j++) {
                old.addHttpExchange(body, body, "CW-old");
            }
        }
        for (int i = 0; i < 3; i++) {
            StreamSession next = session();
            server.registerSession(next);
            next.addHttpExchange(new byte[150 * 1024], new byte[150 * 1024], "CW-new");
            next.captureUp(new byte[500], 0, 500);
            assertEquals(1, next.getHttpExchanges().size());
            assertEquals(500, next.getCaptureUpLength());
        }
        assertTrue(server.getRetainedBytes() <= 2 * 1024 * 1024, "" + server.getRetainedBytes());
    }
}
