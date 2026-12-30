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
}
