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

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ProbeServiceTest {

    @Test
    void probesAndReplaysDirectHttp() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread thread = new Thread(() -> {
                try (Socket s = server.accept()) {
                    InputStream in = s.getInputStream();
                    byte[] buf = new byte[1024];
                    int n = in.read(buf);
                    if (n > 0) {
                        OutputStream out = s.getOutputStream();
                        byte[] body = "hello".getBytes(StandardCharsets.UTF_8);
                        out.write(("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                                .getBytes(StandardCharsets.US_ASCII));
                        out.write(body);
                        out.flush();
                    }
                } catch (Exception ignored) {
                    // test server
                }
            });
            thread.setDaemon(true);
            thread.start();
            CrimsonSocksParam p = new CrimsonSocksParam();
            p.setDnsStaticHosts("test.local=127.0.0.1");
            ProbeService.ProbeResult probe = ProbeService.probe(p, "direct", "test.local",
                    server.getLocalPort(), false, 2000);
            assertTrue(probe.connected, probe.error);

            // Separate server socket for replay because probe consumed the first accept
            try (ServerSocket server2 = new ServerSocket(0)) {
                Thread t2 = new Thread(() -> {
                    try (Socket s = server2.accept()) {
                        InputStream in = s.getInputStream();
                        byte[] buf = new byte[1024];
                        in.read(buf);
                        OutputStream out = s.getOutputStream();
                        out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                                .getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                    } catch (Exception ignored) {
                        // test server
                    }
                });
                t2.setDaemon(true);
                t2.start();
                ProbeService.ReplayResult replay = ProbeService.replay(p, "direct", "test.local",
                        server2.getLocalPort(), false, "test.local",
                        "GET / HTTP/1.1\r\nHost: test.local\r\n\r\n"
                                .getBytes(StandardCharsets.US_ASCII), 2000);
                assertTrue(replay.success, replay.error);
                assertTrue(new String(replay.response, StandardCharsets.ISO_8859_1)
                        .endsWith("\r\n\r\nok"));
            }
        }
    }
}
