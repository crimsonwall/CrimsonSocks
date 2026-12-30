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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class UpstreamTesterTest {

    private interface Handler {
        void handle(Socket socket) throws IOException;
    }

    private static Thread serve(ServerSocket server, Handler handler) {
        Thread thread = new Thread(() -> {
            try (Socket socket = server.accept()) {
                handler.handle(socket);
            } catch (IOException ignored) {
                // test server shutdown
            }
        });
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static String readHeaders(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int matched = 0;
        int b;
        while ((b = in.read()) != -1) {
            sb.append((char) b);
            if ((matched == 0 || matched == 2) && b == '\r') {
                matched++;
            } else if ((matched == 1 || matched == 3) && b == '\n') {
                matched++;
                if (matched == 4) {
                    break;
                }
            } else {
                matched = 0;
            }
        }
        return sb.toString();
    }

    @Test
    void directConnectionSucceeds() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread t = serve(server, s -> { });
            UpstreamTester.Result result = UpstreamTester.test(
                    CrimsonSocksParam.UPSTREAM_DIRECT, "", 0, "", "",
                    "127.0.0.1", server.getLocalPort(), 2000);
            assertTrue(result.isSuccess(), result.getDetail());
            t.join(2000);
        }
    }

    @Test
    void httpConnectSuccessSendsAuthAndHandles407() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            AtomicReference<String> seen = new AtomicReference<>();
            Thread t = serve(server, socket -> {
                String headers = readHeaders(socket.getInputStream());
                seen.set(headers);
                socket.getOutputStream().write(
                        "HTTP/1.1 200 Connection established\r\n\r\n"
                                .getBytes(StandardCharsets.US_ASCII));
            });
            UpstreamTester.Result result = UpstreamTester.test(
                    CrimsonSocksParam.UPSTREAM_HTTP, "127.0.0.1", server.getLocalPort(),
                    "alice", "secret", "example.com", 443, 2000);
            assertTrue(result.isSuccess(), result.getDetail());
            t.join(2000);
            String headers = seen.get();
            assertTrue(headers.startsWith("CONNECT example.com:443 HTTP/1.1\r\n"));
            String expected = "Proxy-Authorization: Basic " + Base64.getEncoder()
                    .encodeToString("alice:secret".getBytes(StandardCharsets.UTF_8));
            assertTrue(headers.contains(expected));
        }
        try (ServerSocket server = new ServerSocket(0)) {
            Thread t = serve(server, socket -> {
                readHeaders(socket.getInputStream());
                socket.getOutputStream().write(
                        "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"
                                .getBytes(StandardCharsets.US_ASCII));
            });
            UpstreamTester.Result result = UpstreamTester.test(
                    CrimsonSocksParam.UPSTREAM_HTTP, "127.0.0.1", server.getLocalPort(),
                    "", "", "example.com", 443, 2000);
            assertFalse(result.isSuccess());
            assertTrue(result.getDetail().contains("407"));
            t.join(2000);
        }
    }

    @Test
    void socks5SuccessAndAuthFailure() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            Thread t = serve(server, socket -> {
                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();
                in.read(); // version
                int nmethods = in.read();
                for (int i = 0; i < nmethods; i++) {
                    in.read();
                }
                out.write(new byte[] {0x05, 0x00});
                byte[] head = readExactly(in, 4);
                int atyp = head[3] & 0xFF;
                if (atyp == 0x03) {
                    int len = in.read();
                    readExactly(in, len + 2);
                } else if (atyp == 0x01) {
                    readExactly(in, 6);
                } else {
                    readExactly(in, 18);
                }
                out.write(new byte[] {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            });
            UpstreamTester.Result result = UpstreamTester.test(
                    CrimsonSocksParam.UPSTREAM_SOCKS5, "127.0.0.1", server.getLocalPort(),
                    "", "", "example.com", 443, 2000);
            assertTrue(result.isSuccess(), result.getDetail());
            t.join(2000);
        }
        try (ServerSocket server = new ServerSocket(0)) {
            Thread t = serve(server, socket -> {
                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();
                in.read();
                int nmethods = in.read();
                for (int i = 0; i < nmethods; i++) {
                    in.read();
                }
                out.write(new byte[] {0x05, 0x02});
                in.read(); // auth version
                int ulen = in.read();
                readExactly(in, ulen);
                int plen = in.read();
                readExactly(in, plen);
                out.write(new byte[] {0x01, 0x01});
            });
            UpstreamTester.Result result = UpstreamTester.test(
                    CrimsonSocksParam.UPSTREAM_SOCKS5, "127.0.0.1", server.getLocalPort(),
                    "alice", "wrong", "example.com", 443, 2000);
            assertFalse(result.isSuccess());
            assertTrue(result.getDetail().contains("authentication failed"));
            t.join(2000);
        }
    }

    private static byte[] readExactly(InputStream in, int len) throws IOException {
        byte[] data = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(data, off, len - off);
            if (n < 0) {
                throw new IOException("EOF");
            }
            off += n;
        }
        return data;
    }
}
