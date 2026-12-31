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
package com.crimsonwall.crimsonsocks.cert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.zaproxy.addon.network.FakeExtensionNetwork;
import org.zaproxy.addon.network.internal.cert.CertData;
import org.zaproxy.addon.network.internal.cert.CertificateUtils;

/** Runs a client, the SOCKS server and a TLS server on loopback. */
@Timeout(60)
class TlsInterceptionTest {

    private final FakeExtensionNetwork network = new FakeExtensionNetwork();
    private SocksServer server;
    private CrimsonSocksParam param;

    @BeforeEach
    void start() throws Exception {
        ZapCertProvider.reset();
        assertTrue(ZapCertProvider.getInstance().initialize(network),
                ZapCertProvider.getInstance().getLastError());
        param = new CrimsonSocksParam();
        param.setTlsInterception(true);
        param.setFeedHistory(false);
        try (ServerSocket free = new ServerSocket(0)) {
            param.setPort(free.getLocalPort());
        }
        server = new SocksServer(param);
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop();
        server.shutdownResolver();
        ZapCertProvider.reset();
    }

    @Test
    void mintsALeafContextFromThePackagePrivateService() {
        assertNotNull(ZapCertProvider.getInstance().getServerSslContext("www.crimsonwall.com"),
                ZapCertProvider.getInstance().getLastError());
    }

    @Test
    void asksForAnIpSubjectNameForAnIpTarget() {
        ZapCertProvider.getInstance().getServerSslContext("127.0.0.1");
        CertData.Name[] names = network.lastRequest.getSubjectAlternativeNames();
        assertEquals(CertData.Name.IP_ADDRESS, names[names.length - 1].getType());
    }

    @Test
    void checksTheHostNameUnlessTheUserTrustsAll() throws Exception {
        ZapCertProvider provider = ZapCertProvider.getInstance();
        param.setTlsTrustMode("SYSTEM");
        provider.configureClientTls(param);
        var handler = provider.newClientHandler(provider.getClientSslContext(),
                io.netty.buffer.UnpooledByteBufAllocator.DEFAULT, "crimsonwall.com", 443);
        assertEquals("HTTPS",
                handler.engine().getSSLParameters().getEndpointIdentificationAlgorithm());
        io.netty.util.ReferenceCountUtil.release(handler.engine());
    }

    @Test
    void capturesHttp2WhenTheUpstreamHandshakeIsSlow() throws Exception {
        try (Upstream upstream = new Upstream(new String[] {"h2", "http/1.1"}, 300)) {
            try (SSLSocket client = connect(upstream.port(), "h2", "http/1.1")) {
                assertEquals("h2", client.getApplicationProtocol());
                client.getOutputStream().write(h2Request());
                client.getOutputStream().flush();
                StreamSession session = awaitExchange();
                assertTrue(session.getHttpExchanges().get(0).getRequestText()
                        .startsWith("GET /CW-h2 HTTP/1.1"));
                assertTrue(session.getHttpExchanges().get(0).getResponseText()
                        .endsWith("CW-h2-body"));
            }
        }
    }

    @Test
    void offersOnlyHttp11WhenTheUpstreamHasNoHttp2() throws Exception {
        for (String[] upstreamAlpn : new String[][] {{"http/1.1"}, {}}) {
            server.clearHistory();
            try (Upstream upstream = new Upstream(upstreamAlpn, 100)) {
                try (SSLSocket client = connect(upstream.port(), "h2", "http/1.1")) {
                    assertTrue(!"h2".equals(client.getApplicationProtocol()));
                    client.getOutputStream().write(
                            ("GET /CW-h1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                                    .getBytes(StandardCharsets.US_ASCII));
                    client.getOutputStream().flush();
                    StreamSession session = awaitExchange();
                    assertTrue(session.getHttpExchanges().get(0).getResponseText()
                            .endsWith("CW-h1-body"));
                }
            }
            server.disconnectAll();
        }
    }

    @Test
    void interceptsThroughAnHttpsUpstreamProxy() throws Exception {
        try (Upstream upstream = new Upstream(new String[] {"http/1.1"}, 0);
                ServerSocket proxy = httpsProxy()) {
            param.setUpstreamHost("127.0.0.1");
            param.setUpstreamPort(proxy.getLocalPort());
            param.setUpstreamMode(CrimsonSocksParam.UPSTREAM_HTTPS);
            try (SSLSocket client = connect(upstream.port(), "http/1.1")) {
                client.getOutputStream().write(
                        ("GET /CW-proxy HTTP/1.1\r\nHost: localhost\r\n\r\n")
                                .getBytes(StandardCharsets.US_ASCII));
                client.getOutputStream().flush();
                StreamSession session = awaitExchange();
                assertTrue(session.getHttpExchanges().get(0).getResponseText()
                        .endsWith("CW-h1-body"));
            }
        }
    }

    @Test
    void sendsCloseNotifyAndThenFinForAClientHalfClose() throws Exception {
        CompletableFuture<Integer> afterNotify = new CompletableFuture<>();
        KeyManagerFactory keys =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(FakeExtensionNetwork.keyStore("localhost"), CertificateUtils.getPassphrase());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        try (ServerSocket listener = new ServerSocket(0)) {
            daemon(() -> {
                try (Socket raw = listener.accept()) {
                    SSLSocket tls = (SSLSocket) context.getSocketFactory()
                            .createSocket(raw, null, false);
                    tls.setUseClientMode(false);
                    tls.startHandshake();
                    // The close_notify ends the TLS data. The TCP FIN must follow it.
                    while (tls.getInputStream().read() >= 0) {
                        // Discard the request.
                    }
                    raw.setSoTimeout(5_000);
                    int next = raw.getInputStream().read();
                    // The other direction must still work after the half-close.
                    tls.getOutputStream().write("CW-late".getBytes(StandardCharsets.US_ASCII));
                    tls.getOutputStream().flush();
                    afterNotify.complete(next);
                } catch (Exception e) {
                    afterNotify.completeExceptionally(e);
                }
            });
            try (SSLSocket client = connect(listener.getLocalPort(), "http/1.1")) {
                client.getOutputStream().write("CW-ping".getBytes(StandardCharsets.US_ASCII));
                client.getOutputStream().flush();
                client.shutdownOutput();
                assertEquals(-1, afterNotify.get(10, TimeUnit.SECONDS));
                assertEquals("CW-late", new String(
                        client.getInputStream().readNBytes(7), StandardCharsets.US_ASCII));
            }
        }
    }

    /** A minimal HTTPS proxy. It accepts one CONNECT and copies the bytes. */
    private static ServerSocket httpsProxy() throws Exception {
        KeyManagerFactory keys =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(FakeExtensionNetwork.keyStore("127.0.0.1"), CertificateUtils.getPassphrase());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        ServerSocket listener = context.getServerSocketFactory().createServerSocket(0);
        daemon(() -> {
            try (Socket down = listener.accept()) {
                InputStream in = down.getInputStream();
                ByteArrayOutputStream request = new ByteArrayOutputStream();
                while (!request.toString(StandardCharsets.US_ASCII).endsWith("\r\n\r\n")) {
                    request.write(in.read());
                }
                String target = request.toString(StandardCharsets.US_ASCII).split(" ")[1];
                int colon = target.lastIndexOf(':');
                try (Socket up = new Socket(target.substring(0, colon),
                        Integer.parseInt(target.substring(colon + 1)))) {
                    down.getOutputStream().write(
                            "HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    daemon(() -> copy(up, down));
                    copy(down, up);
                }
            } catch (Exception e) {
                // The test fails when no exchange arrives.
            }
        });
        return listener;
    }

    private static void copy(Socket from, Socket to) {
        try {
            from.getInputStream().transferTo(new java.io.FilterOutputStream(to.getOutputStream()) {
                @Override
                public void write(byte[] b, int off, int len) throws java.io.IOException {
                    out.write(b, off, len);
                    out.flush();
                }
            });
        } catch (Exception e) {
            // One side closed the connection.
        }
    }

    private static void daemon(Runnable work) {
        Thread thread = new Thread(work);
        thread.setDaemon(true);
        thread.start();
    }

    private StreamSession awaitExchange() throws Exception {
        long end = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < end) {
            for (StreamSession session : server.getAllSessions()) {
                if (!session.getHttpExchanges().isEmpty()) {
                    return session;
                }
            }
            Thread.sleep(20);
        }
        List<StreamSession> all = server.getAllSessions();
        throw new AssertionError("No exchange captured: "
                + (all.isEmpty() ? "no session" : all.get(0).getError()));
    }

    /** Opens a SOCKS5 tunnel to the upstream and starts TLS inside it. */
    private SSLSocket connect(int upstreamPort, String... alpn) throws Exception {
        Socket socket = new Socket(InetAddress.getLoopbackAddress(), param.getPort());
        socket.setSoTimeout(10_000);
        DataInputStream in = new DataInputStream(socket.getInputStream());
        OutputStream out = socket.getOutputStream();
        out.write(new byte[] {5, 1, 0});
        in.readFully(new byte[2]);
        out.write(new byte[] {5, 1, 0, 1, 127, 0, 0, 1,
                (byte) (upstreamPort >> 8), (byte) upstreamPort});
        in.readFully(new byte[10]);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type) {}

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, null);
        SSLSocket tls = (SSLSocket) context.getSocketFactory()
                .createSocket(socket, "localhost", upstreamPort, true);
        SSLParameters parameters = tls.getSSLParameters();
        parameters.setApplicationProtocols(alpn);
        tls.setSSLParameters(parameters);
        tls.startHandshake();
        return tls;
    }

    private static byte[] frame(int type, int flags, int stream, byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(payload.length >> 16);
        out.write(payload.length >> 8);
        out.write(payload.length);
        out.write(type);
        out.write(flags);
        out.writeBytes(new byte[] {0, 0, 0, (byte) stream});
        out.writeBytes(payload);
        return out.toByteArray();
    }

    private static byte[] headers(String... pairs) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < pairs.length; i += 2) {
            out.write(0);
            out.write(pairs[i].length());
            out.writeBytes(pairs[i].getBytes(StandardCharsets.US_ASCII));
            out.write(pairs[i + 1].length());
            out.writeBytes(pairs[i + 1].getBytes(StandardCharsets.US_ASCII));
        }
        return out.toByteArray();
    }

    private static byte[] h2Request() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        out.writeBytes(frame(4, 0, 0, new byte[0]));
        out.writeBytes(frame(1, 5, 1, headers(":method", "GET", ":path", "/CW-h2",
                ":scheme", "https", ":authority", "localhost")));
        return out.toByteArray();
    }

    /** A TLS server that answers one request after a delayed handshake. */
    private static final class Upstream implements AutoCloseable {
        private final ServerSocket listener = new ServerSocket(0);

        Upstream(String[] alpn, int delayMs) throws Exception {
            KeyManagerFactory keys = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            keys.init(FakeExtensionNetwork.keyStore("localhost"),
                    CertificateUtils.getPassphrase());
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keys.getKeyManagers(), null, null);
            Thread thread = new Thread(() -> {
                try (Socket raw = listener.accept()) {
                    // Start the delay when the ClientHello arrives, not at TCP accept.
                    int first = raw.getInputStream().read();
                    Thread.sleep(delayMs);
                    SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(
                            raw, new ByteArrayInputStream(new byte[] {(byte) first}), true);
                    SSLParameters parameters = tls.getSSLParameters();
                    parameters.setApplicationProtocols(alpn);
                    tls.setSSLParameters(parameters);
                    tls.startHandshake();
                    InputStream in = tls.getInputStream();
                    OutputStream out = tls.getOutputStream();
                    byte[] buffer = new byte[4096];
                    ByteArrayOutputStream seen = new ByteArrayOutputStream();
                    boolean h2 = "h2".equals(tls.getApplicationProtocol());
                    String marker = h2 ? "localhost" : "\r\n\r\n";
                    int n;
                    while (!seen.toString(StandardCharsets.ISO_8859_1).contains(marker)
                            && (n = in.read(buffer)) > 0) {
                        seen.write(buffer, 0, n);
                    }
                    if (h2) {
                        out.write(frame(4, 0, 0, new byte[0]));
                        out.write(frame(1, 4, 1, headers(":status", "200")));
                        out.write(frame(0, 1, 1,
                                "CW-h2-body".getBytes(StandardCharsets.US_ASCII)));
                    } else {
                        out.write(("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nCW-h1-body")
                                .getBytes(StandardCharsets.US_ASCII));
                    }
                    out.flush();
                    while (in.read(buffer) > 0) {
                        // Keep the connection open until the peer closes it.
                    }
                } catch (Exception e) {
                    // The test fails when no exchange arrives.
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return listener.getLocalPort();
        }

        @Override
        public void close() throws Exception {
            listener.close();
        }
    }
}
