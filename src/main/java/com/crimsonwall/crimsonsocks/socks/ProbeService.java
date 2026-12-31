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
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Locale;
import javax.net.ssl.SSLSocket;

/** Connectivity probe and HTTP replay helper using the configured egress route/TLS policy. */
public final class ProbeService {

    public static final class ProbeResult {
        public final boolean connected;
        public final boolean tls;
        public final String tlsProtocol;
        public final String cipher;
        public final String alpn;
        public final String certSubject;
        public final String error;
        public final long elapsedMs;

        ProbeResult(boolean connected, boolean tls, String tlsProtocol, String cipher,
                String alpn, String certSubject, String error, long elapsedMs) {
            this.connected = connected;
            this.tls = tls;
            this.tlsProtocol = tlsProtocol == null ? "" : tlsProtocol;
            this.cipher = cipher == null ? "" : cipher;
            this.alpn = alpn == null ? "" : alpn;
            this.certSubject = certSubject == null ? "" : certSubject;
            this.error = error == null ? "" : error;
            this.elapsedMs = elapsedMs;
        }
    }

    public static final class ReplayResult {
        public final boolean success;
        public final byte[] response;
        public final String error;
        public final long elapsedMs;

        ReplayResult(boolean success, byte[] response, String error, long elapsedMs) {
            this.success = success;
            this.response = response == null ? new byte[0] : response;
            this.error = error == null ? "" : error;
            this.elapsedMs = elapsedMs;
        }
    }

    private ProbeService() {
    }

    public static ProbeResult probe(CrimsonSocksParam param, String ruleRoute, String host,
            int port, boolean tryTls, int timeoutMs) {
        long start = System.nanoTime();
        Socket socket = null;
        try {
            TargetPolicy.check(tryTls, host, port);
            EgressRoute route = EgressRoute.fromConfig(param, ruleRoute, host, port);
            socket = EgressClient.connect(param, route, host, port, timeoutMs);
            if (!tryTls) {
                return new ProbeResult(true, false, "", "", "", "", "", elapsed(start));
            }
            String sni = param.getUpstreamSniOverride() != null
                    && !param.getUpstreamSniOverride().isEmpty()
                    ? param.getUpstreamSniOverride() : host;
            SSLSocket ssl = JsseTls.wrap(param, socket, sni, port);
            ssl.setSoTimeout(timeoutMs);
            try {
                javax.net.ssl.SSLParameters sslParams = ssl.getSSLParameters();
                sslParams.setApplicationProtocols(new String[] {"h2", "http/1.1"});
                ssl.setSSLParameters(sslParams);
            } catch (RuntimeException ignored) {
                // ALPN not supported by provider
            }
            ssl.startHandshake();
            socket = ssl;
            String certSubject = "";
            try {
                java.security.cert.Certificate[] certs = ssl.getSession().getPeerCertificates();
                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                    certSubject = ((X509Certificate) certs[0]).getSubjectX500Principal().getName();
                }
            } catch (Exception ignored) {
                // certificate unavailable
            }
            return new ProbeResult(true, true, ssl.getSession().getProtocol(),
                    ssl.getSession().getCipherSuite(), ssl.getApplicationProtocol(),
                    certSubject, "", elapsed(start));
        } catch (Exception e) {
            return new ProbeResult(false, false, "", "", "", "",
                    e.getMessage() != null ? e.getMessage() : e.toString(), elapsed(start));
        } finally {
            if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
        }
    }

    /** True if the value is a literal IP address and not a host name. */
    public static boolean isIpAddress(String host) {
        return host != null
                && (host.indexOf(':') >= 0 || host.matches("\\d{1,3}(\\.\\d{1,3}){3}"));
    }

    /** Sends a stored request again. The mode check uses the SNI name, or else the host. */
    public static ReplayResult replay(CrimsonSocksParam param, String ruleRoute, String host,
            int port, boolean tls, String sniHost, byte[] request, int timeoutMs) {
        String scopeName = sniHost != null && !sniHost.isEmpty() ? sniHost : host;
        return replay(param, ruleRoute, scopeName, host, port, tls, sniHost, request, timeoutMs);
    }

    /**
     * Sends a stored request again.
     *
     * @param scopeName the name that the ZAP mode check uses
     * @param host the address to connect to
     */
    public static ReplayResult replay(CrimsonSocksParam param, String ruleRoute, String scopeName,
            String host, int port, boolean tls, String sniHost, byte[] request, int timeoutMs) {
        long start = System.nanoTime();
        Socket socket = null;
        try {
            TargetPolicy.check(tls, scopeName, port);
            EgressRoute route = EgressRoute.fromConfig(param, ruleRoute, host, port);
            socket = EgressClient.connect(param, route, host, port, timeoutMs);
            if (tls) {
                String sni = sniHost != null && !sniHost.isEmpty() ? sniHost : host;
                SSLSocket ssl = JsseTls.wrap(param, socket, sni, port);
                ssl.setSoTimeout(timeoutMs);
                ssl.startHandshake();
                socket = ssl;
            }
            socket.setSoTimeout(timeoutMs);
            OutputStream out = socket.getOutputStream();
            out.write(request);
            out.flush();
            byte[] response = readHttpResponse(socket.getInputStream());
            return new ReplayResult(true, response, "", elapsed(start));
        } catch (Exception e) {
            return new ReplayResult(false, null,
                    e.getMessage() != null ? e.getMessage() : e.toString(), elapsed(start));
        } finally {
            if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
        }
    }

    private static long elapsed(long start) {
        return Math.max(0, (System.nanoTime() - start) / 1_000_000L);
    }

    private static byte[] readHttpResponse(InputStream in) throws IOException {
        final int max = 4 * 1024 * 1024;
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        int matched = 0;
        int b;
        while ((b = in.read()) != -1) {
            header.write(b);
            if (b == '\r' || b == '\n') {
                matched++;
                if (matched == 4) {
                    break;
                }
            } else {
                matched = 0;
            }
            if (header.size() > 65536) {
                throw new IOException("Response headers too large");
            }
        }
        byte[] headerBytes = header.toByteArray();
        String headerText = new String(headerBytes, StandardCharsets.ISO_8859_1);
        int contentLength = -1;
        boolean chunked = false;
        for (String line : headerText.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            if ("content-length".equals(name)) {
                try {
                    contentLength = Integer.parseInt(value);
                } catch (NumberFormatException ignored) {
                    contentLength = -1;
                }
            } else if ("transfer-encoding".equals(name)
                    && value.toLowerCase(Locale.ROOT).contains("chunked")) {
                chunked = true;
            }
        }
        ByteArrayOutputStream full = new ByteArrayOutputStream();
        full.writeBytes(headerBytes);
        if (chunked) {
            readChunked(in, full, max);
        } else if (contentLength >= 0) {
            readFixed(in, full, Math.min(contentLength, max));
        } else {
            byte[] buf = new byte[8192];
            int total = 0;
            try {
                while (total < max) {
                    int n = in.read(buf);
                    if (n < 0) {
                        break;
                    }
                    full.write(buf, 0, n);
                    total += n;
                }
            } catch (SocketTimeoutException ignored) {
                // treat timeout as end of close-delimited body
            }
        }
        return full.toByteArray();
    }

    private static void readFixed(InputStream in, ByteArrayOutputStream out, int length)
            throws IOException {
        byte[] buf = new byte[8192];
        int remaining = length;
        while (remaining > 0) {
            int n = in.read(buf, 0, Math.min(buf.length, remaining));
            if (n < 0) {
                break;
            }
            out.write(buf, 0, n);
            remaining -= n;
        }
    }

    private static void readChunked(InputStream in, ByteArrayOutputStream out, int max)
            throws IOException {
        while (out.size() < max) {
            String sizeLine = readLine(in);
            if (sizeLine == null) {
                break;
            }
            String trimmed = sizeLine.trim();
            int semi = trimmed.indexOf(';');
            if (semi >= 0) {
                trimmed = trimmed.substring(0, semi);
            }
            int size;
            try {
                size = Integer.parseInt(trimmed, 16);
            } catch (NumberFormatException e) {
                break;
            }
            out.write(sizeLine.getBytes(StandardCharsets.ISO_8859_1));
            if (size == 0) {
                String trailer;
                while ((trailer = readLine(in)) != null && !trailer.isEmpty()) {
                    out.write(trailer.getBytes(StandardCharsets.ISO_8859_1));
                }
                break;
            }
            readFixed(in, out, Math.min(size, max - out.size()));
            readLine(in); // trailing CRLF
        }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int b = -1;
        while ((b = in.read()) != -1) {
            line.write(b);
            if (b == '\n') {
                break;
            }
            if (line.size() > 65536) {
                break;
            }
        }
        if (line.size() == 0 && b == -1) {
            return null;
        }
        return line.toString(StandardCharsets.ISO_8859_1);
    }
}
