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
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Blocking connectivity test for direct connections and upstream HTTP CONNECT / SOCKS5 proxies.
 * Intended to run off the Swing EDT (e.g. from a SwingWorker) and uses plain sockets so it works
 * independently of the proxy server/runtime state.
 */
public final class UpstreamTester {

    /** Result of a connectivity test. */
    public static final class Result {
        private final boolean success;
        private final long elapsedMs;
        private final String detail;

        Result(boolean success, long elapsedMs, String detail) {
            this.success = success;
            this.elapsedMs = elapsedMs;
            this.detail = detail;
        }

        public boolean isSuccess() {
            return success;
        }

        public long getElapsedMs() {
            return elapsedMs;
        }

        public String getDetail() {
            return detail;
        }
    }

    private UpstreamTester() {
    }

    /**
     * Tests the full configured egress route (including chains, PAC/system proxy, HTTPS proxy,
     * NTLM/Negotiate/Basic/RFC1929 authentication, DNS policy) with a fresh socket.
     */
    public static Result test(CrimsonSocksParam param, String ruleRoute, String targetHost,
            int targetPort, int timeoutMs) {
        long start = System.nanoTime();
        int timeout = Math.max(500, Math.min(timeoutMs, 60_000));
        java.net.Socket socket = null;
        // The route notice tells why the proxy did not get the credentials.
        String notice = "";
        try {
            TargetPolicy.check(targetPort == 443, targetHost, targetPort);
            com.crimsonwall.crimsonsocks.socks.EgressRoute route =
                    com.crimsonwall.crimsonsocks.socks.EgressRoute.fromConfig(
                            param, ruleRoute, targetHost, targetPort);
            notice = route.getNotice() == null ? "" : " " + route.getNotice();
            socket = com.crimsonwall.crimsonsocks.socks.EgressClient.connect(
                    param, route, targetHost, targetPort, timeout);
            return new Result(true, elapsed(start),
                    "Connected via " + route.getDescription() + " to "
                            + targetHost + ":" + targetPort + notice);
        } catch (Exception e) {
            String msg = e.getMessage();
            return new Result(false, elapsed(start),
                    (msg != null && !msg.isEmpty() ? msg : e.getClass().getSimpleName())
                            + notice);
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

    public static Result test(String mode, String proxyHost, int proxyPort,
            String username, String password, String targetHost, int targetPort, int timeoutMs) {
        long start = System.nanoTime();
        int timeout = Math.max(500, Math.min(timeoutMs, 60_000));
        String safeMode = mode == null ? CrimsonSocksParam.UPSTREAM_DIRECT : mode;
        try {
            if (CrimsonSocksParam.UPSTREAM_DIRECT.equals(safeMode)) {
                try (Socket socket = new Socket()) {
                    socket.connect(new InetSocketAddress(targetHost, targetPort), timeout);
                    return new Result(true, elapsed(start),
                            "Direct TCP connection to " + targetHost + ":" + targetPort);
                }
            }
            if (CrimsonSocksParam.UPSTREAM_HTTP.equals(safeMode)) {
                if (proxyHost == null || proxyHost.trim().isEmpty()) {
                    return new Result(false, elapsed(start), "Proxy host is empty");
                }
                try (Socket socket = connect(proxyHost, proxyPort, timeout)) {
                    String detail = testHttpConnect(socket, targetHost, targetPort,
                            username, password);
                    if (detail.startsWith("OK:")) {
                        return new Result(true, elapsed(start), detail.substring(3));
                    }
                    return new Result(false, elapsed(start), detail);
                }
            }
            if (CrimsonSocksParam.UPSTREAM_SOCKS5.equals(safeMode)) {
                if (proxyHost == null || proxyHost.trim().isEmpty()) {
                    return new Result(false, elapsed(start), "Proxy host is empty");
                }
                try (Socket socket = connect(proxyHost, proxyPort, timeout)) {
                    String detail = testSocks5(socket, targetHost, targetPort,
                            username, password, timeout);
                    if (detail.startsWith("OK:")) {
                        return new Result(true, elapsed(start), detail.substring(3));
                    }
                    return new Result(false, elapsed(start), detail);
                }
            }
            return new Result(false, elapsed(start), "Unknown upstream mode: " + safeMode);
        } catch (UnknownHostException e) {
            return new Result(false, elapsed(start), "Unknown host: " + e.getMessage());
        } catch (java.net.SocketTimeoutException e) {
            return new Result(false, elapsed(start), "Timed out after " + timeout + " ms");
        } catch (IOException | RuntimeException e) {
            String msg = e.getMessage();
            return new Result(false, elapsed(start),
                    msg != null && !msg.isEmpty() ? msg : e.getClass().getSimpleName());
        }
    }

    private static Socket connect(String host, int port, int timeout) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host.trim(), port), timeout);
            socket.setSoTimeout(timeout);
            return socket;
        } catch (IOException e) {
            socket.close();
            throw e;
        }
    }

    private static long elapsed(long startNanos) {
        return Math.max(0, (System.nanoTime() - startNanos) / 1_000_000L);
    }

    private static String testHttpConnect(Socket socket, String targetHost, int targetPort,
            String username, String password) throws IOException {
        OutputStream out = socket.getOutputStream();
        InputStream in = socket.getInputStream();
        String authority = formatAuthority(targetHost, targetPort);
        StringBuilder request = new StringBuilder();
        request.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
        request.append("Host: ").append(authority).append("\r\n");
        request.append("Proxy-Connection: Keep-Alive\r\n");
        String user = username == null ? "" : username;
        String pass = password == null ? "" : password;
        if (!user.isEmpty() || !pass.isEmpty()) {
            String encoded = Base64.getEncoder().encodeToString(
                    (user + ":" + pass).getBytes(StandardCharsets.UTF_8));
            request.append("Proxy-Authorization: Basic ").append(encoded).append("\r\n");
        }
        request.append("\r\n");
        out.write(request.toString().getBytes(StandardCharsets.US_ASCII));
        out.flush();

        ByteArrayOutputStream header = new ByteArrayOutputStream();
        int matched = 0;
        int b;
        byte[] terminator = {'\r', '\n', '\r', '\n'};
        while ((b = in.read()) != -1) {
            header.write(b);
            if (b == terminator[matched]) {
                matched++;
                if (matched == 4) {
                    break;
                }
            } else {
                matched = b == terminator[0] ? 1 : 0;
            }
            if (header.size() > 65536) {
                return "HTTP proxy response headers too large";
            }
        }
        if (header.size() == 0) {
            throw new EOFException("HTTP proxy closed connection without response");
        }
        String text = header.toString(StandardCharsets.ISO_8859_1);
        String firstLine = text.split("\r\n", 2)[0];
        String[] parts = firstLine.split(" ");
        int status = 0;
        if (parts.length >= 2) {
            try {
                status = Integer.parseInt(parts[1]);
            } catch (NumberFormatException ignored) {
                status = 0;
            }
        }
        if (status >= 200 && status < 300) {
            return "OK:" + firstLine + " (tunnel established to "
                    + targetHost + ":" + targetPort + ")";
        }
        if (status == 407) {
            return firstLine + " - proxy authentication required";
        }
        return firstLine.isEmpty() ? "Unexpected empty HTTP proxy response" : firstLine;
    }

    private static String testSocks5(Socket socket, String targetHost, int targetPort,
            String username, String password, int timeout) throws IOException {
        OutputStream out = socket.getOutputStream();
        InputStream in = socket.getInputStream();
        String user = username == null ? "" : username;
        String pass = password == null ? "" : password;
        boolean hasCreds = !user.isEmpty() || !pass.isEmpty();
        byte[] greeting = hasCreds
                ? new byte[] {0x05, 0x02, 0x00, 0x02}
                : new byte[] {0x05, 0x01, 0x00};
        out.write(greeting);
        out.flush();

        byte[] methodResp = readFully(in, 2);
        if (methodResp[0] != 0x05) {
            return "Invalid SOCKS5 proxy greeting (version " + (methodResp[0] & 0xFF) + ")";
        }
        int method = methodResp[1] & 0xFF;
        if (method == 0xFF) {
            return "SOCKS5 proxy rejected all offered authentication methods";
        }
        if (method == 0x02) {
            if (!hasCreds) {
                return "SOCKS5 proxy requires username/password authentication";
            }
            byte[] userBytes = user.getBytes(StandardCharsets.UTF_8);
            byte[] passBytes = pass.getBytes(StandardCharsets.UTF_8);
            int ulen = Math.min(userBytes.length, 255);
            int plen = Math.min(passBytes.length, 255);
            byte[] auth = new byte[3 + ulen + plen];
            auth[0] = 0x01;
            auth[1] = (byte) ulen;
            System.arraycopy(userBytes, 0, auth, 2, ulen);
            auth[2 + ulen] = (byte) plen;
            System.arraycopy(passBytes, 0, auth, 3 + ulen, plen);
            out.write(auth);
            out.flush();
            byte[] authResp = readFully(in, 2);
            if (authResp[0] != 0x01 || authResp[1] != 0x00) {
                return "SOCKS5 username/password authentication failed";
            }
        } else if (method != 0x00) {
            return "SOCKS5 proxy selected unsupported authentication method "
                    + method;
        }

        byte[] connect = buildSocks5Connect(targetHost, targetPort);
        out.write(connect);
        out.flush();

        byte[] head = readFully(in, 4);
        if (head[0] != 0x05) {
            return "Invalid SOCKS5 CONNECT reply (version " + (head[0] & 0xFF) + ")";
        }
        int rep = head[1] & 0xFF;
        int atyp = head[3] & 0xFF;
        int addrLen;
        if (atyp == 0x01) {
            addrLen = 4;
        } else if (atyp == 0x04) {
            addrLen = 16;
        } else if (atyp == 0x03) {
            addrLen = readFully(in, 1)[0] & 0xFF;
        } else {
            return "Invalid SOCKS5 reply address type " + atyp;
        }
        if (addrLen > 0) {
            readFully(in, addrLen);
        }
        readFully(in, 2); // bound port
        if (rep == 0x00) {
            return "OK:SOCKS5 CONNECT succeeded to " + targetHost + ":" + targetPort;
        }
        return "SOCKS5 CONNECT failed: " + socksReplyText(rep);
    }

    private static String socksReplyText(int rep) {
        switch (rep) {
            case 0x01: return "general SOCKS server failure";
            case 0x02: return "connection not allowed by ruleset";
            case 0x03: return "network unreachable";
            case 0x04: return "host unreachable";
            case 0x05: return "connection refused";
            case 0x06: return "TTL expired";
            case 0x07: return "command not supported";
            case 0x08: return "address type not supported";
            default: return "reply code " + rep;
        }
    }

    private static byte[] buildSocks5Connect(String host, int port) {
        byte[] address;
        byte atyp;
        byte[] v4 = parseIpv4(host);
        byte[] v6 = v4 == null ? parseIpv6(host) : null;
        if (v4 != null) {
            atyp = 0x01;
            address = v4;
        } else if (v6 != null) {
            atyp = 0x04;
            address = v6;
        } else {
            byte[] hostBytes = host.getBytes(StandardCharsets.US_ASCII);
            int len = Math.min(hostBytes.length, 255);
            atyp = 0x03;
            address = new byte[1 + len];
            address[0] = (byte) len;
            System.arraycopy(hostBytes, 0, address, 1, len);
        }
        byte[] msg = new byte[4 + address.length + 2];
        msg[0] = 0x05;
        msg[1] = 0x01; // CONNECT
        msg[2] = 0x00;
        msg[3] = atyp;
        System.arraycopy(address, 0, msg, 4, address.length);
        msg[4 + address.length] = (byte) ((port >> 8) & 0xFF);
        msg[5 + address.length] = (byte) (port & 0xFF);
        return msg;
    }

    private static byte[] parseIpv4(String host) {
        String[] parts = host.split("\\.");
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            try {
                int value = Integer.parseInt(parts[i]);
                if (value < 0 || value > 255) {
                    return null;
                }
                out[i] = (byte) value;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return out;
    }

    private static byte[] parseIpv6(String host) {
        if (host == null || host.indexOf(':') < 0) {
            return null;
        }
        String cleaned = host;
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        try {
            byte[] raw = InetAddress.getByName(cleaned).getAddress();
            return raw.length == 16 ? raw : null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static byte[] readFully(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int read = 0;
        while (read < length) {
            int n = in.read(data, read, length - read);
            if (n < 0) {
                throw new EOFException("Proxy closed connection during handshake");
            }
            read += n;
        }
        return data;
    }

    private static String formatAuthority(String host, int port) {
        if (host.indexOf(':') >= 0 && !host.startsWith("[")) {
            return "[" + host + "]:" + port;
        }
        return host + ":" + port;
    }
}
