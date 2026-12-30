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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Blocking socket client for an {@link EgressRoute}: used by connectivity probes, HTTP replay and
 * upstream tests. Supports DIRECT, HTTP/HTTPS CONNECT (Basic/NTLM/Negotiate) and SOCKS5 chains.
 */
public final class EgressClient {

    private EgressClient() {
    }

    public static Socket connect(CrimsonSocksParam param, EgressRoute route, String targetHost,
            int targetPort, int timeoutMs) throws IOException, ProxyAuth.AuthException {
        int timeout = Math.max(500, Math.min(timeoutMs, 60_000));
        List<EgressRoute.Hop> hops = route.getHops();
        if (hops.isEmpty()) {
            Socket socket = connectResolved(param, targetHost, targetPort, timeout);
            socket.setSoTimeout(timeout);
            return socket;
        }
        EgressRoute.Hop first = hops.get(0);
        Socket socket = connectResolved(param, first.getHost(), first.getPort(), timeout);
        if (first.getType() == EgressRoute.HopType.HTTPS) {
            try {
                javax.net.ssl.SSLSocket ssl = JsseTls.wrap(param, socket, first.getHost(),
                        first.getPort());
                ssl.setSoTimeout(timeout);
                ssl.startHandshake();
                socket = ssl;
            } catch (IOException e) {
                socket.close();
                throw e;
            } catch (Exception e) {
                socket.close();
                throw new IOException("HTTPS proxy TLS setup failed: " + e.getMessage(), e);
            }
        }
        for (int i = 0; i < hops.size(); i++) {
            EgressRoute.Hop hop = hops.get(i);
            if (i > 0 && hop.getType() == EgressRoute.HopType.HTTPS) {
                socket.close();
                throw new IOException("HTTPS proxy hops are only supported as the first hop");
            }
            String nextHost = i < hops.size() - 1 ? hops.get(i + 1).getHost() : targetHost;
            int nextPort = i < hops.size() - 1 ? hops.get(i + 1).getPort() : targetPort;
            socket.setSoTimeout(timeout);
            if (hop.getType() == EgressRoute.HopType.SOCKS5) {
                socks5Connect(socket, hop, nextHost, nextPort);
            } else {
                httpConnect(socket, hop, nextHost, nextPort);
            }
        }
        socket.setSoTimeout(timeout);
        return socket;
    }

    private static Socket connectResolved(CrimsonSocksParam param, String host, int port,
            int timeoutMs) throws IOException {
        List<InetAddress> addresses;
        try {
            addresses = DnsResolver.resolveAll(param, host);
        } catch (IOException e) {
            addresses = new ArrayList<>();
            addresses.add(InetAddress.getByName(host));
        }
        IOException last = null;
        for (InetAddress address : addresses) {
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(address, port), timeoutMs);
                return socket;
            } catch (IOException e) {
                last = e;
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
        }
        throw last != null ? last : new IOException("Could not resolve " + host);
    }

    private static void httpConnect(Socket socket, EgressRoute.Hop hop, String targetHost,
            int targetPort) throws IOException, ProxyAuth.AuthException {
        ProxyAuth.Session auth = ProxyAuth.createSession(hop.getAuthMode(), hop.getUsername(),
                hop.getPassword(), hop.getHost());
        OutputStream out = socket.getOutputStream();
        InputStream in = socket.getInputStream();
        String authority = formatAuthority(targetHost, targetPort);
        int attempts = 0;
        String authorization = auth.initialAuthorization();
        while (true) {
            String request = "CONNECT " + authority + " HTTP/1.1\r\n"
                    + "Host: " + authority + "\r\n"
                    + "Proxy-Connection: Keep-Alive\r\n"
                    + (authorization != null
                            ? "Proxy-Authorization: " + authorization + "\r\n" : "")
                    + "\r\n";
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            HttpResponse response = readHttpResponseHead(in, out);
            if (response.status >= 200 && response.status < 300) {
                return;
            }
            if (response.status == 407) {
                String next = auth.respondToChallenge(response.proxyAuthenticate);
                if (next == null || ++attempts > 6) {
                    throw new ProxyAuth.AuthException("Proxy authentication failed (407)");
                }
                authorization = next;
                continue;
            }
            throw new IOException("Proxy CONNECT rejected: " + response.statusLine);
        }
    }

    private static final class HttpResponse {
        int status;
        String statusLine;
        List<String> proxyAuthenticate = new ArrayList<>();
    }

    private static HttpResponse readHttpResponseHead(InputStream in, OutputStream out)
            throws IOException {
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
                throw new IOException("Proxy response headers too large");
            }
        }
        if (header.size() == 0) {
            throw new EOFException("Proxy closed connection without response");
        }
        String text = header.toString(StandardCharsets.ISO_8859_1);
        int contentLength = 0;
        HttpResponse response = new HttpResponse();
        String[] lines = text.split("\r\n");
        response.statusLine = lines.length > 0 ? lines[0] : "";
        String[] parts = response.statusLine.split(" ");
        if (parts.length >= 2) {
            try {
                response.status = Integer.parseInt(parts[1]);
            } catch (NumberFormatException ignored) {
                response.status = 0;
            }
        }
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            if ("proxy-authenticate".equals(name)) {
                response.proxyAuthenticate.add(value);
            } else if ("content-length".equals(name)) {
                try {
                    contentLength = Integer.parseInt(value);
                } catch (NumberFormatException ignored) {
                    contentLength = 0;
                }
            }
        }
        for (int i = 0; i < contentLength; i++) {
            if (in.read() < 0) {
                break;
            }
        }
        return response;
    }

    private static void socks5Connect(Socket socket, EgressRoute.Hop hop, String targetHost,
            int targetPort) throws IOException {
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();
        boolean hasCreds = !hop.getUsername().isEmpty() || !hop.getPassword().isEmpty();
        out.write(hasCreds ? new byte[] {5, 2, 0, 2} : new byte[] {5, 1, 0});
        out.flush();
        byte[] method = readFully(in, 2);
        if (method[0] != 5 || (method[1] & 0xFF) == 0xFF) {
            throw new IOException("Upstream SOCKS5 rejected authentication methods");
        }
        if ((method[1] & 0xFF) == 2) {
            if (!hasCreds) {
                throw new IOException("Upstream SOCKS5 requires credentials");
            }
            byte[] u = hop.getUsername().getBytes(StandardCharsets.UTF_8);
            byte[] p = hop.getPassword().getBytes(StandardCharsets.UTF_8);
            int ul = Math.min(u.length, 255);
            int pl = Math.min(p.length, 255);
            byte[] auth = new byte[3 + ul + pl];
            auth[0] = 1;
            auth[1] = (byte) ul;
            System.arraycopy(u, 0, auth, 2, ul);
            auth[2 + ul] = (byte) pl;
            System.arraycopy(p, 0, auth, 3 + ul, pl);
            out.write(auth);
            out.flush();
            byte[] authResp = readFully(in, 2);
            if (authResp[1] != 0) {
                throw new IOException("Upstream SOCKS5 authentication failed");
            }
        }
        byte[] connect = buildSocks5Connect(targetHost, targetPort);
        out.write(connect);
        out.flush();
        byte[] head = readFully(in, 4);
        if (head[0] != 5 || head[1] != 0) {
            throw new IOException("Upstream SOCKS5 CONNECT failed (reply "
                    + (head[1] & 0xFF) + ")");
        }
        int atyp = head[3] & 0xFF;
        if (atyp == 1) {
            readFully(in, 4);
        } else if (atyp == 4) {
            readFully(in, 16);
        } else if (atyp == 3) {
            int len = readFully(in, 1)[0] & 0xFF;
            readFully(in, len);
        }
        readFully(in, 2);
    }

    private static byte[] buildSocks5Connect(String host, int port) {
        String cleaned = host;
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        byte[] address;
        byte atyp;
        byte[] v4 = parseIpv4(cleaned);
        byte[] v6 = v4 == null ? parseIpv6(cleaned) : null;
        if (v4 != null) {
            atyp = 1;
            address = v4;
        } else if (v6 != null) {
            atyp = 4;
            address = v6;
        } else {
            byte[] h = cleaned.getBytes(StandardCharsets.US_ASCII);
            int len = Math.min(h.length, 255);
            atyp = 3;
            address = new byte[1 + len];
            address[0] = (byte) len;
            System.arraycopy(h, 0, address, 1, len);
        }
        byte[] msg = new byte[4 + address.length + 2];
        msg[0] = 5;
        msg[1] = 1;
        msg[2] = 0;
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
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) {
                    return null;
                }
                out[i] = (byte) v;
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
        try {
            byte[] raw = InetAddress.getByName(host).getAddress();
            return raw.length == 16 ? raw : null;
        } catch (IOException e) {
            return null;
        }
    }

    private static byte[] readFully(InputStream in, int len) throws IOException {
        byte[] data = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(data, off, len - off);
            if (n < 0) {
                throw new EOFException("Proxy closed connection");
            }
            off += n;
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
