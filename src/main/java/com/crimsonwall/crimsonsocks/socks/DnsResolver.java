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
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Configurable DNS resolution layer supporting static host overrides, system DNS, and custom
 * UDP/TCP/DoT/DoH DNS servers with timeouts and all-address results.
 */
public final class DnsResolver {

    private static final ExecutorService SYSTEM_LOOKUP_EXECUTOR =
            Executors.newFixedThreadPool(4, r -> {
                Thread t = new Thread(r, "CrimsonSocks-DNS-Lookup");
                t.setDaemon(true);
                return t;
            });

    private DnsResolver() {
    }

    /** Stops the lookup threads when the add-on unloads. */
    public static void shutdown() {
        SYSTEM_LOOKUP_EXECUTOR.shutdownNow();
    }

    /** Resolves all addresses for a host using the configured DNS policy with timeout. */
    public static List<InetAddress> resolveAll(CrimsonSocksParam param, String host)
            throws IOException {
        if (host == null || host.trim().isEmpty()) {
            throw new UnknownHostException("Empty host");
        }
        String cleaned = host.trim();
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        InetAddress literal = parseIpLiteral(cleaned);
        if (literal != null) {
            return Collections.singletonList(literal);
        }
        List<InetAddress> overrides = lookupStaticHosts(param.getDnsStaticHosts(), cleaned);
        if (!overrides.isEmpty()) {
            return overrides;
        }
        int timeout = Math.max(200, param.getDnsTimeoutMs());
        String mode = param.getDnsMode();
        if ("CUSTOM".equals(mode) && param.getDnsServers() != null
                && !param.getDnsServers().trim().isEmpty()) {
            List<InetAddress> custom = queryCustomServers(param.getDnsServers(), cleaned, timeout);
            if (!custom.isEmpty()) {
                return custom;
            }
        }
        // SYSTEM or fallback (UPSTREAM with no proxy also resolves via system)
        return resolveSystem(cleaned, timeout);
    }

    public static InetAddress resolveFirst(CrimsonSocksParam param, String host) throws IOException {
        List<InetAddress> list = resolveAll(param, host);
        if (list.isEmpty()) {
            throw new UnknownHostException(host);
        }
        return list.get(0);
    }

    private static List<InetAddress> resolveSystem(String host, int timeoutMs) throws IOException {
        Future<InetAddress[]> future = SYSTEM_LOOKUP_EXECUTOR.submit(
                () -> InetAddress.getAllByName(host));
        try {
            InetAddress[] addresses = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            List<InetAddress> result = new ArrayList<>();
            if (addresses != null) {
                Collections.addAll(result, addresses);
            }
            return result;
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new UnknownHostException("DNS lookup timed out for " + host
                    + " after " + timeoutMs + " ms");
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof UnknownHostException) {
                throw (UnknownHostException) cause;
            }
            throw new UnknownHostException(host + ": "
                    + (cause != null ? cause.getMessage() : "lookup failed"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("DNS lookup interrupted");
        }
    }

    private static List<InetAddress> lookupStaticHosts(String staticHosts, String host) {
        if (staticHosts == null || staticHosts.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String wanted = host.toLowerCase(Locale.ROOT);
        for (String line : staticHosts.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] parts = trimmed.split("\\s*=\\s*", 2);
            if (parts.length < 2) {
                parts = trimmed.split("\\s+", 2);
            }
            if (parts.length < 2) {
                continue;
            }
            if (!parts[0].trim().toLowerCase(Locale.ROOT).equals(wanted)) {
                continue;
            }
            List<InetAddress> out = new ArrayList<>();
            for (String ip : parts[1].split("[,\\s]+")) {
                InetAddress addr = parseIpLiteral(ip.trim());
                if (addr != null) {
                    out.add(addr);
                }
            }
            if (!out.isEmpty()) {
                return out;
            }
        }
        return Collections.emptyList();
    }

    private static InetAddress parseIpLiteral(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        String[] v4 = value.split("\\.");
        if (v4.length == 4) {
            byte[] raw = new byte[4];
            try {
                for (int i = 0; i < 4; i++) {
                    int n = Integer.parseInt(v4[i]);
                    if (n < 0 || n > 255) {
                        return null;
                    }
                    raw[i] = (byte) n;
                }
                return InetAddress.getByAddress(raw);
            } catch (NumberFormatException | UnknownHostException e) {
                return null;
            }
        }
        if (value.indexOf(':') >= 0) {
            try {
                byte[] raw = InetAddress.getByName(value).getAddress();
                if (raw.length == 16) {
                    return InetAddress.getByAddress(raw);
                }
            } catch (UnknownHostException ignored) {
                return null;
            }
        }
        return null;
    }

    private static List<InetAddress> queryCustomServers(String serversSpec, String host,
            int timeoutMs) {
        Set<InetAddress> out = new LinkedHashSet<>();
        for (String spec : serversSpec.split(",")) {
            String server = spec.trim();
            if (server.isEmpty()) {
                continue;
            }
            try {
                out.addAll(queryServer(server, host, 1, timeoutMs));  // A
            } catch (Exception ignored) {
                // try next server/record
            }
            try {
                out.addAll(queryServer(server, host, 28, timeoutMs)); // AAAA
            } catch (Exception ignored) {
                // ignore
            }
            if (!out.isEmpty()) {
                break;
            }
        }
        return new ArrayList<>(out);
    }

    private static List<InetAddress> queryServer(String spec, String host, int type,
            int timeoutMs) throws IOException {
        String lower = spec.toLowerCase(Locale.ROOT);
        if (lower.startsWith("https://")) {
            return queryDoh(spec, host, type, timeoutMs);
        }
        String transport = "udp";
        String rest = spec;
        if (lower.startsWith("udp:")) {
            transport = "udp";
            rest = spec.substring(4);
        } else if (lower.startsWith("tcp:")) {
            transport = "tcp";
            rest = spec.substring(4);
        } else if (lower.startsWith("tls:")) {
            transport = "tls";
            rest = spec.substring(4);
        }
        String serverHost = rest;
        int port = "tls".equals(transport) ? 853 : 53;
        if (rest.startsWith("[")) {
            int end = rest.indexOf(']');
            if (end > 0) {
                serverHost = rest.substring(1, end);
                if (end + 2 <= rest.length() && rest.charAt(end + 1) == ':') {
                    port = Integer.parseInt(rest.substring(end + 2));
                }
            }
        } else {
            int colon = rest.lastIndexOf(':');
            if (colon > 0 && rest.indexOf(':') == colon) {
                serverHost = rest.substring(0, colon);
                port = Integer.parseInt(rest.substring(colon + 1));
            }
        }
        byte[] query = buildQuery(host, type);
        if ("udp".equals(transport)) {
            return queryUdp(serverHost, port, query, timeoutMs);
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(serverHost, port), timeoutMs);
            socket.setSoTimeout(timeoutMs);
            Socket target = socket;
            if ("tls".equals(transport)) {
                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket ssl = (SSLSocket) factory.createSocket(socket, serverHost, port, true);
                ssl.setSoTimeout(timeoutMs);
                // Check that the certificate matches the DNS server name.
                javax.net.ssl.SSLParameters parameters = ssl.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(parameters);
                ssl.startHandshake();
                target = ssl;
            }
            OutputStream out = target.getOutputStream();
            InputStream in = target.getInputStream();
            out.write((query.length >> 8) & 0xFF);
            out.write(query.length & 0xFF);
            out.write(query);
            out.flush();
            int len = ((readByte(in) << 8) | readByte(in));
            byte[] response = readExactly(in, len);
            return parseAnswers(response, type);
        }
    }

    private static List<InetAddress> queryDoh(String url, String host, int type, int timeoutMs)
            throws IOException {
        byte[] query = buildQuery(host, type);
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(query);
        String sep = url.contains("?") ? "&" : "?";
        URI uri = URI.create(url + sep + "dns=" + encoded);
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(timeoutMs))
                .build();
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofMillis(timeoutMs))
                .header("Accept", "application/dns-message")
                .GET().build();
        try {
            HttpResponse<byte[]> response = client.send(request,
                    HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                throw new IOException("DoH HTTP " + response.statusCode());
            }
            return parseAnswers(response.body(), type);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("DoH interrupted");
        }
    }

    private static List<InetAddress> queryUdp(String serverHost, int port, byte[] query,
            int timeoutMs) throws IOException {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(timeoutMs);
            InetAddress serverAddress = InetAddress.getByName(serverHost);
            // A connected socket drops replies from other sources.
            socket.connect(serverAddress, port);
            socket.send(new DatagramPacket(query, query.length));
            byte[] buffer = new byte[4096];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
            // Ignore replies with another query ID.
            do {
                if (System.nanoTime() > deadline) {
                    throw new SocketTimeoutException();
                }
                response.setLength(buffer.length);
                socket.receive(response);
            } while (response.getLength() < 2 || buffer[0] != query[0] || buffer[1] != query[1]);
            byte[] data = new byte[response.getLength()];
            System.arraycopy(buffer, 0, data, 0, data.length);
            return parseAnswers(data, 0);
        } catch (SocketTimeoutException e) {
            throw new IOException("DNS timeout");
        }
    }

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) {
            throw new IOException("Unexpected DNS EOF");
        }
        return b;
    }

    private static byte[] readExactly(InputStream in, int len) throws IOException {
        byte[] data = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(data, off, len - off);
            if (n < 0) {
                throw new IOException("Unexpected DNS EOF");
            }
            off += n;
        }
        return data;
    }

    private static byte[] buildQuery(String host, int type) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int id = (int) (System.nanoTime() & 0xFFFF);
        out.write((id >> 8) & 0xFF);
        out.write(id & 0xFF);
        out.write(0x01); // RD
        out.write(0x00);
        out.write(0x00);
        out.write(0x01);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        String name = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        for (String label : name.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            if (bytes.length == 0 || bytes.length > 63) {
                throw new IOException("Invalid DNS label");
            }
            out.write(bytes.length);
            out.write(bytes);
        }
        out.write(0);
        out.write((type >> 8) & 0xFF);
        out.write(type & 0xFF);
        out.write(0);
        out.write(1); // IN
        return out.toByteArray();
    }

    private static List<InetAddress> parseAnswers(byte[] data, int requestedType)
            throws IOException {
        if (data.length < 12) {
            throw new IOException("Short DNS response");
        }
        ByteBuffer buf = ByteBuffer.wrap(data);
        int id = buf.getShort() & 0xFFFF;
        int flags = buf.getShort() & 0xFFFF;
        if ((flags & 0x8000) == 0) {
            throw new IOException("Invalid DNS response");
        }
        int rcode = flags & 0x0F;
        if (rcode != 0) {
            throw new IOException("DNS error rcode=" + rcode);
        }
        int qdcount = buf.getShort() & 0xFFFF;
        int ancount = buf.getShort() & 0xFFFF;
        buf.getShort();
        buf.getShort();
        int pos = 12;
        for (int i = 0; i < qdcount; i++) {
            pos = skipName(data, pos);
            if (pos + 4 > data.length) {
                return Collections.emptyList();
            }
            pos += 4;
        }
        List<InetAddress> result = new ArrayList<>();
        for (int i = 0; i < ancount; i++) {
            pos = skipName(data, pos);
            if (pos + 10 > data.length) {
                break;
            }
            int type = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            int rdlen = ((data[pos + 8] & 0xFF) << 8) | (data[pos + 9] & 0xFF);
            pos += 10;
            if (pos + rdlen > data.length) {
                break;
            }
            if ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16)) {
                byte[] raw = new byte[rdlen];
                System.arraycopy(data, pos, raw, 0, rdlen);
                result.add(InetAddress.getByAddress(raw));
            }
            pos += rdlen;
        }
        return result;
    }

    private static int skipName(byte[] data, int pos) throws IOException {
        int len = 0;
        while (pos < data.length) {
            int b = data[pos] & 0xFF;
            if ((b & 0xC0) == 0xC0) {
                return pos + 2;
            }
            if (b == 0) {
                return pos + 1;
            }
            pos += 1 + b;
            len++;
            if (len > 128) {
                throw new IOException("DNS name loop");
            }
        }
        throw new IOException("Truncated DNS name");
    }
}
