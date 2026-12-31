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
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ordered egress route (direct or a chain of HTTP/HTTPS CONNECT/SOCKS5 hops) resolved from global
 * settings, PAC/system proxy discovery or a per-rule route specification.
 */
public final class EgressRoute {

    public enum HopType {
        HTTP,
        HTTPS,
        SOCKS5
    }

    public static final class Hop {
        private final HopType type;
        private final String host;
        private final int port;
        private final String username;
        private final String password;
        private final String authMode;

        public Hop(HopType type, String host, int port, String username, String password,
                String authMode) {
            this.type = type;
            this.host = host;
            this.port = port;
            this.username = username == null ? "" : username;
            this.password = password == null ? "" : password;
            this.authMode = authMode == null ? "BASIC" : authMode;
        }

        public HopType getType() {
            return type;
        }

        public String getHost() {
            return host;
        }

        public int getPort() {
            return port;
        }

        public String getUsername() {
            return username;
        }

        public String getPassword() {
            return password;
        }

        public String getAuthMode() {
            return authMode;
        }
    }

    private final List<Hop> hops;
    private final String description;
    // A message for the user about this route. It can be null.
    private final String notice;

    private EgressRoute(List<Hop> hops, String description) {
        this(hops, description, null);
    }

    private EgressRoute(List<Hop> hops, String description, String notice) {
        this.hops = Collections.unmodifiableList(new ArrayList<>(hops));
        this.description = description;
        this.notice = notice;
    }

    public String getNotice() {
        return notice;
    }

    /** True if the route needs PAC or system proxy lookup. That lookup can block. */
    static boolean needsDiscovery(CrimsonSocksParam param, String ruleRoute) {
        String discovery = param.getProxyDiscoveryMode();
        return (ruleRoute == null || ruleRoute.trim().isEmpty())
                && ("SYSTEM".equals(discovery) || "PAC".equals(discovery));
    }

    public List<Hop> getHops() {
        return hops;
    }

    public boolean isDirect() {
        return hops.isEmpty();
    }

    public String getDescription() {
        return description;
    }

    public static EgressRoute direct() {
        return new EgressRoute(Collections.emptyList(), "DIRECT");
    }

    public static EgressRoute fromConfig(CrimsonSocksParam param, String ruleRoute,
            String targetHost, int targetPort) {
        if (ruleRoute != null && !ruleRoute.trim().isEmpty()) {
            return parseChain(ruleRoute, param, "rule route");
        }
        // A failed discovery must not fall back. A fallback can send traffic direct.
        String discovery = param.getProxyDiscoveryMode();
        if ("SYSTEM".equals(discovery)) {
            return fromSystemProxy(param, targetHost, targetPort);
        }
        if ("PAC".equals(discovery)) {
            return fromPac(param, targetHost, targetPort);
        }
        String chain = param.getUpstreamChain();
        if (chain != null && !chain.trim().isEmpty()) {
            return parseChain(chain, param, "upstream chain");
        }
        String mode = param.getUpstreamMode();
        if (CrimsonSocksParam.UPSTREAM_DIRECT.equals(mode)) {
            return direct();
        }
        HopType type;
        if (CrimsonSocksParam.UPSTREAM_HTTPS.equals(mode)) {
            type = HopType.HTTPS;
        } else if (CrimsonSocksParam.UPSTREAM_SOCKS5.equals(mode)) {
            type = HopType.SOCKS5;
        } else {
            type = HopType.HTTP;
        }
        if (param.getUpstreamHost() == null || param.getUpstreamHost().isEmpty()) {
            throw new IllegalArgumentException("Upstream proxy host is not configured");
        }
        Hop hop = new Hop(type, param.getUpstreamHost(), param.getUpstreamPort(),
                param.getUpstreamUsername(), param.getUpstreamPassword(), param.getUpstreamAuthMode());
        return new EgressRoute(Collections.singletonList(hop),
                describeHop(hop));
    }

    private static EgressRoute fromSystemProxy(CrimsonSocksParam param, String targetHost,
            int targetPort) {
        try {
            String uriHost = targetHost == null || targetHost.isEmpty() ? "localhost" : targetHost;
            if (uriHost.contains(":") && !uriHost.startsWith("[")) {
                uriHost = "[" + uriHost + "]";
            }
            URI uri = new URI("https", null, uriHost, targetPort, "/", null, null);
            List<Proxy> proxies = ProxySelector.getDefault().select(uri);
            for (Proxy proxy : proxies) {
                if (proxy == null || proxy.type() == Proxy.Type.DIRECT) {
                    return direct();
                }
                if (proxy.address() instanceof InetSocketAddress) {
                    InetSocketAddress addr = (InetSocketAddress) proxy.address();
                    HopType type = proxy.type() == Proxy.Type.SOCKS ? HopType.SOCKS5 : HopType.HTTP;
                    return discoveredRoute(param, type, addr.getHostString(), addr.getPort(), "");
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("System proxy lookup failed: " + e.getMessage(), e);
        }
        throw new IllegalStateException("System proxy lookup gave no usable result");
    }

    private static EgressRoute fromPac(CrimsonSocksParam param, String targetHost,
            int targetPort) {
        try {
            String directive = PacResolver.evaluate(param.getPacUrl(), targetHost, targetPort);
            if (directive == null) {
                throw new IllegalStateException("PAC gave no result");
            }
            String first = directive.split(";")[0].trim();
            if (first.isEmpty() || first.toUpperCase(Locale.ROOT).startsWith("DIRECT")) {
                return direct();
            }
            String[] parts = first.split("\\s+", 2);
            if (parts.length < 2) {
                throw new IllegalStateException("PAC result is not valid: " + first);
            }
            String kind = parts[0].toUpperCase(Locale.ROOT);
            String hostPort = parts[1].trim();
            HostPort hp = HostPort.parse(hostPort, defaultPort(kind));
            HopType type;
            if (kind.startsWith("SOCKS")) {
                type = HopType.SOCKS5;
            } else if (kind.startsWith("HTTPS")) {
                type = HopType.HTTPS;
            } else {
                type = HopType.HTTP;
            }
            return discoveredRoute(param, type, hp.host, hp.port, "PAC ");
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("PAC lookup failed: " + e.getMessage(), e);
        }
    }

    /** True if the hop is the proxy that the global credentials belong to. */
    private static boolean isConfiguredUpstream(CrimsonSocksParam param, String host, int port) {
        String upstream = param.getUpstreamHost();
        return upstream != null && !upstream.isEmpty() && upstream.equalsIgnoreCase(host)
                && port == param.getUpstreamPort();
    }

    /** True if the user allows this discovered proxy to receive the proxy credentials. */
    private static boolean isCredentialHost(CrimsonSocksParam param, String host, int port) {
        if (isConfiguredUpstream(param, host, port)) {
            return true;
        }
        for (String entry : param.getUpstreamAuthHosts().split("[,;\\s]+")) {
            // An entry without a port allows all ports of that host.
            HostPort allowed = HostPort.parse(entry, -1);
            if (!allowed.host.isEmpty() && allowed.host.equalsIgnoreCase(host)
                    && (allowed.port == -1 || allowed.port == port)) {
                return true;
            }
        }
        return false;
    }

    /** Builds the route to a discovered proxy. Other proxies never get the credentials. */
    private static EgressRoute discoveredRoute(CrimsonSocksParam param, HopType type,
            String host, int port, String prefix) {
        Hop hop;
        String notice = null;
        if (isCredentialHost(param, host, port)) {
            hop = new Hop(type, host, port, param.getUpstreamUsername(),
                    param.getUpstreamPassword(), param.getUpstreamAuthMode());
        } else {
            hop = new Hop(type, host, port, "", "", "BASIC");
            boolean hasCredentials = !param.getUpstreamUsername().isEmpty()
                    || !param.getUpstreamPassword().isEmpty()
                    || "NEGOTIATE".equals(param.getUpstreamAuthMode());
            if (hasCredentials && !"NONE".equals(param.getUpstreamAuthMode())) {
                notice = "Proxy credentials were not sent to " + HostPort.format(host, port)
                        + ". To allow this proxy, add it to the credential hosts in Options.";
            }
        }
        return new EgressRoute(Collections.singletonList(hop), prefix + describeHop(hop), notice);
    }

    private static int defaultPort(String kind) {
        if (kind.startsWith("SOCKS")) {
            return 1080;
        }
        if (kind.startsWith("HTTPS")) {
            return 443;
        }
        return 8080;
    }

    public static EgressRoute parseChain(String chain, CrimsonSocksParam param, String context) {
        String[] parts = chain.trim().split("\\s*(?:>|\\|)\\s*");
        List<Hop> hops = new ArrayList<>();
        for (String rawPart : parts) {
            String part = rawPart.trim();
            if (part.isEmpty()) {
                continue;
            }
            if ("direct".equalsIgnoreCase(part)) {
                if (parts.length == 1) {
                    return direct();
                }
                throw new IllegalArgumentException(context + ": DIRECT cannot be combined with proxy hops");
            }
            hops.add(parseHop(part, param));
        }
        if (hops.isEmpty()) {
            return direct();
        }
        return new EgressRoute(hops, describeHops(hops));
    }

    private static Hop parseHop(String spec, CrimsonSocksParam param) {
        String lower = spec.toLowerCase(Locale.ROOT);
        HopType type;
        String rest;
        if (lower.startsWith("http://")) {
            type = HopType.HTTP;
            rest = spec.substring(7);
        } else if (lower.startsWith("https://")) {
            type = HopType.HTTPS;
            rest = spec.substring(8);
        } else if (lower.startsWith("socks5://")) {
            type = HopType.SOCKS5;
            rest = spec.substring(9);
        } else if (lower.startsWith("socks://")) {
            type = HopType.SOCKS5;
            rest = spec.substring(8);
        } else if ("upstream".equalsIgnoreCase(spec)) {
            String mode = param.getUpstreamMode();
            if (CrimsonSocksParam.UPSTREAM_DIRECT.equals(mode)) {
                throw new IllegalArgumentException("upstream is DIRECT in this context");
            }
            type = CrimsonSocksParam.UPSTREAM_HTTPS.equals(mode) ? HopType.HTTPS
                    : CrimsonSocksParam.UPSTREAM_SOCKS5.equals(mode) ? HopType.SOCKS5 : HopType.HTTP;
            rest = param.getUpstreamHost() + ":" + param.getUpstreamPort();
        } else {
            String mode = param.getUpstreamMode();
            type = CrimsonSocksParam.UPSTREAM_HTTPS.equals(mode) ? HopType.HTTPS
                    : CrimsonSocksParam.UPSTREAM_SOCKS5.equals(mode) ? HopType.SOCKS5 : HopType.HTTP;
            rest = spec;
        }
        String username = "";
        String password = "";
        String authMode = "BASIC";
        boolean ownCredentials = false;
        int at = rest.lastIndexOf('@');
        if (at >= 0) {
            String userInfo = rest.substring(0, at);
            rest = rest.substring(at + 1);
            ownCredentials = true;
            int colon = userInfo.indexOf(':');
            if (colon >= 0) {
                username = userInfo.substring(0, colon);
                password = userInfo.substring(colon + 1);
            } else {
                username = userInfo;
                password = "";
            }
            if (type == HopType.SOCKS5) {
                authMode = param.getUpstreamAuthMode();
            }
        }
        HostPort hp = HostPort.parse(rest, defaultPort(type.name()));
        if (hp.host.isEmpty() || hp.port < 1 || hp.port > 65535) {
            throw new IllegalArgumentException("Invalid route hop: " + spec);
        }
        if (!ownCredentials && isConfiguredUpstream(param, hp.host, hp.port)) {
            username = param.getUpstreamUsername();
            password = param.getUpstreamPassword();
            authMode = param.getUpstreamAuthMode();
        }
        return new Hop(type, hp.host, hp.port, username, password, authMode);
    }

    private static String describeHops(List<Hop> hops) {
        StringBuilder sb = new StringBuilder();
        for (Hop hop : hops) {
            if (sb.length() > 0) {
                sb.append(" > ");
            }
            sb.append(describeHop(hop));
        }
        return sb.toString();
    }

    public static String describeHop(Hop hop) {
        String scheme = hop.getType() == HopType.SOCKS5 ? "socks5"
                : hop.getType() == HopType.HTTPS ? "https" : "http";
        return scheme + "://" + HostPort.format(hop.getHost(), hop.getPort());
    }

    private static final class HostPort {
        final String host;
        final int port;

        HostPort(String host, int port) {
            this.host = host;
            this.port = port;
        }

        static HostPort parse(String value, int defaultPort) {
            String v = value.trim();
            if (v.isEmpty()) {
                return new HostPort("", defaultPort);
            }
            if (v.startsWith("[")) {
                int end = v.indexOf(']');
                if (end > 0) {
                    String host = v.substring(1, end);
                    int port = defaultPort;
                    if (end + 1 < v.length() && v.charAt(end + 1) == ':') {
                        try {
                            port = Integer.parseInt(v.substring(end + 2));
                        } catch (NumberFormatException ignored) {
                            port = -1;
                        }
                    }
                    return new HostPort(host, port);
                }
            }
            int lastColon = v.lastIndexOf(':');
            if (lastColon > 0 && v.indexOf(':') == lastColon) {
                String host = v.substring(0, lastColon);
                try {
                    int port = Integer.parseInt(v.substring(lastColon + 1));
                    return new HostPort(host, port);
                } catch (NumberFormatException ignored) {
                    return new HostPort(v, defaultPort);
                }
            }
            return new HostPort(v, defaultPort);
        }

        static String format(String host, int port) {
            if (host != null && host.indexOf(':') >= 0 && !host.startsWith("[")) {
                return "[" + host + "]:" + port;
            }
            return host + ":" + port;
        }
    }

    /** Minimal PAC evaluator (uses a JS engine if present, otherwise extracts a proxy directive). */
    static final class PacResolver {
        private static final long CACHE_MS = 60_000;
        // PAC text by URL, so one connection does not load the file again.
        private static final Map<String, Map.Entry<Long, String>> CACHE =
                new ConcurrentHashMap<>();

        private PacResolver() {
        }

        static String evaluate(String pacUrl, String host, int port) throws Exception {
            if (pacUrl == null || pacUrl.trim().isEmpty()) {
                return null;
            }
            String text = cachedPac(pacUrl.trim());
            String url = "https://" + host + (port == 443 ? "/" : ":" + port + "/");
            try {
                javax.script.ScriptEngine engine = new javax.script.ScriptEngineManager()
                        .getEngineByName("js");
                if (engine != null) {
                    String prelude = ""
                            + "function dnsDomainIs(h, d){ return h.length>=d.length && "
                            + "h.substring(h.length-d.length)==d; }\n"
                            + "function shExpMatch(s, p){ var r='^'+p.replace(/[.^$+(){}\\[\\]|\\\\]/g, "
                            + "'\\\\$&').replace(/\\*/g,'.*').replace(/\\?/g,'.')+'$'; "
                            + "return new RegExp(r).test(s); }\n"
                            + "function isPlainHostName(h){ return h.indexOf('.')<0; }\n"
                            + "function localHostOrDomainIs(h, hd){ return h==hd || hd.indexOf(h+'.')==0; }\n";
                    engine.eval(prelude + text);
                    Object result = ((javax.script.Invocable) engine)
                            .invokeFunction("FindProxyForURL", url, host);
                    return result != null ? result.toString() : null;
                }
            } catch (Throwable ignored) {
                // no JS engine or evaluation failed: fall through to literal extraction
            }
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("return\\s+[\"']([^\"']+)[\"']").matcher(text);
            String chosen = null;
            while (m.find()) {
                String v = m.group(1);
                if (v.toUpperCase(Locale.ROOT).contains("PROXY")
                        || v.toUpperCase(Locale.ROOT).contains("SOCKS")
                        || v.toUpperCase(Locale.ROOT).contains("HTTPS")) {
                    return v;
                }
                if (chosen == null) {
                    chosen = v;
                }
            }
            return chosen;
        }

        private static String cachedPac(String pacUrl) throws Exception {
            long now = System.currentTimeMillis();
            Map.Entry<Long, String> entry = CACHE.get(pacUrl);
            if (entry != null && now - entry.getKey() < CACHE_MS) {
                return entry.getValue();
            }
            String text = loadPac(pacUrl);
            CACHE.put(pacUrl, Map.entry(now, text));
            return text;
        }

        private static String loadPac(String pacUrl) throws Exception {
            if (pacUrl.startsWith("http://") || pacUrl.startsWith("https://")) {
                URLConnection connection = new URL(pacUrl).openConnection();
                connection.setConnectTimeout(5000);
                connection.setReadTimeout(5000);
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = reader.readLine()) != null) {
                        sb.append(line).append('\n');
                    }
                    return sb.toString();
                }
            }
            String path = pacUrl.startsWith("file:") ? new URL(pacUrl).getPath() : pacUrl;
            return java.nio.file.Files.readString(java.nio.file.Paths.get(path),
                    StandardCharsets.UTF_8);
        }
    }
}
