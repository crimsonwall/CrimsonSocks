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
package com.crimsonwall.crimsonsocks.config;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;
import org.apache.commons.configuration.Configuration;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.common.AbstractParam;

/**
 * Persistent configuration for the CrimsonSocks add-on.
 *
 * <p>All scalar settings are stored in ZAP's main {@code config.xml} via the {@link AbstractParam}
 * framework. Proxy passwords are obfuscated before being written (never logged, never written in
 * clear text). Obfuscation is not encryption; it prevents casual disclosure in config files.
 */
public class CrimsonSocksParam extends AbstractParam {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonSocksParam.class);

    private static final String BASE_KEY = "crimsonsocks";

    private static final String ENABLED_KEY = BASE_KEY + ".enabled";
    private static final String BIND_ADDRESS_KEY = BASE_KEY + ".bindAddress";
    private static final String PORT_KEY = BASE_KEY + ".port";
    private static final String AUTH_MODE_KEY = BASE_KEY + ".authMode";
    private static final String AUTH_USERNAME_KEY = BASE_KEY + ".authUsername";
    private static final String AUTH_PASSWORD_KEY = BASE_KEY + ".authPassword";
    private static final String INSPECTION_MODE_KEY = BASE_KEY + ".inspectionMode";
    private static final String TLS_INTERCEPTION_KEY = BASE_KEY + ".tlsInterception";
    private static final String FEED_HISTORY_KEY = BASE_KEY + ".feedHistory";
    private static final String MAX_CAPTURE_BYTES_KEY = BASE_KEY + ".maxCaptureBytes";
    private static final String MAX_SESSIONS_KEY = BASE_KEY + ".maxSessions";
    private static final String MAX_TOTAL_CAPTURE_BYTES_KEY = BASE_KEY + ".maxTotalCaptureBytes";
    private static final String CONNECT_TIMEOUT_MS_KEY = BASE_KEY + ".connectTimeoutMs";
    private static final String HANDSHAKE_TIMEOUT_MS_KEY = BASE_KEY + ".handshakeTimeoutMs";
    private static final String IDLE_TIMEOUT_MS_KEY = BASE_KEY + ".idleTimeoutMs";
    private static final String UPSTREAM_MODE_KEY = BASE_KEY + ".upstreamMode";
    private static final String UPSTREAM_HOST_KEY = BASE_KEY + ".upstreamHost";
    private static final String UPSTREAM_PORT_KEY = BASE_KEY + ".upstreamPort";
    private static final String UPSTREAM_USERNAME_KEY = BASE_KEY + ".upstreamUsername";
    private static final String UPSTREAM_PASSWORD_KEY = BASE_KEY + ".upstreamPassword";
    private static final String UPSTREAM_AUTH_MODE_KEY = BASE_KEY + ".upstreamAuthMode";
    private static final String UPSTREAM_CHAIN_KEY = BASE_KEY + ".upstreamChain";
    private static final String UPSTREAM_AUTH_HOSTS_KEY = BASE_KEY + ".upstreamAuthHosts";
    private static final String PROXY_DISCOVERY_MODE_KEY = BASE_KEY + ".proxyDiscoveryMode";
    private static final String PAC_URL_KEY = BASE_KEY + ".pacUrl";
    private static final String DNS_MODE_KEY = BASE_KEY + ".dnsMode";
    private static final String DNS_SERVERS_KEY = BASE_KEY + ".dnsServers";
    private static final String DNS_TIMEOUT_MS_KEY = BASE_KEY + ".dnsTimeoutMs";
    private static final String DNS_STATIC_HOSTS_KEY = BASE_KEY + ".dnsStaticHosts";
    private static final String DNS_HAPPY_EYEBALLS_KEY = BASE_KEY + ".dnsHappyEyeballs";
    private static final String TLS_TRUST_MODE_KEY = BASE_KEY + ".tlsTrustMode";
    private static final String TLS_CA_PATH_KEY = BASE_KEY + ".tlsCaPath";
    private static final String TLS_CLIENT_CERT_PATH_KEY = BASE_KEY + ".tlsClientCertPath";
    private static final String TLS_CLIENT_KEY_PATH_KEY = BASE_KEY + ".tlsClientKeyPath";
    private static final String TLS_CLIENT_KEY_PASSWORD_KEY = BASE_KEY + ".tlsClientKeyPassword";
    private static final String UPSTREAM_SNI_OVERRIDE_KEY = BASE_KEY + ".upstreamSniOverride";
    private static final String TLS_ALPN_MODE_KEY = BASE_KEY + ".tlsAlpnMode";
    private static final String TLS_MIN_VERSION_KEY = BASE_KEY + ".tlsMinVersion";
    private static final String TLS_MAX_VERSION_KEY = BASE_KEY + ".tlsMaxVersion";
    private static final String AUDIT_ENABLED_KEY = BASE_KEY + ".auditEnabled";
    private static final String AUDIT_PATH_KEY = BASE_KEY + ".auditPath";
    private static final String REDACT_SENSITIVE_KEY = BASE_KEY + ".redactSensitive";
    private static final String REDACTION_PATTERNS_KEY = BASE_KEY + ".redactionPatterns";

    public static final String AUTH_NONE = "NONE";
    public static final String AUTH_USERNAME_PASSWORD = "USERNAME_PASSWORD";
    public static final String INSPECT_PASS_THROUGH = "PASS_THROUGH";
    public static final String INSPECT_INSPECT = "INSPECT";
    public static final String UPSTREAM_DIRECT = "DIRECT";
    public static final String UPSTREAM_HTTP = "HTTP";
    public static final String UPSTREAM_SOCKS5 = "SOCKS5";
    public static final String UPSTREAM_HTTPS = "HTTPS";

    private static final Set<String> VALID_AUTH_MODES = Set.of(AUTH_NONE, AUTH_USERNAME_PASSWORD);
    private static final Set<String> VALID_INSPECTION_MODES =
            Set.of(INSPECT_PASS_THROUGH, INSPECT_INSPECT);
    private static final Set<String> VALID_UPSTREAM_MODES =
            Set.of(UPSTREAM_DIRECT, UPSTREAM_HTTP, UPSTREAM_HTTPS, UPSTREAM_SOCKS5);
    private static final Set<String> VALID_AUTH_TYPES =
            Set.of("NONE", "BASIC", "NTLM", "NEGOTIATE");
    private static final Set<String> VALID_PROXY_DISCOVERY =
            Set.of("MANUAL", "SYSTEM", "PAC");
    private static final Set<String> VALID_DNS_MODES =
            Set.of("SYSTEM", "UPSTREAM", "CUSTOM");
    private static final Set<String> VALID_TLS_TRUST_MODES =
            Set.of("TRUST_ALL", "SYSTEM", "CUSTOM_CA");
    private static final Set<String> VALID_ALPN_MODES =
            Set.of("AUTO", "HTTP2", "HTTP1_1");

    private static final boolean DEFAULT_ENABLED = false;
    private static final String DEFAULT_BIND_ADDRESS = "127.0.0.1";
    private static final int DEFAULT_PORT = 1080;
    private static final String DEFAULT_AUTH_MODE = AUTH_NONE;
    private static final String DEFAULT_AUTH_USERNAME = "";
    private static final String DEFAULT_AUTH_PASSWORD = "";
    private static final String DEFAULT_INSPECTION_MODE = INSPECT_INSPECT;
    private static final boolean DEFAULT_TLS_INTERCEPTION = false;
    private static final boolean DEFAULT_FEED_HISTORY = true;
    private static final int DEFAULT_MAX_CAPTURE_BYTES = 1048576; // 1 MiB per direction
    private static final int DEFAULT_MAX_SESSIONS = 2000;
    private static final long DEFAULT_MAX_TOTAL_CAPTURE_BYTES = 64L * 1024 * 1024; // 64 MiB
    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
    private static final int DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
    private static final int DEFAULT_IDLE_TIMEOUT_MS = 0; // disabled
    private static final String DEFAULT_UPSTREAM_MODE = UPSTREAM_DIRECT;
    private static final String DEFAULT_UPSTREAM_HOST = "";
    private static final int DEFAULT_UPSTREAM_PORT = 8080;
    private static final String DEFAULT_UPSTREAM_USERNAME = "";
    private static final String DEFAULT_UPSTREAM_PASSWORD = "";
    private static final String DEFAULT_UPSTREAM_AUTH_MODE = "BASIC";
    private static final String DEFAULT_UPSTREAM_CHAIN = "";
    private static final String DEFAULT_PROXY_DISCOVERY_MODE = "MANUAL";
    private static final String DEFAULT_PAC_URL = "";
    private static final String DEFAULT_DNS_MODE = "SYSTEM";
    private static final String DEFAULT_DNS_SERVERS = "";
    private static final int DEFAULT_DNS_TIMEOUT_MS = 3000;
    private static final String DEFAULT_DNS_STATIC_HOSTS = "";
    private static final boolean DEFAULT_DNS_HAPPY_EYEBALLS = true;
    private static final String DEFAULT_TLS_TRUST_MODE = "TRUST_ALL";
    private static final String DEFAULT_TLS_CA_PATH = "";
    private static final String DEFAULT_TLS_CLIENT_CERT_PATH = "";
    private static final String DEFAULT_TLS_CLIENT_KEY_PATH = "";
    private static final String DEFAULT_TLS_CLIENT_KEY_PASSWORD = "";
    private static final String DEFAULT_UPSTREAM_SNI_OVERRIDE = "";
    private static final String DEFAULT_TLS_ALPN_MODE = "AUTO";
    private static final String DEFAULT_TLS_MIN_VERSION = "TLSv1.2";
    private static final String DEFAULT_TLS_MAX_VERSION = "TLSv1.3";
    private static final boolean DEFAULT_AUDIT_ENABLED = false;
    private static final String DEFAULT_AUDIT_PATH = "";
    private static final boolean DEFAULT_REDACT_SENSITIVE = false;
    private static final String DEFAULT_REDACTION_PATTERNS = "";

    public static final int MAX_CAPTURE_LIMIT = 64 * 1024 * 1024;

    private volatile boolean enabled = DEFAULT_ENABLED;
    private volatile String bindAddress = DEFAULT_BIND_ADDRESS;
    private volatile int port = DEFAULT_PORT;
    private volatile String authMode = DEFAULT_AUTH_MODE;
    private volatile String authUsername = DEFAULT_AUTH_USERNAME;
    private volatile String authPassword = DEFAULT_AUTH_PASSWORD;
    private volatile String inspectionMode = DEFAULT_INSPECTION_MODE;
    private volatile boolean tlsInterception = DEFAULT_TLS_INTERCEPTION;
    private volatile boolean feedHistory = DEFAULT_FEED_HISTORY;
    private volatile int maxCaptureBytes = DEFAULT_MAX_CAPTURE_BYTES;
    private volatile int maxSessions = DEFAULT_MAX_SESSIONS;
    private volatile long maxTotalCaptureBytes = DEFAULT_MAX_TOTAL_CAPTURE_BYTES;
    private volatile int connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS;
    private volatile int handshakeTimeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS;
    private volatile int idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;
    private volatile String upstreamMode = DEFAULT_UPSTREAM_MODE;
    private volatile String upstreamHost = DEFAULT_UPSTREAM_HOST;
    private volatile int upstreamPort = DEFAULT_UPSTREAM_PORT;
    private volatile String upstreamUsername = DEFAULT_UPSTREAM_USERNAME;
    private volatile String upstreamPassword = DEFAULT_UPSTREAM_PASSWORD;
    private volatile String upstreamAuthMode = DEFAULT_UPSTREAM_AUTH_MODE;
    private volatile String upstreamChain = DEFAULT_UPSTREAM_CHAIN;
    // Discovered proxies that can receive the proxy credentials.
    private volatile String upstreamAuthHosts = "";
    private volatile String proxyDiscoveryMode = DEFAULT_PROXY_DISCOVERY_MODE;
    private volatile String pacUrl = DEFAULT_PAC_URL;
    private volatile String dnsMode = DEFAULT_DNS_MODE;
    private volatile String dnsServers = DEFAULT_DNS_SERVERS;
    private volatile int dnsTimeoutMs = DEFAULT_DNS_TIMEOUT_MS;
    private volatile String dnsStaticHosts = DEFAULT_DNS_STATIC_HOSTS;
    private volatile boolean dnsHappyEyeballs = DEFAULT_DNS_HAPPY_EYEBALLS;
    private volatile String tlsTrustMode = DEFAULT_TLS_TRUST_MODE;
    private volatile String tlsCaPath = DEFAULT_TLS_CA_PATH;
    private volatile String tlsClientCertPath = DEFAULT_TLS_CLIENT_CERT_PATH;
    private volatile String tlsClientKeyPath = DEFAULT_TLS_CLIENT_KEY_PATH;
    private volatile String tlsClientKeyPassword = DEFAULT_TLS_CLIENT_KEY_PASSWORD;
    private volatile String upstreamSniOverride = DEFAULT_UPSTREAM_SNI_OVERRIDE;
    private volatile String tlsAlpnMode = DEFAULT_TLS_ALPN_MODE;
    private volatile String tlsMinVersion = DEFAULT_TLS_MIN_VERSION;
    private volatile String tlsMaxVersion = DEFAULT_TLS_MAX_VERSION;
    private volatile boolean auditEnabled = DEFAULT_AUDIT_ENABLED;
    private volatile String auditPath = DEFAULT_AUDIT_PATH;
    private volatile boolean redactSensitive = DEFAULT_REDACT_SENSITIVE;
    private volatile String redactionPatterns = DEFAULT_REDACTION_PATTERNS;

    /** Creates the configuration instance. */
    @SuppressWarnings("this-escape")
    public CrimsonSocksParam() {
        super();
    }

    @Override
    protected void parse() {
        Configuration config = getConfig();
        if (config == null) {
            return;
        }

        enabled = config.getBoolean(ENABLED_KEY, DEFAULT_ENABLED);
        bindAddress = sanitizeBindAddress(
                config.getString(BIND_ADDRESS_KEY, DEFAULT_BIND_ADDRESS));
        port = clampInt(config.getInt(PORT_KEY, DEFAULT_PORT), 1, 65535, DEFAULT_PORT);
        authMode = normalizeAuthMode(
                config.getString(AUTH_MODE_KEY, DEFAULT_AUTH_MODE));
        authUsername = nullToEmpty(config.getString(AUTH_USERNAME_KEY, DEFAULT_AUTH_USERNAME));
        authPassword = PasswordObfuscator.deobfuscate(
                config.getString(AUTH_PASSWORD_KEY, DEFAULT_AUTH_PASSWORD));
        inspectionMode = normalizeInspectionMode(
                config.getString(INSPECTION_MODE_KEY, DEFAULT_INSPECTION_MODE));
        tlsInterception = config.getBoolean(TLS_INTERCEPTION_KEY, DEFAULT_TLS_INTERCEPTION);
        feedHistory = config.getBoolean(FEED_HISTORY_KEY, DEFAULT_FEED_HISTORY);
        maxCaptureBytes = clampInt(
                config.getInt(MAX_CAPTURE_BYTES_KEY, DEFAULT_MAX_CAPTURE_BYTES),
                0, MAX_CAPTURE_LIMIT, DEFAULT_MAX_CAPTURE_BYTES);
        maxSessions = clampInt(
                config.getInt(MAX_SESSIONS_KEY, DEFAULT_MAX_SESSIONS),
                10, 100_000, DEFAULT_MAX_SESSIONS);
        maxTotalCaptureBytes = clampLong(
                config.getLong(MAX_TOTAL_CAPTURE_BYTES_KEY, DEFAULT_MAX_TOTAL_CAPTURE_BYTES),
                0, 1024L * 1024 * 1024, DEFAULT_MAX_TOTAL_CAPTURE_BYTES);
        connectTimeoutMs = clampInt(
                config.getInt(CONNECT_TIMEOUT_MS_KEY, DEFAULT_CONNECT_TIMEOUT_MS),
                500, 300_000, DEFAULT_CONNECT_TIMEOUT_MS);
        handshakeTimeoutMs = clampInt(
                config.getInt(HANDSHAKE_TIMEOUT_MS_KEY, DEFAULT_HANDSHAKE_TIMEOUT_MS),
                500, 300_000, DEFAULT_HANDSHAKE_TIMEOUT_MS);
        idleTimeoutMs = clampInt(
                config.getInt(IDLE_TIMEOUT_MS_KEY, DEFAULT_IDLE_TIMEOUT_MS),
                0, 24 * 60 * 60 * 1000, DEFAULT_IDLE_TIMEOUT_MS);
        upstreamMode = normalizeUpstreamMode(
                config.getString(UPSTREAM_MODE_KEY, DEFAULT_UPSTREAM_MODE));
        upstreamHost = nullToEmpty(config.getString(UPSTREAM_HOST_KEY, DEFAULT_UPSTREAM_HOST)).trim();
        upstreamPort = clampInt(
                config.getInt(UPSTREAM_PORT_KEY, DEFAULT_UPSTREAM_PORT),
                1, 65535, DEFAULT_UPSTREAM_PORT);
        upstreamUsername = nullToEmpty(
                config.getString(UPSTREAM_USERNAME_KEY, DEFAULT_UPSTREAM_USERNAME));
        upstreamPassword = PasswordObfuscator.deobfuscate(
                config.getString(UPSTREAM_PASSWORD_KEY, DEFAULT_UPSTREAM_PASSWORD));
        upstreamAuthMode = normalizeChoice(
                config.getString(UPSTREAM_AUTH_MODE_KEY, DEFAULT_UPSTREAM_AUTH_MODE),
                VALID_AUTH_TYPES, DEFAULT_UPSTREAM_AUTH_MODE);
        upstreamChain = nullToEmpty(config.getString(UPSTREAM_CHAIN_KEY, DEFAULT_UPSTREAM_CHAIN)).trim();
        upstreamAuthHosts = nullToEmpty(config.getString(UPSTREAM_AUTH_HOSTS_KEY, "")).trim();
        proxyDiscoveryMode = normalizeChoice(
                config.getString(PROXY_DISCOVERY_MODE_KEY, DEFAULT_PROXY_DISCOVERY_MODE),
                VALID_PROXY_DISCOVERY, DEFAULT_PROXY_DISCOVERY_MODE);
        pacUrl = nullToEmpty(config.getString(PAC_URL_KEY, DEFAULT_PAC_URL)).trim();
        dnsMode = normalizeChoice(
                config.getString(DNS_MODE_KEY, DEFAULT_DNS_MODE),
                VALID_DNS_MODES, DEFAULT_DNS_MODE);
        dnsServers = nullToEmpty(config.getString(DNS_SERVERS_KEY, DEFAULT_DNS_SERVERS)).trim();
        dnsTimeoutMs = clampInt(
                config.getInt(DNS_TIMEOUT_MS_KEY, DEFAULT_DNS_TIMEOUT_MS),
                200, 60_000, DEFAULT_DNS_TIMEOUT_MS);
        dnsStaticHosts = nullToEmpty(config.getString(DNS_STATIC_HOSTS_KEY, DEFAULT_DNS_STATIC_HOSTS));
        dnsHappyEyeballs = config.getBoolean(DNS_HAPPY_EYEBALLS_KEY, DEFAULT_DNS_HAPPY_EYEBALLS);
        tlsTrustMode = normalizeChoice(
                config.getString(TLS_TRUST_MODE_KEY, DEFAULT_TLS_TRUST_MODE),
                VALID_TLS_TRUST_MODES, DEFAULT_TLS_TRUST_MODE);
        tlsCaPath = nullToEmpty(config.getString(TLS_CA_PATH_KEY, DEFAULT_TLS_CA_PATH)).trim();
        tlsClientCertPath = nullToEmpty(
                config.getString(TLS_CLIENT_CERT_PATH_KEY, DEFAULT_TLS_CLIENT_CERT_PATH)).trim();
        tlsClientKeyPath = nullToEmpty(
                config.getString(TLS_CLIENT_KEY_PATH_KEY, DEFAULT_TLS_CLIENT_KEY_PATH)).trim();
        tlsClientKeyPassword = PasswordObfuscator.deobfuscate(
                config.getString(TLS_CLIENT_KEY_PASSWORD_KEY, DEFAULT_TLS_CLIENT_KEY_PASSWORD));
        upstreamSniOverride = nullToEmpty(
                config.getString(UPSTREAM_SNI_OVERRIDE_KEY, DEFAULT_UPSTREAM_SNI_OVERRIDE)).trim();
        tlsAlpnMode = normalizeChoice(
                config.getString(TLS_ALPN_MODE_KEY, DEFAULT_TLS_ALPN_MODE),
                VALID_ALPN_MODES, DEFAULT_TLS_ALPN_MODE);
        tlsMinVersion = normalizeTlsVersion(
                config.getString(TLS_MIN_VERSION_KEY, DEFAULT_TLS_MIN_VERSION));
        tlsMaxVersion = normalizeTlsVersion(
                config.getString(TLS_MAX_VERSION_KEY, DEFAULT_TLS_MAX_VERSION));
        auditEnabled = config.getBoolean(AUDIT_ENABLED_KEY, DEFAULT_AUDIT_ENABLED);
        auditPath = nullToEmpty(config.getString(AUDIT_PATH_KEY, DEFAULT_AUDIT_PATH)).trim();
        redactSensitive = config.getBoolean(REDACT_SENSITIVE_KEY, DEFAULT_REDACT_SENSITIVE);
        redactionPatterns = nullToEmpty(
                config.getString(REDACTION_PATTERNS_KEY, DEFAULT_REDACTION_PATTERNS));

        LOGGER.debug("Crimson Socks config loaded: enabled={}, bind={}:{}",
                enabled, bindAddress, port);
    }

    private static String sanitizeBindAddress(String value) {
        if (value == null || value.trim().isEmpty()) {
            return DEFAULT_BIND_ADDRESS;
        }
        return value.trim();
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static int clampInt(int value, int min, int max, int fallback) {
        if (value < min || value > max) {
            return fallback;
        }
        return value;
    }

    private static long clampLong(long value, long min, long max, long fallback) {
        if (value < min || value > max) {
            return fallback;
        }
        return value;
    }

    private static String normalizeAuthMode(String value) {
        return value != null && VALID_AUTH_MODES.contains(value) ? value : DEFAULT_AUTH_MODE;
    }

    private static String normalizeInspectionMode(String value) {
        return value != null && VALID_INSPECTION_MODES.contains(value)
                ? value : DEFAULT_INSPECTION_MODE;
    }

    private static String normalizeUpstreamMode(String value) {
        return value != null && VALID_UPSTREAM_MODES.contains(value) ? value : DEFAULT_UPSTREAM_MODE;
    }

    private static String normalizeChoice(String value, Set<String> valid, String fallback) {
        return value != null && valid.contains(value) ? value : fallback;
    }

    private static String normalizeTlsVersion(String value) {
        if ("TLSv1.1".equals(value)) {
            return "TLSv1.1";
        }
        if ("TLSv1.2".equals(value)) {
            return "TLSv1.2";
        }
        return "TLSv1.3";
    }

    private void persist(String key, Object value) {
        Configuration config = getConfig();
        if (config != null) {
            config.setProperty(key, value);
        }
    }

    // --- Getters and setters (each setter validates and persists immediately) ---

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
        persist(ENABLED_KEY, enabled);
    }

    public String getBindAddress() {
        return bindAddress;
    }

    public void setBindAddress(String bindAddress) {
        if (bindAddress == null || bindAddress.trim().isEmpty()) {
            throw new IllegalArgumentException("Bind address must not be empty");
        }
        String trimmed = bindAddress.trim();
        if (trimmed.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("Bind address must not contain whitespace");
        }
        this.bindAddress = trimmed;
        persist(BIND_ADDRESS_KEY, trimmed);
    }

    public int getPort() {
        return port;
    }

    public void setPort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1 and 65535");
        }
        this.port = port;
        persist(PORT_KEY, port);
    }

    public String getAuthMode() {
        return authMode;
    }

    public void setAuthMode(String authMode) {
        if (authMode == null || !VALID_AUTH_MODES.contains(authMode)) {
            throw new IllegalArgumentException("Invalid auth mode: " + authMode);
        }
        this.authMode = authMode;
        persist(AUTH_MODE_KEY, authMode);
    }

    public boolean isAuthRequired() {
        return AUTH_USERNAME_PASSWORD.equals(authMode);
    }

    public String getAuthUsername() {
        return authUsername;
    }

    public void setAuthUsername(String authUsername) {
        if (authUsername == null) {
            throw new IllegalArgumentException("Username must not be null");
        }
        this.authUsername = authUsername;
        persist(AUTH_USERNAME_KEY, authUsername);
    }

    public String getAuthPassword() {
        return authPassword;
    }

    public void setAuthPassword(String authPassword) {
        if (authPassword == null) {
            throw new IllegalArgumentException("Password must not be null");
        }
        this.authPassword = authPassword;
        persist(AUTH_PASSWORD_KEY, PasswordObfuscator.obfuscate(authPassword));
    }

    public String getInspectionMode() {
        return inspectionMode;
    }

    public void setInspectionMode(String inspectionMode) {
        if (inspectionMode == null || !VALID_INSPECTION_MODES.contains(inspectionMode)) {
            throw new IllegalArgumentException("Invalid inspection mode: " + inspectionMode);
        }
        this.inspectionMode = inspectionMode;
        persist(INSPECTION_MODE_KEY, inspectionMode);
    }

    public boolean isInspectMode() {
        return INSPECT_INSPECT.equals(inspectionMode);
    }

    public boolean isTlsInterception() {
        return tlsInterception;
    }

    public void setTlsInterception(boolean tlsInterception) {
        this.tlsInterception = tlsInterception;
        persist(TLS_INTERCEPTION_KEY, tlsInterception);
    }

    public boolean isFeedHistory() {
        return feedHistory;
    }

    public void setFeedHistory(boolean feedHistory) {
        this.feedHistory = feedHistory;
        persist(FEED_HISTORY_KEY, feedHistory);
    }

    public int getMaxCaptureBytes() {
        return maxCaptureBytes;
    }

    public void setMaxCaptureBytes(int maxCaptureBytes) {
        if (maxCaptureBytes < 0 || maxCaptureBytes > MAX_CAPTURE_LIMIT) {
            throw new IllegalArgumentException(
                    "Max capture bytes must be between 0 and " + MAX_CAPTURE_LIMIT);
        }
        this.maxCaptureBytes = maxCaptureBytes;
        persist(MAX_CAPTURE_BYTES_KEY, maxCaptureBytes);
    }

    public int getMaxSessions() {
        return maxSessions;
    }

    public void setMaxSessions(int maxSessions) {
        if (maxSessions < 10 || maxSessions > 100_000) {
            throw new IllegalArgumentException("Max sessions must be between 10 and 100000");
        }
        this.maxSessions = maxSessions;
        persist(MAX_SESSIONS_KEY, maxSessions);
    }

    public long getMaxTotalCaptureBytes() {
        return maxTotalCaptureBytes;
    }

    public void setMaxTotalCaptureBytes(long maxTotalCaptureBytes) {
        if (maxTotalCaptureBytes < 0 || maxTotalCaptureBytes > 1024L * 1024 * 1024) {
            throw new IllegalArgumentException(
                    "Max total capture bytes must be between 0 and 1 GiB");
        }
        this.maxTotalCaptureBytes = maxTotalCaptureBytes;
        persist(MAX_TOTAL_CAPTURE_BYTES_KEY, maxTotalCaptureBytes);
    }

    public int getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(int connectTimeoutMs) {
        if (connectTimeoutMs < 500 || connectTimeoutMs > 300_000) {
            throw new IllegalArgumentException("Connect timeout must be between 500 and 300000 ms");
        }
        this.connectTimeoutMs = connectTimeoutMs;
        persist(CONNECT_TIMEOUT_MS_KEY, connectTimeoutMs);
    }

    public int getHandshakeTimeoutMs() {
        return handshakeTimeoutMs;
    }

    public void setHandshakeTimeoutMs(int handshakeTimeoutMs) {
        if (handshakeTimeoutMs < 500 || handshakeTimeoutMs > 300_000) {
            throw new IllegalArgumentException(
                    "Handshake timeout must be between 500 and 300000 ms");
        }
        this.handshakeTimeoutMs = handshakeTimeoutMs;
        persist(HANDSHAKE_TIMEOUT_MS_KEY, handshakeTimeoutMs);
    }

    public int getIdleTimeoutMs() {
        return idleTimeoutMs;
    }

    public void setIdleTimeoutMs(int idleTimeoutMs) {
        if (idleTimeoutMs < 0 || idleTimeoutMs > 24 * 60 * 60 * 1000) {
            throw new IllegalArgumentException("Idle timeout must be between 0 and 86400000 ms");
        }
        this.idleTimeoutMs = idleTimeoutMs;
        persist(IDLE_TIMEOUT_MS_KEY, idleTimeoutMs);
    }

    public String getUpstreamMode() {
        return upstreamMode;
    }

    public void setUpstreamMode(String upstreamMode) {
        if (upstreamMode == null || !VALID_UPSTREAM_MODES.contains(upstreamMode)) {
            throw new IllegalArgumentException("Invalid upstream mode: " + upstreamMode);
        }
        this.upstreamMode = upstreamMode;
        persist(UPSTREAM_MODE_KEY, upstreamMode);
    }

    public boolean isUpstreamEnabled() {
        return !UPSTREAM_DIRECT.equals(upstreamMode);
    }

    public String getUpstreamHost() {
        return upstreamHost;
    }

    public void setUpstreamHost(String upstreamHost) {
        if (upstreamHost == null) {
            throw new IllegalArgumentException("Upstream host must not be null");
        }
        this.upstreamHost = upstreamHost.trim();
        persist(UPSTREAM_HOST_KEY, this.upstreamHost);
    }

    public int getUpstreamPort() {
        return upstreamPort;
    }

    public void setUpstreamPort(int upstreamPort) {
        if (upstreamPort < 1 || upstreamPort > 65535) {
            throw new IllegalArgumentException("Upstream port must be between 1 and 65535");
        }
        this.upstreamPort = upstreamPort;
        persist(UPSTREAM_PORT_KEY, upstreamPort);
    }

    public String getUpstreamUsername() {
        return upstreamUsername;
    }

    public void setUpstreamUsername(String upstreamUsername) {
        if (upstreamUsername == null) {
            throw new IllegalArgumentException("Upstream username must not be null");
        }
        this.upstreamUsername = upstreamUsername;
        persist(UPSTREAM_USERNAME_KEY, upstreamUsername);
    }

    public String getUpstreamPassword() {
        return upstreamPassword;
    }

    public void setUpstreamPassword(String upstreamPassword) {
        if (upstreamPassword == null) {
            throw new IllegalArgumentException("Upstream password must not be null");
        }
        this.upstreamPassword = upstreamPassword;
        persist(UPSTREAM_PASSWORD_KEY, PasswordObfuscator.obfuscate(upstreamPassword));
    }

    public String getUpstreamAuthMode() {
        return upstreamAuthMode;
    }

    public void setUpstreamAuthMode(String mode) {
        if (mode == null || !VALID_AUTH_TYPES.contains(mode)) {
            throw new IllegalArgumentException("Invalid upstream auth mode: " + mode);
        }
        this.upstreamAuthMode = mode;
        persist(UPSTREAM_AUTH_MODE_KEY, mode);
    }

    public String getUpstreamChain() {
        return upstreamChain;
    }

    public void setUpstreamChain(String chain) {
        this.upstreamChain = chain == null ? "" : chain.trim();
        persist(UPSTREAM_CHAIN_KEY, this.upstreamChain);
    }

    public String getUpstreamAuthHosts() {
        return upstreamAuthHosts;
    }

    /** Sets the discovered proxies (host or host:port) that can receive the credentials. */
    public void setUpstreamAuthHosts(String hosts) {
        this.upstreamAuthHosts = hosts == null ? "" : hosts.trim();
        persist(UPSTREAM_AUTH_HOSTS_KEY, this.upstreamAuthHosts);
    }

    public String getProxyDiscoveryMode() {
        return proxyDiscoveryMode;
    }

    public void setProxyDiscoveryMode(String mode) {
        if (mode == null || !VALID_PROXY_DISCOVERY.contains(mode)) {
            throw new IllegalArgumentException("Invalid proxy discovery mode: " + mode);
        }
        this.proxyDiscoveryMode = mode;
        persist(PROXY_DISCOVERY_MODE_KEY, mode);
    }

    public String getPacUrl() {
        return pacUrl;
    }

    public void setPacUrl(String url) {
        this.pacUrl = url == null ? "" : url.trim();
        persist(PAC_URL_KEY, this.pacUrl);
    }

    public String getDnsMode() {
        return dnsMode;
    }

    public void setDnsMode(String mode) {
        if (mode == null || !VALID_DNS_MODES.contains(mode)) {
            throw new IllegalArgumentException("Invalid DNS mode: " + mode);
        }
        this.dnsMode = mode;
        persist(DNS_MODE_KEY, mode);
    }

    public String getDnsServers() {
        return dnsServers;
    }

    public void setDnsServers(String servers) {
        this.dnsServers = servers == null ? "" : servers.trim();
        persist(DNS_SERVERS_KEY, this.dnsServers);
    }

    public int getDnsTimeoutMs() {
        return dnsTimeoutMs;
    }

    public void setDnsTimeoutMs(int timeoutMs) {
        if (timeoutMs < 200 || timeoutMs > 60_000) {
            throw new IllegalArgumentException("DNS timeout must be between 200 and 60000 ms");
        }
        this.dnsTimeoutMs = timeoutMs;
        persist(DNS_TIMEOUT_MS_KEY, timeoutMs);
    }

    public String getDnsStaticHosts() {
        return dnsStaticHosts;
    }

    public void setDnsStaticHosts(String hosts) {
        this.dnsStaticHosts = hosts == null ? "" : hosts;
        persist(DNS_STATIC_HOSTS_KEY, this.dnsStaticHosts);
    }

    public boolean isDnsHappyEyeballs() {
        return dnsHappyEyeballs;
    }

    public void setDnsHappyEyeballs(boolean enabled) {
        this.dnsHappyEyeballs = enabled;
        persist(DNS_HAPPY_EYEBALLS_KEY, enabled);
    }

    public String getTlsTrustMode() {
        return tlsTrustMode;
    }

    public void setTlsTrustMode(String mode) {
        if (mode == null || !VALID_TLS_TRUST_MODES.contains(mode)) {
            throw new IllegalArgumentException("Invalid TLS trust mode: " + mode);
        }
        this.tlsTrustMode = mode;
        persist(TLS_TRUST_MODE_KEY, mode);
    }

    public String getTlsCaPath() {
        return tlsCaPath;
    }

    public void setTlsCaPath(String path) {
        this.tlsCaPath = path == null ? "" : path.trim();
        persist(TLS_CA_PATH_KEY, this.tlsCaPath);
    }

    public String getTlsClientCertPath() {
        return tlsClientCertPath;
    }

    public void setTlsClientCertPath(String path) {
        this.tlsClientCertPath = path == null ? "" : path.trim();
        persist(TLS_CLIENT_CERT_PATH_KEY, this.tlsClientCertPath);
    }

    public String getTlsClientKeyPath() {
        return tlsClientKeyPath;
    }

    public void setTlsClientKeyPath(String path) {
        this.tlsClientKeyPath = path == null ? "" : path.trim();
        persist(TLS_CLIENT_KEY_PATH_KEY, this.tlsClientKeyPath);
    }

    public String getTlsClientKeyPassword() {
        return tlsClientKeyPassword;
    }

    public void setTlsClientKeyPassword(String password) {
        if (password == null) {
            throw new IllegalArgumentException("Client key password must not be null");
        }
        this.tlsClientKeyPassword = password;
        persist(TLS_CLIENT_KEY_PASSWORD_KEY, PasswordObfuscator.obfuscate(password));
    }

    public String getUpstreamSniOverride() {
        return upstreamSniOverride;
    }

    public void setUpstreamSniOverride(String host) {
        this.upstreamSniOverride = host == null ? "" : host.trim();
        persist(UPSTREAM_SNI_OVERRIDE_KEY, this.upstreamSniOverride);
    }

    public String getTlsAlpnMode() {
        return tlsAlpnMode;
    }

    public void setTlsAlpnMode(String mode) {
        if (mode == null || !VALID_ALPN_MODES.contains(mode)) {
            throw new IllegalArgumentException("Invalid ALPN mode: " + mode);
        }
        this.tlsAlpnMode = mode;
        persist(TLS_ALPN_MODE_KEY, mode);
    }

    public String getTlsMinVersion() {
        return tlsMinVersion;
    }

    public void setTlsMinVersion(String version) {
        this.tlsMinVersion = normalizeTlsVersion(version);
        persist(TLS_MIN_VERSION_KEY, this.tlsMinVersion);
    }

    public String getTlsMaxVersion() {
        return tlsMaxVersion;
    }

    public void setTlsMaxVersion(String version) {
        this.tlsMaxVersion = normalizeTlsVersion(version);
        persist(TLS_MAX_VERSION_KEY, this.tlsMaxVersion);
    }

    public boolean isAuditEnabled() {
        return auditEnabled;
    }

    public void setAuditEnabled(boolean enabled) {
        this.auditEnabled = enabled;
        persist(AUDIT_ENABLED_KEY, enabled);
    }

    public String getAuditPath() {
        return auditPath;
    }

    public void setAuditPath(String path) {
        this.auditPath = path == null ? "" : path.trim();
        persist(AUDIT_PATH_KEY, this.auditPath);
    }

    public boolean isRedactSensitive() {
        return redactSensitive;
    }

    public void setRedactSensitive(boolean redact) {
        this.redactSensitive = redact;
        persist(REDACT_SENSITIVE_KEY, redact);
    }

    public String getRedactionPatterns() {
        return redactionPatterns;
    }

    public void setRedactionPatterns(String patterns) {
        this.redactionPatterns = patterns == null ? "" : patterns;
        persist(REDACTION_PATTERNS_KEY, this.redactionPatterns);
    }

    /**
     * Reversible obfuscation for stored proxy passwords. Not encryption, but avoids clear-text
     * credentials in {@code config.xml} and is deterministic so no extra key storage is needed.
     */
    public static final class PasswordObfuscator {
        private static final String PREFIX = "OBF1:";
        private static final byte[] KEY = "CrimsonSocks/v1".getBytes(StandardCharsets.UTF_8);

        private PasswordObfuscator() {
        }

        public static String obfuscate(String clear) {
            if (clear == null || clear.isEmpty()) {
                return "";
            }
            byte[] raw = clear.getBytes(StandardCharsets.UTF_8);
            byte[] out = new byte[raw.length];
            for (int i = 0; i < raw.length; i++) {
                out[i] = (byte) (raw[i] ^ KEY[i % KEY.length]);
            }
            return PREFIX + Base64.getEncoder().encodeToString(out);
        }

        public static String deobfuscate(String stored) {
            if (stored == null || stored.isEmpty()) {
                return "";
            }
            if (!stored.startsWith(PREFIX)) {
                // Legacy plain-text value from older versions; migrate transparently.
                return stored;
            }
            try {
                byte[] enc = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
                byte[] out = new byte[enc.length];
                for (int i = 0; i < enc.length; i++) {
                    out[i] = (byte) (enc[i] ^ KEY[i % KEY.length]);
                }
                return new String(out, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                LOGGER.warn("Stored password could not be decoded; treating as empty");
                return "";
            }
        }
    }
}
