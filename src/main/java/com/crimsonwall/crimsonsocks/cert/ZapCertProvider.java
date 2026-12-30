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

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.inspect.TlsInterceptor;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.security.KeyStore;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;

/**
 * Provides per-host SSL contexts for TLS MITM interception using ZAP's root CA from the
 * {@code network} add-on. Initialization is explicit and retryable; availability and failure
 * details are exposed to the UI/API.
 */
public class ZapCertProvider {

    private static final Logger LOGGER = LogManager.getLogger(ZapCertProvider.class);
    private static final int MAX_CACHE_SIZE = 256;

    private static volatile ZapCertProvider instance;

    private final Map<String, SslContext> serverSslCache;
    private final Map<String, SslContext> clientSslCache = new HashMap<>();
    private volatile Object certService;
    private volatile Method createCertMethod;
    private volatile Constructor<?> certDataConstructor;
    private volatile boolean initialised;
    private volatile String lastError;
    private volatile Function<String, SslContext> serverContextOverride;
    private volatile SslContext clientContextOverride;
    private volatile String trustMode = "TRUST_ALL";
    private volatile String caPath = "";
    private volatile String clientCertPath = "";
    private volatile String clientKeyPath = "";
    private volatile String clientKeyPassword = "";
    private volatile String minTlsVersion = "TLSv1.2";
    private volatile String maxTlsVersion = "TLSv1.3";
    private volatile String configSignature = "";

    private ZapCertProvider() {
        serverSslCache = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, SslContext> eldest) {
                return size() > MAX_CACHE_SIZE;
            }
        };
    }

    public static ZapCertProvider getInstance() {
        ZapCertProvider local = instance;
        if (local == null) {
            synchronized (ZapCertProvider.class) {
                local = instance;
                if (local == null) {
                    local = new ZapCertProvider();
                    instance = local;
                }
            }
        }
        return local;
    }

    /** Clears cached contexts and discards the singleton (for add-on unload/reload). */
    public static void reset() {
        synchronized (ZapCertProvider.class) {
            ZapCertProvider local = instance;
            if (local != null) {
                local.clearCache();
            }
            instance = null;
        }
    }

    /** Applies current TLS client-certificate/trust/version settings and invalidates caches. */
    public synchronized void configureClientTls(CrimsonSocksParam param) {
        String signature = param.getTlsTrustMode() + "|" + param.getTlsCaPath() + "|"
                + param.getTlsClientCertPath() + "|" + param.getTlsClientKeyPath() + "|"
                + param.getTlsClientKeyPassword() + "|" + param.getTlsMinVersion() + "|"
                + param.getTlsMaxVersion();
        if (signature.equals(configSignature)) {
            return;
        }
        configSignature = signature;
        trustMode = param.getTlsTrustMode();
        caPath = param.getTlsCaPath();
        clientCertPath = param.getTlsClientCertPath();
        clientKeyPath = param.getTlsClientKeyPath();
        clientKeyPassword = param.getTlsClientKeyPassword();
        minTlsVersion = param.getTlsMinVersion();
        maxTlsVersion = param.getTlsMaxVersion();
        clearCache();
    }

    private String[] protocols() {
        java.util.List<String> list = new java.util.ArrayList<>();
        if ("TLSv1.1".equals(minTlsVersion) || "TLSv1.1".equals(maxTlsVersion)) {
            list.add("TLSv1.1");
        }
        list.add("TLSv1.2");
        list.add("TLSv1.3");
        if ("TLSv1.2".equals(maxTlsVersion)) {
            list.remove("TLSv1.3");
        }
        return list.toArray(new String[0]);
    }

    /**
     * Initialises (or retries initialising) access to ZAP's certificate service.
     *
     * @return true if the provider is ready to mint certificates
     */
    public synchronized boolean initialize() {
        if (initialised) {
            return true;
        }
        lastError = null;
        try {
            Object extNetwork = Control.getSingleton()
                    .getExtensionLoader()
                    .getExtension("org.zaproxy.addon.network.ExtensionNetwork");
            if (extNetwork == null) {
                lastError = "ZAP network add-on is not available";
                return false;
            }
            Method method = extNetwork.getClass().getDeclaredMethod("getServerCertificateService");
            method.setAccessible(true);
            Object service = method.invoke(extNetwork);
            if (service == null) {
                lastError = "ZAP certificate service returned null";
                return false;
            }
            Class<?> certDataClass = Class.forName(
                    "org.zaproxy.addon.network.internal.cert.CertData");
            Constructor<?> ctor = certDataClass.getConstructor(String.class);
            Method createMethod = service.getClass().getMethod("createCertificate", certDataClass);
            this.certService = service;
            this.certDataConstructor = ctor;
            this.createCertMethod = createMethod;
            this.initialised = true;
            LOGGER.info("ZAP certificate service initialised");
            return true;
        } catch (Exception | LinkageError e) {
            lastError = e.getClass().getSimpleName() + ": "
                    + (e.getMessage() != null ? e.getMessage() : "failed");
            LOGGER.warn("Failed to initialise ZAP certificate service: {}", lastError);
            return false;
        }
    }

    public boolean isAvailable() {
        return initialised;
    }

    public String getLastError() {
        return lastError;
    }

    /**
     * Returns a server-side SSL context for the given host, minting a leaf certificate signed by
     * ZAP's root CA if necessary.
     */
    /** Test hook: inject SSL contexts without requiring the network add-on. */
    void setSslContextOverrides(Function<String, SslContext> serverFactory, SslContext clientContext) {
        this.serverContextOverride = serverFactory;
        this.clientContextOverride = clientContext;
        if (serverFactory != null) {
            this.initialised = true;
        }
    }

    public synchronized SslContext getServerSslContext(String hostname) {
        return getServerSslContext(hostname, Collections.emptyList());
    }

    public synchronized SslContext getServerSslContext(String hostname, List<String> alpnProtocols) {
        if (!initialised && !initialize()) {
            return null;
        }
        String host = normalizeHost(hostname);
        if (host == null) {
            return null;
        }
        Function<String, SslContext> override = serverContextOverride;
        if (override != null) {
            SslContext ctx = override.apply(host);
            if (ctx != null) {
                return ctx;
            }
        }
        List<String> protocols = alpnProtocols != null ? alpnProtocols : Collections.emptyList();
        String cacheKey = host + "|" + String.join(",", protocols);
        SslContext cached = serverSslCache.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        try {
            Object service = certService;
            Method createMethod = createCertMethod;
            Constructor<?> ctor = certDataConstructor;
            if (service == null || createMethod == null || ctor == null) {
                return null;
            }
            Object certData = ctor.newInstance(host);
            Object result = createMethod.invoke(service, certData);
            if (!(result instanceof KeyStore)) {
                lastError = "Certificate service did not return a KeyStore";
                return null;
            }
            KeyStore ks = (KeyStore) result;
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            try {
                kmf.init(ks, new char[0]);
            } catch (Exception e) {
                kmf.init(ks, null);
            }
            SslContextBuilder builder = SslContextBuilder.forServer(kmf)
                    .protocols(protocols());
            if (!protocols.isEmpty()) {
                builder.applicationProtocolConfig(new ApplicationProtocolConfig(
                        ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                        protocols));
            }
            SslContext sslCtx = builder.build();
            serverSslCache.put(cacheKey, sslCtx);
            LOGGER.debug("Created server SSL context for {} (ALPN={})", host, protocols);
            return sslCtx;
        } catch (Exception e) {
            lastError = "Failed to mint certificate for " + host + ": " + e.getMessage();
            LOGGER.warn(lastError, e);
            return null;
        }
    }

    private static String normalizeHost(String hostname) {
        if (hostname == null || hostname.trim().isEmpty()) {
            return "localhost";
        }
        String host = hostname.trim();
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (TlsInterceptor.isValidHostname(host)) {
            return host;
        }
        // Allow IP literals (including IPv6) as fallback host names.
        if (host.matches("[0-9a-fA-F:.]+")) {
            return host;
        }
        return null;
    }

    /** Returns a client-side SSL context that trusts all upstream certificates (ZAP behaviour). */
    public synchronized SslContext getClientSslContext() {
        return getClientSslContext(Collections.emptyList());
    }

    public synchronized SslContext getClientSslContext(List<String> alpnProtocols) {
        SslContext override = clientContextOverride;
        if (override != null) {
            return override;
        }
        List<String> protocols = alpnProtocols != null ? alpnProtocols : Collections.emptyList();
        String cacheKey = String.join(",", protocols);
        SslContext local = clientSslCache.get(cacheKey);
        if (local != null) {
            return local;
        }
        try {
            SslContextBuilder builder = SslContextBuilder.forClient()
                    .protocols(protocols());
            if ("TRUST_ALL".equals(trustMode)) {
                builder.trustManager(InsecureTrustManagerFactory.INSTANCE);
            } else if ("CUSTOM_CA".equals(trustMode)) {
                if (caPath == null || caPath.isEmpty()) {
                    lastError = "Custom CA trust selected but no CA file configured";
                    return null;
                }
                java.io.File caFile = new java.io.File(caPath);
                if (!caFile.isFile()) {
                    lastError = "Custom CA file not found: " + caPath;
                    return null;
                }
                builder.trustManager(caFile);
            } // SYSTEM: use default JDK trust store
            if (clientCertPath != null && !clientCertPath.isEmpty()
                    && clientKeyPath != null && !clientKeyPath.isEmpty()) {
                java.io.File certFile = new java.io.File(clientCertPath);
                java.io.File keyFile = new java.io.File(clientKeyPath);
                if (!certFile.isFile() || !keyFile.isFile()) {
                    lastError = "Client certificate or key file not found";
                    return null;
                }
                builder.keyManager(certFile, keyFile,
                        clientKeyPassword != null ? clientKeyPassword : "");
            }
            if (!protocols.isEmpty()) {
                builder.applicationProtocolConfig(new ApplicationProtocolConfig(
                        ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                        protocols));
            }
            local = builder.build();
            clientSslCache.put(cacheKey, local);
            return local;
        } catch (SSLException e) {
            lastError = "Failed to create client SSL context: " + e.getMessage();
            LOGGER.error(lastError, e);
            return null;
        }
    }

    /** Clears cached SSL contexts (e.g. after CA change or on unload). */
    public synchronized void clearCache() {
        serverSslCache.clear();
        clientSslCache.clear();
    }
}
