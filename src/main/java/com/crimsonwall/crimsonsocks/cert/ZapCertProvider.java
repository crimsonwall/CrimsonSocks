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
import com.crimsonwall.crimsonsocks.socks.JsseTls;
import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLParameters;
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
    private volatile char[] keyPassphrase;
    // Key store that built each cached server context. A new root CA gives a new key store.
    private final Map<String, KeyStore> serverKeyStores = new HashMap<>();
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
        return enabledProtocols(minTlsVersion, maxTlsVersion);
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
            // ZAP names this extension by its simple class name, so look it up by class name.
            Object extNetwork = Control.getSingleton()
                    .getExtensionLoader()
                    .getExtensionByClassName("org.zaproxy.addon.network.ExtensionNetwork");
            return initialize(extNetwork);
        } catch (Exception | LinkageError e) {
            return initFailed(e);
        }
    }

    /**
     * Binds the certificate service of the given network extension.
     *
     * @param extNetwork the network extension, or {@code null} if it is not installed
     * @return true if the provider is ready to mint certificates
     */
    synchronized boolean initialize(Object extNetwork) {
        lastError = null;
        try {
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
            // The service class is not public. Take the method from the public interface.
            Method createMethod = Class.forName(
                    "org.zaproxy.addon.network.internal.cert.ServerCertificateService")
                    .getMethod("createCertificate", certDataClass);
            // The network add-on protects the leaf key store with its own pass phrase.
            char[] passphrase = (char[]) Class.forName(
                    "org.zaproxy.addon.network.internal.cert.CertificateUtils")
                    .getMethod("getPassphrase")
                    .invoke(null);
            this.keyPassphrase = passphrase;
            this.certService = service;
            this.certDataConstructor = ctor;
            this.createCertMethod = createMethod;
            this.initialised = true;
            LOGGER.info("ZAP certificate service initialised");
            return true;
        } catch (Exception | LinkageError e) {
            return initFailed(e);
        }
    }

    private boolean initFailed(Throwable e) {
        lastError = e.getClass().getSimpleName() + ": "
                + (e.getMessage() != null ? e.getMessage() : "failed");
        LOGGER.warn("Failed to initialise ZAP certificate service: {}", lastError);
        return false;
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
        try {
            Object service = certService;
            Method createMethod = createCertMethod;
            Constructor<?> ctor = certDataConstructor;
            if (service == null || createMethod == null || ctor == null) {
                return null;
            }
            // The network add-on caches key stores, so this call is cheap for a known host.
            Object result = createMethod.invoke(service, createCertData(ctor, host));
            if (!(result instanceof KeyStore)) {
                lastError = "Certificate service did not return a KeyStore";
                return null;
            }
            KeyStore ks = (KeyStore) result;
            SslContext cached = serverSslCache.get(cacheKey);
            if (cached != null && serverKeyStores.get(cacheKey) == ks) {
                return cached;
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, keyPassphrase);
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
            serverKeyStores.put(cacheKey, ks);
            serverKeyStores.keySet().retainAll(serverSslCache.keySet());
            LOGGER.debug("Created server SSL context for {} (ALPN={})", host, protocols);
            return sslCtx;
        } catch (Exception e) {
            lastError = "Failed to mint certificate for " + host + ": " + e.getMessage();
            LOGGER.warn(lastError, e);
            return null;
        }
    }

    /** Builds the certificate request. An IP address also needs an IP subject name. */
    private static Object createCertData(Constructor<?> ctor, String host) throws Exception {
        Object certData = ctor.newInstance(host);
        if (host.indexOf(':') >= 0 || host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            Class<?> nameClass = Class.forName(
                    "org.zaproxy.addon.network.internal.cert.CertData$Name");
            int ipType = nameClass.getField("IP_ADDRESS").getInt(null);
            Object name = nameClass.getConstructor(int.class, String.class)
                    .newInstance(ipType, host);
            certData.getClass().getMethod("addSubjectAlternativeName", nameClass)
                    .invoke(certData, name);
        }
        return certData;
    }

    /**
     * Creates a client handler. It checks the host name unless the user trusts all certificates.
     */
    public SslHandler newClientHandler(SslContext context, ByteBufAllocator alloc, String host,
            int port) {
        SslHandler handler = context.newHandler(alloc, host, port);
        if (!"TRUST_ALL".equals(trustMode)) {
            SSLParameters parameters = handler.engine().getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            handler.engine().setSSLParameters(parameters);
        }
        return handler;
    }

    /** Returns the TLS versions that the two limits allow. */
    public static String[] enabledProtocols(String min, String max) {
        List<String> list = new ArrayList<>();
        if ("TLSv1.1".equals(min) || "TLSv1.1".equals(max)) {
            list.add("TLSv1.1");
        }
        if (!"TLSv1.3".equals(min)) {
            list.add("TLSv1.2");
        }
        if (!"TLSv1.2".equals(max)) {
            list.add("TLSv1.3");
        }
        if (list.isEmpty()) {
            list.add("TLSv1.2");
        }
        return list.toArray(new String[0]);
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
            // Use the same loader as probe and replay. It reads PEM and PKCS#12 files.
            KeyManagerFactory clientKeys = JsseTls.keyManagerFactory(
                    clientCertPath, clientKeyPath, clientKeyPassword);
            if (clientKeys != null) {
                builder.keyManager(clientKeys);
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
        } catch (Exception e) {
            lastError = "Failed to create client SSL context: " + e.getMessage();
            LOGGER.error(lastError, e);
            return null;
        }
    }

    /** Clears cached SSL contexts (e.g. after CA change or on unload). */
    public synchronized void clearCache() {
        serverSslCache.clear();
        serverKeyStores.clear();
        clientSslCache.clear();
    }
}
