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

import com.crimsonwall.crimsonsocks.cert.ZapCertProvider;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** JSSE SSLContext helper for blocking replay/probe/tester sockets using the same TLS policy. */
public final class JsseTls {

    private static final Pattern PEM_BLOCK = Pattern.compile(
            "-----BEGIN ([^-]+)-----(.*?)-----END \\1-----", Pattern.DOTALL);

    private JsseTls() {
    }

    public static SSLSocketFactory socketFactory(CrimsonSocksParam param) throws Exception {
        TrustManager[] trustManagers = trustManagers(param);
        KeyManager[] keyManagers = keyManagers(param);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers, trustManagers, null);
        return context.getSocketFactory();
    }

    public static SSLSocket wrap(CrimsonSocksParam param, java.net.Socket socket, String host,
            int port) throws Exception {
        SSLSocketFactory factory = socketFactory(param);
        SSLSocket ssl = (SSLSocket) factory.createSocket(socket, host, port, true);
        ssl.setEnabledProtocols(ZapCertProvider.enabledProtocols(
                param.getTlsMinVersion(), param.getTlsMaxVersion()));
        if (!"TRUST_ALL".equals(param.getTlsTrustMode())) {
            // Check that the certificate matches the host name.
            javax.net.ssl.SSLParameters parameters = ssl.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(parameters);
        }
        return ssl;
    }

    private static TrustManager[] trustManagers(CrimsonSocksParam param) throws Exception {
        String mode = param.getTlsTrustMode();
        if ("TRUST_ALL".equals(mode)) {
            return new TrustManager[] {new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }};
        }
        if ("CUSTOM_CA".equals(mode)) {
            String caPath = param.getTlsCaPath();
            if (caPath == null || caPath.isEmpty()) {
                throw new IOException("Custom CA trust selected but no CA file configured");
            }
            try (FileInputStream in = new FileInputStream(caPath)) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                java.util.Collection<? extends Certificate> certs = cf.generateCertificates(in);
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                int i = 0;
                for (Certificate cert : certs) {
                    ks.setCertificateEntry("ca-" + (i++), cert);
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                        TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ks);
                return tmf.getTrustManagers();
            }
        }
        return null; // SYSTEM default
    }

    private static KeyManager[] keyManagers(CrimsonSocksParam param) throws Exception {
        KeyManagerFactory factory = keyManagerFactory(param.getTlsClientCertPath(),
                param.getTlsClientKeyPath(), param.getTlsClientKeyPassword());
        return factory == null ? null : factory.getKeyManagers();
    }

    /**
     * Loads a client certificate from PEM or PKCS#12 files.
     *
     * @return the factory, or {@code null} if no client certificate is configured
     */
    public static KeyManagerFactory keyManagerFactory(String certPath, String keyPath,
            String keyPassword) throws Exception {
        if (certPath == null || certPath.isEmpty() || keyPath == null || keyPath.isEmpty()) {
            return null;
        }
        File certFile = new File(certPath);
        File keyFile = new File(keyPath);
        if (!certFile.isFile() || !keyFile.isFile()) {
            throw new IOException("Client certificate or key file not found");
        }
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        String password = keyPassword == null ? "" : keyPassword;
        ks.load(null, null);
        String lower = certPath.toLowerCase(java.util.Locale.ROOT);
        if (lower.endsWith(".p12") || lower.endsWith(".pfx")) {
            KeyStore p12 = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(certFile)) {
                p12.load(in, password.toCharArray());
            }
            String alias = null;
            java.util.Enumeration<String> aliases = p12.aliases();
            while (aliases.hasMoreElements()) {
                String a = aliases.nextElement();
                if (p12.isKeyEntry(a)) {
                    alias = a;
                    break;
                }
            }
            if (alias == null) {
                throw new IOException("No private key entry in PKCS12 file");
            }
            ks.setKeyEntry("client", p12.getKey(alias, password.toCharArray()),
                    password.toCharArray(), p12.getCertificateChain(alias));
        } else {
            List<X509Certificate> chain = new ArrayList<>();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            try (FileInputStream in = new FileInputStream(certFile)) {
                java.util.Collection<? extends Certificate> certs = cf.generateCertificates(in);
                for (Certificate c : certs) {
                    if (c instanceof X509Certificate) {
                        chain.add((X509Certificate) c);
                    }
                }
            }
            if (chain.isEmpty()) {
                throw new IOException("No certificates found in client certificate file");
            }
            String keyText = Files.readString(keyFile.toPath(), StandardCharsets.UTF_8);
            PrivateKey privateKey = parsePrivateKey(keyText);
            ks.setKeyEntry("client", privateKey, password.toCharArray(),
                    chain.toArray(new Certificate[0]));
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password.toCharArray());
        return kmf;
    }

    private static PrivateKey parsePrivateKey(String pem) throws Exception {
        Matcher matcher = PEM_BLOCK.matcher(pem);
        while (matcher.find()) {
            String type = matcher.group(1);
            if (type.contains("PRIVATE KEY") && !type.contains("ENCRYPTED")) {
                byte[] der = Base64.getMimeDecoder().decode(matcher.group(2));
                PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
                for (String algorithm : new String[] {"RSA", "EC", "Ed25519"}) {
                    try {
                        return KeyFactory.getInstance(algorithm).generatePrivate(spec);
                    } catch (Exception ignored) {
                        // try next algorithm
                    }
                }
                throw new IOException("Unsupported private key format (use PKCS#8)");
            }
        }
        throw new IOException("No PKCS#8 private key found in key file");
    }
}
