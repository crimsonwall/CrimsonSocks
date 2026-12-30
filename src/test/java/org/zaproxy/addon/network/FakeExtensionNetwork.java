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
package org.zaproxy.addon.network;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import org.zaproxy.addon.network.internal.cert.CertData;
import org.zaproxy.addon.network.internal.cert.CertificateUtils;
import org.zaproxy.addon.network.internal.cert.ServerCertificateService;

/**
 * Stand-in for ExtensionNetwork. It keeps the same access rules: a package-private getter that
 * returns a package-private class. It makes leaf key stores with keytool.
 */
public class FakeExtensionNetwork {

    /** The last request, so a test can check the subject names. */
    public volatile CertData lastRequest;

    ServerCertificateService getServerCertificateService() {
        return new ServiceImpl();
    }

    class ServiceImpl implements ServerCertificateService {
        @Override
        public KeyStore createCertificate(CertData certData) throws IOException {
            lastRequest = certData;
            return keyStore(certData.getCommonName());
        }
    }

    /** Makes a self-signed PKCS12 key store that is protected with the pass phrase. */
    public static KeyStore keyStore(String name) throws IOException {
        Path dir = Files.createTempDirectory("crimson-ks");
        Path file = dir.resolve("crimson.p12");
        String password = new String(CertificateUtils.getPassphrase());
        String san = name.matches("[0-9.]+") ? "ip:" + name : "dns:" + name;
        try {
            Process process = new ProcessBuilder(
                    System.getProperty("java.home") + "/bin/keytool", "-genkeypair",
                    "-keyalg", "EC", "-alias", "crimson-leaf", "-dname", "CN=" + name,
                    "-ext", "SAN=" + san, "-validity", "2", "-storetype", "PKCS12",
                    "-keystore", file.toString(), "-storepass", password, "-keypass", password)
                    .redirectErrorStream(true)
                    .start();
            process.getInputStream().readAllBytes();
            if (process.waitFor() != 0) {
                throw new IOException("keytool failed");
            }
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (var in = Files.newInputStream(file)) {
                store.load(in, CertificateUtils.getPassphrase());
            }
            return store;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException(e);
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(dir);
        }
    }
}
