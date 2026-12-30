/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 */
package org.zaproxy.addon.network.internal.cert;

import java.io.IOException;
import java.security.KeyStore;

/** Test copy of the public interface in the ZAP network add-on. */
public interface ServerCertificateService {

    KeyStore createCertificate(CertData certData) throws IOException;
}
