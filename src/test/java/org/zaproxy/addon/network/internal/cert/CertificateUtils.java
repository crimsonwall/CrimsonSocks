/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 */
package org.zaproxy.addon.network.internal.cert;

/** Test copy of the pass phrase accessor in the ZAP network add-on. */
public final class CertificateUtils {

    private CertificateUtils() {}

    public static char[] getPassphrase() {
        return "CW-passphrase".toCharArray();
    }
}
