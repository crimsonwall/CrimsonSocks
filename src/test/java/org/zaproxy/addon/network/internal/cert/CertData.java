/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 */
package org.zaproxy.addon.network.internal.cert;

import java.util.ArrayList;
import java.util.List;

/** Test copy of the certificate request in the ZAP network add-on. */
public class CertData {

    private final String commonName;
    private final List<Name> names = new ArrayList<>();

    public CertData(String commonName) {
        this.commonName = commonName;
        names.add(new Name(Name.DNS, commonName));
    }

    public String getCommonName() {
        return commonName;
    }

    public void addSubjectAlternativeName(Name name) {
        names.add(name);
    }

    public Name[] getSubjectAlternativeNames() {
        return names.toArray(new Name[0]);
    }

    /** One subject alternative name. */
    public static class Name {
        public static final int DNS = 2;
        public static final int IP_ADDRESS = 7;

        private final int type;
        private final String value;

        public Name(int type, String value) {
            this.type = type;
            this.value = value;
        }

        public int getType() {
            return type;
        }

        public String getValue() {
            return value;
        }
    }
}
