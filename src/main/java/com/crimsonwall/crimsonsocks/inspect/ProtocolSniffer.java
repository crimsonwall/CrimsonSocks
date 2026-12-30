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
package com.crimsonwall.crimsonsocks.inspect;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Lightweight fingerprinting of common protocols from the first bytes of a stream. */
public final class ProtocolSniffer {

    public static final class Info {
        private final String protocol;
        private final String details;

        public Info(String protocol, String details) {
            this.protocol = protocol;
            this.details = details == null ? "" : details;
        }

        public String getProtocol() {
            return protocol;
        }

        public String getDetails() {
            return details;
        }
    }

    private ProtocolSniffer() {
    }

    public static Info detect(byte[] data) {
        if (data == null || data.length == 0) {
            return null;
        }
        int len = data.length;
        String ascii = new String(data, 0, Math.min(len, 128), StandardCharsets.ISO_8859_1);
        String upper = ascii.toUpperCase(Locale.ROOT);
        if (upper.startsWith("GET ") || upper.startsWith("POST ") || upper.startsWith("PUT ")
                || upper.startsWith("DELETE ") || upper.startsWith("HEAD ")
                || upper.startsWith("OPTIONS ") || upper.startsWith("PATCH ")
                || upper.startsWith("CONNECT ") || upper.startsWith("TRACE ")
                || upper.startsWith("HTTP/")) {
            return new Info("HTTP", null);
        }
        if (len >= 3 && (data[0] & 0xFF) == 22
                && ((data[1] & 0xFF) == 3) && ((data[2] & 0xFF) <= 3)) {
            return new Info("TLS", null);
        }
        if (ascii.startsWith("SSH-")) {
            int end = ascii.indexOf('\r');
            if (end < 0) {
                end = ascii.indexOf('\n');
            }
            return new Info("SSH", end > 0 ? ascii.substring(0, end) : ascii.trim());
        }
        if (ascii.startsWith("EHLO ") || ascii.startsWith("HELO ")) {
            return new Info("SMTP", null);
        }
        if (ascii.startsWith("220 ") || ascii.startsWith("220-")) {
            return new Info("SMTP/FTP", ascii.split("\\r?\\n", 2)[0]);
        }
        if (ascii.startsWith("* OK")) {
            return new Info("IMAP", ascii.split("\\r?\\n", 2)[0]);
        }
        if (ascii.startsWith("+OK") || ascii.startsWith("-ERR")) {
            return new Info("POP3", ascii.split("\\r?\\n", 2)[0]);
        }
        if (len >= 4 && ((data[0] & 0xFF) == 0xFF) && (data[1] == 'S' || data[1] == 'M')
                && (data[2] == 'B' || data[3] == 'B')) {
            return new Info("SMB", null);
        }
        if (len >= 8 && (data[0] & 0xFF) == 0x03 && (data[1] & 0xFF) == 0x00
                && (data[2] & 0xFF) == 0x00) {
            return new Info("RDP", null);
        }
        if (len >= 8 && data[4] == 0 && data[5] == 3 && data[6] == 0 && data[7] == 0) {
            return new Info("PostgreSQL", null);
        }
        if (ascii.startsWith("+PONG") || ascii.startsWith("-ERR")
                || ascii.startsWith("*") && ascii.contains("\r\n")) {
            if (!ascii.startsWith("-ERR")) {
                return new Info("Redis", null);
            }
        }
        if (len >= 2 && (data[0] & 0xFF) == 0x30 && (data[1] & 0xFF) <= 0x84) {
            return new Info("LDAP/ASN.1", null);
        }
        if (len >= 5 && ((data[0] & 0xC0) == 0xC0)) {
            // QUIC long-header heuristics (version field bytes 1..4)
            int version = ((data[1] & 0xFF) << 24) | ((data[2] & 0xFF) << 16)
                    | ((data[3] & 0xFF) << 8) | (data[4] & 0xFF);
            if (version == 1 || version == 0x6b3343cf) {
                return new Info("QUIC", "version " + (version == 1 ? "1" : "2"));
            }
        }
        return null;
    }
}
