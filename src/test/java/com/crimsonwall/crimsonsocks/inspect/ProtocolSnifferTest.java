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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ProtocolSnifferTest {

    @Test
    void detectsCommonProtocols() {
        assertEquals("HTTP", ProtocolSniffer.detect(
                "GET / HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        assertEquals("SSH", ProtocolSniffer.detect(
                "SSH-2.0-OpenSSH_9.0\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        assertEquals("SMTP", ProtocolSniffer.detect(
                "EHLO client\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        assertEquals("IMAP", ProtocolSniffer.detect(
                "* OK IMAP ready\r\n".getBytes(StandardCharsets.US_ASCII)).getProtocol());
        byte[] quic = new byte[] {(byte) 0xC3, 0, 0, 0, 1, 0};
        ProtocolSniffer.Info info = ProtocolSniffer.detect(quic);
        assertNotNull(info);
        assertEquals("QUIC", info.getProtocol());
    }
}
