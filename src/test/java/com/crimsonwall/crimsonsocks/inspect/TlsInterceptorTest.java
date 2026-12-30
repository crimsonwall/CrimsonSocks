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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class TlsInterceptorTest {

    private static byte[] clientHello(String host) {
        byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        byte[] entry = new byte[3 + name.length];
        entry[0] = 0; // host_name
        entry[1] = (byte) ((name.length >> 8) & 0xFF);
        entry[2] = (byte) (name.length & 0xFF);
        System.arraycopy(name, 0, entry, 3, name.length);

        byte[] extData = new byte[2 + entry.length];
        extData[0] = (byte) ((entry.length >> 8) & 0xFF);
        extData[1] = (byte) (entry.length & 0xFF);
        System.arraycopy(entry, 0, extData, 2, entry.length);

        byte[] ext = new byte[4 + extData.length];
        ext[0] = 0; // server_name
        ext[1] = 0;
        ext[2] = (byte) ((extData.length >> 8) & 0xFF);
        ext[3] = (byte) (extData.length & 0xFF);
        System.arraycopy(extData, 0, ext, 4, extData.length);

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03);
        body.write(0x03); // client version
        for (int i = 0; i < 32; i++) {
            body.write(i);
        }
        body.write(0); // session id len
        body.write(0);
        body.write(2); // cipher suites len
        body.write(0x13);
        body.write(0x01);
        body.write(1);
        body.write(0); // compression methods
        body.write(ext.length >> 8);
        body.write(ext.length & 0xFF);
        body.writeBytes(ext);

        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(22);
        record.write(0x03);
        record.write(0x01);
        record.write(((bodyBytes.length + 4) >> 8) & 0xFF);
        record.write((bodyBytes.length + 4) & 0xFF);
        record.write(1); // ClientHello
        record.write((bodyBytes.length >> 16) & 0xFF);
        record.write((bodyBytes.length >> 8) & 0xFF);
        record.write(bodyBytes.length & 0xFF);
        record.writeBytes(bodyBytes);
        return record.toByteArray();
    }

    @Test
    void extractsSniFromValidClientHello() {
        byte[] hello = clientHello("example.com");
        assertTrue(TlsInterceptor.looksLikeTls(hello, 0, hello.length));
        assertEquals("example.com", TlsInterceptor.extractSni(hello, 0, hello.length));
    }

    @Test
    void returnsNullForTruncatedOrMalformedData() {
        byte[] hello = clientHello("example.com");
        assertNull(TlsInterceptor.extractSni(hello, 0, 10));
        assertNull(TlsInterceptor.extractSni(new byte[] {1, 2, 3}, 0, 3));
        assertFalse(TlsInterceptor.looksLikeTls(new byte[] {0x47, 0x45, 0x54, 0x20}, 0, 4));
    }

    @Test
    void validatesHostnames() {
        assertTrue(TlsInterceptor.isValidHostname("example.com"));
        assertFalse(TlsInterceptor.isValidHostname("bad host"));
        assertFalse(TlsInterceptor.isValidHostname(""));
        assertFalse(TlsInterceptor.isValidHostname("a..b"));
    }
}
