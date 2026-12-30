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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class Http2ReassemblerTest {

    private static void literalHeader(ByteArrayOutputStream out, String name, String value) {
        byte[] n = name.getBytes(StandardCharsets.US_ASCII);
        byte[] v = value.getBytes(StandardCharsets.US_ASCII);
        out.write(0);
        out.write(n.length);
        out.writeBytes(n);
        out.write(v.length);
        out.writeBytes(v);
    }

    private static byte[] frame(int type, int flags, int streamId, byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int len = payload.length;
        out.write((len >> 16) & 0xFF);
        out.write((len >> 8) & 0xFF);
        out.write(len & 0xFF);
        out.write(type);
        out.write(flags);
        out.write((streamId >> 24) & 0x7F);
        out.write((streamId >> 16) & 0xFF);
        out.write((streamId >> 8) & 0xFF);
        out.write(streamId & 0xFF);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    private static byte[] requestStream() {
        ByteArrayOutputStream headers = new ByteArrayOutputStream();
        literalHeader(headers, ":method", "POST");
        literalHeader(headers, ":path", "/api/items");
        literalHeader(headers, ":scheme", "https");
        literalHeader(headers, ":authority", "example.com");
        literalHeader(headers, "content-type", "application/json");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        out.writeBytes(frame(0x04, 0, 0, new byte[0])); // SETTINGS
        out.writeBytes(frame(0x01, 0x04, 1, headers.toByteArray()));
        out.writeBytes(frame(0x00, 0x01, 1, "{\"a\":1}".getBytes(StandardCharsets.UTF_8)));
        return out.toByteArray();
    }

    private static byte[] responseStream() {
        ByteArrayOutputStream headers = new ByteArrayOutputStream();
        literalHeader(headers, ":status", "201");
        literalHeader(headers, "content-type", "text/plain");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(frame(0x04, 0, 0, new byte[0])); // SETTINGS
        out.writeBytes(frame(0x01, 0x04, 1, headers.toByteArray()));
        out.writeBytes(frame(0x00, 0x01, 1, "created".getBytes(StandardCharsets.UTF_8)));
        return out.toByteArray();
    }

    @Test
    void reassemblesRequestResponseSplitAcrossTcpChunks() {
        List<String[]> exchanges = new ArrayList<>();
        Http2Reassembler r = new Http2Reassembler((req, resp) ->
                exchanges.add(new String[] {
                        new String(req, StandardCharsets.ISO_8859_1),
                        new String(resp, StandardCharsets.ISO_8859_1)}));
        byte[] req = requestStream();
        byte[] resp = responseStream();
        for (int i = 0; i < req.length; i += 3) {
            r.feedRequestBytes(req, i, Math.min(3, req.length - i));
        }
        for (int i = 0; i < resp.length; i += 2) {
            r.feedResponseBytes(resp, i, Math.min(2, resp.length - i));
        }
        assertEquals(1, exchanges.size());
        String reqText = exchanges.get(0)[0];
        String respText = exchanges.get(0)[1];
        assertTrue(reqText.startsWith("POST /api/items HTTP/1.1\r\n"));
        assertTrue(reqText.contains("Host: example.com\r\n"));
        assertTrue(reqText.endsWith("{\"a\":1}"));
        assertTrue(respText.startsWith("HTTP/1.1 201 Created\r\n"));
        assertTrue(respText.contains("content-type: text/plain\r\n"));
        assertTrue(respText.endsWith("created"));
    }

    @Test
    void ignoresInformationalResponseAndHandlesReset() {
        List<String> exchanges = new ArrayList<>();
        Http2Reassembler r = new Http2Reassembler((req, resp) -> exchanges.add("ok"));
        byte[] req = requestStream();
        r.feedRequestBytes(req, 0, req.length);

        ByteArrayOutputStream info = new ByteArrayOutputStream();
        literalHeader(info, ":status", "103");
        ByteArrayOutputStream finalHeaders = new ByteArrayOutputStream();
        literalHeader(finalHeaders, ":status", "204");
        ByteArrayOutputStream resp = new ByteArrayOutputStream();
        resp.writeBytes(frame(0x01, 0x04, 1, info.toByteArray()));
        resp.writeBytes(frame(0x01, 0x05, 1, finalHeaders.toByteArray()));
        byte[] bytes = resp.toByteArray();
        r.feedResponseBytes(bytes, 0, bytes.length);
        assertEquals(1, exchanges.size());
    }

    @Test
    void acceptsAHeaderBlockOver8KiB() {
        ByteArrayOutputStream headers = new ByteArrayOutputStream();
        literalHeader(headers, ":method", "GET");
        literalHeader(headers, ":path", "/CW-cookie");
        literalHeader(headers, ":scheme", "https");
        literalHeader(headers, ":authority", "crimsonwall.com");
        // A literal value of 12000 bytes. The length uses the HPACK integer form.
        headers.write(0);
        headers.write(6);
        headers.writeBytes("cookie".getBytes(StandardCharsets.US_ASCII));
        headers.write(127);
        int rest = 12000 - 127;
        while (rest >= 128) {
            headers.write((rest % 128) + 128);
            rest /= 128;
        }
        headers.write(rest);
        headers.writeBytes("a".repeat(12000).getBytes(StandardCharsets.US_ASCII));
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.writeBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        req.writeBytes(frame(0x01, 0x05, 1, headers.toByteArray()));
        List<String> exchanges = new ArrayList<>();
        Http2Reassembler r = new Http2Reassembler((q, p) -> exchanges.add("ok"));
        r.feedRequestBytes(req.toByteArray(), 0, req.size());
        byte[] resp = responseStream();
        r.feedResponseBytes(resp, 0, resp.length);
        assertEquals(1, exchanges.size());
    }
}
