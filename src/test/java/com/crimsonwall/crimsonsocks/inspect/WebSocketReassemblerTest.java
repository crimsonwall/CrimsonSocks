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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class WebSocketReassemblerTest {

    private static byte[] wsFrame(int opcode, boolean fin, boolean masked, byte[] payload) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((fin ? 0x80 : 0) | (opcode & 0x0F));
        int maskBit = masked ? 0x80 : 0;
        if (payload.length < 126) {
            out.write(maskBit | payload.length);
        } else if (payload.length <= 0xFFFF) {
            out.write(maskBit | 126);
            out.write((payload.length >> 8) & 0xFF);
            out.write(payload.length & 0xFF);
        } else {
            out.write(maskBit | 127);
            for (int i = 7; i >= 0; i--) {
                out.write((int) ((long) payload.length >> (8 * i)) & 0xFF);
            }
        }
        byte[] data = payload;
        if (masked) {
            byte[] mask = new byte[] {0x12, 0x34, 0x56, 0x78};
            out.writeBytes(mask);
            data = new byte[payload.length];
            for (int i = 0; i < payload.length; i++) {
                data[i] = (byte) (payload[i] ^ mask[i % 4]);
            }
        }
        out.writeBytes(data);
        return out.toByteArray();
    }

    @Test
    void recognizesUpgradeOnlyFor101AndWebSocketRequest() {
        byte[] req = ("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                + "Connection: Upgrade\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] resp = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        byte[] notUpgrade = ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        assertTrue(WebSocketReassembler.isUpgrade(req, resp));
        assertFalse(WebSocketReassembler.isUpgrade(req, notUpgrade));
        assertFalse(WebSocketReassembler.isUpgrade(new byte[] {'G', 'E', 'T'}, resp));
    }

    @Test
    void reassemblesFragmentedMaskedTextAndControlFrames() {
        List<String> events = new ArrayList<>();
        List<byte[]> payloads = new ArrayList<>();
        WebSocketReassembler ws = new WebSocketReassembler((client, type, payload, control) -> {
            events.add((client ? "C:" : "S:") + type + ":" + control);
            payloads.add(payload);
        });
        byte[] frame1 = wsFrame(WebSocketReassembler.OPCODE_TEXT, false, true,
                "Hello ".getBytes(StandardCharsets.UTF_8));
        byte[] ping = wsFrame(WebSocketReassembler.OPCODE_PING, true, true,
                "p".getBytes(StandardCharsets.UTF_8));
        byte[] frame2 = wsFrame(WebSocketReassembler.OPCODE_CONTINUATION, true, true,
                "World".getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream client = new ByteArrayOutputStream();
        client.writeBytes(frame1);
        client.writeBytes(ping);
        client.writeBytes(frame2);
        byte[] all = client.toByteArray();
        for (int i = 0; i < all.length; i++) {
            ws.feedRequestBytes(all, i, 1);
        }
        assertEquals(2, events.size());
        assertEquals("C:Ping:true", events.get(0));
        assertArrayEquals("p".getBytes(StandardCharsets.UTF_8), payloads.get(0));
        assertEquals("C:Text:false", events.get(1));
        assertEquals("Hello World", new String(payloads.get(1), StandardCharsets.UTF_8));

        byte[] binary = wsFrame(WebSocketReassembler.OPCODE_BINARY, true, false,
                new byte[] {1, 2, 3});
        ws.feedResponseBytes(binary, 0, binary.length);
        assertEquals(3, events.size());
        assertEquals("S:Binary:false", events.get(2));
        assertArrayEquals(new byte[] {1, 2, 3}, payloads.get(2));
    }
}
