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
package com.crimsonwall.crimsonsocks.export;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class PcapWriterTest {

    @Test
    void writesValidPcapWithReconstructedTcpPayloads() throws Exception {
        InetSocketAddress client = new InetSocketAddress(InetAddress.getByName("10.0.0.5"), 51000);
        InetSocketAddress server = new InetSocketAddress(InetAddress.getByName("10.0.0.9"), 80);
        StreamSession session = new StreamSession(client, server, StreamSession.Mode.INSPECT, 4096);
        session.setResolvedTarget(server);
        byte[] up = "GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
        byte[] down = new byte[2000];
        for (int i = 0; i < down.length; i++) {
            down[i] = (byte) (i & 0xFF);
        }
        session.captureUp(up, 0, up.length);
        session.captureDown(down, 0, down.length);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PcapWriter.write(out, java.util.Collections.singletonList(session));
        byte[] pcap = out.toByteArray();
        ByteBuffer buf = ByteBuffer.wrap(pcap).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(0xa1b2c3d4, buf.getInt());
        assertEquals(2, buf.getShort());
        assertEquals(4, buf.getShort());
        buf.getInt(); // timezone
        buf.getInt(); // sigfigs
        assertEquals(262144, buf.getInt());
        assertEquals(1, buf.getInt()); // Ethernet

        ByteArrayOutputStream upPayload = new ByteArrayOutputStream();
        ByteArrayOutputStream downPayload = new ByteArrayOutputStream();
        int packets = 0;
        while (buf.remaining() >= 16) {
            buf.getInt(); // sec
            buf.getInt(); // usec
            int inclLen = buf.getInt();
            int origLen = buf.getInt();
            assertEquals(inclLen, origLen);
            byte[] frame = new byte[inclLen];
            buf.get(frame);
            packets++;
            assertEquals(0x0800, ((frame[12] & 0xFF) << 8) | (frame[13] & 0xFF));
            int ipIhl = (frame[14] & 0x0F) * 4;
            int totalLen = ((frame[16] & 0xFF) << 8) | (frame[17] & 0xFF);
            assertEquals(frame.length - 14, totalLen);
            int srcPort = ((frame[14 + ipIhl] & 0xFF) << 8) | (frame[15 + ipIhl] & 0xFF);
            int dstPort = ((frame[16 + ipIhl] & 0xFF) << 8) | (frame[17 + ipIhl] & 0xFF);
            int tcpHeaderLen = ((frame[14 + ipIhl + 12] & 0xF0) >> 4) * 4;
            int payloadOffset = 14 + ipIhl + tcpHeaderLen;
            int payloadLen = frame.length - payloadOffset;
            byte[] payload = new byte[payloadLen];
            System.arraycopy(frame, payloadOffset, payload, 0, payloadLen);
            if (srcPort == 51000 && dstPort == 80) {
                upPayload.write(payload);
            } else if (srcPort == 80 && dstPort == 51000) {
                downPayload.write(payload);
            }
        }
        assertTrue(packets >= 6);
        assertArrayEquals(up, upPayload.toByteArray());
        assertArrayEquals(down, downPayload.toByteArray());
    }
}
