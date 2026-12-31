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

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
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

    private static final int CW_PORT = 51000;

    private static StreamSession tcpSession(int maxCapture) throws Exception {
        InetSocketAddress client =
                new InetSocketAddress(InetAddress.getByName("10.0.0.5"), CW_PORT);
        InetSocketAddress server = new InetSocketAddress(InetAddress.getByName("10.0.0.9"), 80);
        return new StreamSession(client, server, StreamSession.Mode.INSPECT, maxCapture);
    }

    /** One TCP packet of a PCAP file. */
    private record Segment(boolean up, long seq, int flags, int length) {}

    private static List<Segment> segments(StreamSession session) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PcapWriter.write(out, java.util.Collections.singletonList(session));
        ByteBuffer buf = ByteBuffer.wrap(out.toByteArray()).order(ByteOrder.LITTLE_ENDIAN);
        buf.position(24); // global header
        List<Segment> result = new ArrayList<>();
        while (buf.remaining() >= 16) {
            buf.position(buf.position() + 8);
            byte[] frame = new byte[buf.getInt()];
            buf.getInt();
            buf.get(frame);
            ByteBuffer tcp = ByteBuffer.wrap(frame, 34, frame.length - 34).slice();
            boolean up = (tcp.getShort(0) & 0xFFFF) == CW_PORT;
            result.add(new Segment(up, tcp.getInt(4) & 0xFFFFFFFFL, tcp.get(13),
                    frame.length - 54));
        }
        return result;
    }

    /** Returns the sequence number of one direction relative to its SYN. */
    private static long relative(List<Segment> all, Segment segment) {
        long syn = all.stream().filter(s -> s.up() == segment.up() && (s.flags() & 0x02) != 0)
                .findFirst().orElseThrow().seq();
        return segment.seq() - syn - 1;
    }

    private static List<Segment> data(List<Segment> all, boolean up) {
        return all.stream().filter(s -> s.up() == up && s.length() > 0).toList();
    }

    private static Segment fin(List<Segment> all, boolean up) {
        return all.stream().filter(s -> s.up() == up && (s.flags() & 0x01) != 0)
                .findFirst().orElseThrow();
    }

    private static void chunk(StreamSession session, boolean up, int length) {
        session.addCaptureChunk(up, new byte[length], 0, length);
    }

    @Test
    void showsRejectedChunksAsMissingSegments() throws Exception {
        // The chunk store holds 65536 bytes. The second and last chunks do not fit.
        StreamSession session = tcpSession(1024);
        chunk(session, false, 40000);
        chunk(session, false, 40000);
        chunk(session, false, 100);
        chunk(session, false, 40000);
        List<Segment> all = segments(session);
        List<Segment> down = data(all, false);
        assertEquals(80000, relative(all, down.get(down.size() - 1)));
        assertEquals(120100, relative(all, fin(all, false)));
        assertEquals(0, relative(all, fin(all, true)));
    }

    @Test
    void keepsSequenceNumbersContinuousWithoutLoss() throws Exception {
        StreamSession session = tcpSession(4096);
        chunk(session, true, 10);
        chunk(session, false, 3000);
        chunk(session, true, 20);
        List<Segment> all = segments(session);
        assertEquals(10, relative(all, data(all, true).get(1)));
        assertEquals(30, relative(all, fin(all, true)));
        assertEquals(3000, relative(all, fin(all, false)));
    }

    @Test
    void exportsAStreamAfterMemoryShedding() throws Exception {
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.setMaxTotalCaptureBytes(1024 * 1024);
        SocksServer server = new SocksServer(param);
        StreamSession session = tcpSession(4 * 1024 * 1024);
        server.registerSession(session);
        byte[] block = new byte[32 * 1024];
        for (int i = 0; i < 64; i++) {
            session.captureDown(block, 0, block.length);
            session.addCaptureChunk(false, block, 0, block.length);
        }
        // Shedding removed the raw buffer. Only chunks stay.
        assertEquals(0, session.getCaptureDownLength());
        List<Segment> all = segments(session);
        List<Segment> down = data(all, false);
        assertTrue(!down.isEmpty());
        assertTrue(relative(all, down.get(0)) > 0, "the lost start must leave a gap");
        assertEquals(64L * block.length, relative(all, fin(all, false)));
    }

    @Test
    void doesNotWriteUdpDataAsTcp() throws Exception {
        StreamSession session = tcpSession(4096);
        session.setUdp(true);
        chunk(session, true, 10);
        assertTrue(segments(session).isEmpty());
    }
}
