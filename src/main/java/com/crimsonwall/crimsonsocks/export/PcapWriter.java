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

import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Writes classic libpcap files reconstructed from captured stream payloads.
 *
 * <p>Captured payload bytes are synthesized into Ethernet/IPv4 or IPv6/TCP packets (with SYN,
 * data, FIN packets, monotonic sequence/ack numbers and checksums) so Wireshark's Follow TCP
 * Stream works. Packet boundaries and timestamps are reconstructed, not original wire captures;
 * TLS-intercepted streams contain decrypted application payload rather than ciphertext.
 */
public final class PcapWriter {

    private static final int SNAPLEN = 262144;
    private static final int MSS = 1400;

    private PcapWriter() {
    }

    public static void write(Path path, List<StreamSession> sessions) throws IOException {
        try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(path))) {
            write(out, sessions);
        }
    }

    public static void writeSingle(Path path, StreamSession session) throws IOException {
        write(path, Collections.singletonList(session));
    }

    public static void write(OutputStream out, List<StreamSession> sessions) throws IOException {
        writeGlobalHeader(out);
        if (sessions == null) {
            return;
        }
        for (StreamSession session : sessions) {
            if (session != null) {
                writeSession(out, session);
            }
        }
    }

    private static void writeGlobalHeader(OutputStream out) throws IOException {
        writeIntLE(out, 0xa1b2c3d4); // magic
        writeShortLE(out, 2);        // version major
        writeShortLE(out, 4);        // version minor
        writeIntLE(out, 0);          // timezone
        writeIntLE(out, 0);          // sigfigs
        writeIntLE(out, SNAPLEN);    // snaplen
        writeIntLE(out, 1);          // linktype Ethernet
    }

    private static void writeSession(OutputStream out, StreamSession session) throws IOException {
        // Do not write UDP data as TCP packets. A UDP stream uses only its datagrams.
        if (session.isUdp()) {
            writeUdpSession(out, session);
            return;
        }
        if (!session.getCaptureChunks().isEmpty()) {
            writeChunkedSession(out, session);
            return;
        }
        byte[] up = session.getCaptureUpBytes();
        byte[] down = session.getCaptureDownBytes();
        if (up.length == 0 && down.length == 0) {
            return;
        }
        InetSocketAddress source = session.getSource();
        if (source == null || source.getAddress() == null) {
            return;
        }
        InetSocketAddress target = session.getResolvedTarget();
        if (target == null || target.getAddress() == null) {
            target = session.getTarget();
        }
        InetAddress clientAddr = source.getAddress();
        int clientPort = source.getPort();
        InetAddress serverAddr = target != null && target.getAddress() != null
                ? target.getAddress() : parseLiteral(target != null ? target.getHostString() : null);
        if (serverAddr == null) {
            serverAddr = clientAddr instanceof Inet6Address
                    ? InetAddress.getLoopbackAddress() : tryLoopbackV4();
        }
        int serverPort = target != null ? target.getPort() : 0;
        boolean useIpv6 = clientAddr instanceof Inet6Address || serverAddr instanceof Inet6Address;
        byte[] clientIp = useIpv6 ? toIpv6(clientAddr) : toIpv4(clientAddr);
        byte[] serverIp = useIpv6 ? toIpv6(serverAddr) : toIpv4(serverAddr);

        long baseMicros = session.getStartTime().toEpochMilli() * 1000L;
        long timestamp = baseMicros;
        long clientSeq = 1000 + (session.getId() * 10007L) % 2000000000L;
        long serverSeq = 5000 + (session.getId() * 30011L) % 2000000000L;

        // TCP handshake
        writePacket(out, timestamp, buildFrame(clientIp, serverIp, clientPort, serverPort,
                clientSeq, 0, 0x02, new byte[0], useIpv6));
        clientSeq = (clientSeq + 1) & 0xffffffffL;
        timestamp += 1000;
        writePacket(out, timestamp, buildFrame(serverIp, clientIp, serverPort, clientPort,
                serverSeq, clientSeq, 0x12, new byte[0], useIpv6));
        serverSeq = (serverSeq + 1) & 0xffffffffL;
        timestamp += 1000;
        writePacket(out, timestamp, buildFrame(clientIp, serverIp, clientPort, serverPort,
                clientSeq, serverSeq, 0x10, new byte[0], useIpv6));

        // Client to server payload
        for (int offset = 0; offset < up.length; offset += MSS) {
            int len = Math.min(MSS, up.length - offset);
            byte[] payload = new byte[len];
            System.arraycopy(up, offset, payload, 0, len);
            timestamp += 1000;
            writePacket(out, timestamp, buildFrame(clientIp, serverIp, clientPort, serverPort,
                    clientSeq, serverSeq, 0x18, payload, useIpv6));
            clientSeq = (clientSeq + len) & 0xffffffffL;
        }
        // Server to client payload
        for (int offset = 0; offset < down.length; offset += MSS) {
            int len = Math.min(MSS, down.length - offset);
            byte[] payload = new byte[len];
            System.arraycopy(down, offset, payload, 0, len);
            timestamp += 1000;
            writePacket(out, timestamp, buildFrame(serverIp, clientIp, serverPort, clientPort,
                    serverSeq, clientSeq, 0x18, payload, useIpv6));
            serverSeq = (serverSeq + len) & 0xffffffffL;
        }
        // Move each FIN past bytes that are not in the file. Wireshark then shows the loss.
        clientSeq = (clientSeq + Math.max(0, session.getChunkStreamLength(true) - up.length))
                & 0xffffffffL;
        serverSeq = (serverSeq + Math.max(0, session.getChunkStreamLength(false) - down.length))
                & 0xffffffffL;
        // FIN exchange
        timestamp += 1000;
        writePacket(out, timestamp, buildFrame(clientIp, serverIp, clientPort, serverPort,
                clientSeq, serverSeq, 0x11, new byte[0], useIpv6));
        clientSeq = (clientSeq + 1) & 0xffffffffL;
        timestamp += 1000;
        writePacket(out, timestamp, buildFrame(serverIp, clientIp, serverPort, clientPort,
                serverSeq, clientSeq, 0x11, new byte[0], useIpv6));
    }

    private static long epochMicros(java.time.Instant instant) {
        return instant.getEpochSecond() * 1_000_000L + instant.getNano() / 1000L;
    }

    private static void writeChunkedSession(OutputStream out, StreamSession session)
            throws IOException {
        InetSocketAddress source = session.getSource();
        if (source == null || source.getAddress() == null) {
            return;
        }
        InetSocketAddress target = session.getResolvedTarget();
        if (target == null || target.getAddress() == null) {
            target = session.getTarget();
        }
        InetAddress clientAddr = source.getAddress();
        int clientPort = source.getPort();
        InetAddress serverAddr = target != null && target.getAddress() != null
                ? target.getAddress() : parseLiteral(target != null ? target.getHostString() : null);
        if (serverAddr == null) {
            serverAddr = clientAddr instanceof Inet6Address
                    ? InetAddress.getLoopbackAddress() : tryLoopbackV4();
        }
        int serverPort = target != null ? target.getPort() : 0;
        boolean useIpv6 = clientAddr instanceof Inet6Address || serverAddr instanceof Inet6Address;
        byte[] clientIp = useIpv6 ? toIpv6(clientAddr) : toIpv4(clientAddr);
        byte[] serverIp = useIpv6 ? toIpv6(serverAddr) : toIpv4(serverAddr);
        long baseMicros = epochMicros(session.getStartTime());
        long clientSeq = 1000 + (session.getId() * 10007L) % 2000000000L;
        long serverSeq = 5000 + (session.getId() * 30011L) % 2000000000L;
        writePacket(out, baseMicros, buildFrame(clientIp, serverIp, clientPort, serverPort,
                clientSeq, 0, 0x02, new byte[0], useIpv6));
        clientSeq = (clientSeq + 1) & 0xffffffffL;
        writePacket(out, baseMicros + 1000, buildFrame(serverIp, clientIp, serverPort, clientPort,
                serverSeq, clientSeq, 0x12, new byte[0], useIpv6));
        serverSeq = (serverSeq + 1) & 0xffffffffL;
        writePacket(out, baseMicros + 2000, buildFrame(clientIp, serverIp, clientPort, serverPort,
                clientSeq, serverSeq, 0x10, new byte[0], useIpv6));
        long lastTimestamp = baseMicros + 2000;
        // The sequence numbers of the first data byte of each direction.
        long clientBase = clientSeq;
        long serverBase = serverSeq;
        for (StreamSession.CaptureChunk chunk : session.getCaptureChunks()) {
            long ts = Math.max(lastTimestamp + 1, epochMicros(chunk.getTime()));
            byte[] data = chunk.getData();
            // Use the stream offset. Removed chunks then show as lost segments.
            if (chunk.isClientToServer()) {
                clientSeq = (clientBase + chunk.getStreamOffset()) & 0xffffffffL;
            } else {
                serverSeq = (serverBase + chunk.getStreamOffset()) & 0xffffffffL;
            }
            for (int offset = 0; offset < data.length; offset += MSS) {
                int len = Math.min(MSS, data.length - offset);
                byte[] payload = new byte[len];
                System.arraycopy(data, offset, payload, 0, len);
                if (chunk.isClientToServer()) {
                    writePacket(out, ts, buildFrame(clientIp, serverIp, clientPort, serverPort,
                            clientSeq, serverSeq, 0x18, payload, useIpv6));
                    clientSeq = (clientSeq + len) & 0xffffffffL;
                } else {
                    writePacket(out, ts, buildFrame(serverIp, clientIp, serverPort, clientPort,
                            serverSeq, clientSeq, 0x18, payload, useIpv6));
                    serverSeq = (serverSeq + len) & 0xffffffffL;
                }
                lastTimestamp = ts;
                ts++;
            }
        }
        // Include bytes that were lost after the last chunk.
        clientSeq = (clientBase + session.getChunkStreamLength(true)) & 0xffffffffL;
        serverSeq = (serverBase + session.getChunkStreamLength(false)) & 0xffffffffL;
        writePacket(out, lastTimestamp + 1000, buildFrame(clientIp, serverIp, clientPort,
                serverPort, clientSeq, serverSeq, 0x11, new byte[0], useIpv6));
        clientSeq = (clientSeq + 1) & 0xffffffffL;
        writePacket(out, lastTimestamp + 2000, buildFrame(serverIp, clientIp, serverPort,
                clientPort, serverSeq, clientSeq, 0x11, new byte[0], useIpv6));
    }

    private static void writeUdpSession(OutputStream out, StreamSession session)
            throws IOException {
        for (StreamSession.UdpDatagram datagram : session.getUdpDatagrams()) {
            InetSocketAddress client = datagram.getClientAddress();
            if (client == null || client.getAddress() == null) {
                client = session.getSource();
            }
            InetSocketAddress remote = datagram.getRemoteAddress();
            if (remote == null) {
                remote = session.getTarget();
            }
            if (client == null || client.getAddress() == null || remote == null) {
                continue;
            }
            InetAddress clientAddr = client.getAddress();
            InetAddress remoteAddr = remote.getAddress();
            if (remoteAddr == null) {
                remoteAddr = parseLiteral(remote.getHostString());
            }
            if (remoteAddr == null) {
                remoteAddr = tryLoopbackV4();
            }
            boolean useIpv6 = clientAddr instanceof Inet6Address || remoteAddr instanceof Inet6Address;
            byte[] clientIp = useIpv6 ? toIpv6(clientAddr) : toIpv4(clientAddr);
            byte[] remoteIp = useIpv6 ? toIpv6(remoteAddr) : toIpv4(remoteAddr);
            byte[] payload = datagram.getPayload();
            if (datagram.isClientToServer()) {
                writePacket(out, epochMicros(datagram.getTime()),
                        buildUdpFrame(clientIp, remoteIp, client.getPort(), remote.getPort(),
                                payload, useIpv6));
            } else {
                writePacket(out, epochMicros(datagram.getTime()),
                        buildUdpFrame(remoteIp, clientIp, remote.getPort(), client.getPort(),
                                payload, useIpv6));
            }
        }
    }

    private static byte[] buildUdpFrame(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort,
            byte[] payload, boolean ipv6) {
        byte[] udp = new byte[8 + payload.length];
        udp[0] = (byte) ((srcPort >> 8) & 0xFF);
        udp[1] = (byte) (srcPort & 0xFF);
        udp[2] = (byte) ((dstPort >> 8) & 0xFF);
        udp[3] = (byte) (dstPort & 0xFF);
        int udpLen = udp.length;
        udp[4] = (byte) ((udpLen >> 8) & 0xFF);
        udp[5] = (byte) (udpLen & 0xFF);
        System.arraycopy(payload, 0, udp, 8, payload.length);
        // IPv4 UDP checksum 0 is legal; IPv6 requires a checksum.
        if (ipv6) {
            int checksum = udpChecksumIpv6(srcIp, dstIp, udp);
            if (checksum == 0) {
                checksum = 0xFFFF;
            }
            udp[6] = (byte) ((checksum >> 8) & 0xFF);
            udp[7] = (byte) (checksum & 0xFF);
        }
        byte[] ip;
        if (ipv6) {
            ip = new byte[40];
            ip[0] = 0x60;
            int payloadLength = udp.length;
            ip[4] = (byte) ((payloadLength >> 8) & 0xFF);
            ip[5] = (byte) (payloadLength & 0xFF);
            ip[6] = 17;
            ip[7] = 64;
            System.arraycopy(srcIp, 0, ip, 8, 16);
            System.arraycopy(dstIp, 0, ip, 24, 16);
        } else {
            ip = new byte[20];
            ip[0] = 0x45;
            int totalLength = 20 + udp.length;
            ip[2] = (byte) ((totalLength >> 8) & 0xFF);
            ip[3] = (byte) (totalLength & 0xFF);
            ip[4] = 0x12;
            ip[5] = 0x34;
            ip[6] = 0x40;
            ip[8] = 64;
            ip[9] = 17;
            System.arraycopy(srcIp, 0, ip, 12, 4);
            System.arraycopy(dstIp, 0, ip, 16, 4);
            int ipChecksum = checksum(ip, 0, ip.length);
            ip[10] = (byte) ((ipChecksum >> 8) & 0xFF);
            ip[11] = (byte) (ipChecksum & 0xFF);
        }
        ByteArrayOutputStream frame = new ByteArrayOutputStream(14 + ip.length + udp.length);
        if (ipv6) {
            frame.writeBytes(new byte[] {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01,
                    (byte) 0x86, (byte) 0xDD});
        } else {
            frame.writeBytes(new byte[] {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01,
                    0x08, 0x00});
        }
        frame.writeBytes(ip);
        frame.writeBytes(udp);
        return frame.toByteArray();
    }

    private static int udpChecksumIpv6(byte[] src, byte[] dst, byte[] udp) {
        byte[] pseudo = new byte[40 + udp.length];
        System.arraycopy(src, 0, pseudo, 0, 16);
        System.arraycopy(dst, 0, pseudo, 16, 16);
        pseudo[32] = (byte) ((udp.length >>> 24) & 0xFF);
        pseudo[33] = (byte) ((udp.length >>> 16) & 0xFF);
        pseudo[34] = (byte) ((udp.length >>> 8) & 0xFF);
        pseudo[35] = (byte) (udp.length & 0xFF);
        pseudo[39] = 17;
        System.arraycopy(udp, 0, pseudo, 40, udp.length);
        return checksum(pseudo, 0, pseudo.length);
    }

    private static InetAddress tryLoopbackV4() {
        try {
            return InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    private static InetAddress parseLiteral(String host) {
        if (host == null || host.isEmpty()) {
            return null;
        }
        if ("localhost".equalsIgnoreCase(host)) {
            return tryLoopbackV4();
        }
        String cleaned = host;
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        String[] v4 = cleaned.split("\\.");
        if (v4.length == 4) {
            byte[] raw = new byte[4];
            try {
                for (int i = 0; i < 4; i++) {
                    int value = Integer.parseInt(v4[i]);
                    if (value < 0 || value > 255) {
                        return null;
                    }
                    raw[i] = (byte) value;
                }
                return InetAddress.getByAddress(raw);
            } catch (NumberFormatException | UnknownHostException e) {
                return null;
            }
        }
        if (cleaned.indexOf(':') >= 0) {
            try {
                return InetAddress.getByName(cleaned);
            } catch (UnknownHostException e) {
                return null;
            }
        }
        return null;
    }

    private static byte[] toIpv4(InetAddress address) {
        if (address instanceof Inet4Address) {
            return address.getAddress();
        }
        byte[] raw = address.getAddress();
        if (raw.length == 16) {
            // IPv4-mapped IPv6 address
            byte[] out = new byte[4];
            System.arraycopy(raw, 12, out, 0, 4);
            return out;
        }
        return new byte[] {0, 0, 0, 0};
    }

    private static byte[] toIpv6(InetAddress address) {
        byte[] raw = address.getAddress();
        if (raw.length == 16) {
            return raw;
        }
        byte[] out = new byte[16];
        out[10] = (byte) 0xff;
        out[11] = (byte) 0xff;
        System.arraycopy(raw, 0, out, 12, 4);
        return out;
    }

    private static void writePacket(OutputStream out, long timestampMicros, byte[] frame)
            throws IOException {
        long seconds = timestampMicros / 1_000_000L;
        long micros = timestampMicros % 1_000_000L;
        if (micros < 0) {
            micros += 1_000_000L;
            seconds--;
        }
        writeIntLE(out, (int) seconds);
        writeIntLE(out, (int) micros);
        writeIntLE(out, Math.min(frame.length, SNAPLEN));
        writeIntLE(out, frame.length);
        out.write(frame);
    }

    private static byte[] buildFrame(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort,
            long seq, long ack, int flags, byte[] payload, boolean ipv6) {
        byte[] tcp = new byte[20 + payload.length];
        tcp[0] = (byte) ((srcPort >> 8) & 0xFF);
        tcp[1] = (byte) (srcPort & 0xFF);
        tcp[2] = (byte) ((dstPort >> 8) & 0xFF);
        tcp[3] = (byte) (dstPort & 0xFF);
        writeInt(tcp, 4, (int) seq);
        writeInt(tcp, 8, (int) ack);
        tcp[12] = 0x50; // data offset 5 words
        tcp[13] = (byte) flags;
        tcp[14] = (byte) 0xFF;
        tcp[15] = (byte) 0xFF; // window
        // checksum bytes 16-17 filled below
        System.arraycopy(payload, 0, tcp, 20, payload.length);

        byte[] ip;
        if (ipv6) {
            ip = new byte[40];
            ip[0] = 0x60;
            int payloadLength = tcp.length;
            ip[4] = (byte) ((payloadLength >> 8) & 0xFF);
            ip[5] = (byte) (payloadLength & 0xFF);
            ip[6] = 6; // TCP
            ip[7] = 64;
            System.arraycopy(srcIp, 0, ip, 8, 16);
            System.arraycopy(dstIp, 0, ip, 24, 16);
            int checksum = tcpChecksumIpv6(srcIp, dstIp, tcp);
            tcp[16] = (byte) ((checksum >> 8) & 0xFF);
            tcp[17] = (byte) (checksum & 0xFF);
        } else {
            ip = new byte[20];
            ip[0] = 0x45;
            int totalLength = 20 + tcp.length;
            ip[2] = (byte) ((totalLength >> 8) & 0xFF);
            ip[3] = (byte) (totalLength & 0xFF);
            ip[4] = 0x12;
            ip[5] = 0x34;
            ip[6] = 0x40; // DF
            ip[8] = 64;
            ip[9] = 6; // TCP
            System.arraycopy(srcIp, 0, ip, 12, 4);
            System.arraycopy(dstIp, 0, ip, 16, 4);
            int ipChecksum = checksum(ip, 0, ip.length);
            ip[10] = (byte) ((ipChecksum >> 8) & 0xFF);
            ip[11] = (byte) (ipChecksum & 0xFF);
            int checksum = tcpChecksumIpv4(srcIp, dstIp, tcp);
            tcp[16] = (byte) ((checksum >> 8) & 0xFF);
            tcp[17] = (byte) (checksum & 0xFF);
        }

        ByteArrayOutputStream frame = new ByteArrayOutputStream(14 + ip.length + tcp.length);
        if (ipv6) {
            frame.write(0x02);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x02);
            frame.write(0x02);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x01);
            frame.write(0x86);
            frame.write(0xDD);
        } else {
            frame.write(0x02);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x02);
            frame.write(0x02);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x00);
            frame.write(0x01);
            frame.write(0x08);
            frame.write(0x00);
        }
        frame.write(ip, 0, ip.length);
        frame.write(tcp, 0, tcp.length);
        return frame.toByteArray();
    }

    private static int tcpChecksumIpv4(byte[] src, byte[] dst, byte[] tcp) {
        byte[] pseudo = new byte[12 + tcp.length];
        System.arraycopy(src, 0, pseudo, 0, 4);
        System.arraycopy(dst, 0, pseudo, 4, 4);
        pseudo[8] = 0;
        pseudo[9] = 6;
        pseudo[10] = (byte) ((tcp.length >> 8) & 0xFF);
        pseudo[11] = (byte) (tcp.length & 0xFF);
        System.arraycopy(tcp, 0, pseudo, 12, tcp.length);
        return checksum(pseudo, 0, pseudo.length);
    }

    private static int tcpChecksumIpv6(byte[] src, byte[] dst, byte[] tcp) {
        byte[] pseudo = new byte[40 + tcp.length];
        System.arraycopy(src, 0, pseudo, 0, 16);
        System.arraycopy(dst, 0, pseudo, 16, 16);
        // 32-bit upper-layer packet length at bytes 32..35
        pseudo[32] = (byte) ((tcp.length >>> 24) & 0xFF);
        pseudo[33] = (byte) ((tcp.length >>> 16) & 0xFF);
        pseudo[34] = (byte) ((tcp.length >>> 8) & 0xFF);
        pseudo[35] = (byte) (tcp.length & 0xFF);
        // bytes 36..38 zero, next header = TCP (6) at byte 39
        pseudo[39] = 6;
        System.arraycopy(tcp, 0, pseudo, 40, tcp.length);
        return checksum(pseudo, 0, pseudo.length);
    }

    private static int checksum(byte[] data, int offset, int length) {
        long sum = 0;
        int end = offset + length;
        for (int i = offset; i + 1 < end; i += 2) {
            sum += ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
        }
        if ((length & 1) != 0) {
            sum += (data[end - 1] & 0xFF) << 8;
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private static void writeInt(byte[] target, int offset, int value) {
        target[offset] = (byte) ((value >>> 24) & 0xFF);
        target[offset + 1] = (byte) ((value >>> 16) & 0xFF);
        target[offset + 2] = (byte) ((value >>> 8) & 0xFF);
        target[offset + 3] = (byte) (value & 0xFF);
    }

    private static void writeShortLE(OutputStream out, int value) throws IOException {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
    }

    private static void writeIntLE(OutputStream out, int value) throws IOException {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 24) & 0xFF);
    }
}
