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
package com.crimsonwall.crimsonsocks.socks;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Blocking SOCKS5 UDP ASSOCIATE client used to chain UDP traffic through an upstream SOCKS5
 * proxy. Supports RFC 1929 username/password authentication and remote DNS via DOMAIN datagrams.
 */
public final class UpstreamSocks5Udp {

    private static final Logger LOGGER = LogManager.getLogger(UpstreamSocks5Udp.class);

    public interface Listener {
        void onDatagram(InetSocketAddress sender, byte[] payload);

        void onClosed(String reason);
    }

    private final Socket controlSocket;
    private final DatagramSocket udpSocket;
    private final InetSocketAddress relayAddress;
    private final Listener listener;
    private final Thread receiverThread;
    private final Thread controlThread;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public UpstreamSocks5Udp(String proxyHost, int proxyPort, String username, String password,
            int timeoutMs, Listener listener) throws IOException {
        this.listener = listener;
        this.controlSocket = new Socket();
        try {
            controlSocket.connect(new InetSocketAddress(proxyHost, proxyPort), timeoutMs);
            controlSocket.setSoTimeout(timeoutMs);
            InputStream in = controlSocket.getInputStream();
            OutputStream out = controlSocket.getOutputStream();
            String user = username == null ? "" : username;
            String pass = password == null ? "" : password;
            boolean hasCreds = !user.isEmpty() || !pass.isEmpty();
            byte[] greeting = hasCreds
                    ? new byte[] {0x05, 0x02, 0x00, 0x02}
                    : new byte[] {0x05, 0x01, 0x00};
            out.write(greeting);
            out.flush();
            byte[] method = readFully(in, 2);
            if (method[0] != 0x05 || (method[1] & 0xFF) == 0xFF) {
                throw new IOException("Upstream SOCKS5 proxy rejected UDP authentication");
            }
            if ((method[1] & 0xFF) == 0x02) {
                if (!hasCreds) {
                    throw new IOException("Upstream SOCKS5 proxy requires credentials");
                }
                byte[] ub = user.getBytes(StandardCharsets.UTF_8);
                byte[] pb = pass.getBytes(StandardCharsets.UTF_8);
                int ul = Math.min(ub.length, 255);
                int pl = Math.min(pb.length, 255);
                byte[] auth = new byte[3 + ul + pl];
                auth[0] = 1;
                auth[1] = (byte) ul;
                System.arraycopy(ub, 0, auth, 2, ul);
                auth[2 + ul] = (byte) pl;
                System.arraycopy(pb, 0, auth, 3 + ul, pl);
                out.write(auth);
                out.flush();
                byte[] authResp = readFully(in, 2);
                if (authResp[1] != 0) {
                    throw new IOException("Upstream SOCKS5 UDP authentication failed");
                }
            }
            out.write(new byte[] {0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            out.flush();
            byte[] head = readFully(in, 4);
            if (head[0] != 0x05 || head[1] != 0x00) {
                throw new IOException("Upstream SOCKS5 UDP ASSOCIATE rejected (reply "
                        + (head[1] & 0xFF) + ")");
            }
            int atyp = head[3] & 0xFF;
            InetAddress boundAddress;
            if (atyp == 1) {
                byte[] raw = readFully(in, 4);
                boundAddress = InetAddress.getByAddress(raw);
            } else if (atyp == 4) {
                byte[] raw = readFully(in, 16);
                boundAddress = InetAddress.getByAddress(raw);
            } else if (atyp == 3) {
                int len = readFully(in, 1)[0] & 0xFF;
                String h = new String(readFully(in, len), StandardCharsets.US_ASCII);
                boundAddress = InetAddress.getByName(h);
            } else {
                throw new IOException("Invalid UDP ASSOCIATE address type " + atyp);
            }
            byte[] portBytes = readFully(in, 2);
            int boundPort = ((portBytes[0] & 0xFF) << 8) | (portBytes[1] & 0xFF);
            if (boundAddress.isAnyLocalAddress() || boundPort == 0) {
                boundAddress = controlSocket.getInetAddress();
            }
            this.relayAddress = new InetSocketAddress(boundAddress, boundPort);
            this.udpSocket = new DatagramSocket();
            this.receiverThread = new Thread(this::receiveLoop, "CrimsonSocks-UpstreamUDP");
            this.receiverThread.setDaemon(true);
            this.receiverThread.start();
            // The association can be idle for a long time. The read must not time out.
            controlSocket.setSoTimeout(0);
            this.controlThread = new Thread(this::watchControl, "CrimsonSocks-UpstreamUDPControl");
            this.controlThread.setDaemon(true);
            this.controlThread.start();
        } catch (IOException | RuntimeException e) {
            try {
                controlSocket.close();
            } catch (IOException ignored) {
                // ignore
            }
            throw e;
        }
    }

    public InetSocketAddress getRelayAddress() {
        return relayAddress;
    }

    public synchronized void send(String targetHost, int targetPort, byte[] payload)
            throws IOException {
        if (closed.get()) {
            throw new IOException("Upstream UDP association closed");
        }
        byte[] hostBytes = targetHost.getBytes(StandardCharsets.US_ASCII);
        int len = Math.min(hostBytes.length, 255);
        ByteArrayOutputStream out = new ByteArrayOutputStream(4 + 1 + len + 2 + payload.length);
        out.write(0);
        out.write(0);
        out.write(0);
        out.write(3); // DOMAIN so upstream resolves the target
        out.write(len);
        out.write(hostBytes, 0, len);
        out.write((targetPort >> 8) & 0xFF);
        out.write(targetPort & 0xFF);
        out.write(payload, 0, payload.length);
        byte[] packet = out.toByteArray();
        udpSocket.send(new DatagramPacket(packet, packet.length, relayAddress));
    }

    private void receiveLoop() {
        byte[] buffer = new byte[65535];
        try {
            while (!closed.get()) {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                udpSocket.receive(packet);
                // Only the relay of the upstream proxy can send replies.
                if (!packet.getAddress().equals(relayAddress.getAddress())) {
                    continue;
                }
                byte[] data = new byte[packet.getLength()];
                System.arraycopy(buffer, 0, data, 0, data.length);
                parseAndDeliver(data);
            }
        } catch (SocketException e) {
            closeWithReason("Upstream UDP socket error: " + e.getMessage());
        } catch (IOException e) {
            closeWithReason("Upstream UDP receive error: " + e.getMessage());
        }
    }

    /**
     * Reads the TCP control connection. The association ends when this connection ends (RFC 1928).
     */
    private void watchControl() {
        String reason = "Upstream proxy closed the UDP association";
        try {
            InputStream in = controlSocket.getInputStream();
            byte[] ignored = new byte[256];
            while (in.read(ignored) >= 0) {
                // The proxy must not send data here. Discard it.
            }
        } catch (IOException e) {
            reason = "Upstream UDP control connection error: " + e.getMessage();
        }
        closeWithReason(reason);
    }

    /** Tells if the association is closed. A closed association cannot send. */
    public boolean isClosed() {
        return closed.get();
    }

    private void parseAndDeliver(byte[] data) {
        if (data.length < 4) {
            return;
        }
        int frag = data[2] & 0xFF;
        if (frag != 0) {
            return;
        }
        int atyp = data[3] & 0xFF;
        int pos = 4;
        String host;
        try {
            if (atyp == 1) {
                if (data.length < pos + 4 + 2) {
                    return;
                }
                host = (data[pos] & 0xFF) + "." + (data[pos + 1] & 0xFF) + "."
                        + (data[pos + 2] & 0xFF) + "." + (data[pos + 3] & 0xFF);
                pos += 4;
            } else if (atyp == 4) {
                if (data.length < pos + 16 + 2) {
                    return;
                }
                byte[] raw = new byte[16];
                System.arraycopy(data, pos, raw, 0, 16);
                host = InetAddress.getByAddress(raw).getHostAddress();
                pos += 16;
            } else if (atyp == 3) {
                if (data.length < pos + 1) {
                    return;
                }
                int len = data[pos] & 0xFF;
                pos++;
                if (data.length < pos + len + 2) {
                    return;
                }
                host = new String(data, pos, len, StandardCharsets.US_ASCII);
                pos += len;
            } else {
                return;
            }
        } catch (IOException e) {
            return;
        }
        int port = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
        pos += 2;
        byte[] payload = new byte[data.length - pos];
        System.arraycopy(data, pos, payload, 0, payload.length);
        InetSocketAddress sender = InetSocketAddress.createUnresolved(host, port);
        Listener l = listener;
        if (l != null) {
            l.onDatagram(sender, payload);
        }
    }

    public void close() {
        closeSockets();
    }

    /** Closes both sockets. Returns true only for the call that did the close. */
    private boolean closeSockets() {
        if (!closed.compareAndSet(false, true)) {
            return false;
        }
        try {
            udpSocket.close();
        } catch (RuntimeException ignored) {
            // ignore
        }
        try {
            controlSocket.close();
        } catch (IOException ignored) {
            // ignore
        }
        receiverThread.interrupt();
        return true;
    }

    /** Closes after a failure and tells the listener one time. A local close tells nothing. */
    private void closeWithReason(String reason) {
        if (!closeSockets()) {
            return;
        }
        Listener l = listener;
        if (l != null) {
            l.onClosed(reason);
        }
    }

    private static byte[] readFully(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int off = 0;
        while (off < length) {
            int n = in.read(data, off, length - off);
            if (n < 0) {
                throw new EOFException("Upstream proxy closed connection");
            }
            off += n;
        }
        return data;
    }
}
