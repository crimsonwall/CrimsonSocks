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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Checks that the end of the upstream TCP control connection ends the UDP association. */
@Timeout(60)
class UpstreamUdpCloseTest {

    /** A SOCKS5 proxy that accepts UDP ASSOCIATE. The test closes its control connections. */
    private static final class FakeProxy implements AutoCloseable {
        final ServerSocket listener = new ServerSocket(0, 10, InetAddress.getLoopbackAddress());
        final DatagramSocket udp = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        final BlockingQueue<Socket> controls = new LinkedBlockingQueue<>();

        FakeProxy() throws IOException {
            udp.setSoTimeout(10_000);
            Thread thread = new Thread(() -> {
                try {
                    while (true) {
                        Socket control = listener.accept();
                        DataInputStream in = new DataInputStream(control.getInputStream());
                        in.readFully(new byte[3]);
                        control.getOutputStream().write(new byte[] {5, 0});
                        in.readFully(new byte[10]);
                        // Add before the reply. The test then sees each association.
                        controls.add(control);
                        int port = udp.getLocalPort();
                        control.getOutputStream().write(new byte[] {
                            5, 0, 0, 1, 127, 0, 0, 1, (byte) (port >> 8), (byte) port});
                    }
                } catch (IOException e) {
                    // The test closed the listener.
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        String receive() throws IOException {
            DatagramPacket packet = new DatagramPacket(new byte[2048], 2048);
            udp.receive(packet);
            String text = new String(
                    packet.getData(), 0, packet.getLength(), StandardCharsets.ISO_8859_1);
            return text.substring(text.indexOf("CW-"));
        }

        @Override
        public void close() throws IOException {
            listener.close();
            udp.close();
            for (Socket control : controls) {
                control.close();
            }
        }
    }

    private static UpstreamSocks5Udp.Listener listener(AtomicInteger count, CountDownLatch done) {
        return new UpstreamSocks5Udp.Listener() {
            @Override
            public void onDatagram(java.net.InetSocketAddress sender, byte[] payload) {}

            @Override
            public void onClosed(String reason) {
                count.incrementAndGet();
                done.countDown();
            }
        };
    }

    @Test
    void reportsTheCloseOfTheControlConnectionOneTime() throws Exception {
        AtomicInteger count = new AtomicInteger();
        CountDownLatch done = new CountDownLatch(1);
        try (FakeProxy proxy = new FakeProxy()) {
            UpstreamSocks5Udp udp = new UpstreamSocks5Udp("127.0.0.1",
                    proxy.listener.getLocalPort(), "", "", 2000, listener(count, done));
            proxy.controls.poll(5, TimeUnit.SECONDS).close();
            assertTrue(done.await(5, TimeUnit.SECONDS));
            Thread.sleep(200);
            assertEquals(1, count.get());
        }
    }

    @Test
    void staysOpenWhenIdleAndStaysQuietOnALocalClose() throws Exception {
        AtomicInteger count = new AtomicInteger();
        try (FakeProxy proxy = new FakeProxy()) {
            UpstreamSocks5Udp udp = new UpstreamSocks5Udp("127.0.0.1",
                    proxy.listener.getLocalPort(), "", "", 200, listener(count,
                            new CountDownLatch(1)));
            // Wait longer than the connect timeout.
            Thread.sleep(600);
            udp.send("crimsonwall.com", 53, "CW-idle".getBytes(StandardCharsets.US_ASCII));
            assertEquals("CW-idle", proxy.receive());
            udp.close();
            Thread.sleep(200);
            assertEquals(0, count.get());
        }
    }

    @Test
    void opensANewAssociationForTheNextDatagram() throws Exception {
        CrimsonSocksParam param = new CrimsonSocksParam();
        try (FakeProxy proxy = new FakeProxy();
                ServerSocket free = new ServerSocket(0)) {
            param.setPort(free.getLocalPort());
            free.close();
            param.setUpstreamHost("127.0.0.1");
            param.setUpstreamPort(proxy.listener.getLocalPort());
            param.setUpstreamMode(CrimsonSocksParam.UPSTREAM_SOCKS5);
            SocksServer server = new SocksServer(param);
            server.start();
            try (Socket tcp = new Socket(InetAddress.getLoopbackAddress(), param.getPort());
                    DatagramSocket client =
                            new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
                tcp.setSoTimeout(10_000);
                DataInputStream in = new DataInputStream(tcp.getInputStream());
                tcp.getOutputStream().write(new byte[] {5, 1, 0});
                in.readFully(new byte[2]);
                tcp.getOutputStream().write(new byte[] {5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
                byte[] reply = new byte[10];
                in.readFully(reply);
                int relayPort = ((reply[8] & 0xFF) << 8) | (reply[9] & 0xFF);
                send(client, relayPort, "CW-first");
                assertEquals("CW-first", proxy.receive());
                Socket first = proxy.controls.poll(5, TimeUnit.SECONDS);
                first.close();
                Thread.sleep(500);
                send(client, relayPort, "CW-second");
                assertEquals("CW-second", proxy.receive());
                assertFalse(proxy.controls.isEmpty(), "no new association");
                assertFalse(tcp.isClosed());
            } finally {
                server.stop();
                server.shutdownResolver();
            }
        }
    }

    private static void send(DatagramSocket client, int relayPort, String text)
            throws IOException {
        byte[] head = {0, 0, 0, 1, 10, 0, 0, 9, 0, 53};
        byte[] body = text.getBytes(StandardCharsets.US_ASCII);
        byte[] packet = java.util.Arrays.copyOf(head, head.length + body.length);
        System.arraycopy(body, 0, packet, head.length, body.length);
        client.send(new DatagramPacket(
                packet, packet.length, InetAddress.getLoopbackAddress(), relayPort));
    }
}
