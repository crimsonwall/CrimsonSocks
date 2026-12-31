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

import static org.junit.jupiter.api.Assertions.assertFalse;
import com.crimsonwall.crimsonsocks.config.HostRule;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.io.DataInputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** UDP relay source checks, route selection and the open proxy guard. */
@Timeout(60)
class ListenerSecurityTest {

    private static CrimsonSocksParam param() throws Exception {
        CrimsonSocksParam param = new CrimsonSocksParam();
        try (ServerSocket free = new ServerSocket(0)) {
            param.setPort(free.getLocalPort());
        }
        return param;
    }

    private static DatagramPacket socksDatagram(int targetPort, int relayPort) {
        byte[] payload = "CW-udp".getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[10 + payload.length];
        out[3] = 1;
        out[4] = 127;
        out[7] = 1;
        out[8] = (byte) (targetPort >> 8);
        out[9] = (byte) targetPort;
        System.arraycopy(payload, 0, out, 10, payload.length);
        return new DatagramPacket(out, out.length,
                new InetSocketAddress(InetAddress.getLoopbackAddress(), relayPort));
    }

    @Test
    void udpRelayAcceptsOnlyTheControlClientAndUsesASecondSocket() throws Exception {
        CrimsonSocksParam param = param();
        SocksServer server = new SocksServer(param);
        server.start();
        try (Socket control = new Socket("127.0.0.1", param.getPort());
                DatagramSocket target =
                        new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
                DatagramSocket client =
                        new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
                // Another loopback address stands for another host.
                DatagramSocket other =
                        new DatagramSocket(0, InetAddress.getByName("127.0.0.2"))) {
            DataInputStream in = new DataInputStream(control.getInputStream());
            control.getOutputStream().write(new byte[] {5, 1, 0});
            in.readFully(new byte[2]);
            control.getOutputStream().write(new byte[] {5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
            byte[] reply = new byte[10];
            in.readFully(reply);
            int relayPort = ((reply[8] & 0xFF) << 8) | (reply[9] & 0xFF);

            target.setSoTimeout(1500);
            other.send(socksDatagram(target.getLocalPort(), relayPort));
            DatagramPacket received = new DatagramPacket(new byte[100], 100);
            assertThrows(SocketTimeoutException.class, () -> target.receive(received));

            client.send(socksDatagram(target.getLocalPort(), relayPort));
            target.receive(received);
            assertNotEquals(relayPort, received.getPort());

            // The answer of the target comes back to the client with a SOCKS header.
            target.send(new DatagramPacket(new byte[] {0, 0, 7}, 3, received.getSocketAddress()));
            client.setSoTimeout(5000);
            DatagramPacket answer = new DatagramPacket(new byte[100], 100);
            client.receive(answer);
            assertEquals(13, answer.getLength());
        } finally {
            server.stop();
            server.shutdownResolver();
        }
    }

    @Test
    void failedDiscoveryDoesNotGoDirect() {
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.setProxyDiscoveryMode("PAC");
        param.setPacUrl("/nonexistent/CW-proxy.pac");
        assertThrows(IllegalStateException.class,
                () -> EgressRoute.fromConfig(param, "", "crimsonwall.com", 443));
    }

    @Test
    void globalCredentialsStayWithTheConfiguredProxy() {
        CrimsonSocksParam param = new CrimsonSocksParam();
        param.setUpstreamHost("proxy.crimsonwall.com");
        param.setUpstreamPort(3128);
        param.setUpstreamUsername("crimson-user");
        param.setUpstreamPassword("CW-password");
        assertEquals("", EgressRoute.parseChain("http://other.crimsonwall.com:3128", param, "t")
                .getHops().get(0).getPassword());
        assertEquals("CW-password",
                EgressRoute.parseChain("http://proxy.crimsonwall.com:3128", param, "t")
                        .getHops().get(0).getPassword());
    }

    @Test
    void refusesANonLoopbackListenerWithoutAuthentication() throws Exception {
        CrimsonSocksParam param = param();
        param.setBindAddress("0.0.0.0");
        SocksServer server = new SocksServer(param);
        try {
            assertThrows(IllegalStateException.class, server::start);
        } finally {
            server.stop();
        }
    }

    /** Builds a SOCKS UDP datagram for a host name. */
    private static DatagramPacket namedDatagram(String host, int number, int relayPort) {
        byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[5 + name.length + 2 + 1];
        out[3] = 3;
        out[4] = (byte) name.length;
        System.arraycopy(name, 0, out, 5, name.length);
        out[5 + name.length + 1] = 53;
        out[out.length - 1] = (byte) number;
        return new DatagramPacket(out, out.length,
                new InetSocketAddress(InetAddress.getLoopbackAddress(), relayPort));
    }

    /** Opens a UDP association and returns the relay port. */
    private static int associate(Socket control) throws Exception {
        DataInputStream in = new DataInputStream(control.getInputStream());
        control.getOutputStream().write(new byte[] {5, 1, 0});
        in.readFully(new byte[2]);
        control.getOutputStream().write(new byte[] {5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
        byte[] reply = new byte[10];
        in.readFully(reply);
        return ((reply[8] & 0xFF) << 8) | (reply[9] & 0xFF);
    }

    @Test
    void slowUdpUpstreamDoesNotDelayTcpConnections() throws Exception {
        CrimsonSocksParam param = param();
        param.setConnectTimeoutMs(4000);
        SocksServer server = new SocksServer(param);
        // This upstream accepts the TCP connection and never answers.
        try (ServerSocket silent = new ServerSocket(0);
                ServerSocket target = new ServerSocket(0)) {
            param.setUpstreamMode(CrimsonSocksParam.UPSTREAM_SOCKS5);
            param.setUpstreamHost("127.0.0.1");
            param.setUpstreamPort(silent.getLocalPort());
            server.setHostRules(java.util.List.of(new HostRule(
                    "crimson-direct", "127\\.0\\.0\\.1", true, false,
                    HostRule.TLS_DEFAULT, "direct")));
            server.start();
            try (Socket control = new Socket("127.0.0.1", param.getPort());
                    DatagramSocket client = new DatagramSocket(0,
                            InetAddress.getByName("127.0.0.1"));
                    Socket tcp = new Socket("127.0.0.1", param.getPort())) {
                int relayPort = associate(control);
                for (int i = 0; i < 10; i++) {
                    client.send(namedDatagram("crimson-" + i + ".crimsonwall.com", i, relayPort));
                }
                Thread.sleep(300);
                tcp.setSoTimeout(2000);
                DataInputStream in = new DataInputStream(tcp.getInputStream());
                tcp.getOutputStream().write(new byte[] {5, 1, 0});
                in.readFully(new byte[2]);
                int port = target.getLocalPort();
                tcp.getOutputStream().write(new byte[] {
                        5, 1, 0, 1, 127, 0, 0, 1, (byte) (port >> 8), (byte) port});
                byte[] reply = new byte[10];
                in.readFully(reply);
                assertEquals(0, reply[1]);
            }
        } finally {
            server.stop();
            server.shutdownResolver();
        }
    }

    @Test
    void queuedDatagramsKeepTheirOrder() throws Exception {
        CrimsonSocksParam param = param();
        SocksServer server = new SocksServer(param);
        try (ServerSocket proxy = new ServerSocket(0);
                DatagramSocket proxyUdp = new DatagramSocket(0,
                        InetAddress.getByName("127.0.0.1"))) {
            // A small SOCKS5 proxy that answers the UDP request late.
            Thread upstream = new Thread(() -> {
                try (Socket socket = proxy.accept()) {
                    DataInputStream in = new DataInputStream(socket.getInputStream());
                    in.readFully(new byte[3]);
                    socket.getOutputStream().write(new byte[] {5, 0});
                    in.readFully(new byte[10]);
                    Thread.sleep(700);
                    int port = proxyUdp.getLocalPort();
                    socket.getOutputStream().write(new byte[] {
                            5, 0, 0, 1, 127, 0, 0, 1, (byte) (port >> 8), (byte) port});
                    in.read(); // Stay open until the client closes.
                } catch (Exception e) {
                    // The test fails on the missing datagrams.
                }
            });
            upstream.setDaemon(true);
            upstream.start();
            param.setUpstreamMode(CrimsonSocksParam.UPSTREAM_SOCKS5);
            param.setUpstreamHost("127.0.0.1");
            param.setUpstreamPort(proxy.getLocalPort());
            server.start();
            try (Socket control = new Socket("127.0.0.1", param.getPort());
                    DatagramSocket client = new DatagramSocket(0,
                            InetAddress.getByName("127.0.0.1"))) {
                int relayPort = associate(control);
                for (int i = 0; i < 5; i++) {
                    client.send(namedDatagram("crimsonwall.com", i, relayPort));
                    Thread.sleep(20);
                }
                proxyUdp.setSoTimeout(5000);
                for (int i = 0; i < 5; i++) {
                    DatagramPacket received = new DatagramPacket(new byte[100], 100);
                    proxyUdp.receive(received);
                    assertEquals(i, received.getData()[received.getLength() - 1]);
                }
            }
        } finally {
            server.stop();
            server.shutdownResolver();
        }
    }

    @Test
    void aRunningOpenListenerIsRefusedAndStopped() throws Exception {
        CrimsonSocksParam param = param();
        param.setBindAddress("0.0.0.0");
        param.setAuthMode(CrimsonSocksParam.AUTH_USERNAME_PASSWORD);
        param.setAuthUsername("crimson-user");
        param.setAuthPassword("CW-password");
        SocksServer server = new SocksServer(param);
        server.start();
        try {
            // A profile import can do this while the server runs.
            param.setAuthMode(CrimsonSocksParam.AUTH_NONE);
            try (Socket client = new Socket("127.0.0.1", param.getPort())) {
                client.setSoTimeout(3000);
                client.getOutputStream().write(new byte[] {5, 1, 0});
                int first;
                try {
                    first = client.getInputStream().read();
                } catch (java.net.SocketException e) {
                    first = -1; // reset
                }
                assertEquals(-1, first);
            }
            // The bind address in the settings must not hide the real listener.
            param.setBindAddress("127.0.0.1");
            assertThrows(IllegalStateException.class, server::enforceListenerAuth);
            assertFalse(server.isRunning());
        } finally {
            server.stop();
            server.shutdownResolver();
        }
    }
}
