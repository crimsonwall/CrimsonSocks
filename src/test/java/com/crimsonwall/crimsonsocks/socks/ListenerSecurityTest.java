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
}
