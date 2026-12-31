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
import org.junit.jupiter.api.Test;

class EgressRouteTest {

    @Test
    void parsesMultiHopChain() {
        CrimsonSocksParam p = new CrimsonSocksParam();
        p.setUpstreamUsername("u");
        p.setUpstreamPassword("p");
        EgressRoute route = EgressRoute.parseChain(
                "http://proxy:8080 > socks5://user:pass@jump:1080", p, "test");
        assertEquals(2, route.getHops().size());
        assertEquals(EgressRoute.HopType.HTTP, route.getHops().get(0).getType());
        assertEquals("proxy", route.getHops().get(0).getHost());
        assertEquals(8080, route.getHops().get(0).getPort());
        assertEquals(EgressRoute.HopType.SOCKS5, route.getHops().get(1).getType());
        assertEquals("jump", route.getHops().get(1).getHost());
        assertEquals("user", route.getHops().get(1).getUsername());
        assertEquals("pass", route.getHops().get(1).getPassword());
        assertFalse(route.isDirect());
    }

    @Test
    void directAndHttpsProxyRoutes() {
        CrimsonSocksParam p = new CrimsonSocksParam();
        assertTrue(EgressRoute.parseChain("direct", p, "test").isDirect());
        p.setUpstreamMode(CrimsonSocksParam.UPSTREAM_HTTPS);
        p.setUpstreamHost("secure-proxy");
        p.setUpstreamPort(8443);
        EgressRoute route = EgressRoute.fromConfig(p, "", "example.com", 443);
        assertEquals(1, route.getHops().size());
        assertEquals(EgressRoute.HopType.HTTPS, route.getHops().get(0).getType());
        assertEquals("secure-proxy", route.getHops().get(0).getHost());
    }

    @Test
    void pacProxyGetsCredentialsOnlyWhenTheUserAllowsIt() throws Exception {
        java.nio.file.Path pac = java.nio.file.Files.createTempFile("crimson-", ".pac");
        java.nio.file.Files.writeString(pac, "function FindProxyForURL(url, host) {"
                + " return \"PROXY proxy.crimsonwall.com:3128\"; }");
        try {
            CrimsonSocksParam p = new CrimsonSocksParam();
            p.setProxyDiscoveryMode("PAC");
            p.setPacUrl(pac.toString());
            p.setUpstreamUsername("crimson-user");
            p.setUpstreamPassword("CW-password");
            p.setUpstreamAuthMode("NTLM");

            EgressRoute held = EgressRoute.fromConfig(p, "", "crimsonwall.com", 443);
            assertEquals("", held.getHops().get(0).getPassword());
            assertTrue(held.getNotice().contains("not sent"));

            p.setUpstreamAuthHosts("other.crimsonwall.com, proxy.crimsonwall.com:9999");
            assertEquals("", EgressRoute.fromConfig(p, "", "crimsonwall.com", 443)
                    .getHops().get(0).getPassword());

            p.setUpstreamAuthHosts("Proxy.CrimsonWall.com:3128");
            EgressRoute allowed = EgressRoute.fromConfig(p, "", "crimsonwall.com", 443);
            assertEquals("CW-password", allowed.getHops().get(0).getPassword());
            assertEquals("NTLM", allowed.getHops().get(0).getAuthMode());
            assertEquals(null, allowed.getNotice());
        } finally {
            java.nio.file.Files.delete(pac);
        }
    }
}
