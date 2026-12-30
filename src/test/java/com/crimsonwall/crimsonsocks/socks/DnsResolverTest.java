package com.crimsonwall.crimsonsocks.socks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;

class DnsResolverTest {

    @Test
    void resolvesLiteralsAndStaticHosts() throws Exception {
        CrimsonSocksParam p = new CrimsonSocksParam();
        List<InetAddress> literal = DnsResolver.resolveAll(p, "127.0.0.1");
        assertEquals(1, literal.size());
        assertEquals("127.0.0.1", literal.get(0).getHostAddress());

        p.setDnsStaticHosts("internal.example = 10.1.2.3, 10.1.2.4\nother=192.0.2.1");
        List<InetAddress> staticResult = DnsResolver.resolveAll(p, "internal.example");
        assertEquals(2, staticResult.size());
        assertEquals("10.1.2.3", staticResult.get(0).getHostAddress());
        assertEquals("10.1.2.4", staticResult.get(1).getHostAddress());
        assertTrue(DnsResolver.resolveAll(p, "other").get(0).getHostAddress().equals("192.0.2.1"));
    }
}
