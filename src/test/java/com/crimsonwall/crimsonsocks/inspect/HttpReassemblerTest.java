/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 */
package com.crimsonwall.crimsonsocks.inspect;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class HttpReassemblerTest {

    private static void feedChunks(HttpReassembler r, boolean request, String text, int chunk) {
        byte[] bytes = text.getBytes(StandardCharsets.ISO_8859_1);
        for (int i = 0; i < bytes.length; i += chunk) {
            int len = Math.min(chunk, bytes.length - i);
            if (request) {
                r.feedRequestBytes(bytes, i, len);
            } else {
                r.feedResponseBytes(bytes, i, len);
            }
        }
    }

    @Test
    void pairsMultipleKeepAliveExchangesWithChunkedBodies() {
        List<String> exchanges = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("example.com",
                (req, resp) -> exchanges.add(new String(req, StandardCharsets.ISO_8859_1)
                        + "\n--\n" + new String(resp, StandardCharsets.ISO_8859_1)));
        feedChunks(r, true,
                "GET /one HTTP/1.1\r\nHost: example.com\r\n\r\n"
                        + "POST /two HTTP/1.1\r\nHost: example.com\r\n"
                        + "Transfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
                7);
        feedChunks(r, false,
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
                        + "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
                5);
        assertEquals(2, exchanges.size());
        assertEquals(true, exchanges.get(0).contains("GET /one"));
        assertEquals(true, exchanges.get(0).contains("hello"));
        assertEquals(true, exchanges.get(1).contains("POST /two"));
        assertEquals(true, exchanges.get(1).contains("abc"));
    }

    @Test
    void handlesHeadResponseWithoutBody() {
        List<String> exchanges = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("x", (req, resp) -> exchanges.add("ok"));
        feedChunks(r, true, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\n", 100);
        feedChunks(r, false, "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n", 100);
        assertEquals(1, exchanges.size());
    }

    @Test
    void flushesCloseDelimitedResponseOnStreamClose() {
        List<String> exchanges = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("x", (req, resp) -> exchanges.add(
                new String(resp, StandardCharsets.ISO_8859_1)));
        feedChunks(r, true, "GET / HTTP/1.0\r\nHost: x\r\n\r\n", 100);
        feedChunks(r, false, "HTTP/1.0 200 OK\r\nServer: t\r\n\r\nbody", 100);
        assertEquals(0, exchanges.size());
        r.onStreamClosed();
        assertEquals(1, exchanges.size());
        assertEquals("HTTP/1.0 200 OK\r\nServer: t\r\n\r\nbody", exchanges.get(0));
    }

    @Test
    void skipsInterim100Continue() {
        List<String> exchanges = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("x", (req, resp) -> exchanges.add(
                new String(resp, StandardCharsets.ISO_8859_1)));
        feedChunks(r, true, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nA", 100);
        feedChunks(r, false,
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n",
                100);
        assertEquals(1, exchanges.size());
        assertEquals(true, exchanges.get(0).startsWith("HTTP/1.1 201"));
    }
}
