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

    private static List<String> pairs(HttpReassembler[] out) {
        List<String> exchanges = new ArrayList<>();
        out[0] = new HttpReassembler("x", (req, resp) -> exchanges.add(
                new String(req, StandardCharsets.ISO_8859_1).split("\r\n")[0] + " <= "
                        + new String(resp, StandardCharsets.ISO_8859_1)));
        return exchanges;
    }

    @Test
    void keepsPairsAfterAnOversizeResponse() {
        HttpReassembler[] r = new HttpReassembler[1];
        List<String> exchanges = pairs(r);
        feedChunks(r[0], true, "GET /CW-big HTTP/1.1\r\nHost: x\r\n\r\n"
                + "GET /CW-two HTTP/1.1\r\nHost: x\r\n\r\n", 1000);
        feedChunks(r[0], false, "HTTP/1.1 200 OK\r\nContent-Length: 11000000\r\n\r\n", 1000);
        feedChunks(r[0], false, "a".repeat(11_000_000), 65536);
        feedChunks(r[0], false, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo", 1000);
        assertEquals(1, exchanges.size());
        assertEquals(true, exchanges.get(0).startsWith("GET /CW-two"));
        assertEquals(true, exchanges.get(0).endsWith("two"));
    }

    @Test
    void pairsAnyMethodToken() {
        HttpReassembler[] r = new HttpReassembler[1];
        List<String> exchanges = pairs(r);
        feedChunks(r[0], true, "PROPFIND /CW-dav HTTP/1.1\r\nHost: x\r\n\r\n", 3);
        feedChunks(r[0], false, "HTTP/1.1 207 Multi-Status\r\nContent-Length: 0\r\n\r\n", 3);
        assertEquals(1, exchanges.size());
        assertEquals(true, exchanges.get(0).startsWith("PROPFIND /CW-dav"));
    }

    @Test
    void removesChunkFraming() {
        HttpReassembler[] r = new HttpReassembler[1];
        List<String> exchanges = pairs(r);
        feedChunks(r[0], true, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", 100);
        feedChunks(r[0], false, "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
                + "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 7);
        assertEquals("GET / HTTP/1.1 <= HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n"
                + "Content-Length: 5\r\n\r\nabcde", exchanges.get(0));
    }

    private static final String GET = "GET /crimson HTTP/1.1\r\nHost: crimsonwall.com\r\n\r\n";
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";

    /** A chunked body of 11 MiB, in chunks of 1 MiB. */
    private static String largeChunkedBody() {
        String chunk = "100000\r\n" + "A".repeat(0x100000) + "\r\n";
        return chunk.repeat(11) + "0\r\n\r\n";
    }

    @Test
    void keepsCapturingAfterAnOversizedChunkedBody() {
        List<String> exchanges = new ArrayList<>();
        List<String> notices = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("crimsonwall.com",
                (req, resp) -> exchanges.add("ok"));
        r.setNoticeListener(notices::add);
        // A large download, then a large upload, then normal messages.
        feedChunks(r, true, GET, 8192);
        feedChunks(r, false, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + largeChunkedBody(), 8192);
        feedChunks(r, true, "POST /up HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                + largeChunkedBody(), 8192);
        feedChunks(r, false, OK, 8192);
        for (int i = 0; i < 3; i++) {
            feedChunks(r, true, GET, 8192);
            feedChunks(r, false, OK, 8192);
        }
        assertEquals(3, exchanges.size());
        assertEquals(false, notices.isEmpty());
    }

    @Test
    void reportsAnOversizedCloseDelimitedResponse() {
        List<String> exchanges = new ArrayList<>();
        List<String> notices = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("crimsonwall.com",
                (req, resp) -> exchanges.add("ok"));
        r.setNoticeListener(notices::add);
        feedChunks(r, true, GET, 8192);
        feedChunks(r, false, "HTTP/1.1 200 OK\r\n\r\n" + "A".repeat(11 * 1024 * 1024), 8192);
        r.onStreamClosed();
        assertEquals(0, exchanges.size());
        assertEquals(true, notices.get(0).contains("10 MiB"));
    }

    @Test
    void skipsABodyWithAVeryLargeContentLength() {
        List<String> exchanges = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("crimsonwall.com",
                (req, resp) -> exchanges.add("ok"));
        feedChunks(r, true, GET, 8192);
        feedChunks(r, false,
                "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775807\r\n\r\nCW", 8192);
        assertEquals(0, exchanges.size());
    }

    private static List<String> noticesFor(String request, String response) {
        List<String> notices = new ArrayList<>();
        HttpReassembler r = new HttpReassembler("crimsonwall.com", (req, resp) -> {});
        r.setNoticeListener(notices::add);
        feedChunks(r, true, request, 8192);
        feedChunks(r, false, response, 8192);
        return notices;
    }

    @Test
    void staysQuietForOtherTextProtocols() {
        assertEquals(List.of(), noticesFor(
                "EHLO crimsonwall.com\r\nDATA\r\nSubject: CW-mail\r\n\r\nCW-body\r\n",
                "220 crimsonwall.com ESMTP\r\n"));
        assertEquals(List.of(), noticesFor("NOOP " + "A".repeat(300_000), ""));
    }

    @Test
    void reportsALimitOrParseErrorAfterAValidStartLine() {
        assertEquals(1, noticesFor(
                "GET / HTTP/1.1\r\nX-CW: " + "A".repeat(300_000), "").size());
        assertEquals(1, noticesFor(
                "GET / HTTP/1.1\r\nContent-Length: CW\r\n\r\n", "").size());
        assertEquals(1, noticesFor("", "HTTP/1.1 CW-bad\r\n\r\n").size());
    }
}
