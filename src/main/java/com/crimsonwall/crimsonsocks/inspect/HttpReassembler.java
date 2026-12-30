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

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Locale;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Reassembles HTTP/1.x request/response pairs from intercepted plaintext byte streams. Handles
 * Content-Length, chunked transfer encoding, HEAD/204/304 responses, interim 1xx responses, keep-alive
 * and connection-close-delimited responses.
 */
public class HttpReassembler {

    private static final Logger LOGGER = LogManager.getLogger(HttpReassembler.class);
    private static final int MAX_HTTP_SIZE = 10 * 1024 * 1024;
    private static final int MAX_HEADER_SIZE = 256 * 1024;
    private static final int MAX_METHOD_LENGTH = 32;
    private static final int MAX_PENDING = 256;
    private static final long MAX_PENDING_BYTES = 32L * 1024 * 1024;
    // Marks a message that was too large to keep. It holds the place of the pair.
    private static final byte[] DROPPED = new byte[0];
    private static final byte[] HTTP_PREFIX = "HTTP/".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CRLF = {'\r', '\n'};
    private static final byte[] HEADER_END = {'\r', '\n', '\r', '\n'};

    /** Receives complete request/response byte pairs. */
    public interface ExchangeListener {
        void onExchange(byte[] request, byte[] response);
    }

    private final String hostname;
    private final ExchangeListener listener;
    private final MutableBuffer requestBuffer = new MutableBuffer();
    private final MutableBuffer responseBuffer = new MutableBuffer();
    private final Deque<byte[]> pendingRequests = new ArrayDeque<>();
    private final Deque<byte[]> pendingResponses = new ArrayDeque<>();
    private long skipRequestBytes;
    private long skipResponseBytes;
    private boolean sawMessage;
    private volatile String scheme = "http";
    private volatile boolean closed;
    private volatile boolean stopped;

    public HttpReassembler(String hostname, ExchangeListener listener) {
        this.hostname = hostname;
        this.listener = listener;
    }

    public String getHostname() {
        return hostname;
    }

    public void setScheme(String scheme) {
        if (scheme != null && !scheme.isEmpty()) {
            this.scheme = scheme;
        }
    }

    public String getScheme() {
        return scheme;
    }

    public synchronized void feedRequestBytes(byte[] data, int offset, int length) {
        if (closed || stopped || length <= 0) {
            return;
        }
        int skip = (int) Math.min(skipRequestBytes, length);
        skipRequestBytes -= skip;
        offset += skip;
        length -= skip;
        if (requestBuffer.length() == 0) {
            // Some clients send an extra line end after a body.
            while (length > 0 && (data[offset] == '\r' || data[offset] == '\n')) {
                offset++;
                length--;
            }
            if (length > 0 && !isPotentialRequestStart(data, offset, length)) {
                // After an HTTP message, unknown bytes break the pairing. Stop then.
                if (sawMessage) {
                    abandon();
                }
                return;
            }
        }
        if (length <= 0) {
            return;
        }
        if (!requestBuffer.appendBounded(data, offset, length, MAX_HTTP_SIZE)) {
            abandon();
            return;
        }
        tryParseRequests();
    }

    public synchronized void feedResponseBytes(byte[] data, int offset, int length) {
        if (closed || stopped || length <= 0) {
            return;
        }
        int skip = (int) Math.min(skipResponseBytes, length);
        skipResponseBytes -= skip;
        offset += skip;
        length -= skip;
        if (length <= 0) {
            return;
        }
        if (responseBuffer.length() == 0 && !isPotentialResponseStart(data, offset, length)) {
            if (sawMessage) {
                abandon();
            }
            return; // not an HTTP response stream
        }
        if (!responseBuffer.appendBounded(data, offset, length, MAX_HTTP_SIZE)) {
            abandon();
            return;
        }
        tryParseResponses(false);
    }

    /** Stops reassembly for this connection. A wrong pair is worse than no pair. */
    private void abandon() {
        LOGGER.debug("HTTP reassembly stopped for {}", hostname);
        stopped = true;
        requestBuffer.clear();
        responseBuffer.clear();
        pendingRequests.clear();
        pendingResponses.clear();
    }

    /** Called when the stream closes: flushes close-delimited responses. */
    public synchronized void onStreamClosed() {
        if (closed || stopped) {
            return;
        }
        closed = true;
        tryParseResponses(true);
        pairAvailable();
    }

    public synchronized void reset() {
        requestBuffer.clear();
        responseBuffer.clear();
        pendingRequests.clear();
        pendingResponses.clear();
        skipRequestBytes = 0;
        skipResponseBytes = 0;
        sawMessage = false;
        stopped = false;
    }

    /**
     * Stops HTTP parsing (e.g. after a WebSocket Upgrade exchange) and returns any bytes already
     * buffered for the client-to-server direction (such as early WebSocket frames).
     */
    public synchronized byte[] stopAndDrainRequest() {
        stopped = true;
        byte[] out = Arrays.copyOf(requestBuffer.array(), requestBuffer.length());
        requestBuffer.clear();
        pendingRequests.clear();
        pendingResponses.clear();
        return out;
    }

    /** Stops HTTP parsing and returns any bytes buffered for the server-to-client direction. */
    public synchronized byte[] stopAndDrainResponse() {
        stopped = true;
        byte[] out = Arrays.copyOf(responseBuffer.array(), responseBuffer.length());
        responseBuffer.clear();
        pendingRequests.clear();
        pendingResponses.clear();
        return out;
    }

    private void tryParseRequests() {
        while (!stopped) {
            byte[] buf = requestBuffer.array();
            int len = requestBuffer.length();
            if (len < 16) {
                return;
            }
            HeaderInfo info = parseHeaders(buf, len, true);
            if (info == null) {
                // The header block is complete but invalid, or it is too large.
                if (indexOf(buf, len, HEADER_END, 0) >= 0 || len > MAX_HEADER_SIZE) {
                    abandon();
                }
                return;
            }
            byte[] complete;
            long end;
            if (info.chunked) {
                int chunkedEnd = findChunkedEnd(buf, len, info.bodyStart);
                if (chunkedEnd < 0) {
                    return;
                }
                end = chunkedEnd;
                complete = dechunk(buf, chunkedEnd, info.bodyStart);
            } else {
                end = info.bodyStart + Math.max(0, info.contentLength);
                if (end > MAX_HTTP_SIZE) {
                    // Skip the body. The placeholder keeps the order of the pairs.
                    skipRequestBytes = Math.max(0, end - len);
                    requestBuffer.removePrefix((int) Math.min(end, len));
                    queueRequest(DROPPED);
                    continue;
                }
                if (len < end) {
                    return;
                }
                complete = Arrays.copyOf(buf, (int) end);
            }
            requestBuffer.removePrefix((int) end);
            queueRequest(complete);
        }
    }

    private void queueRequest(byte[] request) {
        sawMessage = true;
        pendingRequests.add(request);
        pairAvailable();
        checkPendingLimits();
    }

    private void queueResponse(byte[] response) {
        sawMessage = true;
        pendingResponses.add(response);
        pairAvailable();
        checkPendingLimits();
    }

    private void checkPendingLimits() {
        long bytes = 0;
        for (byte[] b : pendingRequests) {
            bytes += b.length;
        }
        for (byte[] b : pendingResponses) {
            bytes += b.length;
        }
        if (bytes > MAX_PENDING_BYTES || pendingRequests.size() > MAX_PENDING
                || pendingResponses.size() > MAX_PENDING) {
            abandon();
        }
    }

    private void tryParseResponses(boolean closeDelimited) {
        while (!stopped) {
            byte[] buf = responseBuffer.array();
            int len = responseBuffer.length();
            if (len == 0 || (len < 12 && !closeDelimited)) {
                return;
            }
            HeaderInfo info = parseHeaders(buf, len, false);
            if (info == null) {
                if (closeDelimited) {
                    responseBuffer.clear();
                } else if (indexOf(buf, len, HEADER_END, 0) >= 0 || len > MAX_HEADER_SIZE) {
                    abandon();
                }
                return;
            }
            if (info.statusCode >= 100 && info.statusCode < 200 && info.statusCode != 101) {
                responseBuffer.removePrefix(info.bodyStart);
                continue;
            }
            boolean headResponse = !pendingRequests.isEmpty()
                    && isHeadRequest(pendingRequests.peekFirst());
            boolean noBody = headResponse || info.statusCode == 204 || info.statusCode == 304
                    || info.statusCode == 101;
            byte[] complete;
            long end;
            if (noBody) {
                end = info.bodyStart;
                complete = Arrays.copyOf(buf, info.bodyStart);
            } else if (info.chunked) {
                int chunkedEnd = findChunkedEnd(buf, len, info.bodyStart);
                if (chunkedEnd < 0) {
                    if (!closeDelimited) {
                        return;
                    }
                    chunkedEnd = len;
                }
                end = chunkedEnd;
                complete = dechunk(buf, chunkedEnd, info.bodyStart);
            } else if (info.contentLength >= 0) {
                end = info.bodyStart + info.contentLength;
                if (end > MAX_HTTP_SIZE) {
                    skipResponseBytes = Math.max(0, end - len);
                    responseBuffer.removePrefix((int) Math.min(end, len));
                    queueResponse(DROPPED);
                    continue;
                }
                if (len < end) {
                    if (!closeDelimited) {
                        return;
                    }
                    end = len;
                }
                complete = Arrays.copyOf(buf, (int) end);
            } else if (closeDelimited) {
                end = len;
                complete = Arrays.copyOf(buf, len);
            } else {
                return; // wait for more data or stream close
            }
            responseBuffer.removePrefix((int) end);
            queueResponse(complete);
            closeDelimited = false; // remaining data (if any) has no close delimiter
        }
    }

    /**
     * Removes the chunk framing. ZAP decodes only the content encoding, so the body must not keep
     * the chunk size lines.
     */
    private static byte[] dechunk(byte[] buf, int len, int bodyStart) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        int p = bodyStart;
        while (p < len) {
            int lineEnd = indexOf(buf, len, CRLF, p);
            if (lineEnd < 0) {
                break;
            }
            String sizeLine = new String(buf, p, lineEnd - p, StandardCharsets.US_ASCII);
            int semi = sizeLine.indexOf(';');
            long size;
            try {
                size = Long.parseLong(
                        (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim(), 16);
            } catch (NumberFormatException e) {
                break;
            }
            if (size <= 0) {
                break;
            }
            p = lineEnd + 2;
            int take = (int) Math.min(size, len - p);
            body.write(buf, p, take);
            p += take + 2;
        }
        String[] lines = new String(buf, 0, bodyStart - 4, StandardCharsets.ISO_8859_1)
                .split("\r\n");
        StringBuilder head = new StringBuilder(lines[0]).append("\r\n");
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            String name = colon > 0
                    ? lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT) : "";
            if ("content-length".equals(name)) {
                continue;
            }
            if ("transfer-encoding".equals(name)) {
                // Keep other codings. Remove only "chunked".
                String rest = lines[i].substring(colon + 1)
                        .replaceAll("(?i),?\\s*chunked", "").trim();
                if (!rest.isEmpty()) {
                    head.append("Transfer-Encoding: ").append(rest).append("\r\n");
                }
                continue;
            }
            head.append(lines[i]).append("\r\n");
        }
        head.append("Content-Length: ").append(body.size()).append("\r\n\r\n");
        byte[] headBytes = head.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = Arrays.copyOf(headBytes, headBytes.length + body.size());
        System.arraycopy(body.toByteArray(), 0, out, headBytes.length, body.size());
        return out;
    }

    /** Accepts any method token, for example PROPFIND. The token must be upper case. */
    private static boolean isPotentialRequestStart(byte[] data, int offset, int length) {
        for (int i = 0; i < length && i <= MAX_METHOD_LENGTH; i++) {
            byte c = data[offset + i];
            if (c == ' ') {
                return i > 0;
            }
            if (!((c >= 'A' && c <= 'Z') || (c == '-' && i > 0))) {
                return false;
            }
        }
        return length <= MAX_METHOD_LENGTH;
    }

    private static boolean isPotentialResponseStart(byte[] data, int offset, int length) {
        int compare = Math.min(length, HTTP_PREFIX.length);
        for (int i = 0; i < compare; i++) {
            if (data[offset + i] != HTTP_PREFIX[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean isHeadRequest(byte[] request) {
        if (request == null || request.length < 4) {
            return false;
        }
        return request[0] == 'H' && request[1] == 'E' && request[2] == 'A' && request[3] == 'D'
                && request.length > 4 && request[4] == ' ';
    }

    private void pairAvailable() {
        while (!stopped && !pendingRequests.isEmpty() && !pendingResponses.isEmpty()) {
            byte[] request = pendingRequests.pollFirst();
            byte[] response = pendingResponses.pollFirst();
            if (request != DROPPED && response != DROPPED) {
                try {
                    listener.onExchange(request, response);
                } catch (RuntimeException e) {
                    LOGGER.debug("HTTP exchange listener failed", e);
                }
            }
        }
    }

    private static HeaderInfo parseHeaders(byte[] buf, int len, boolean request) {
        int headerEnd = indexOf(buf, len, HEADER_END, 0);
        if (headerEnd < 0) {
            return null;
        }
        String headerText = new String(buf, 0, headerEnd, StandardCharsets.ISO_8859_1);
        String[] lines = headerText.split("\r\n");
        if (lines.length == 0) {
            return null;
        }
        String firstLine = lines[0];
        HeaderInfo info = new HeaderInfo();
        info.bodyStart = headerEnd + 4;
        if (request) {
            String[] parts = firstLine.split(" ");
            if (parts.length < 3 || !parts[2].startsWith("HTTP/1.")) {
                return null;
            }
            info.method = parts[0].toUpperCase(Locale.ROOT);
            info.target = parts[1];
        } else {
            String[] parts = firstLine.split(" ", 3);
            if (parts.length < 2 || !parts[0].startsWith("HTTP/")) {
                return null;
            }
            try {
                info.statusCode = Integer.parseInt(parts[1]);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        info.contentLength = -1;
        info.chunked = false;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            if ("content-length".equals(name)) {
                try {
                    info.contentLength = Long.parseLong(value);
                } catch (NumberFormatException e) {
                    return null;
                }
                if (info.contentLength < 0) {
                    return null;
                }
            } else if ("transfer-encoding".equals(name)
                    && value.toLowerCase(Locale.ROOT).contains("chunked")) {
                info.chunked = true;
            }
        }
        if (info.chunked) {
            info.contentLength = -1;
        }
        return info;
    }

    private static int findChunkedEnd(byte[] buf, int len, int bodyStart) {
        int p = bodyStart;
        while (true) {
            int lineEnd = indexOf(buf, len, new byte[] {'\r', '\n'}, p);
            if (lineEnd < 0) {
                return -1;
            }
            String sizeLine = new String(buf, p, lineEnd - p, StandardCharsets.US_ASCII).trim();
            int semi = sizeLine.indexOf(';');
            if (semi >= 0) {
                sizeLine = sizeLine.substring(0, semi);
            }
            long chunkSize;
            try {
                chunkSize = Long.parseLong(sizeLine, 16);
            } catch (NumberFormatException e) {
                return -1;
            }
            if (chunkSize < 0 || chunkSize > MAX_HTTP_SIZE) {
                return -1;
            }
            p = lineEnd + 2;
            if (chunkSize == 0) {
                // Trailer section: zero or more header lines followed by an empty line.
                while (true) {
                    int trailerEnd = indexOf(buf, len, new byte[] {'\r', '\n'}, p);
                    if (trailerEnd < 0) {
                        return -1;
                    }
                    if (trailerEnd == p) {
                        return p + 2;
                    }
                    p = trailerEnd + 2;
                }
            }
            if ((long) p + chunkSize + 2 > len) {
                return -1;
            }
            p += (int) chunkSize;
            if (buf[p] != '\r' || buf[p + 1] != '\n') {
                return -1;
            }
            p += 2;
        }
    }

    private static int indexOf(byte[] data, int length, byte[] pattern, int from) {
        int patternLength = pattern.length;
        if (patternLength == 0) {
            return from;
        }
        outer:
        for (int i = Math.max(0, from); i <= length - patternLength; i++) {
            for (int j = 0; j < patternLength; j++) {
                if (data[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static final class HeaderInfo {
        int bodyStart;
        long contentLength = -1;
        boolean chunked;
        int statusCode;
        String method = "";
        String target = "";
    }

    private static final class MutableBuffer {
        private byte[] data = new byte[256];
        private int length;

        byte[] array() {
            return data;
        }

        int length() {
            return length;
        }

        boolean appendBounded(byte[] src, int offset, int len, int maxSize) {
            if ((long) length + len > maxSize) {
                LOGGER.debug("HTTP buffer exceeded max size ({} bytes), clearing", maxSize);
                clear();
                return false;
            }
            int required = length + len;
            if (required > data.length) {
                int next = Math.max(data.length * 2, required);
                data = Arrays.copyOf(data, Math.min(next, maxSize));
                if (required > data.length) {
                    data = Arrays.copyOf(data, required);
                }
            }
            System.arraycopy(src, offset, data, length, len);
            length += len;
            return true;
        }

        void removePrefix(int count) {
            if (count <= 0) {
                return;
            }
            if (count >= length) {
                length = 0;
                return;
            }
            System.arraycopy(data, count, data, 0, length - count);
            length -= count;
        }

        void clear() {
            length = 0;
        }
    }
}
