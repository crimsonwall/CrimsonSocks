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

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http2.DefaultHttp2FrameReader;
import io.netty.handler.codec.http2.DefaultHttp2HeadersDecoder;
import io.netty.handler.codec.http2.Http2Exception;
import io.netty.handler.codec.http2.Http2Flags;
import io.netty.handler.codec.http2.Http2FrameListener;
import io.netty.handler.codec.http2.Http2FrameReader;
import io.netty.handler.codec.http2.Http2Headers;
import io.netty.handler.codec.http2.Http2Settings;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Reassembles HTTP/2 streams (decoded from plaintext HTTP/2 bytes after TLS ALPN negotiation or
 * cleartext h2) into HTTP/1.1-style request/response byte pairs compatible with
 * {@link HistoryPublisher}, the HTTP tab and HAR export. Uses Netty's frame reader and HPACK
 * decoder per direction to preserve the HPACK dynamic table.
 */
public class Http2Reassembler {

    private static final Logger LOGGER = LogManager.getLogger(Http2Reassembler.class);
    private static final int MAX_BODY_SIZE = 10 * 1024 * 1024;
    private static final int MAX_HEADER_LIST_SIZE = 256 * 1024;
    private static final int MAX_HEADER_TABLE_SIZE = 64 * 1024;
    private static final int MAX_FRAME_SIZE = 0xFFFFFF;
    private static final int MAX_STREAMS = 1000;
    private static final long MAX_BUFFERED_BYTES = 32L * 1024 * 1024;
    private static final byte[] CLIENT_PREFACE =
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    /** Receives reconstructed HTTP/1.1-style request and response byte pairs. */
    public interface ExchangeListener {
        void onExchange(byte[] request, byte[] response);
    }

    private final ExchangeListener listener;
    private final WebSocketReassembler.MessageListener webSocketListener;
    private final StreamDecoder requestDecoder;
    private final StreamDecoder responseDecoder;
    private final Map<Integer, ExchangeBuilder> streams = new HashMap<>();
    private final Map<Integer, WebSocketReassembler> wsStreams = new HashMap<>();
    private long bufferedBytes;
    private volatile boolean closed;

    public Http2Reassembler(ExchangeListener listener) {
        this(listener, null);
    }

    public Http2Reassembler(ExchangeListener listener,
            WebSocketReassembler.MessageListener webSocketListener) {
        this.listener = listener;
        this.webSocketListener = webSocketListener;
        this.requestDecoder = new StreamDecoder(true, this);
        this.responseDecoder = new StreamDecoder(false, this);
    }

    public synchronized void feedRequestBytes(byte[] data, int offset, int length) {
        if (closed || length <= 0) {
            return;
        }
        requestDecoder.feed(data, offset, length);
    }

    public synchronized void feedResponseBytes(byte[] data, int offset, int length) {
        if (closed || length <= 0) {
            return;
        }
        responseDecoder.feed(data, offset, length);
    }

    public synchronized void onStreamClosed() {
        closed = true;
        requestDecoder.close();
        responseDecoder.close();
        for (WebSocketReassembler ws : wsStreams.values()) {
            ws.onStreamClosed();
        }
        wsStreams.clear();
        streams.clear();
    }

    private synchronized void handleHeaders(boolean request, int streamId, Http2Headers headers,
            boolean endStream) {
        if (closed) {
            return;
        }
        ExchangeBuilder builder = streams.get(streamId);
        if (builder == null) {
            // Only a request opens a stream. This stops a server that sends unknown stream IDs.
            if (!request || headers.method() == null) {
                return;
            }
            if (streams.size() >= MAX_STREAMS) {
                drop(Collections.min(streams.keySet()));
            }
            builder = new ExchangeBuilder(streamId);
            streams.put(streamId, builder);
        }
        if (request) {
            if (headers.method() != null) {
                builder.method = headers.method().toString();
                builder.path = headers.path() != null ? headers.path().toString() : "/";
                builder.scheme = headers.scheme() != null ? headers.scheme().toString() : "https";
                builder.authority = headers.authority() != null
                        ? headers.authority().toString() : "";
                builder.requestHeaders = copyHeaders(headers);
                CharSequence protocol = headers.get(":protocol");
                if ("CONNECT".equalsIgnoreCase(builder.method) && protocol != null
                        && "websocket".equalsIgnoreCase(protocol.toString())) {
                    builder.webSocket = true;
                }
            } else {
                // Request trailers
                if (endStream) {
                    builder.requestEndStream = true;
                }
            }
            if (endStream && headers.method() != null) {
                builder.requestEndStream = true;
            }
        } else {
            CharSequence status = headers.status();
            if (status != null) {
                int code = parseStatus(status.toString());
                if (code >= 100 && code < 200 && code != 101) {
                    return; // ignore informational responses (100/103, etc.)
                }
                builder.responseStatus = code;
                builder.responseHeaders = copyHeaders(headers);
                builder.responseEndStream = endStream;
                if (builder.webSocket && code >= 200 && code < 300) {
                    builder.emitted = true;
                    drop(streamId);
                    WebSocketReassembler ws = new WebSocketReassembler(webSocketListener);
                    wsStreams.put(streamId, ws);
                    byte[] reqBytes = buildRequest(builder);
                    byte[] respBytes = buildResponse(builder);
                    if (reqBytes != null && respBytes != null) {
                        try {
                            listener.onExchange(reqBytes, respBytes);
                        } catch (RuntimeException e) {
                            LOGGER.debug("HTTP/2 WebSocket exchange listener failed", e);
                        }
                    }
                    if (endStream) {
                        ws.onStreamClosed();
                        wsStreams.remove(streamId);
                    }
                    return;
                }
            } else if (endStream) {
                // Response trailers (e.g. gRPC grpc-status/grpc-message)
                appendTrailers(builder.responseHeaders, headers);
                builder.responseEndStream = true;
            }
        }
        maybeEmit(builder);
    }

    private synchronized void handleData(boolean request, int streamId, byte[] data,
            boolean endStream) {
        if (closed) {
            return;
        }
        WebSocketReassembler ws = wsStreams.get(streamId);
        if (ws != null) {
            if (request) {
                ws.feedRequestBytes(data, 0, data.length);
            } else {
                ws.feedResponseBytes(data, 0, data.length);
            }
            if (endStream) {
                ws.onStreamClosed();
                wsStreams.remove(streamId);
            }
            return;
        }
        ExchangeBuilder builder = streams.get(streamId);
        if (builder == null) {
            return;
        }
        boolean fits = bufferedBytes + data.length <= MAX_BUFFERED_BYTES;
        if (request) {
            if (fits && builder.requestBody.size() + data.length <= MAX_BODY_SIZE) {
                builder.requestBody.write(data, 0, data.length);
                bufferedBytes += data.length;
            }
            if (endStream) {
                builder.requestEndStream = true;
            }
        } else {
            if (fits && builder.responseBody.size() + data.length <= MAX_BODY_SIZE) {
                builder.responseBody.write(data, 0, data.length);
                bufferedBytes += data.length;
            }
            if (endStream) {
                builder.responseEndStream = true;
            }
        }
        maybeEmit(builder);
    }

    /** Removes a stream and releases its share of the buffer limit. */
    private void drop(int streamId) {
        ExchangeBuilder builder = streams.remove(streamId);
        if (builder != null) {
            bufferedBytes -= builder.requestBody.size() + builder.responseBody.size();
        }
    }

    private synchronized void handleReset(int streamId) {
        drop(streamId);
        WebSocketReassembler ws = wsStreams.remove(streamId);
        if (ws != null) {
            ws.onStreamClosed();
        }
    }

    private void maybeEmit(ExchangeBuilder builder) {
        if (builder.emitted || !builder.requestEndStream || !builder.responseEndStream) {
            return;
        }
        builder.emitted = true;
        drop(builder.streamId);
        byte[] request = buildRequest(builder);
        byte[] response = buildResponse(builder);
        if (request != null && response != null) {
            try {
                listener.onExchange(request, response);
            } catch (RuntimeException e) {
                LOGGER.debug("HTTP/2 exchange listener failed", e);
            }
        }
    }

    private static List<String[]> copyHeaders(Http2Headers headers) {
        List<String[]> list = new ArrayList<>();
        for (Map.Entry<CharSequence, CharSequence> entry : headers) {
            String name = entry.getKey().toString();
            if (name.startsWith(":")) {
                continue;
            }
            list.add(new String[] {name, entry.getValue() != null ? entry.getValue().toString() : ""});
        }
        return list;
    }

    private static void appendTrailers(List<String[]> target, Http2Headers headers) {
        if (target == null) {
            return;
        }
        target.addAll(copyHeaders(headers));
    }

    private static int parseStatus(String value) {
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static byte[] buildRequest(ExchangeBuilder b) {
        String method = b.method != null ? b.method : "GET";
        String path = b.path != null && !b.path.isEmpty() ? b.path : "/";
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
        boolean hasHost = false;
        if (b.authority != null && !b.authority.isEmpty()) {
            sb.append("Host: ").append(b.authority).append("\r\n");
            hasHost = true;
        }
        if (b.requestHeaders != null) {
            for (String[] h : b.requestHeaders) {
                if ("host".equalsIgnoreCase(h[0])) {
                    if (!hasHost) {
                        sb.append("Host: ").append(h[1]).append("\r\n");
                        hasHost = true;
                    }
                    continue;
                }
                sb.append(h[0]).append(": ").append(h[1]).append("\r\n");
            }
        }
        sb.append("\r\n");
        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] body = b.requestBody.toByteArray();
        byte[] out = new byte[head.length + body.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(body, 0, out, head.length, body.length);
        return out;
    }

    private static byte[] buildResponse(ExchangeBuilder b) {
        int status = b.responseStatus > 0 ? b.responseStatus : 200;
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(status).append(' ')
                .append(reasonPhrase(status)).append("\r\n");
        if (b.responseHeaders != null) {
            for (String[] h : b.responseHeaders) {
                sb.append(h[0]).append(": ").append(h[1]).append("\r\n");
            }
        }
        sb.append("\r\n");
        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] body = b.responseBody.toByteArray();
        byte[] out = new byte[head.length + body.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(body, 0, out, head.length, body.length);
        return out;
    }

    private static String reasonPhrase(int status) {
        switch (status) {
            case 200: return "OK";
            case 201: return "Created";
            case 202: return "Accepted";
            case 204: return "No Content";
            case 206: return "Partial Content";
            case 301: return "Moved Permanently";
            case 302: return "Found";
            case 303: return "See Other";
            case 304: return "Not Modified";
            case 307: return "Temporary Redirect";
            case 308: return "Permanent Redirect";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 409: return "Conflict";
            case 429: return "Too Many Requests";
            case 500: return "Internal Server Error";
            case 502: return "Bad Gateway";
            case 503: return "Service Unavailable";
            case 504: return "Gateway Timeout";
            default: return "Status";
        }
    }

    private static final class ExchangeBuilder {
        final int streamId;
        String method;
        String path;
        String scheme;
        String authority = "";
        List<String[]> requestHeaders;
        final ByteArrayOutputStream requestBody = new ByteArrayOutputStream();
        boolean requestEndStream;
        int responseStatus;
        List<String[]> responseHeaders;
        final ByteArrayOutputStream responseBody = new ByteArrayOutputStream();
        boolean responseEndStream;
        boolean emitted;
        boolean webSocket;

        ExchangeBuilder(int streamId) {
            this.streamId = streamId;
        }
    }

    /** Buffers raw bytes, skips the client preface and emits complete frames to Netty's reader. */
    private static final class StreamDecoder implements Http2FrameListener {
        private final boolean requestDirection;
        private final Http2Reassembler owner;
        private final Http2FrameReader frameReader = createReader();
        private final EmbeddedChannel contextChannel =
                new EmbeddedChannel(new ChannelInboundHandlerAdapter());
        private byte[] data = new byte[0];
        private int length;
        private boolean prefaceChecked;
        private boolean broken;

        StreamDecoder(boolean requestDirection, Http2Reassembler owner) {
            this.requestDirection = requestDirection;
            this.owner = owner;
            this.prefaceChecked = !requestDirection;
        }

        /**
         * The reader accepts the largest sizes that a peer can negotiate. It only observes, so it
         * does not need to follow the SETTINGS exchange.
         */
        private static Http2FrameReader createReader() {
            DefaultHttp2HeadersDecoder headers =
                    new DefaultHttp2HeadersDecoder(false, MAX_HEADER_LIST_SIZE);
            DefaultHttp2FrameReader reader = new DefaultHttp2FrameReader(headers);
            try {
                headers.maxHeaderTableSize(MAX_HEADER_TABLE_SIZE);
                reader.configuration().frameSizePolicy().maxFrameSize(MAX_FRAME_SIZE);
            } catch (Http2Exception e) {
                LOGGER.debug("Could not set HTTP/2 reader limits: {}", e.toString());
            }
            return reader;
        }

        synchronized void feed(byte[] source, int offset, int len) {
            if (broken || len <= 0) {
                return;
            }
            append(source, offset, len);
            if (!prefaceChecked) {
                if (length < CLIENT_PREFACE.length) {
                    return;
                }
                for (int i = 0; i < CLIENT_PREFACE.length; i++) {
                    if (data[i] != CLIENT_PREFACE[i]) {
                        broken = true;
                        length = 0;
                        return;
                    }
                }
                consume(CLIENT_PREFACE.length);
                prefaceChecked = true;
            }
            while (!broken && length >= 9) {
                int payloadLen = ((data[0] & 0xFF) << 16)
                        | ((data[1] & 0xFF) << 8) | (data[2] & 0xFF);
                if (payloadLen < 0 || payloadLen > 16 * 1024 * 1024) {
                    broken = true;
                    length = 0;
                    return;
                }
                int frameLen = 9 + payloadLen;
                if (length < frameLen) {
                    return;
                }
                byte[] frame = Arrays.copyOf(data, frameLen);
                consume(frameLen);
                ByteBuf buf = Unpooled.wrappedBuffer(frame);
                try {
                    frameReader.readFrame(contextChannel.pipeline().firstContext(), buf, this);
                } catch (Http2Exception | RuntimeException e) {
                    LOGGER.debug("HTTP/2 frame decode failed: {}", e.toString());
                    broken = true;
                    length = 0;
                    return;
                } finally {
                    buf.release();
                }
            }
        }

        void close() {
            broken = true;
            length = 0;
            try {
                frameReader.close();
            } catch (RuntimeException ignored) {
                // best effort
            }
            try {
                contextChannel.finishAndReleaseAll();
            } catch (RuntimeException ignored) {
                // best effort
            }
        }

        private void append(byte[] source, int offset, int len) {
            if (length + len > data.length) {
                int next = Math.max(data.length * 2, length + len);
                data = Arrays.copyOf(data, Math.max(next, 256));
            }
            System.arraycopy(source, offset, data, length, len);
            length += len;
        }

        private void consume(int count) {
            if (count >= length) {
                length = 0;
                return;
            }
            System.arraycopy(data, count, data, 0, length - count);
            length -= count;
        }

        @Override
        public int onDataRead(ChannelHandlerContext ctx, int streamId, ByteBuf dataBuf,
                int padding, boolean endOfStream) {
            byte[] bytes = new byte[dataBuf.readableBytes()];
            dataBuf.getBytes(dataBuf.readerIndex(), bytes);
            owner.handleData(requestDirection, streamId, bytes, endOfStream);
            return bytes.length + padding;
        }

        @Override
        public void onHeadersRead(ChannelHandlerContext ctx, int streamId, Http2Headers headers,
                int padding, boolean endOfStream) {
            owner.handleHeaders(requestDirection, streamId, headers, endOfStream);
        }

        @Override
        public void onHeadersRead(ChannelHandlerContext ctx, int streamId, Http2Headers headers,
                int streamDependency, short weight, boolean exclusive, int padding,
                boolean endOfStream) {
            owner.handleHeaders(requestDirection, streamId, headers, endOfStream);
        }

        @Override
        public void onPriorityRead(ChannelHandlerContext ctx, int streamId, int streamDependency,
                short weight, boolean exclusive) {
            // ignore
        }

        @Override
        public void onRstStreamRead(ChannelHandlerContext ctx, int streamId, long errorCode) {
            owner.handleReset(streamId);
        }

        @Override
        public void onSettingsAckRead(ChannelHandlerContext ctx) {
            // ignore
        }

        @Override
        public void onSettingsRead(ChannelHandlerContext ctx, Http2Settings settings) {
            // ignore
        }

        @Override
        public void onPingRead(ChannelHandlerContext ctx, long data) {
            // ignore
        }

        @Override
        public void onPingAckRead(ChannelHandlerContext ctx, long data) {
            // ignore
        }

        @Override
        public void onPushPromiseRead(ChannelHandlerContext ctx, int streamId, int promisedStreamId,
                Http2Headers headers, int padding) {
            // ignore
        }

        @Override
        public void onGoAwayRead(ChannelHandlerContext ctx, int lastStreamId, long errorCode,
                ByteBuf debugData) {
            // ignore
        }

        @Override
        public void onWindowUpdateRead(ChannelHandlerContext ctx, int streamId,
                int windowSizeIncrement) {
            // ignore
        }

        @Override
        public void onUnknownFrame(ChannelHandlerContext ctx, byte frameType, int streamId,
                Http2Flags flags, ByteBuf payload) {
            // ignore
        }
    }
}
