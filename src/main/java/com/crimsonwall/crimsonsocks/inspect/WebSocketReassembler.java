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
import java.util.Arrays;
import java.util.Locale;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Parses RFC 6455 WebSocket frames from plaintext streams after an HTTP Upgrade handshake,
 * unmasks client payloads and reassembles fragmented text/binary messages (control frames are
 * reported individually).
 */
public class WebSocketReassembler {

    private static final Logger LOGGER = LogManager.getLogger(WebSocketReassembler.class);
    private static final int MAX_MESSAGE_SIZE = 10 * 1024 * 1024;

    public static final int OPCODE_CONTINUATION = 0x0;
    public static final int OPCODE_TEXT = 0x1;
    public static final int OPCODE_BINARY = 0x2;
    public static final int OPCODE_CLOSE = 0x8;
    public static final int OPCODE_PING = 0x9;
    public static final int OPCODE_PONG = 0xA;

    /** Callback for reassembled data messages and complete control frames. */
    public interface MessageListener {
        void onMessage(boolean clientToServer, String type, byte[] payload, boolean control);
    }

    private final MessageListener listener;
    private final DirectionDecoder requestDecoder;
    private final DirectionDecoder responseDecoder;
    private volatile boolean closed;

    public WebSocketReassembler(MessageListener listener) {
        this.listener = listener;
        this.requestDecoder = new DirectionDecoder(true, this);
        this.responseDecoder = new DirectionDecoder(false, this);
    }

    /** Returns true if the HTTP exchange is a WebSocket upgrade request/response pair. */
    public static boolean isUpgrade(byte[] request, byte[] response) {
        if (request == null || response == null) {
            return false;
        }
        String req = new String(request, StandardCharsets.ISO_8859_1)
                .toLowerCase(Locale.ROOT);
        int reqHeaderEnd = req.indexOf("\r\n\r\n");
        String reqHeaders = reqHeaderEnd >= 0 ? req.substring(0, reqHeaderEnd) : req;
        if (!reqHeaders.contains("upgrade:") || !reqHeaders.contains("websocket")) {
            return false;
        }
        String resp = new String(response, StandardCharsets.ISO_8859_1);
        int lineEnd = resp.indexOf("\r\n");
        String statusLine = lineEnd >= 0 ? resp.substring(0, lineEnd) : resp;
        return statusLine.matches("(?i)^HTTP/\\d\\.\\d\\s+101(\\s.*)?$");
    }

    public synchronized void feedRequestBytes(byte[] data, int offset, int length) {
        if (!closed && length > 0) {
            requestDecoder.feed(data, offset, length);
        }
    }

    public synchronized void feedResponseBytes(byte[] data, int offset, int length) {
        if (!closed && length > 0) {
            responseDecoder.feed(data, offset, length);
        }
    }

    public synchronized void onStreamClosed() {
        closed = true;
        requestDecoder.reset();
        responseDecoder.reset();
    }

    private synchronized void emit(boolean clientToServer, boolean control, int opcode,
            byte[] payload) {
        if (closed) {
            return;
        }
        String type;
        switch (opcode) {
            case OPCODE_TEXT:
                type = "Text";
                break;
            case OPCODE_BINARY:
                type = "Binary";
                break;
            case OPCODE_CLOSE:
                type = "Close";
                break;
            case OPCODE_PING:
                type = "Ping";
                break;
            case OPCODE_PONG:
                type = "Pong";
                break;
            default:
                type = "Unknown(" + opcode + ")";
                break;
        }
        try {
            listener.onMessage(clientToServer, type, payload, control);
        } catch (RuntimeException e) {
            LOGGER.debug("WebSocket listener failed", e);
        }
    }

    private static final class DirectionDecoder {
        private final boolean clientToServer;
        private final WebSocketReassembler owner;
        private byte[] data = new byte[0];
        private int length;
        private int messageOpcode = -1;
        private final ByteArrayOutputStream messagePayload = new ByteArrayOutputStream();
        private boolean broken;

        DirectionDecoder(boolean clientToServer, WebSocketReassembler owner) {
            this.clientToServer = clientToServer;
            this.owner = owner;
        }

        synchronized void feed(byte[] source, int offset, int len) {
            if (broken || len <= 0) {
                return;
            }
            append(source, offset, len);
            while (!broken && length >= 2) {
                int b0 = data[0] & 0xFF;
                int b1 = data[1] & 0xFF;
                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long payloadLen = b1 & 0x7F;
                int pos = 2;
                if (payloadLen == 126) {
                    if (length < pos + 2) {
                        return;
                    }
                    payloadLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
                    pos += 2;
                } else if (payloadLen == 127) {
                    if (length < pos + 8) {
                        return;
                    }
                    payloadLen = 0;
                    for (int i = 0; i < 8; i++) {
                        payloadLen = (payloadLen << 8) | (data[pos + i] & 0xFF);
                    }
                    pos += 8;
                }
                if (payloadLen < 0 || payloadLen > MAX_MESSAGE_SIZE) {
                    broken = true;
                    length = 0;
                    return;
                }
                int maskLen = masked ? 4 : 0;
                long frameLenLong = pos + maskLen + payloadLen;
                if (frameLenLong > Integer.MAX_VALUE) {
                    broken = true;
                    length = 0;
                    return;
                }
                int frameLen = (int) frameLenLong;
                if (length < frameLen) {
                    return;
                }
                byte[] mask = null;
                if (masked) {
                    mask = Arrays.copyOfRange(data, pos, pos + 4);
                    pos += 4;
                }
                byte[] payload = Arrays.copyOfRange(data, pos, pos + (int) payloadLen);
                if (mask != null) {
                    for (int i = 0; i < payload.length; i++) {
                        payload[i] = (byte) (payload[i] ^ mask[i % 4]);
                    }
                }
                consume(frameLen);
                handleFrame(fin, opcode, payload);
            }
        }

        private void handleFrame(boolean fin, int opcode, byte[] payload) {
            if (opcode == OPCODE_CONTINUATION) {
                if (messageOpcode < 0) {
                    return;
                }
                appendMessagePayload(payload);
                if (fin) {
                    byte[] complete = messagePayload.toByteArray();
                    int op = messageOpcode;
                    resetMessage();
                    owner.emit(clientToServer, false, op, complete);
                }
                return;
            }
            if (opcode == OPCODE_TEXT || opcode == OPCODE_BINARY) {
                resetMessage();
                messageOpcode = opcode;
                appendMessagePayload(payload);
                if (fin) {
                    byte[] complete = messagePayload.toByteArray();
                    int op = messageOpcode;
                    resetMessage();
                    owner.emit(clientToServer, false, op, complete);
                }
                return;
            }
            // Control frames (ping/pong/close) are never fragmented and are reported immediately.
            if (opcode == OPCODE_CLOSE || opcode == OPCODE_PING || opcode == OPCODE_PONG) {
                owner.emit(clientToServer, true, opcode,
                        Arrays.copyOf(payload, Math.min(payload.length, MAX_MESSAGE_SIZE)));
            }
        }

        private void appendMessagePayload(byte[] payload) {
            if (messagePayload.size() + payload.length > MAX_MESSAGE_SIZE) {
                resetMessage();
                return;
            }
            messagePayload.write(payload, 0, payload.length);
        }

        private void resetMessage() {
            messageOpcode = -1;
            messagePayload.reset();
        }

        synchronized void reset() {
            broken = true;
            length = 0;
            resetMessage();
        }

        private void append(byte[] source, int offset, int len) {
            if (length + len > MAX_MESSAGE_SIZE * 2) {
                broken = true;
                length = 0;
                return;
            }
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
    }
}
