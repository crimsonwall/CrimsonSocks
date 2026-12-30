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

import io.netty.channel.Channel;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongConsumer;

/**
 * Per-connection model tracking metadata, byte counts, raw capture buffers, HTTP exchanges and
 * state for a single proxied TCP stream.
 */
public class StreamSession {

    public enum State {
        CONNECTING,
        ACTIVE,
        CLOSED,
        ERROR
    }

    public enum Mode {
        PASS_THROUGH,
        INSPECT,
        INSPECT_TLS
    }

    /** One reassembled HTTP request/response pair (bounded copy kept for the UI). */
    public static final class HttpExchange {
        private static final int MAX_STORED_BYTES = 256 * 1024;
        private final byte[] request;
        private final byte[] response;
        private final String summary;
        private final Instant time;
        private final int historyId;

        HttpExchange(byte[] request, byte[] response, String summary, int historyId) {
            this.request = copyBounded(request, MAX_STORED_BYTES);
            this.response = copyBounded(response, MAX_STORED_BYTES);
            this.summary = summary == null ? "" : summary;
            this.time = Instant.now();
            this.historyId = historyId;
        }

        private static byte[] copyBounded(byte[] data, int max) {
            if (data == null) {
                return new byte[0];
            }
            if (data.length <= max) {
                return Arrays.copyOf(data, data.length);
            }
            return Arrays.copyOf(data, max);
        }

        public byte[] getRequest() {
            return request.clone();
        }

        public byte[] getResponse() {
            return response.clone();
        }

        public String getSummary() {
            return summary;
        }

        public Instant getTime() {
            return time;
        }

        /** ZAP History ID for this exchange, or <= 0 if not published to History. */
        public int getHistoryId() {
            return historyId;
        }

        public String getRequestText() {
            return new String(request, StandardCharsets.ISO_8859_1);
        }

        public String getResponseText() {
            return new String(response, StandardCharsets.ISO_8859_1);
        }
    }

    /** One reassembled WebSocket data message or control frame. */
    public static final class WebSocketMessage {
        private static final int MAX_STORED_BYTES = 256 * 1024;
        private final Instant time;
        private final boolean clientToServer;
        private final String type;
        private final boolean control;
        private final byte[] payload;
        private final int originalSize;

        WebSocketMessage(boolean clientToServer, String type, byte[] payload, boolean control) {
            this.time = Instant.now();
            this.clientToServer = clientToServer;
            this.type = type == null ? "Unknown" : type;
            this.control = control;
            this.originalSize = payload == null ? 0 : payload.length;
            if (payload == null) {
                this.payload = new byte[0];
            } else if (payload.length <= MAX_STORED_BYTES) {
                this.payload = Arrays.copyOf(payload, payload.length);
            } else {
                this.payload = Arrays.copyOf(payload, MAX_STORED_BYTES);
            }
        }

        public Instant getTime() {
            return time;
        }

        public boolean isClientToServer() {
            return clientToServer;
        }

        public String getType() {
            return type;
        }

        public boolean isControl() {
            return control;
        }

        public int getOriginalSize() {
            return originalSize;
        }

        public byte[] getPayload() {
            return payload.clone();
        }

        public String getPayloadText() {
            return new String(payload, StandardCharsets.UTF_8);
        }
    }

    /** Recorded capture chunk boundary and timestamp for wire-faithful PCAP export. */
    public static final class CaptureChunk {
        private final Instant time;
        private final boolean clientToServer;
        private final byte[] data;

        CaptureChunk(Instant time, boolean clientToServer, byte[] data) {
            this.time = time;
            this.clientToServer = clientToServer;
            this.data = data;
        }

        public Instant getTime() {
            return time;
        }

        public boolean isClientToServer() {
            return clientToServer;
        }

        public byte[] getData() {
            return data;
        }
    }

    /** Recorded UDP datagram for capture/PCAP. */
    public static final class UdpDatagram {
        private final Instant time;
        private final boolean clientToServer;
        private final InetSocketAddress clientAddress;
        private final InetSocketAddress remoteAddress;
        private final byte[] payload;

        UdpDatagram(Instant time, boolean clientToServer, InetSocketAddress clientAddress,
                InetSocketAddress remoteAddress, byte[] payload) {
            this.time = time;
            this.clientToServer = clientToServer;
            this.clientAddress = clientAddress;
            this.remoteAddress = remoteAddress;
            this.payload = payload;
        }

        public Instant getTime() {
            return time;
        }

        public boolean isClientToServer() {
            return clientToServer;
        }

        public InetSocketAddress getClientAddress() {
            return clientAddress;
        }

        public InetSocketAddress getRemoteAddress() {
            return remoteAddress;
        }

        public byte[] getPayload() {
            return payload;
        }
    }

    private static final AtomicLong ID_GENERATOR = new AtomicLong(0);

    private final long id;
    private final Instant startTime;
    private final InetSocketAddress source;
    private final InetSocketAddress target;
    private final AtomicReference<State> state;
    private final AtomicLong bytesUp;
    private final AtomicLong bytesDown;
    private final AtomicBoolean closeNotified = new AtomicBoolean(false);
    private final List<HttpExchange> httpExchanges = new CopyOnWriteArrayList<>();
    private final List<WebSocketMessage> webSocketMessages = new CopyOnWriteArrayList<>();

    private volatile Mode mode;
    private volatile Instant endTime;
    private volatile String error;
    private volatile String matchedRule;
    private volatile InetSocketAddress resolvedTarget;
    private volatile String tlsSni;
    private volatile String tlsProtocol;
    private volatile String tlsCipher;
    private volatile String tlsCertSubject;
    private volatile String tlsAlpn;
    private volatile String detectedProtocol;
    private volatile String protocolDetails;
    private volatile String tlsPolicy = "DEFAULT";
    private volatile String egressRoute = "";
    private volatile String ruleRoute = "";
    private final List<CaptureChunk> captureChunks = new CopyOnWriteArrayList<>();
    private final List<UdpDatagram> udpDatagrams = new CopyOnWriteArrayList<>();
    private volatile boolean udp;
    private volatile Channel clientChannel;
    private volatile Channel upstreamChannel;
    private volatile LongConsumer captureListener;

    private final CaptureBuffer captureUp;
    private final CaptureBuffer captureDown;
    private volatile int maxCaptureBytes;

    /**
     * Creates a new stream session.
     *
     * @param source client address
     * @param target destination address (may be unresolved)
     * @param mode routing mode
     * @param maxCaptureBytes maximum raw bytes captured per direction (0 = no capture)
     */
    public StreamSession(InetSocketAddress source, InetSocketAddress target, Mode mode,
            int maxCaptureBytes) {
        this.id = ID_GENERATOR.incrementAndGet();
        this.startTime = Instant.now();
        this.source = source;
        this.target = target;
        this.state = new AtomicReference<>(State.CONNECTING);
        this.mode = mode;
        this.bytesUp = new AtomicLong(0);
        this.bytesDown = new AtomicLong(0);
        this.maxCaptureBytes = maxCaptureBytes;
        this.captureUp = new CaptureBuffer(maxCaptureBytes, bytes -> notifyCaptured(bytes));
        this.captureDown = new CaptureBuffer(maxCaptureBytes, bytes -> notifyCaptured(bytes));
    }

    private void notifyCaptured(long delta) {
        LongConsumer listener = captureListener;
        if (listener != null && delta > 0) {
            listener.accept(delta);
        }
    }

    public void setCaptureListener(LongConsumer listener) {
        this.captureListener = listener;
    }

    public long getId() {
        return id;
    }

    public Instant getStartTime() {
        return startTime;
    }

    public Instant getEndTime() {
        return endTime;
    }

    public long getDurationMillis() {
        Instant end = endTime;
        return (end != null ? end : Instant.now()).toEpochMilli() - startTime.toEpochMilli();
    }

    public InetSocketAddress getSource() {
        return source;
    }

    public InetSocketAddress getTarget() {
        return target;
    }

    public InetSocketAddress getResolvedTarget() {
        return resolvedTarget;
    }

    public void setResolvedTarget(InetSocketAddress resolvedTarget) {
        this.resolvedTarget = resolvedTarget;
    }

    public State getState() {
        return state.get();
    }

    public boolean isTerminal() {
        State s = state.get();
        return s == State.CLOSED || s == State.ERROR;
    }

    /** Sets a non-terminal state (ACTIVE) only if currently CONNECTING. */
    public void setState(State newState) {
        if (newState == State.CONNECTING) {
            return;
        }
        if (newState == State.ACTIVE) {
            state.compareAndSet(State.CONNECTING, State.ACTIVE);
        }
    }

    /**
     * Transitions to a terminal state (CLOSED or ERROR) exactly once.
     *
     * @return {@code true} if this call performed the transition
     */
    public boolean finish(State terminal, String errorMessage) {
        if (terminal != State.CLOSED && terminal != State.ERROR) {
            throw new IllegalArgumentException("Terminal state required: " + terminal);
        }
        while (true) {
            State current = state.get();
            if (current == State.CLOSED || current == State.ERROR) {
                if (current != State.ERROR && errorMessage != null) {
                    // A close already happened before the late error; keep CLOSED.
                    return false;
                }
                return false;
            }
            if (state.compareAndSet(current, terminal)) {
                if (errorMessage != null) {
                    this.error = errorMessage;
                }
                if (this.endTime == null) {
                    this.endTime = Instant.now();
                }
                return true;
            }
        }
    }

    /** Returns true exactly once so listeners are not notified twice. */
    boolean markCloseNotified() {
        return closeNotified.compareAndSet(false, true);
    }

    public void setError(String error) {
        this.error = error;
        finish(State.ERROR, error);
    }

    public Mode getMode() {
        return mode;
    }

    public void setMode(Mode mode) {
        this.mode = mode;
    }

    public long getBytesUp() {
        return bytesUp.get();
    }

    public void addBytesUp(long count) {
        bytesUp.addAndGet(count);
    }

    public long getBytesDown() {
        return bytesDown.get();
    }

    public void addBytesDown(long count) {
        bytesDown.addAndGet(count);
    }

    public String getError() {
        return error;
    }

    public String getMatchedRule() {
        return matchedRule;
    }

    public void setMatchedRule(String matchedRule) {
        this.matchedRule = matchedRule;
    }

    public String getTlsSni() {
        return tlsSni;
    }

    public void setTlsSni(String tlsSni) {
        this.tlsSni = tlsSni;
    }

    public String getTlsProtocol() {
        return tlsProtocol;
    }

    public void setTlsProtocol(String tlsProtocol) {
        this.tlsProtocol = tlsProtocol;
    }

    public String getTlsCipher() {
        return tlsCipher;
    }

    public void setTlsCipher(String tlsCipher) {
        this.tlsCipher = tlsCipher;
    }

    public String getTlsCertSubject() {
        return tlsCertSubject;
    }

    public void setTlsCertSubject(String tlsCertSubject) {
        this.tlsCertSubject = tlsCertSubject;
    }

    public String getTlsAlpn() {
        return tlsAlpn;
    }

    public void setTlsAlpn(String tlsAlpn) {
        this.tlsAlpn = tlsAlpn;
    }

    public String getDetectedProtocol() {
        return detectedProtocol;
    }

    public void setDetectedProtocol(String detectedProtocol) {
        this.detectedProtocol = detectedProtocol;
    }

    public String getProtocolDetails() {
        return protocolDetails;
    }

    public void setProtocolDetails(String protocolDetails) {
        this.protocolDetails = protocolDetails;
    }

    public String getTlsPolicy() {
        return tlsPolicy;
    }

    public void setTlsPolicy(String tlsPolicy) {
        this.tlsPolicy = tlsPolicy == null ? "DEFAULT" : tlsPolicy;
    }

    public String getEgressRoute() {
        return egressRoute;
    }

    public void setEgressRoute(String egressRoute) {
        this.egressRoute = egressRoute == null ? "" : egressRoute;
    }

    public String getRuleRoute() {
        return ruleRoute;
    }

    public void setRuleRoute(String ruleRoute) {
        this.ruleRoute = ruleRoute == null ? "" : ruleRoute;
    }

    public boolean isUdp() {
        return udp;
    }

    public void setUdp(boolean udp) {
        this.udp = udp;
    }

    public List<CaptureChunk> getCaptureChunks() {
        return new ArrayList<>(captureChunks);
    }

    public void addCaptureChunk(boolean clientToServer, byte[] data, int offset, int length) {
        if (length <= 0) {
            return;
        }
        long stored = 0;
        for (CaptureChunk c : captureChunks) {
            stored += c.getData().length;
        }
        long limit = Math.max(65536L, (long) maxCaptureBytes * 2L);
        if (stored + length > limit || captureChunks.size() >= 10000) {
            return;
        }
        byte[] copy = new byte[length];
        System.arraycopy(data, offset, copy, 0, length);
        captureChunks.add(new CaptureChunk(Instant.now(), clientToServer, copy));
    }

    public List<UdpDatagram> getUdpDatagrams() {
        return new ArrayList<>(udpDatagrams);
    }

    public void addUdpDatagram(boolean clientToServer, InetSocketAddress clientAddress,
            InetSocketAddress remoteAddress, byte[] payload) {
        if (udpDatagrams.size() >= 2000 || payload == null) {
            return;
        }
        udpDatagrams.add(new UdpDatagram(Instant.now(), clientToServer, clientAddress,
                remoteAddress, Arrays.copyOf(payload, payload.length)));
    }

    public Channel getClientChannel() {
        return clientChannel;
    }

    public Channel getUpstreamChannel() {
        return upstreamChannel;
    }

    public void setChannels(Channel clientChannel, Channel upstreamChannel) {
        this.clientChannel = clientChannel;
        this.upstreamChannel = upstreamChannel;
    }

    /** Closes both underlying channels if present; safe to call from any thread. */
    public void closeChannels() {
        Channel c = clientChannel;
        Channel u = upstreamChannel;
        if (c != null) {
            c.close();
        }
        if (u != null) {
            u.close();
        }
    }

    public void captureUp(byte[] data, int offset, int length) {
        captureUp.append(data, offset, length);
    }

    public void captureDown(byte[] data, int offset, int length) {
        captureDown.append(data, offset, length);
    }

    public byte[] getCaptureUpBytes() {
        return captureUp.snapshot();
    }

    public byte[] getCaptureDownBytes() {
        return captureDown.snapshot();
    }

    public int getCaptureUpLength() {
        return captureUp.length();
    }

    public int getCaptureDownLength() {
        return captureDown.length();
    }

    public boolean isCaptureUpTruncated() {
        return captureUp.isTruncated();
    }

    public boolean isCaptureDownTruncated() {
        return captureDown.isTruncated();
    }

    /** Returns the raw bytes currently retained for both directions combined. */
    public long getCapturedBytesTotal() {
        return (long) captureUp.length() + captureDown.length();
    }

    public int getMaxCaptureBytes() {
        return maxCaptureBytes;
    }

    public void setMaxCaptureBytes(int maxCaptureBytes) {
        this.maxCaptureBytes = maxCaptureBytes;
        captureUp.setMaxBytes(maxCaptureBytes);
        captureDown.setMaxBytes(maxCaptureBytes);
    }

    public List<HttpExchange> getHttpExchanges() {
        return new ArrayList<>(httpExchanges);
    }

    public void addHttpExchange(byte[] request, byte[] response, String summary) {
        addHttpExchange(request, response, summary, -1);
    }

    public void addHttpExchange(byte[] request, byte[] response, String summary, int historyId) {
        if (httpExchanges.size() >= 100) {
            httpExchanges.remove(0);
        }
        httpExchanges.add(new HttpExchange(request, response, summary, historyId));
    }

    public void clearHttpExchanges() {
        httpExchanges.clear();
    }

    public List<WebSocketMessage> getWebSocketMessages() {
        return new ArrayList<>(webSocketMessages);
    }

    public void addWebSocketMessage(boolean clientToServer, String type, byte[] payload,
            boolean control) {
        if (webSocketMessages.size() >= 500) {
            webSocketMessages.remove(0);
        }
        webSocketMessages.add(new WebSocketMessage(clientToServer, type, payload, control));
    }

    /** Returns a display string for the target host:port. */
    public String getTargetString() {
        return formatAddress(target);
    }

    public String getSourceString() {
        return formatAddress(source);
    }

    public String getResolvedTargetString() {
        return resolvedTarget != null ? formatAddress(resolvedTarget) : "";
    }

    public static String formatAddress(InetSocketAddress address) {
        if (address == null) {
            return "?";
        }
        String host = address.getHostString();
        if (host == null) {
            host = "?";
        }
        if (host.indexOf(':') >= 0 && !host.startsWith("[")) {
            return "[" + host + "]:" + address.getPort();
        }
        return host + ":" + address.getPort();
    }

    /**
     * Bounded raw-byte capture buffer with a callback for bytes actually retained. The callback is
     * invoked outside the internal lock.
     */
    private static final class CaptureBuffer {
        private byte[] data = new byte[0];
        private int length;
        private int maxBytes;
        private volatile boolean truncated;
        private final LongConsumer onRetained;

        CaptureBuffer(int maxBytes, LongConsumer onRetained) {
            this.maxBytes = Math.max(0, maxBytes);
            this.onRetained = onRetained;
        }

        synchronized void setMaxBytes(int newMax) {
            this.maxBytes = Math.max(0, newMax);
        }

        synchronized int length() {
            return length;
        }

        synchronized boolean isTruncated() {
            return truncated;
        }

        synchronized byte[] snapshot() {
            return Arrays.copyOf(data, length);
        }

        void append(byte[] src, int offset, int len) {
            long retained = 0;
            synchronized (this) {
                if (len <= 0) {
                    return;
                }
                if (maxBytes <= 0 || length >= maxBytes) {
                    truncated = true;
                    return;
                }
                int room = maxBytes - length;
                int toCopy = Math.min(len, room);
                ensureCapacity(length + toCopy);
                System.arraycopy(src, offset, data, length, toCopy);
                length += toCopy;
                retained = toCopy;
                if (toCopy < len) {
                    truncated = true;
                }
            }
            if (retained > 0) {
                onRetained.accept(retained);
            }
        }

        private void ensureCapacity(int required) {
            if (required <= data.length) {
                return;
            }
            int newCap = Math.max(1024, data.length == 0 ? 1024 : data.length * 2);
            while (newCap < required) {
                newCap = Math.min(Integer.MAX_VALUE - 8, newCap * 2);
            }
            newCap = Math.min(newCap, Math.max(required, maxBytes));
            data = Arrays.copyOf(data, newCap);
        }
    }
}
