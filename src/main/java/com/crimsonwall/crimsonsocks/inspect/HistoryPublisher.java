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

import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.awt.EventQueue;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.view.View;

/**
 * Publishes reassembled HTTP request/response pairs into ZAP's History and Sites tree as proper
 * paired {@link HttpMessage}s with type {@link HistoryReference#TYPE_PROXIED}.
 */
public final class HistoryPublisher {

    private static final Logger LOGGER = LogManager.getLogger(HistoryPublisher.class);

    private HistoryPublisher() {
    }

    private static final int MAX_QUEUED_TASKS = 256;
    private static final long MAX_QUEUED_BYTES = 64L * 1024 * 1024;
    private static final AtomicLong QUEUED_BYTES = new AtomicLong();
    private static final BlockingQueue<Runnable> QUEUE =
            new LinkedBlockingQueue<>(MAX_QUEUED_TASKS);

    // One thread keeps the order and keeps database work off the UI and network threads.
    private static final ThreadPoolExecutor WORKER = createWorker();

    private static ThreadPoolExecutor createWorker() {
        ThreadPoolExecutor executor = new ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS, QUEUE,
                r -> {
                    Thread t = new Thread(r, "CrimsonSocks-History");
                    t.setDaemon(true);
                    return t;
                });
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    /** Publishes a complete request/response pair. Safe to call from Netty I/O threads. */
    public static void publish(byte[] requestBytes, byte[] responseBytes, String hostname,
            String scheme, StreamSession session) {
        publish(requestBytes, responseBytes, hostname, scheme, session, true, null);
    }

    /**
     * Publishes or records a complete request/response pair. When {@code publishToHistory} is
     * false the exchange is still recorded on the session (for the HTTP tab/HAR export) without
     * creating a ZAP History entry.
     *
     * @param done runs after the session holds the exchange; it can be {@code null}
     */
    public static void publish(byte[] requestBytes, byte[] responseBytes, String hostname,
            String scheme, StreamSession session, boolean publishToHistory, Runnable done) {
        if (requestBytes == null || requestBytes.length == 0
                || responseBytes == null || responseBytes.length == 0) {
            return;
        }
        long size = (long) requestBytes.length + responseBytes.length;
        if (QUEUED_BYTES.addAndGet(size) > MAX_QUEUED_BYTES) {
            QUEUED_BYTES.addAndGet(-size);
            LOGGER.warn("History queue is full. One HTTP exchange is not recorded.");
            return;
        }
        try {
            WORKER.execute(new Task(size, () -> {
                persist(requestBytes, responseBytes, hostname, scheme, session,
                        publishToHistory);
                if (done != null) {
                    done.run();
                }
            }));
        } catch (RejectedExecutionException e) {
            QUEUED_BYTES.addAndGet(-size);
            LOGGER.warn("History queue is full. One HTTP exchange is not recorded.");
        }
    }

    /** Drops the waiting exchanges, for example before the ZAP session changes. */
    public static void discardPending() {
        List<Runnable> pending = new ArrayList<>();
        QUEUE.drainTo(pending);
        for (Runnable task : pending) {
            if (task instanceof Task) {
                QUEUED_BYTES.addAndGet(-((Task) task).size);
            }
        }
    }

    /** One queued exchange with its byte count. */
    private static final class Task implements Runnable {
        private final long size;
        private final Runnable work;

        Task(long size, Runnable work) {
            this.size = size;
            this.work = work;
        }

        @Override
        public void run() {
            try {
                work.run();
            } finally {
                QUEUED_BYTES.addAndGet(-size);
            }
        }
    }

    private static void persist(byte[] requestBytes, byte[] responseBytes, String hostname,
            String scheme, StreamSession session, boolean publishToHistory) {
        try {
            HttpMessage msg = buildMessage(requestBytes, responseBytes, hostname, scheme);
            if (msg == null) {
                return;
            }
            int historyId = -1;
            if (publishToHistory) {
                Session zapSession = Model.getSingleton().getSession();
                if (zapSession != null) {
                    HistoryReference historyRef = new HistoryReference(
                            zapSession, HistoryReference.TYPE_PROXIED, msg);
                    msg.setHistoryRef(historyRef);
                    historyId = historyRef.getHistoryId();
                    Runnable show = () -> show(zapSession, historyRef, msg);
                    // Only the Sites tree and History tab update belong to the UI thread.
                    if (View.isInitialised()) {
                        EventQueue.invokeLater(show);
                    } else {
                        show.run();
                    }
                }
            }
            if (session != null) {
                String summary = summarize(msg);
                session.addHttpExchange(requestBytes, responseBytes, summary, historyId);
            }
        } catch (Exception e) {
            LOGGER.debug("Failed to process HTTP exchange: {}", e.getMessage());
        }
    }

    private static void show(Session zapSession, HistoryReference historyRef, HttpMessage msg) {
        try {
            zapSession.getSiteTree().addPath(historyRef, msg);
            ExtensionHistory history = Control.getSingleton()
                    .getExtensionLoader().getExtension(ExtensionHistory.class);
            if (history != null) {
                history.addHistory(historyRef);
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Failed to show HTTP exchange: {}", e.getMessage());
        }
    }

    private static HttpMessage buildMessage(byte[] requestBytes, byte[] responseBytes,
            String hostname, String scheme) throws HttpMalformedHeaderException {
        int reqHeaderEnd = indexOf(requestBytes, "\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        int respHeaderEnd = indexOf(responseBytes, "\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        if (reqHeaderEnd < 0 || respHeaderEnd < 0) {
            return null;
        }
        String reqHeaderText = new String(requestBytes, 0, reqHeaderEnd, StandardCharsets.ISO_8859_1);
        String respHeaderText = new String(responseBytes, 0, respHeaderEnd, StandardCharsets.ISO_8859_1);

        int firstLineEnd = reqHeaderText.indexOf("\r\n");
        String requestLine = firstLineEnd >= 0 ? reqHeaderText.substring(0, firstLineEnd) : reqHeaderText;
        String restHeaders = firstLineEnd >= 0 ? reqHeaderText.substring(firstLineEnd) : "";
        String[] parts = requestLine.split(" ");
        if (parts.length < 3) {
            return null;
        }
        String method = parts[0];
        String target = parts[1];
        String version = parts[2];
        String hostHeader = extractHeader(restHeaders, "host");
        if (hostHeader == null || hostHeader.isEmpty()) {
            hostHeader = hostname != null ? hostname : "unknown";
        }

        String absoluteTarget = target;
        if (target.startsWith("/")) {
            absoluteTarget = scheme + "://" + hostHeader + target;
        } else if (!target.startsWith("http://") && !target.startsWith("https://")) {
            absoluteTarget = scheme + "://" + target + "/";
        }

        String normalizedReqHeader = method + " " + absoluteTarget + " " + version
                + restHeaders + "\r\n";
        byte[] reqBody = new byte[requestBytes.length - (reqHeaderEnd + 4)];
        System.arraycopy(requestBytes, reqHeaderEnd + 4, reqBody, 0, reqBody.length);
        byte[] respBody = new byte[responseBytes.length - (respHeaderEnd + 4)];
        System.arraycopy(responseBytes, respHeaderEnd + 4, respBody, 0, respBody.length);

        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(normalizedReqHeader);
        if (reqBody.length > 0) {
            msg.setRequestBody(reqBody);
        }
        msg.setResponseHeader(respHeaderText + "\r\n");
        if (respBody.length > 0) {
            msg.setResponseBody(respBody);
        }
        return msg;
    }

    private static String extractHeader(String headers, String name) {
        String lowerName = name.toLowerCase(Locale.ROOT);
        String[] lines = headers.split("\r\n");
        for (String line : lines) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().toLowerCase(Locale.ROOT)
                    .equals(lowerName)) {
                return line.substring(colon + 1).trim();
            }
        }
        return null;
    }

    private static String summarize(HttpMessage msg) {
        try {
            return msg.getRequestHeader().getMethod() + " "
                    + msg.getRequestHeader().getURI().toString() + " -> "
                    + msg.getResponseHeader().getStatusCode()
                    + " (" + msg.getRequestHeader().getContentLength() + " B request, "
                    + msg.getResponseHeader().getContentLength() + " B response)";
        } catch (Exception e) {
            return "HTTP exchange";
        }
    }

    private static int indexOf(byte[] data, byte[] pattern) {
        outer:
        for (int i = 0; i <= data.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (data[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
