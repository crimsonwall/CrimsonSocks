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

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.config.HostRule;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.util.concurrent.DefaultThreadFactory;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Netty-based SOCKS5 proxy server. Owns the server lifecycle and the thread-safe session history
 * store used by both the UI and the ZAP API (including headless runs).
 */
public class SocksServer {

    private static final Logger LOGGER = LogManager.getLogger(SocksServer.class);

    /** Routing decision for a CONNECT request. */
    public static final class Routing {
        private final StreamSession.Mode mode;
        private final String ruleName;
        private final String tlsMode;
        private final String route;

        Routing(StreamSession.Mode mode, String ruleName, String tlsMode, String route) {
            this.mode = mode;
            this.ruleName = ruleName;
            this.tlsMode = tlsMode == null ? com.crimsonwall.crimsonsocks.config.HostRule.TLS_DEFAULT : tlsMode;
            this.route = route == null ? "" : route;
        }

        public StreamSession.Mode getMode() {
            return mode;
        }

        public String getRuleName() {
            return ruleName;
        }

        public String getTlsMode() {
            return tlsMode;
        }

        public String getRoute() {
            return route;
        }
    }

    private volatile EventLoopGroup bossGroup;
    private volatile EventLoopGroup workerGroup;
    private volatile Channel serverChannel;
    private volatile ExecutorService resolverExecutor;
    private volatile ExecutorService udpExecutor;
    private volatile String lastError;
    // Settings that the running server was started with.
    private volatile String startedAddress;
    private volatile int startedPort;

    private final CrimsonSocksParam param;
    private volatile List<HostRule> hostRules = Collections.emptyList();
    private final CopyOnWriteArrayList<SessionListener> listeners = new CopyOnWriteArrayList<>();

    /** Retained sessions (active and closed), keyed by session ID. */
    private final ConcurrentMap<Long, StreamSession> sessions = new ConcurrentHashMap<>();
    private final AtomicLong retainedCaptureBytes = new AtomicLong(0);
    // Only one thread at a time removes data from active sessions.
    private final Object shedLock = new Object();

    public SocksServer(CrimsonSocksParam param) {
        this.param = param;
    }

    public void setSessionListener(SessionListener listener) {
        listeners.clear();
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public void addSessionListener(SessionListener listener) {
        if (listener != null && !listeners.contains(listener)) {
            listeners.add(listener);
        }
    }

    public void removeSessionListener(SessionListener listener) {
        listeners.remove(listener);
    }

    /**
     * Sets the host rules for routing decisions. Defensive copies are stored so later UI edits
     * cannot mutate live routing state.
     */
    public void setHostRules(List<HostRule> rules) {
        List<HostRule> copies = new ArrayList<>();
        if (rules != null) {
            for (HostRule rule : rules) {
                copies.add(rule.copy());
            }
        }
        this.hostRules = Collections.unmodifiableList(copies);
    }

    /**
     * Starts the SOCKS5 server. Idempotent.
     *
     * @throws Exception if the server cannot bind
     */
    public synchronized void start() throws Exception {
        if (isRunning()) {
            enforceListenerAuth();
            LOGGER.debug("SOCKS server already running on {}", getListenAddress());
            return;
        }

        requireSafeBind();

        EventLoopGroup boss = new NioEventLoopGroup(1, new DefaultThreadFactory("CrimsonSocks-Boss"));
        int workerThreads = Math.max(2, Math.min(4, Runtime.getRuntime().availableProcessors()));
        EventLoopGroup worker =
                new NioEventLoopGroup(workerThreads, new DefaultThreadFactory("CrimsonSocks-Worker"));

        try {
            ServerBootstrap bootstrap = new ServerBootstrap();
            bootstrap.group(boss, worker)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new SocksChannelInitializer(param, this))
                    .childOption(ChannelOption.SO_KEEPALIVE, true)
                    .childOption(ChannelOption.TCP_NODELAY, true)
                    .childOption(ChannelOption.AUTO_READ, true)
                    .childOption(ChannelOption.ALLOW_HALF_CLOSURE, true)
                    .option(ChannelOption.SO_BACKLOG, 128);

            ChannelFuture future = bootstrap.bind(param.getBindAddress(), param.getPort()).sync();
            bossGroup = boss;
            workerGroup = worker;
            serverChannel = future.channel();
            startedAddress = param.getBindAddress();
            startedPort = param.getPort();
            lastError = null;

            LOGGER.info("Crimson Socks SOCKS5 server started on {}:{}", param.getBindAddress(),
                    param.getPort());
        } catch (Exception e) {
            lastError = describeBindError(e);
            futureCleanup(boss, worker);
            throw e instanceof Exception ? (Exception) e : new Exception(e);
        }
    }

    /**
     * Refuses an open proxy. The Options panel checks this too, but automation plans and profiles do
     * not use the panel.
     */
    private void requireSafeBind() {
        boolean loopback;
        try {
            loopback = InetAddress.getByName(param.getBindAddress()).isLoopbackAddress();
        } catch (UnknownHostException e) {
            loopback = false;
        }
        if (!loopback && !hasAuthentication()) {
            lastError = "A non-loopback bind address needs authentication: "
                    + param.getBindAddress();
            throw new IllegalStateException(lastError);
        }
    }

    private boolean hasAuthentication() {
        return param.isAuthRequired() && !param.getAuthUsername().isEmpty()
                && !param.getAuthPassword().isEmpty();
    }

    /** True if a listener on this address accepts clients without authentication. */
    boolean isOpenProxy(InetSocketAddress listener) {
        return listener != null && listener.getAddress() != null
                && !listener.getAddress().isLoopbackAddress() && !hasAuthentication();
    }

    /**
     * Stops a running server that became an open proxy. It checks the address that the server
     * listens on, not the address in the settings.
     *
     * @throws IllegalStateException if the server was stopped
     */
    public synchronized void enforceListenerAuth() {
        InetSocketAddress listener = getListenAddress();
        if (isOpenProxy(listener)) {
            stop();
            lastError = "Server stopped: a non-loopback listener needs authentication: "
                    + listener.getHostString();
            LOGGER.warn(lastError);
            throw new IllegalStateException(lastError);
        }
    }

    private String describeBindError(Throwable e) {
        Throwable cause = e;
        while (cause.getCause() != null && cause.getCause() != cause) {
            cause = cause.getCause();
        }
        String msg = cause.getMessage();
        String lower = msg == null ? "" : msg.toLowerCase(Locale.ROOT);
        try {
            if (lower.contains("address already in use") || lower.contains("bind failed")) {
                return org.parosproxy.paros.Constant.messages.getString(
                        "crimsonsocks.bind.error.inUse", param.getBindAddress(), param.getPort());
            }
            if (lower.contains("permission denied") || lower.contains("access denied")) {
                return org.parosproxy.paros.Constant.messages.getString(
                        "crimsonsocks.bind.error.permission", param.getPort());
            }
        } catch (RuntimeException ignored) {
            // message bundle unavailable (e.g. unit/integration harness)
        }
        return msg != null && !msg.isEmpty() ? msg : cause.getClass().getSimpleName();
    }

    private static void futureCleanup(EventLoopGroup boss, EventLoopGroup worker) {
        try {
            worker.shutdownGracefully(0, 1, TimeUnit.SECONDS).awaitUninterruptibly(1500);
        } catch (RuntimeException ignored) {
            // best effort
        }
        try {
            boss.shutdownGracefully(0, 1, TimeUnit.SECONDS).awaitUninterruptibly(1500);
        } catch (RuntimeException ignored) {
            // best effort
        }
    }

    /** Stops the SOCKS5 server. Idempotent. */
    public synchronized void stop() {
        Channel channel = serverChannel;
        serverChannel = null;
        if (channel != null) {
            try {
                channel.close().syncUninterruptibly();
            } catch (RuntimeException e) {
                LOGGER.debug("Error closing server channel", e);
            }
        }

        // Deterministically close active sessions and update their state.
        for (StreamSession session : sessions.values()) {
            if (!session.isTerminal()) {
                session.closeChannels();
                finishSession(session, StreamSession.State.CLOSED, null);
            }
        }

        EventLoopGroup worker = workerGroup;
        workerGroup = null;
        if (worker != null) {
            worker.shutdownGracefully(0, 2, TimeUnit.SECONDS);
        }
        EventLoopGroup boss = bossGroup;
        bossGroup = null;
        if (boss != null) {
            boss.shutdownGracefully(0, 2, TimeUnit.SECONDS);
        }
        LOGGER.info("Crimson Socks SOCKS5 server stopped");
    }

    public boolean isRunning() {
        Channel ch = serverChannel;
        return ch != null && ch.isActive();
    }

    public InetSocketAddress getListenAddress() {
        Channel ch = serverChannel;
        if (ch != null && ch.isActive()) {
            return (InetSocketAddress) ch.localAddress();
        }
        return null;
    }

    /** True if the bind settings differ from those of the running server. */
    public boolean bindSettingsChanged() {
        return !param.getBindAddress().equals(startedAddress) || param.getPort() != startedPort;
    }

    public String getLastError() {
        return lastError;
    }

    public void setLastError(String lastError) {
        this.lastError = lastError;
    }

    /**
     * Resolves the routing decision for a target host using host rules (first enabled full-match
     * wins) and falling back to the global inspection mode. TLS is detected later by the
     * inspection pipeline, so the mode returned here is either PASS_THROUGH or INSPECT.
     */
    public Routing resolveRouting(String targetHost) {
        for (HostRule rule : hostRules) {
            if (!rule.isEnabled() || !rule.isValidPattern()) {
                continue;
            }
            if (rule.matches(targetHost)) {
                StreamSession.Mode mode = rule.isInspect()
                        ? StreamSession.Mode.INSPECT
                        : StreamSession.Mode.PASS_THROUGH;
                return new Routing(mode, rule.getName(), rule.getTlsMode(), rule.getRoute());
            }
        }
        StreamSession.Mode globalMode = param.isInspectMode()
                ? StreamSession.Mode.INSPECT
                : StreamSession.Mode.PASS_THROUGH;
        return new Routing(globalMode, null, com.crimsonwall.crimsonsocks.config.HostRule.TLS_DEFAULT, "");
    }

    /** Convenience wrapper returning only the resolved mode. */
    public StreamSession.Mode resolveMode(String targetHost) {
        return resolveRouting(targetHost).getMode();
    }

    public void registerSession(StreamSession session) {
        session.setCaptureListener(delta -> onCaptureDelta(session, delta));
        sessions.put(session.getId(), session);
        enforceSessionLimit(session.getId());
        notifyCreated(session);
    }

    private void onCaptureDelta(StreamSession source, long delta) {
        long total = retainedCaptureBytes.addAndGet(delta);
        long max = param.getMaxTotalCaptureBytes();
        if (max > 0 && total > max) {
            evictOldestTerminal(source.getId(), total, max);
            // Active sessions cannot be evicted. Remove old data from the largest sessions.
            if (retainedCaptureBytes.get() > max && delta > 0) {
                shedLargest(max);
            }
        }
    }

    /**
     * Removes old data from the sessions that hold the most bytes. It frees a little more than
     * necessary, so the next bytes do not start a new pass immediately.
     */
    private void shedLargest(long max) {
        long goal = max - max / 16;
        synchronized (shedLock) {
            while (retainedCaptureBytes.get() > goal) {
                StreamSession largest = null;
                long largestBytes = 0;
                for (StreamSession s : sessions.values()) {
                    long bytes = s.getCapturedBytesTotal();
                    if (bytes > largestBytes) {
                        largest = s;
                        largestBytes = bytes;
                    }
                }
                long freed = largest == null
                        ? 0 : largest.shed(retainedCaptureBytes.get() - goal);
                if (freed <= 0) {
                    return;
                }
                retainedCaptureBytes.addAndGet(-freed);
            }
        }
    }

    private void evictOldestTerminal(long excludeId, long currentTotal, long maxTotal) {
        List<StreamSession> candidates = new ArrayList<>();
        for (StreamSession s : sessions.values()) {
            if (s.getId() != excludeId && s.isTerminal()) {
                candidates.add(s);
            }
        }
        candidates.sort(Comparator.comparingLong(StreamSession::getId));
        long total = currentTotal;
        for (StreamSession candidate : candidates) {
            if (total <= maxTotal) {
                break;
            }
            if (removeSessionInternal(candidate, true)) {
                total = retainedCaptureBytes.get();
            }
        }
    }

    private void enforceSessionLimit(long excludeId) {
        int maxSessions = param.getMaxSessions();
        while (sessions.size() > maxSessions) {
            StreamSession oldest = null;
            for (StreamSession s : sessions.values()) {
                if (s.getId() == excludeId || !s.isTerminal()) {
                    continue;
                }
                if (oldest == null || s.getId() < oldest.getId()) {
                    oldest = s;
                }
            }
            if (oldest == null) {
                // No closed session to evict yet; allow temporary overshoot until one closes.
                return;
            }
            removeSessionInternal(oldest, true);
        }
    }

    private boolean removeSessionInternal(StreamSession session, boolean notify) {
        if (sessions.remove(session.getId(), session)) {
            retainedCaptureBytes.addAndGet(-session.detach());
            if (notify) {
                notifyRemoved(session);
            }
            return true;
        }
        return false;
    }

    /**
     * Marks a session terminal (once) and notifies listeners. Does not close channels.
     *
     * @return true if this call transitioned the session
     */
    public boolean finishSession(StreamSession session, StreamSession.State terminal, String error) {
        boolean changed = session.finish(terminal, error);
        if (session.markCloseNotified()) {
            LOGGER.info("Session {} finished: client={} target={} mode={} state={} rule={} "
                            + "route={} up={} down={} durationMs={} error={}",
                    session.getId(), session.getSourceString(), session.getTargetString(),
                    session.getMode(), session.getState(),
                    session.getMatchedRule() != null ? session.getMatchedRule() : "-",
                    session.getEgressRoute(),
                    session.getBytesUp(), session.getBytesDown(), session.getDurationMillis(),
                    session.getError() != null ? session.getError() : "-");
            com.crimsonwall.crimsonsocks.export.AuditLogger.log(param, session);
            for (SessionListener l : listeners) {
                l.onSessionClosed(session);
            }
        }
        return changed;
    }

    /** Legacy helper kept for callers that only have a session reference. */
    public void unregisterSession(StreamSession session) {
        finishSession(session, StreamSession.State.CLOSED, null);
    }

    /** Returns the bytes that all retained sessions hold. */
    long getRetainedBytes() {
        return retainedCaptureBytes.get();
    }

    /** Removes the History links of all sessions. */
    public void clearHistoryIds() {
        for (StreamSession s : sessions.values()) {
            s.clearHistoryIds();
        }
    }

    public void updateSession(StreamSession session) {
        for (SessionListener l : listeners) {
            l.onSessionUpdated(session);
        }
    }

    public Map<Long, StreamSession> getActiveSessions() {
        Map<Long, StreamSession> active = new ConcurrentHashMap<>();
        for (StreamSession s : sessions.values()) {
            if (!s.isTerminal()) {
                active.put(s.getId(), s);
            }
        }
        return Collections.unmodifiableMap(active);
    }

    public StreamSession getSession(long id) {
        return sessions.get(id);
    }

    public int getActiveSessionCount() {
        int count = 0;
        for (StreamSession s : sessions.values()) {
            if (!s.isTerminal()) {
                count++;
            }
        }
        return count;
    }

    public int getSessionCount() {
        return sessions.size();
    }

    /** Returns a snapshot of sessions ordered by ascending ID. */
    public List<StreamSession> getSessions(int offset, int count) {
        List<StreamSession> all = new ArrayList<>(sessions.values());
        all.sort(Comparator.comparingLong(StreamSession::getId));
        if (offset < 0) {
            offset = 0;
        }
        if (count <= 0 || offset >= all.size()) {
            return Collections.emptyList();
        }
        int end = Math.min(all.size(), offset + count);
        return new ArrayList<>(all.subList(offset, end));
    }

    public List<StreamSession> getAllSessions() {
        List<StreamSession> all = new ArrayList<>(sessions.values());
        all.sort(Comparator.comparingLong(StreamSession::getId));
        return all;
    }

    public EventLoopGroup getWorkerGroup() {
        return workerGroup;
    }

    public synchronized ExecutorService getResolverExecutor() {
        if (resolverExecutor == null || resolverExecutor.isShutdown()) {
            resolverExecutor = newPool("CrimsonSocks-Resolver");
        }
        return resolverExecutor;
    }

    /** UDP work has its own threads. A slow UDP destination must not delay TCP connections. */
    synchronized ExecutorService getUdpExecutor() {
        if (udpExecutor == null || udpExecutor.isShutdown()) {
            udpExecutor = newPool("CrimsonSocks-UdpRoute");
        }
        return udpExecutor;
    }

    private static ExecutorService newPool(String name) {
        int threads = Math.max(1, Math.min(4, Runtime.getRuntime().availableProcessors()));
        return Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        });
    }

    /** Shuts down the lookup executors (called on add-on unload). */
    public synchronized void shutdownResolver() {
        if (resolverExecutor != null) {
            resolverExecutor.shutdownNow();
            resolverExecutor = null;
        }
        if (udpExecutor != null) {
            udpExecutor.shutdownNow();
            udpExecutor = null;
        }
    }

    public CrimsonSocksParam getParam() {
        return param;
    }

    /**
     * Closes one session's channels and marks it CLOSED.
     *
     * @return true if the session existed
     */
    public boolean closeSession(long id) {
        StreamSession session = sessions.get(id);
        if (session == null) {
            return false;
        }
        session.closeChannels();
        finishSession(session, StreamSession.State.CLOSED, "Closed by user");
        return true;
    }

    /** Removes closed/error sessions from the retained history. Active sessions stay. */
    public void clearHistory() {
        List<StreamSession> toRemove = new ArrayList<>();
        for (StreamSession s : sessions.values()) {
            if (s.isTerminal()) {
                toRemove.add(s);
            }
        }
        for (StreamSession s : toRemove) {
            removeSessionInternal(s, true);
        }
    }

    /** Closes all active sessions and removes every session from history. */
    public void disconnectAll() {
        List<StreamSession> all = new ArrayList<>(sessions.values());
        for (StreamSession s : all) {
            if (!s.isTerminal()) {
                s.closeChannels();
                finishSession(s, StreamSession.State.CLOSED, "Disconnected by user");
            }
        }
        for (StreamSession s : all) {
            removeSessionInternal(s, true);
        }
    }

    /** Legacy clear operation: removes closed history and disconnects active sessions. */
    public void clearSessions() {
        disconnectAll();
    }

    /** Closes a channel after flushing pending writes. */
    public static void closeOnFlush(Channel ch) {
        if (ch != null && ch.isActive()) {
            ch.writeAndFlush(Unpooled.EMPTY_BUFFER).addListener(ChannelFutureListener.CLOSE);
        }
    }

    private void notifyCreated(StreamSession session) {
        for (SessionListener l : listeners) {
            l.onSessionCreated(session);
        }
    }

    private void notifyRemoved(StreamSession session) {
        for (SessionListener l : listeners) {
            l.onSessionRemoved(session);
        }
    }

    /** Callback interface for session lifecycle events. */
    public interface SessionListener {
        void onSessionCreated(StreamSession session);

        void onSessionClosed(StreamSession session);

        void onSessionUpdated(StreamSession session);

        default void onSessionRemoved(StreamSession session) {
            // optional for existing listeners
        }
    }
}
