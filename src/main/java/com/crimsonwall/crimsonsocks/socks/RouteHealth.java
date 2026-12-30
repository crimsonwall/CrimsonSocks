/*
 * CrimsonSocks - SOCKS5 proxy server for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 */
package com.crimsonwall.crimsonsocks.socks;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Lightweight in-memory health/result cache per egress route description. */
public final class RouteHealth {

    public static final class Status {
        private final boolean success;
        private final long elapsedMs;
        private final String detail;
        private final Instant time;

        Status(boolean success, long elapsedMs, String detail) {
            this.success = success;
            this.elapsedMs = elapsedMs;
            this.detail = detail == null ? "" : detail;
            this.time = Instant.now();
        }

        public boolean isSuccess() {
            return success;
        }

        public long getElapsedMs() {
            return elapsedMs;
        }

        public String getDetail() {
            return detail;
        }

        public Instant getTime() {
            return time;
        }
    }

    private static final ConcurrentHashMap<String, Status> STATUSES = new ConcurrentHashMap<>();

    private RouteHealth() {
    }

    public static void record(String route, boolean success, long elapsedMs, String detail) {
        if (route == null || route.isEmpty()) {
            route = "DIRECT";
        }
        STATUSES.put(route, new Status(success, elapsedMs, detail));
    }

    public static Status get(String route) {
        if (route == null || route.isEmpty()) {
            route = "DIRECT";
        }
        return STATUSES.get(route);
    }

    public static Map<String, Status> snapshot() {
        return new ConcurrentHashMap<>(STATUSES);
    }
}
