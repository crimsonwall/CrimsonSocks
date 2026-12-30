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
package com.crimsonwall.crimsonsocks.export;

import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/** Optional JSON-lines audit log written when a session finishes. */
public final class AuditLogger {

    private static final Logger LOGGER = LogManager.getLogger(AuditLogger.class);
    private static final Object LOCK = new Object();

    private AuditLogger() {
    }

    public static void log(CrimsonSocksParam param, StreamSession session) {
        if (param == null || !param.isAuditEnabled() || session == null) {
            return;
        }
        try {
            JSONObject obj = new JSONObject();
            obj.put("time", java.time.Instant.now().toString());
            obj.put("sessionId", session.getId());
            obj.put("startTime", session.getStartTime().toString());
            obj.put("endTime", session.getEndTime() != null ? session.getEndTime().toString() : "");
            obj.put("durationMs", session.getDurationMillis());
            obj.put("client", session.getSourceString());
            obj.put("target", session.getTargetString());
            obj.put("resolvedTarget", session.getResolvedTargetString());
            obj.put("mode", session.getMode().name());
            obj.put("state", session.getState().name());
            obj.put("matchedRule", session.getMatchedRule() != null ? session.getMatchedRule() : "");
            obj.put("route", session.getEgressRoute());
            obj.put("tlsPolicy", session.getTlsPolicy());
            obj.put("detectedProtocol",
                    session.getDetectedProtocol() != null ? session.getDetectedProtocol() : "");
            obj.put("protocolDetails",
                    session.getProtocolDetails() != null ? session.getProtocolDetails() : "");
            obj.put("tlsSni", session.getTlsSni() != null ? session.getTlsSni() : "");
            obj.put("tlsProtocol", session.getTlsProtocol() != null ? session.getTlsProtocol() : "");
            obj.put("tlsCipher", session.getTlsCipher() != null ? session.getTlsCipher() : "");
            obj.put("bytesUp", session.getBytesUp());
            obj.put("bytesDown", session.getBytesDown());
            obj.put("capturedUp", session.getCaptureUpLength());
            obj.put("capturedDown", session.getCaptureDownLength());
            obj.put("httpExchanges", session.getHttpExchanges().size());
            obj.put("webSocketMessages", session.getWebSocketMessages().size());
            String error = session.getError() != null ? session.getError() : "";
            if (param.isRedactSensitive()) {
                error = Redactor.redactValue(error, param.getRedactionPatterns());
            }
            obj.put("error", error);

            Path path;
            if (param.getAuditPath() != null && !param.getAuditPath().isEmpty()) {
                path = Paths.get(param.getAuditPath());
            } else {
                path = Paths.get(Constant.getZapHome(), "crimsonsocks", "audit.jsonl");
            }
            synchronized (LOCK) {
                Path parent = path.toAbsolutePath().getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(path, obj.toString() + "\n", StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (IOException | RuntimeException e) {
            LOGGER.debug("Could not write audit log entry: {}", e.toString());
        }
    }
}
