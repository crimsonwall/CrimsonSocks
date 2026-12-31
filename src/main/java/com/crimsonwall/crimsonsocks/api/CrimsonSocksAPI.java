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
package com.crimsonwall.crimsonsocks.api;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.config.HostRule;
import com.crimsonwall.crimsonsocks.export.PcapWriter;
import com.crimsonwall.crimsonsocks.socks.ProbeService;
import com.crimsonwall.crimsonsocks.socks.RouteHealth;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import com.crimsonwall.crimsonsocks.socks.UpstreamTester;
import com.crimsonwall.crimsonsocks.ui.HexDumpView;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * ZAP API implementor for CrimsonSocks. Works in GUI and headless/daemon mode because session
 * history is owned by the server rather than the Swing panel.
 */
public class CrimsonSocksAPI extends ApiImplementor {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonSocksAPI.class);
    private static final String PREFIX = "crimsonsocks";

    private static final String VIEW_STATUS = "status";
    private static final String VIEW_STREAMS = "streams";
    private static final String VIEW_STREAM = "stream";
    private static final String VIEW_STREAM_COUNT = "streamCount";
    private static final String VIEW_STREAM_CAPTURE = "streamCapture";
    private static final String VIEW_HOST_RULES = "hostRules";
    private static final String VIEW_WEBSOCKET = "webSocketMessages";

    private static final String ACTION_START = "start";
    private static final String ACTION_STOP = "stop";
    private static final String ACTION_CLEAR_STREAMS = "clearStreams";
    private static final String ACTION_CLEAR_HISTORY = "clearHistory";
    private static final String ACTION_DISCONNECT_ALL = "disconnectAll";
    private static final String ACTION_CLOSE_STREAM = "closeStream";
    private static final String ACTION_SET_INSPECTION_MODE = "setInspectionMode";
    private static final String ACTION_SET_TLS_INTERCEPTION = "setTlsInterception";
    private static final String ACTION_SET_FEED_HISTORY = "setFeedHistory";
    private static final String ACTION_SET_HOST_RULES = "setHostRules";
    private static final String ACTION_EXPORT_CA_CERT = "exportCaCert";
    private static final String ACTION_EXPORT_STREAM = "exportStream";
    private static final String ACTION_TEST_UPSTREAM = "testUpstream";
    private static final String ACTION_EXPORT_PROFILE = "exportProfile";
    private static final String ACTION_IMPORT_PROFILE = "importProfile";
    private static final String ACTION_PROBE = "probe";

    private final ExtensionCrimsonSocks extension;

    public CrimsonSocksAPI(ExtensionCrimsonSocks extension) {
        this.extension = extension;

        addApiView(new ApiView(VIEW_STATUS));
        addApiView(new ApiView(VIEW_STREAMS, new String[] {}, new String[] {"offset", "count"}));
        addApiView(new ApiView(VIEW_STREAM, new String[] {"id"}));
        addApiView(new ApiView(VIEW_STREAM_COUNT));
        addApiView(new ApiView(VIEW_STREAM_CAPTURE, new String[] {"id"},
                new String[] {"direction", "format"}));
        addApiView(new ApiView(VIEW_HOST_RULES));
        addApiView(new ApiView(VIEW_WEBSOCKET, new String[] {"id"}));

        addApiAction(new ApiAction(ACTION_START));
        addApiAction(new ApiAction(ACTION_STOP));
        addApiAction(new ApiAction(ACTION_CLEAR_STREAMS));
        addApiAction(new ApiAction(ACTION_CLEAR_HISTORY));
        addApiAction(new ApiAction(ACTION_DISCONNECT_ALL));
        addApiAction(new ApiAction(ACTION_CLOSE_STREAM, new String[] {"id"}));
        addApiAction(new ApiAction(ACTION_SET_INSPECTION_MODE, new String[] {"mode"}));
        addApiAction(new ApiAction(ACTION_SET_TLS_INTERCEPTION, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_FEED_HISTORY, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_HOST_RULES, new String[] {"rules"}));
        addApiAction(new ApiAction(ACTION_EXPORT_CA_CERT, new String[] {"path"}));
        addApiAction(new ApiAction(ACTION_EXPORT_STREAM,
                new String[] {"id", "direction", "path"}, new String[] {"format"}));
        addApiAction(new ApiAction(ACTION_TEST_UPSTREAM, new String[] {"host"},
                new String[] {"port"}));
        addApiAction(new ApiAction(ACTION_EXPORT_PROFILE, new String[] {"path"}));
        addApiAction(new ApiAction(ACTION_IMPORT_PROFILE, new String[] {"path"}));
        addApiAction(new ApiAction(ACTION_PROBE, new String[] {"host", "port"},
                new String[] {"tls", "route"}));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_STATUS:
                return handleViewStatus();
            case VIEW_STREAMS:
                return handleViewStreams(params);
            case VIEW_STREAM:
                return handleViewStream(params);
            case VIEW_STREAM_COUNT:
                return new ApiResponseElement(VIEW_STREAM_COUNT,
                        String.valueOf(extension.getStreamCount()));
            case VIEW_STREAM_CAPTURE:
                return handleViewStreamCapture(params);
            case VIEW_HOST_RULES:
                return handleViewHostRules();
            case VIEW_WEBSOCKET:
                return handleViewWebSocketMessages(params);
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW);
        }
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_START:
                return handleActionStart();
            case ACTION_STOP:
                extension.stopServer();
                return ok();
            case ACTION_CLEAR_STREAMS:
            case ACTION_DISCONNECT_ALL:
                extension.disconnectAll();
                return ok();
            case ACTION_CLEAR_HISTORY:
                extension.clearHistory();
                return ok();
            case ACTION_CLOSE_STREAM:
                return handleActionCloseStream(params);
            case ACTION_SET_INSPECTION_MODE:
                return handleActionSetInspectionMode(params);
            case ACTION_SET_TLS_INTERCEPTION:
                return handleActionSetBoolean(params, "tlsInterception");
            case ACTION_SET_FEED_HISTORY:
                return handleActionSetBoolean(params, "feedHistory");
            case ACTION_SET_HOST_RULES:
                return handleActionSetHostRules(params);
            case ACTION_EXPORT_CA_CERT:
                return handleActionExportCaCert(params);
            case ACTION_EXPORT_STREAM:
                return handleActionExportStream(params);
            case ACTION_TEST_UPSTREAM:
                return handleActionTestUpstream(params);
            case ACTION_EXPORT_PROFILE:
                return handleActionExportProfile(params);
            case ACTION_IMPORT_PROFILE:
                return handleActionImportProfile(params);
            case ACTION_PROBE:
                return handleActionProbe(params);
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
    }

    private static ApiResponse ok() {
        return new ApiResponseElement("result", "OK");
    }

    private ApiResponse handleViewStatus() {
        Map<String, String> vals = new LinkedHashMap<>();
        CrimsonSocksParam param = extension.getParam();
        boolean running = extension.isServerRunning();
        vals.put("running", String.valueOf(running));
        vals.put("enabled", String.valueOf(param.isEnabled()));
        if (running && extension.getServer() != null
                && extension.getServer().getListenAddress() != null) {
            java.net.InetSocketAddress actual = extension.getServer().getListenAddress();
            vals.put("bindAddress", actual.getHostString());
            vals.put("port", String.valueOf(actual.getPort()));
        } else {
            vals.put("bindAddress", param.getBindAddress());
            vals.put("port", String.valueOf(param.getPort()));
        }
        vals.put("activeStreams", String.valueOf(extension.getActiveStreamCount()));
        vals.put("totalStreams", String.valueOf(extension.getStreamCount()));
        vals.put("inspectionMode", param.getInspectionMode());
        vals.put("tlsInterception", String.valueOf(param.isTlsInterception()));
        vals.put("tlsAvailable", String.valueOf(extension.isTlsAvailable()));
        vals.put("tlsError", extension.getTlsError() != null ? extension.getTlsError() : "");
        vals.put("feedHistory", String.valueOf(param.isFeedHistory()));
        vals.put("upstreamMode", param.getUpstreamMode());
        vals.put("lastError", extension.getLastError() != null ? extension.getLastError() : "");
        vals.put("routeHealth", buildRouteHealthJson());
        return new ApiResponseSet<>("status", vals);
    }

    private static String buildRouteHealthJson() {
        JSONObject obj = new JSONObject();
        for (Map.Entry<String, RouteHealth.Status> e : RouteHealth.snapshot().entrySet()) {
            JSONObject s = new JSONObject();
            s.put("success", e.getValue().isSuccess());
            s.put("elapsedMs", e.getValue().getElapsedMs());
            s.put("detail", e.getValue().getDetail());
            s.put("time", e.getValue().getTime().toString());
            obj.put(e.getKey(), s);
        }
        return obj.toString();
    }

    private ApiResponse handleActionTestUpstream(JSONObject params) throws ApiException {
        // No default host. The test must not send traffic that the user did not ask for.
        String host = getParam(params, "host", "");
        if (host.isEmpty()) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, "host");
        }
        int port = getParam(params, "port", 443);
        int timeout = Math.max(1000, extension.getParam().getConnectTimeoutMs());
        UpstreamTester.Result result = UpstreamTester.test(extension.getParam(), "", host, port,
                timeout);
        Map<String, String> vals = new LinkedHashMap<>();
        vals.put("success", String.valueOf(result.isSuccess()));
        vals.put("elapsedMs", String.valueOf(result.getElapsedMs()));
        vals.put("detail", result.getDetail());
        return new ApiResponseSet<>("result", vals);
    }

    private ApiResponse handleActionExportProfile(JSONObject params) throws ApiException {
        String path = params.getString("path");
        Path resolved = resolveZapHomePath(path);
        if (!resolved.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".json")) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                    "Profile path must end with .json");
        }
        if (Files.exists(resolved)) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "File already exists");
        }
        try {
            extension.exportProfile(resolved);
            return ok();
        } catch (Exception e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }

    private ApiResponse handleActionImportProfile(JSONObject params) throws ApiException {
        String path = params.getString("path");
        Path resolved = resolveZapHomePath(path);
        if (!Files.isRegularFile(resolved)) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "Profile file not found");
        }
        try {
            extension.importProfile(resolved);
            return ok();
        } catch (Exception e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
    }

    private ApiResponse handleActionProbe(JSONObject params) throws ApiException {
        String host = params.getString("host");
        int port;
        try {
            port = Integer.parseInt(params.getString("port"));
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "port");
        }
        boolean tls = Boolean.parseBoolean(getParam(params, "tls", "true"));
        String route = getParam(params, "route", "");
        int timeout = Math.max(1000, extension.getParam().getConnectTimeoutMs());
        ProbeService.ProbeResult result = ProbeService.probe(extension.getParam(), route, host,
                port, tls, timeout);
        Map<String, String> vals = new LinkedHashMap<>();
        vals.put("connected", String.valueOf(result.connected));
        vals.put("tls", String.valueOf(result.tls));
        vals.put("tlsProtocol", result.tlsProtocol);
        vals.put("cipher", result.cipher);
        vals.put("alpn", result.alpn);
        vals.put("certSubject", result.certSubject);
        vals.put("error", result.error);
        vals.put("elapsedMs", String.valueOf(result.elapsedMs));
        return new ApiResponseSet<>("probe", vals);
    }

    private ApiResponse handleViewStreams(JSONObject params) {
        int offset = getParam(params, "offset", 0);
        int count = getParam(params, "count", 100);
        if (offset < 0) {
            offset = 0;
        }
        if (count < 1) {
            count = 1;
        }
        if (count > 1000) {
            count = 1000;
        }
        ApiResponseList response = new ApiResponseList("streams");
        List<StreamSession> streams = extension.getStreams(offset, count);
        for (StreamSession session : streams) {
            response.addItem(sessionToResponse(session));
        }
        return response;
    }

    private long parseId(JSONObject params) throws ApiException {
        if (!params.containsKey("id")) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, "id");
        }
        try {
            return Long.parseLong(params.getString("id").trim());
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "id");
        }
    }

    private ApiResponse handleViewStream(JSONObject params) throws ApiException {
        long id = parseId(params);
        StreamSession session = extension.getStream(id);
        if (session == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "Stream not found: " + id);
        }
        return sessionToResponse(session);
    }

    private ApiResponse handleViewStreamCapture(JSONObject params) throws ApiException {
        long id = parseId(params);
        StreamSession session = extension.getStream(id);
        if (session == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "Stream not found: " + id);
        }
        String direction = getParam(params, "direction", "up").toLowerCase(Locale.ROOT);
        String format = getParam(params, "format", "hex").toLowerCase(Locale.ROOT);
        boolean up = !"down".equals(direction) && !"server".equals(direction);
        byte[] data = up ? session.getCaptureUpBytes() : session.getCaptureDownBytes();
        boolean truncated = up ? session.isCaptureUpTruncated() : session.isCaptureDownTruncated();
        String encoded;
        if ("text".equals(format)) {
            encoded = new String(data, StandardCharsets.UTF_8);
        } else if ("base64".equals(format)) {
            encoded = Base64.getEncoder().encodeToString(data);
        } else {
            encoded = HexDumpView.formatHexDump(data, 0, data.length);
        }
        Map<String, String> vals = new LinkedHashMap<>();
        vals.put("id", String.valueOf(id));
        vals.put("direction", up ? "up" : "down");
        vals.put("format", format);
        vals.put("bytes", String.valueOf(data.length));
        vals.put("truncated", String.valueOf(truncated));
        vals.put("data", encoded);
        return new ApiResponseSet<>("capture", vals);
    }

    private ApiResponse handleViewWebSocketMessages(JSONObject params) throws ApiException {
        long id = parseId(params);
        StreamSession session = extension.getStream(id);
        if (session == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "Stream not found: " + id);
        }
        ApiResponseList list = new ApiResponseList("webSocketMessages");
        for (StreamSession.WebSocketMessage m : session.getWebSocketMessages()) {
            Map<String, String> vals = new LinkedHashMap<>();
            vals.put("time", m.getTime().toString());
            vals.put("direction", m.isClientToServer() ? "up" : "down");
            vals.put("type", m.getType());
            vals.put("control", String.valueOf(m.isControl()));
            vals.put("size", String.valueOf(m.getOriginalSize()));
            byte[] payload = m.getPayload();
            vals.put("payloadBase64", Base64.getEncoder().encodeToString(payload));
            vals.put("payloadText", new String(payload, StandardCharsets.UTF_8));
            list.addItem(new ApiResponseSet<>("message", vals));
        }
        return list;
    }

    private ApiResponse handleViewHostRules() {
        ApiResponseList list = new ApiResponseList("hostRules");
        for (HostRule rule : extension.getHostRules()) {
            Map<String, String> vals = new LinkedHashMap<>();
            vals.put("name", rule.getName());
            vals.put("pattern", rule.getPattern());
            vals.put("enabled", String.valueOf(rule.isEnabled()));
            vals.put("inspect", String.valueOf(rule.isInspect()));
            vals.put("action", rule.isInspect() ? "INSPECT" : "PASS_THROUGH");
            vals.put("tlsMode", rule.getTlsMode());
            vals.put("route", rule.getRoute());
            list.addItem(new ApiResponseSet<>("rule", vals));
        }
        return list;
    }

    private ApiResponse handleActionStart() throws ApiException {
        try {
            extension.startServer();
            return ok();
        } catch (Exception e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }

    private ApiResponse handleActionCloseStream(JSONObject params) throws ApiException {
        long id = parseId(params);
        if (!extension.closeStream(id)) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "Stream not found: " + id);
        }
        return ok();
    }

    private ApiResponse handleActionSetInspectionMode(JSONObject params) throws ApiException {
        String mode = params.getString("mode");
        if (!CrimsonSocksParam.INSPECT_PASS_THROUGH.equals(mode)
                && !CrimsonSocksParam.INSPECT_INSPECT.equals(mode)) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                    "mode must be PASS_THROUGH or INSPECT");
        }
        extension.getParam().setInspectionMode(mode);
        extension.settingsChanged();
        return ok();
    }

    private ApiResponse handleActionSetBoolean(JSONObject params, String which)
            throws ApiException {
        boolean enabled;
        try {
            enabled = Boolean.parseBoolean(params.getString("enabled"));
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "enabled must be true or false");
        }
        if ("tlsInterception".equals(which)) {
            if (enabled && !extension.isTlsAvailable()) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                        "TLS interception unavailable: " + extension.getTlsError());
            }
            extension.getParam().setTlsInterception(enabled);
        } else {
            extension.getParam().setFeedHistory(enabled);
        }
        extension.settingsChanged();
        return ok();
    }

    private ApiResponse handleActionSetHostRules(JSONObject params) throws ApiException {
        String rulesJson = params.getString("rules");
        try {
            JSONArray array = JSONArray.fromObject(rulesJson);
            List<HostRule> rules = new ArrayList<>();
            for (int i = 0; i < array.size(); i++) {
                JSONObject obj = array.getJSONObject(i);
                HostRule rule = new HostRule(
                        obj.optString("name", ""),
                        obj.optString("pattern", ""),
                        obj.optBoolean("enabled", true),
                        obj.optBoolean("inspect", true),
                        obj.optString("tlsMode", HostRule.TLS_DEFAULT),
                        obj.optString("route", ""));
                if (!rule.isValidPattern()) {
                    throw new IllegalArgumentException("Invalid regex for rule " + rule.getName());
                }
                if (rule.getName().trim().isEmpty()) {
                    throw new IllegalArgumentException("Rule name must not be empty");
                }
                rules.add(rule);
            }
            extension.setHostRules(rules);
            extension.saveHostRules();
            return ok();
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                    "Invalid host rules JSON: " + e.getMessage());
        }
    }

    private ApiResponse handleActionExportCaCert(JSONObject params) throws ApiException {
        String path = params.getString("path");
        Path resolved = resolveZapHomePath(path);
        String lower = resolved.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".pem") && !lower.endsWith(".crt") && !lower.endsWith(".cer")) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                    "Path must use .pem, .crt or .cer extension");
        }
        if (Files.exists(resolved)) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "File already exists");
        }
        try {
            extension.exportCaCert(resolved);
            return ok();
        } catch (Exception e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }

    private ApiResponse handleActionExportStream(JSONObject params) throws ApiException {
        long id = parseId(params);
        StreamSession session = extension.getStream(id);
        if (session == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "Stream not found: " + id);
        }
        String direction = params.getString("direction").toLowerCase(Locale.ROOT);
        boolean up;
        if ("up".equals(direction) || "client".equals(direction)) {
            up = true;
        } else if ("down".equals(direction) || "server".equals(direction)) {
            up = false;
        } else {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                    "direction must be up or down");
        }
        String path = params.getString("path");
        Path resolved = resolveZapHomePath(path);
        if (Files.exists(resolved)) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "File already exists");
        }
        String format = getParam(params, "format", "raw").toLowerCase(Locale.ROOT);
        byte[] data = up ? session.getCaptureUpBytes() : session.getCaptureDownBytes();
        try {
            Path parent = resolved.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            if ("hex".equals(format)) {
                Files.writeString(resolved, HexDumpView.formatHexDump(data, 0, data.length),
                        StandardCharsets.UTF_8);
            } else if ("text".equals(format)) {
                Files.writeString(resolved, new String(data, StandardCharsets.UTF_8),
                        StandardCharsets.UTF_8);
            } else if ("raw".equals(format)) {
                Files.write(resolved, data);
            } else if ("pcap".equals(format)) {
                PcapWriter.writeSingle(resolved, session);
            } else {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                        "format must be raw, hex, text or pcap");
            }
            return ok();
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }

    private static Path resolveZapHomePath(String path) throws ApiException {
        try {
            Path resolved = Paths.get(path).normalize().toAbsolutePath();
            Path zapHome = Paths.get(Constant.getZapHome()).toAbsolutePath().normalize();
            if (!resolved.startsWith(zapHome) || resolved.equals(zapHome)) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER,
                        "Path must be within ZAP home directory");
            }
            return resolved;
        } catch (ApiException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "Invalid path");
        }
    }

    private static ApiResponseSet<String> sessionToResponse(StreamSession s) {
        Map<String, String> vals = new LinkedHashMap<>();
        vals.put("id", String.valueOf(s.getId()));
        vals.put("startTime", s.getStartTime().toString());
        vals.put("endTime", s.getEndTime() != null ? s.getEndTime().toString() : "");
        vals.put("durationMs", String.valueOf(s.getDurationMillis()));
        vals.put("source", s.getSourceString());
        vals.put("target", s.getTargetString());
        vals.put("resolvedTarget", s.getResolvedTargetString());
        vals.put("mode", s.getMode().name());
        vals.put("state", s.getState().name());
        vals.put("bytesUp", String.valueOf(s.getBytesUp()));
        vals.put("bytesDown", String.valueOf(s.getBytesDown()));
        vals.put("capturedUp", String.valueOf(s.getCaptureUpLength()));
        vals.put("capturedDown", String.valueOf(s.getCaptureDownLength()));
        vals.put("capturedUpTruncated", String.valueOf(s.isCaptureUpTruncated()));
        vals.put("capturedDownTruncated", String.valueOf(s.isCaptureDownTruncated()));
        vals.put("httpExchanges", String.valueOf(s.getHttpExchanges().size()));
        vals.put("webSocketMessages", String.valueOf(s.getWebSocketMessages().size()));
        vals.put("detectedProtocol",
                s.getDetectedProtocol() != null ? s.getDetectedProtocol() : "");
        vals.put("protocolDetails",
                s.getProtocolDetails() != null ? s.getProtocolDetails() : "");
        vals.put("notice", s.getNotice());
        vals.put("egressRoute", s.getEgressRoute() != null ? s.getEgressRoute() : "");
        vals.put("tlsPolicy", s.getTlsPolicy());
        vals.put("tlsSni", s.getTlsSni() != null ? s.getTlsSni() : "");
        vals.put("tlsProtocol", s.getTlsProtocol() != null ? s.getTlsProtocol() : "");
        vals.put("tlsCipher", s.getTlsCipher() != null ? s.getTlsCipher() : "");
        vals.put("tlsAlpn", s.getTlsAlpn() != null ? s.getTlsAlpn() : "");
        if (s.getMatchedRule() != null) {
            vals.put("matchedRule", s.getMatchedRule());
        }
        if (s.getError() != null) {
            vals.put("error", s.getError());
        }
        return new ApiResponseSet<>("stream", vals);
    }
}
