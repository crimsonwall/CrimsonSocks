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
package com.crimsonwall.crimsonsocks.af;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.config.HostRule;
import java.nio.file.Paths;
import java.util.Map;
import org.zaproxy.addon.automation.AutomationData;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationJobException;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.jobs.JobData;
import org.zaproxy.addon.automation.jobs.JobUtils;

/**
 * Automation Framework job for CrimsonSocks.
 *
 * <p>Plan example:
 * <pre>
 * - type: crimsonsocks
 *   parameters:
 *     action: start          # start | stop | apply | restart
 *     profile: ""            # optional config profile JSON path
 *     bindAddress: 127.0.0.1
 *     port: 1080
 *     inspectionMode: INSPECT
 *     tlsInterception: false
 *     upstreamMode: HTTP
 *     upstreamHost: ""
 *     upstreamPort: 8080
 *     upstreamChain: ""
 * </pre>
 */
public class CrimsonSocksAutomationJob extends AutomationJob {

    public static final String JOB_NAME = "crimsonsocks";

    private final ExtensionCrimsonSocks extension;
    private final Parameters parameters = new Parameters();
    private final Data data;

    public CrimsonSocksAutomationJob(ExtensionCrimsonSocks extension) {
        this.extension = extension;
        this.data = new Data(this, parameters);
    }

    @Override
    public AutomationJob newJob() throws AutomationJobException {
        return new CrimsonSocksAutomationJob(extension);
    }

    @Override
    public String getTemplateDataMin() {
        return "- type: " + JOB_NAME + "\n"
                + "  parameters:\n"
                + "    action: start\n"
                + "    port: 1080\n";
    }

    @Override
    public String getTemplateDataMax() {
        return "- type: " + JOB_NAME + "\n"
                + "  parameters:\n"
                + "    action: start\n"
                + "    profile: \"\"\n"
                + "    bindAddress: 127.0.0.1\n"
                + "    port: 1080\n"
                + "    inspectionMode: INSPECT\n"
                + "    tlsInterception: false\n"
                + "    upstreamMode: HTTP\n"
                + "    upstreamHost: \"\"\n"
                + "    upstreamPort: 8080\n"
                + "    upstreamAuthMode: BASIC\n"
                + "    upstreamUsername: \"\"\n"
                + "    upstreamPassword: \"\"\n"
                + "    upstreamAuthHosts: \"\"\n"
                + "    upstreamChain: \"\"\n";
    }

    @Override
    public void verifyParameters(AutomationProgress progress) {
        Map<?, ?> jobData = getJobData();
        if (jobData != null && jobData.get("parameters") instanceof Map) {
            JobUtils.applyParamsToObject((Map<?, ?>) jobData.get("parameters"), parameters,
                    getName(), null, progress);
        }
        if (parameters.getPort() != null && (parameters.getPort() < 1 || parameters.getPort() > 65535)) {
            progress.error("port must be between 1 and 65535");
        }
    }

    @Override
    public void applyParameters(AutomationProgress progress) {
        verifyParameters(progress);
    }

    @Override
    public void runJob(AutomationEnvironment env, AutomationProgress progress) {
        try {
            if (parameters.getProfile() != null && !parameters.getProfile().isBlank()) {
                extension.importProfile(Paths.get(parameters.getProfile()));
                progress.info("Imported Crimson Socks profile " + parameters.getProfile());
            }
            CrimsonSocksParam p = extension.getParam();
            if (parameters.getBindAddress() != null && !parameters.getBindAddress().isBlank()) {
                p.setBindAddress(parameters.getBindAddress());
            }
            if (parameters.getPort() != null) {
                p.setPort(parameters.getPort());
            }
            if (parameters.getInspectionMode() != null && !parameters.getInspectionMode().isBlank()) {
                p.setInspectionMode(parameters.getInspectionMode().toUpperCase(java.util.Locale.ROOT));
            }
            if (parameters.getTlsInterception() != null) {
                p.setTlsInterception(parameters.getTlsInterception());
            }
            if (parameters.getUpstreamMode() != null && !parameters.getUpstreamMode().isBlank()) {
                p.setUpstreamMode(parameters.getUpstreamMode().toUpperCase(java.util.Locale.ROOT));
            }
            if (parameters.getUpstreamHost() != null) {
                p.setUpstreamHost(parameters.getUpstreamHost());
            }
            if (parameters.getUpstreamPort() != null) {
                p.setUpstreamPort(parameters.getUpstreamPort());
            }
            if (parameters.getUpstreamAuthMode() != null && !parameters.getUpstreamAuthMode().isBlank()) {
                p.setUpstreamAuthMode(parameters.getUpstreamAuthMode().toUpperCase(java.util.Locale.ROOT));
            }
            if (parameters.getUpstreamUsername() != null) {
                p.setUpstreamUsername(parameters.getUpstreamUsername());
            }
            if (parameters.getUpstreamPassword() != null) {
                p.setUpstreamPassword(parameters.getUpstreamPassword());
            }
            if (parameters.getUpstreamAuthHosts() != null) {
                p.setUpstreamAuthHosts(parameters.getUpstreamAuthHosts());
            }
            if (parameters.getUpstreamChain() != null) {
                p.setUpstreamChain(parameters.getUpstreamChain());
            }
            String action = parameters.getAction() == null ? "start"
                    : parameters.getAction().trim().toLowerCase(java.util.Locale.ROOT);
            switch (action) {
                case "stop":
                    extension.stopServer();
                    progress.info("Crimson Socks server stopped");
                    break;
                case "apply":
                    p.setEnabled(true);
                    extension.applySettings();
                    progress.info("Crimson Socks settings applied");
                    break;
                case "restart":
                    extension.restartServer();
                    progress.info("Crimson Socks server restarted");
                    break;
                case "start":
                default:
                    extension.startServer();
                    progress.info("Crimson Socks server started on " + p.getBindAddress()
                            + ":" + p.getPort());
                    break;
            }
        } catch (Exception e) {
            progress.error("Crimson Socks automation job failed: " + e.getMessage());
        }
    }

    @Override
    public String getType() {
        return JOB_NAME;
    }

    @Override
    public Order getOrder() {
        return Order.CONFIGS;
    }

    @Override
    public Object getParamMethodObject() {
        return null;
    }

    @Override
    public String getParamMethodName() {
        return null;
    }

    @Override
    public String getSummary() {
        return "Crimson Socks proxy control";
    }

    @Override
    public Data getData() {
        return data;
    }

    @Override
    public Parameters getParameters() {
        return parameters;
    }

    public static class Data extends JobData {
        private final Parameters parameters;

        public Data(AutomationJob job, Parameters parameters) {
            super(job);
            this.parameters = parameters;
        }

        public Parameters getParameters() {
            return parameters;
        }
    }

    public static class Parameters extends AutomationData {
        private String action;
        private String profile;
        private String bindAddress;
        private Integer port;
        private String inspectionMode;
        private Boolean tlsInterception;
        private String upstreamMode;
        private String upstreamHost;
        private Integer upstreamPort;
        private String upstreamAuthMode;
        private String upstreamUsername;
        private String upstreamPassword;
        private String upstreamAuthHosts;
        private String upstreamChain;

        public String getAction() { return action; }
        public void setAction(String v) { action = v; }
        public String getProfile() { return profile; }
        public void setProfile(String v) { profile = v; }
        public String getBindAddress() { return bindAddress; }
        public void setBindAddress(String v) { bindAddress = v; }
        public Integer getPort() { return port; }
        public void setPort(Integer v) { port = v; }
        public String getInspectionMode() { return inspectionMode; }
        public void setInspectionMode(String v) { inspectionMode = v; }
        public Boolean getTlsInterception() { return tlsInterception; }
        public void setTlsInterception(Boolean v) { tlsInterception = v; }
        public String getUpstreamMode() { return upstreamMode; }
        public void setUpstreamMode(String v) { upstreamMode = v; }
        public String getUpstreamHost() { return upstreamHost; }
        public void setUpstreamHost(String v) { upstreamHost = v; }
        public Integer getUpstreamPort() { return upstreamPort; }
        public void setUpstreamPort(Integer v) { upstreamPort = v; }
        public String getUpstreamAuthMode() { return upstreamAuthMode; }
        public void setUpstreamAuthMode(String v) { upstreamAuthMode = v; }
        public String getUpstreamUsername() { return upstreamUsername; }
        public void setUpstreamUsername(String v) { upstreamUsername = v; }
        public String getUpstreamPassword() { return upstreamPassword; }
        public void setUpstreamPassword(String v) { upstreamPassword = v; }
        // Discovered proxies that can receive the proxy credentials.
        public String getUpstreamAuthHosts() { return upstreamAuthHosts; }
        public void setUpstreamAuthHosts(String v) { upstreamAuthHosts = v; }
        public String getUpstreamChain() { return upstreamChain; }
        public void setUpstreamChain(String v) { upstreamChain = v; }
    }
}
