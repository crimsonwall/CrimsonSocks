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
package com.crimsonwall.crimsonsocks.ui;

import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import com.crimsonwall.crimsonsocks.cert.ZapCertProvider;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.socks.UpstreamTester;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.nio.file.Path;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.AbstractParamPanel;

/**
 * Grouped, validated options panel for CrimsonSocks (Tools &rarr; Options &rarr; CrimsonSocks).
 */
public class OptionsCrimsonSocksPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final ExtensionCrimsonSocks extension;

    private JLabel optionsStatusLabel;
    private JCheckBox enabledCheckbox;
    private JTextField bindAddressField;
    private JSpinner portSpinner;
    private JLabel bindWarningLabel;
    private JComboBox<Choice> authModeCombo;
    private JTextField usernameField;
    private JPasswordField passwordField;
    private JCheckBox showPasswordCheck;
    private JComboBox<Choice> inspectionModeCombo;
    private JCheckBox tlsInterceptionCheckbox;
    private JLabel caStatusLabel;
    private JButton exportCaButton;
    private JCheckBox feedHistoryCheckbox;
    private JSpinner maxCaptureSpinner;
    private JSpinner maxTotalSpinner;
    private JSpinner maxSessionsSpinner;
    private JComboBox<Choice> upstreamModeCombo;
    private JComboBox<Choice> upstreamAuthModeCombo;
    private JTextField upstreamHostField;
    private JSpinner upstreamPortSpinner;
    private JTextField upstreamUserField;
    private JTextField upstreamAuthHostsField;
    private JPasswordField upstreamPasswordField;
    private JTextField upstreamChainField;
    private JComboBox<Choice> proxyDiscoveryCombo;
    private JTextField pacUrlField;
    private JComboBox<Choice> tlsTrustModeCombo;
    private JTextField tlsCaPathField;
    private JTextField tlsClientCertPathField;
    private JTextField tlsClientKeyPathField;
    private JPasswordField tlsClientKeyPasswordField;
    private JTextField upstreamSniOverrideField;
    private JComboBox<Choice> tlsAlpnModeCombo;
    private JComboBox<String> tlsMinVersionCombo;
    private JComboBox<String> tlsMaxVersionCombo;
    private JComboBox<Choice> dnsModeCombo;
    private JTextField dnsServersField;
    private JSpinner dnsTimeoutSpinner;
    private JTextArea dnsStaticHostsArea;
    private JCheckBox happyEyeballsCheck;
    private JCheckBox auditEnabledCheck;
    private JTextField auditPathField;
    private JCheckBox redactSensitiveCheck;
    private JTextArea redactionPatternsArea;
    private JSpinner handshakeTimeoutSpinner;
    private JSpinner connectTimeoutSpinner;
    private JSpinner idleTimeoutSpinner;
    private JTextField upstreamTestHostField;
    private JSpinner upstreamTestPortSpinner;
    private JButton upstreamTestButton;
    private JLabel upstreamTestResultLabel;
    private JScrollPane scrollPane;
    private JCheckBox showUpstreamPasswordCheck;
    private File lastExportDir;
    private final UiStateStore uiState = new UiStateStore();

    private final char defaultEchoChar;
    private boolean populating;

    @SuppressWarnings("this-escape")
    public OptionsCrimsonSocksPanel(ExtensionCrimsonSocks extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsonsocks.options.title"));
        defaultEchoChar = new JPasswordField().getEchoChar();
        String savedExportDir = uiState.get("export.dir", "");
        if (!savedExportDir.isEmpty()) {
            lastExportDir = new File(savedExportDir);
        }
        initComponents();
    }

    private void initComponents() {
        setLayout(new BorderLayout());

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        optionsStatusLabel = new JLabel(" ");
        optionsStatusLabel.setBorder(BorderFactory.createEmptyBorder(2, 4, 8, 4));
        content.add(optionsStatusLabel);

        content.add(createServerSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createAuthSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createInspectionSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createTlsPolicySection());
        content.add(Box.createVerticalStrut(4));
        content.add(createCaptureSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createUpstreamSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createDnsSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createAdvancedSection());
        content.add(Box.createVerticalStrut(4));
        content.add(createAuditSection());
        content.add(Box.createVerticalGlue());

        scrollPane = new JScrollPane(content);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        add(scrollPane, BorderLayout.CENTER);
    }

    private static JPanel createSection(String titleKey) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder(Constant.messages.getString(titleKey)));
        panel.setAlignmentX(LEFT_ALIGNMENT);
        return panel;
    }

    private static GridBagConstraints baseGbc() {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.anchor = GridBagConstraints.WEST;
        gbc.insets = new Insets(3, 6, 3, 6);
        return gbc;
    }

    private static void addLabeledRow(JPanel panel, int row, String labelKey,
            java.awt.Component field) {
        GridBagConstraints gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.weightx = 0;
        panel.add(new JLabel(Constant.messages.getString(labelKey)), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1;
        panel.add(field, gbc);
    }

    private static void addHintRow(JPanel panel, int row, String key) {
        GridBagConstraints gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        JTextArea hint = new JTextArea(Constant.messages.getString(key));
        hint.setEditable(false);
        hint.setFocusable(false);
        hint.setLineWrap(true);
        hint.setWrapStyleWord(true);
        hint.setOpaque(false);
        hint.setBorder(null);
        hint.setRows(3);
        hint.setFont(hint.getFont().deriveFont(hint.getFont().getSize2D() - 1f));
        java.awt.Color fg = UIManager.getColor("Label.foreground");
        if (fg != null) {
            hint.setForeground(fg);
        }
        panel.add(hint, gbc);
    }

    private JPanel createServerSection() {
        JPanel panel = createSection("crimsonsocks.options.server.title");
        int row = 0;
        GridBagConstraints gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 2;
        enabledCheckbox = new JCheckBox(Constant.messages.getString("crimsonsocks.options.enabled"));
        enabledCheckbox.addActionListener(e -> {
            if (!populating) {
                updateControls();
            }
        });
        panel.add(enabledCheckbox, gbc);
        row++;

        bindAddressField = new JTextField("127.0.0.1", 22);
        bindAddressField.setToolTipText(Constant.messages.getString("crimsonsocks.options.bind.tooltip"));
        bindAddressField.getDocument().addDocumentListener(new SimpleDocumentListener(this::onDependentFieldChanged));
        addLabeledRow(panel, row++, "crimsonsocks.options.bindAddress", bindAddressField);

        portSpinner = new JSpinner(new SpinnerNumberModel(1080, 1, 65535, 1));
        portSpinner.setToolTipText(Constant.messages.getString("crimsonsocks.options.port.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.port", portSpinner);

        gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        bindWarningLabel = new JLabel(" ");
        panel.add(bindWarningLabel, gbc);

        return panel;
    }

    private JPanel createAuthSection() {
        JPanel panel = createSection("crimsonsocks.options.auth.title");
        int row = 0;
        authModeCombo = new JComboBox<>(new Choice[] {
                new Choice(CrimsonSocksParam.AUTH_NONE, "crimsonsocks.options.auth.none"),
                new Choice(CrimsonSocksParam.AUTH_USERNAME_PASSWORD,
                        "crimsonsocks.options.auth.userpass")
        });
        authModeCombo.addActionListener(e -> onDependentFieldChanged());
        addLabeledRow(panel, row++, "crimsonsocks.options.authMode", authModeCombo);

        usernameField = new JTextField(22);
        addLabeledRow(panel, row++, "crimsonsocks.options.username", usernameField);

        passwordField = new JPasswordField(22);
        JPanel pwPanel = new JPanel(new BorderLayout(4, 0));
        pwPanel.add(passwordField, BorderLayout.CENTER);
        showPasswordCheck = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.showPassword"));
        showPasswordCheck.addActionListener(e -> passwordField.setEchoChar(
                showPasswordCheck.isSelected() ? (char) 0 : defaultEchoChar));
        pwPanel.add(showPasswordCheck, BorderLayout.EAST);
        addLabeledRow(panel, row++, "crimsonsocks.options.password", pwPanel);

        addHintRow(panel, row, "crimsonsocks.options.auth.hint");
        return panel;
    }

    private JPanel createInspectionSection() {
        JPanel panel = createSection("crimsonsocks.options.inspection.title");
        int row = 0;
        inspectionModeCombo = new JComboBox<>(new Choice[] {
                new Choice(CrimsonSocksParam.INSPECT_PASS_THROUGH,
                        "crimsonsocks.mode.passthrough"),
                new Choice(CrimsonSocksParam.INSPECT_INSPECT, "crimsonsocks.mode.inspect")
        });
        inspectionModeCombo.addActionListener(e -> onDependentFieldChanged());
        addLabeledRow(panel, row++, "crimsonsocks.options.inspectionMode", inspectionModeCombo);

        GridBagConstraints gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        tlsInterceptionCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.tlsInterception"));
        panel.add(tlsInterceptionCheckbox, gbc);

        gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        caStatusLabel = new JLabel(" ");
        panel.add(caStatusLabel, gbc);

        gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        exportCaButton = new JButton(Constant.messages.getString("crimsonsocks.options.exportCa"));
        exportCaButton.setToolTipText(
                Constant.messages.getString("crimsonsocks.options.exportCa.tooltip"));
        exportCaButton.addActionListener(e -> exportCaCert(this));
        panel.add(exportCaButton, gbc);

        gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        feedHistoryCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.feedHistory"));
        panel.add(feedHistoryCheckbox, gbc);
        addHintRow(panel, row, "crimsonsocks.options.inspection.hint");
        return panel;
    }

    private JPanel createTlsPolicySection() {
        JPanel panel = createSection("crimsonsocks.options.tlsPolicy.title");
        int row = 0;
        tlsTrustModeCombo = new JComboBox<>(new Choice[] {
                new Choice("TRUST_ALL", "crimsonsocks.options.tlsTrust.trustAll"),
                new Choice("SYSTEM", "crimsonsocks.options.tlsTrust.system"),
                new Choice("CUSTOM_CA", "crimsonsocks.options.tlsTrust.customCa")
        });
        tlsTrustModeCombo.addActionListener(e -> onDependentFieldChanged());
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsTrustMode", tlsTrustModeCombo);

        tlsCaPathField = new JTextField(24);
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsCaPath", tlsCaPathField);

        tlsClientCertPathField = new JTextField(24);
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsClientCertPath",
                tlsClientCertPathField);

        tlsClientKeyPathField = new JTextField(24);
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsClientKeyPath",
                tlsClientKeyPathField);

        tlsClientKeyPasswordField = new JPasswordField(24);
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsClientKeyPassword",
                tlsClientKeyPasswordField);

        upstreamSniOverrideField = new JTextField(24);
        addLabeledRow(panel, row++, "crimsonsocks.options.upstreamSniOverride",
                upstreamSniOverrideField);

        tlsAlpnModeCombo = new JComboBox<>(new Choice[] {
                new Choice("AUTO", "crimsonsocks.options.alpn.auto"),
                new Choice("HTTP2", "crimsonsocks.options.alpn.http2"),
                new Choice("HTTP1_1", "crimsonsocks.options.alpn.http1_1")
        });
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsAlpnMode", tlsAlpnModeCombo);

        tlsMinVersionCombo = new JComboBox<>(new String[] {"TLSv1.1", "TLSv1.2", "TLSv1.3"});
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsMinVersion", tlsMinVersionCombo);
        tlsMaxVersionCombo = new JComboBox<>(new String[] {"TLSv1.2", "TLSv1.3"});
        addLabeledRow(panel, row++, "crimsonsocks.options.tlsMaxVersion", tlsMaxVersionCombo);
        addHintRow(panel, row, "crimsonsocks.options.tlsPolicy.hint");
        return panel;
    }

    private JPanel createDnsSection() {
        JPanel panel = createSection("crimsonsocks.options.dns.title");
        int row = 0;
        dnsModeCombo = new JComboBox<>(new Choice[] {
                new Choice("SYSTEM", "crimsonsocks.options.dns.system"),
                new Choice("UPSTREAM", "crimsonsocks.options.dns.upstream"),
                new Choice("CUSTOM", "crimsonsocks.options.dns.custom")
        });
        dnsModeCombo.addActionListener(e -> onDependentFieldChanged());
        addLabeledRow(panel, row++, "crimsonsocks.options.dnsMode", dnsModeCombo);

        dnsServersField = new JTextField(28);
        dnsServersField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.dnsServers.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.dnsServers", dnsServersField);

        dnsTimeoutSpinner = new JSpinner(new SpinnerNumberModel(3000, 200, 60000, 500));
        addLabeledRow(panel, row++, "crimsonsocks.options.dnsTimeout", dnsTimeoutSpinner);

        dnsStaticHostsArea = new JTextArea(3, 28);
        dnsStaticHostsArea.setLineWrap(false);
        JScrollPane hostsScroll = new JScrollPane(dnsStaticHostsArea);
        hostsScroll.setPreferredSize(new Dimension(320, 70));
        addLabeledRow(panel, row++, "crimsonsocks.options.dnsStaticHosts", hostsScroll);

        GridBagConstraints gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        happyEyeballsCheck = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.dnsHappyEyeballs"));
        panel.add(happyEyeballsCheck, gbc);
        addHintRow(panel, row, "crimsonsocks.options.dns.hint");
        return panel;
    }

    private JPanel createAuditSection() {
        JPanel panel = createSection("crimsonsocks.options.audit.title");
        int row = 0;
        GridBagConstraints gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        auditEnabledCheck = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.audit.enabled"));
        auditEnabledCheck.addActionListener(e -> onDependentFieldChanged());
        panel.add(auditEnabledCheck, gbc);
        auditPathField = new JTextField(28);
        auditPathField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.audit.path.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.audit.path", auditPathField);
        gbc = baseGbc();
        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        redactSensitiveCheck = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.redact.enabled"));
        redactSensitiveCheck.addActionListener(e -> onDependentFieldChanged());
        panel.add(redactSensitiveCheck, gbc);
        redactionPatternsArea = new JTextArea(2, 28);
        redactionPatternsArea.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.redact.patterns.tooltip"));
        JScrollPane redactScroll = new JScrollPane(redactionPatternsArea);
        redactScroll.setPreferredSize(new Dimension(320, 52));
        addLabeledRow(panel, row++, "crimsonsocks.options.redact.patterns", redactScroll);
        addHintRow(panel, row, "crimsonsocks.options.audit.hint");
        return panel;
    }

    private JPanel createCaptureSection() {
        JPanel panel = createSection("crimsonsocks.options.capture.title");
        int row = 0;
        maxCaptureSpinner = new JSpinner(new SpinnerNumberModel(1024, 0, 65536, 256));
        addLabeledRow(panel, row++, "crimsonsocks.options.maxCaptureKiB", maxCaptureSpinner);

        maxTotalSpinner = new JSpinner(new SpinnerNumberModel(64, 0, 1024, 8));
        addLabeledRow(panel, row++, "crimsonsocks.options.maxTotalMiB", maxTotalSpinner);

        maxSessionsSpinner = new JSpinner(new SpinnerNumberModel(2000, 10, 100000, 100));
        maxCaptureSpinner.setToolTipText(
                Constant.messages.getString("crimsonsocks.options.maxCapture.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.maxSessions", maxSessionsSpinner);
        addHintRow(panel, row, "crimsonsocks.options.capture.hint");
        return panel;
    }

    private JPanel createUpstreamSection() {
        JPanel panel = createSection("crimsonsocks.options.upstream.title");
        int row = 0;
        upstreamModeCombo = new JComboBox<>(new Choice[] {
                new Choice(CrimsonSocksParam.UPSTREAM_DIRECT, "crimsonsocks.options.upstream.direct"),
                new Choice(CrimsonSocksParam.UPSTREAM_HTTP, "crimsonsocks.options.upstream.http"),
                new Choice(CrimsonSocksParam.UPSTREAM_HTTPS, "crimsonsocks.options.upstream.https"),
                new Choice(CrimsonSocksParam.UPSTREAM_SOCKS5, "crimsonsocks.options.upstream.socks5")
        });
        upstreamModeCombo.addActionListener(e -> onDependentFieldChanged());
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.mode", upstreamModeCombo);

        proxyDiscoveryCombo = new JComboBox<>(new Choice[] {
                new Choice("MANUAL", "crimsonsocks.options.discovery.manual"),
                new Choice("SYSTEM", "crimsonsocks.options.discovery.system"),
                new Choice("PAC", "crimsonsocks.options.discovery.pac")
        });
        proxyDiscoveryCombo.addActionListener(e -> onDependentFieldChanged());
        addLabeledRow(panel, row++, "crimsonsocks.options.proxyDiscovery", proxyDiscoveryCombo);
        pacUrlField = new JTextField(24);
        pacUrlField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.pacUrl.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.pacUrl", pacUrlField);

        upstreamAuthModeCombo = new JComboBox<>(new Choice[] {
                new Choice("NONE", "crimsonsocks.options.upstream.auth.none"),
                new Choice("BASIC", "crimsonsocks.options.upstream.auth.basic"),
                new Choice("NTLM", "crimsonsocks.options.upstream.auth.ntlm"),
                new Choice("NEGOTIATE", "crimsonsocks.options.upstream.auth.negotiate")
        });
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.authMode",
                upstreamAuthModeCombo);

        upstreamHostField = new JTextField(22);
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.host", upstreamHostField);

        upstreamPortSpinner = new JSpinner(new SpinnerNumberModel(8080, 1, 65535, 1));
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.port", upstreamPortSpinner);

        // PAC and system modes send the credentials only to these proxies.
        upstreamAuthHostsField = new JTextField(28);
        upstreamAuthHostsField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.upstream.authHosts.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.authHosts",
                upstreamAuthHostsField);

        upstreamUserField = new JTextField(22);
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.username", upstreamUserField);

        upstreamPasswordField = new JPasswordField(22);
        JPanel upstreamPwPanel = new JPanel(new BorderLayout(4, 0));
        upstreamPwPanel.add(upstreamPasswordField, BorderLayout.CENTER);
        showUpstreamPasswordCheck = new JCheckBox(
                Constant.messages.getString("crimsonsocks.options.showPassword"));
        showUpstreamPasswordCheck.addActionListener(e -> upstreamPasswordField.setEchoChar(
                showUpstreamPasswordCheck.isSelected() ? (char) 0 : defaultEchoChar));
        upstreamPwPanel.add(showUpstreamPasswordCheck, BorderLayout.EAST);
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.password", upstreamPwPanel);
        upstreamChainField = new JTextField(28);
        upstreamChainField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.upstream.chain.tooltip"));
        addLabeledRow(panel, row++, "crimsonsocks.options.upstream.chain", upstreamChainField);
        addHintRow(panel, row++, "crimsonsocks.options.upstream.hint");

        JPanel testPanel = new JPanel(new GridBagLayout());
        testPanel.setBorder(BorderFactory.createTitledBorder(Constant.messages.getString(
                "crimsonsocks.options.upstream.test.title")));
        int testRow = 0;
        GridBagConstraints tg = baseGbc();
        tg.gridx = 0;
        tg.gridy = testRow;
        testPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.upstream.test.host")), tg);
        tg.gridx = 1;
        tg.weightx = 1;
        upstreamTestHostField = new JTextField(
                uiState.get("upstream.test.host", "example.com"), 18);
        upstreamTestHostField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.upstream.test.host.tooltip"));
        testPanel.add(upstreamTestHostField, tg);
        tg.gridx = 2;
        tg.weightx = 0;
        testPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.upstream.test.port")), tg);
        tg.gridx = 3;
        upstreamTestPortSpinner = new JSpinner(new SpinnerNumberModel(
                clampTestPort(uiState.getInt("upstream.test.port", 443)), 1, 65535, 1));
        testPanel.add(upstreamTestPortSpinner, tg);
        tg.gridx = 4;
        upstreamTestButton = new JButton(Constant.messages.getString(
                "crimsonsocks.options.upstream.test.button"));
        upstreamTestButton.addActionListener(e -> testUpstream());
        testPanel.add(upstreamTestButton, tg);
        tg.gridx = 0;
        tg.gridy = ++testRow;
        tg.gridwidth = 5;
        tg.weightx = 1;
        tg.fill = GridBagConstraints.HORIZONTAL;
        upstreamTestResultLabel = new JLabel(" ");
        testPanel.add(upstreamTestResultLabel, tg);

        GridBagConstraints sectionGbc = baseGbc();
        sectionGbc.gridx = 0;
        sectionGbc.gridy = row;
        sectionGbc.gridwidth = 2;
        sectionGbc.weightx = 1;
        sectionGbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(testPanel, sectionGbc);
        return panel;
    }

    private static int clampTestPort(int port) {
        return port < 1 || port > 65535 ? 443 : port;
    }

    private void testUpstream() {
        Choice upstream = (Choice) upstreamModeCombo.getSelectedItem();
        String mode = upstream != null ? upstream.value : CrimsonSocksParam.UPSTREAM_DIRECT;
        String targetHost = upstreamTestHostField.getText() == null
                ? "" : upstreamTestHostField.getText().trim();
        if (targetHost.isEmpty()) {
            showTestResult(false, 0, Constant.messages.getString(
                    "crimsonsocks.options.upstream.test.missingTarget"));
            return;
        }
        int targetPort = ((Number) upstreamTestPortSpinner.getValue()).intValue();
        String proxyHost = upstreamHostField.getText() == null
                ? "" : upstreamHostField.getText().trim();
        if (!CrimsonSocksParam.UPSTREAM_DIRECT.equals(mode) && proxyHost.isEmpty()) {
            showTestResult(false, 0, Constant.messages.getString(
                    "crimsonsocks.options.upstream.test.missingProxy"));
            return;
        }
        int proxyPort = ((Number) upstreamPortSpinner.getValue()).intValue();
        String user = upstreamUserField.getText() == null
                ? "" : upstreamUserField.getText().trim();
        String pass = new String(upstreamPasswordField.getPassword());
        int timeoutMs = Math.max(1000,
                ((Number) connectTimeoutSpinner.getValue()).intValue() * 1000);

        uiState.put("upstream.test.host", targetHost);
        uiState.put("upstream.test.port", targetPort);
        uiState.save();

        CrimsonSocksParam testParam = buildTestParam(mode, proxyHost, proxyPort, user, pass);

        upstreamTestButton.setEnabled(false);
        java.awt.Color normal = UIManager.getColor("Label.foreground");
        upstreamTestResultLabel.setForeground(normal);
        upstreamTestResultLabel.setText(Constant.messages.getString(
                "crimsonsocks.options.upstream.test.testing"));
        final String testMode = mode;
        new SwingWorker<UpstreamTester.Result, Void>() {
            @Override
            protected UpstreamTester.Result doInBackground() {
                return UpstreamTester.test(testParam, "", targetHost, targetPort, timeoutMs);
            }

            @Override
            protected void done() {
                upstreamTestButton.setEnabled(true);
                try {
                    UpstreamTester.Result result = get();
                    showTestResult(result.isSuccess(), result.getElapsedMs(), result.getDetail());
                } catch (Exception e) {
                    Throwable cause = e.getCause() != null ? e.getCause() : e;
                    showTestResult(false, 0, Constant.messages.getString(
                            "crimsonsocks.options.upstream.test.error",
                            cause.getMessage() != null ? cause.getMessage() : cause.toString()));
                }
            }
        }.execute();
    }

    private CrimsonSocksParam buildTestParam(String mode, String proxyHost, int proxyPort,
            String user, String pass) {
        CrimsonSocksParam p = new CrimsonSocksParam();
        try {
            p.setUpstreamMode(mode);
            p.setUpstreamHost(proxyHost);
            p.setUpstreamPort(proxyPort);
            p.setUpstreamUsername(user);
            p.setUpstreamPassword(pass);
            Choice auth = (Choice) upstreamAuthModeCombo.getSelectedItem();
            if (auth != null) {
                p.setUpstreamAuthMode(auth.value);
            }
            p.setUpstreamChain(upstreamChainField.getText());
            p.setUpstreamAuthHosts(upstreamAuthHostsField.getText());
            Choice discovery = (Choice) proxyDiscoveryCombo.getSelectedItem();
            if (discovery != null) {
                p.setProxyDiscoveryMode(discovery.value);
            }
            p.setPacUrl(pacUrlField.getText());
            Choice trust = (Choice) tlsTrustModeCombo.getSelectedItem();
            if (trust != null) {
                p.setTlsTrustMode(trust.value);
            }
            p.setTlsCaPath(tlsCaPathField.getText());
            p.setTlsClientCertPath(tlsClientCertPathField.getText());
            p.setTlsClientKeyPath(tlsClientKeyPathField.getText());
            p.setTlsClientKeyPassword(new String(tlsClientKeyPasswordField.getPassword()));
            p.setUpstreamSniOverride(upstreamSniOverrideField.getText());
            p.setTlsMinVersion((String) tlsMinVersionCombo.getSelectedItem());
            p.setTlsMaxVersion((String) tlsMaxVersionCombo.getSelectedItem());
            Choice dns = (Choice) dnsModeCombo.getSelectedItem();
            if (dns != null) {
                p.setDnsMode(dns.value);
            }
            p.setDnsServers(dnsServersField.getText());
            p.setDnsTimeoutMs(((Number) dnsTimeoutSpinner.getValue()).intValue());
            p.setDnsStaticHosts(dnsStaticHostsArea.getText());
            p.setDnsHappyEyeballs(happyEyeballsCheck.isSelected());
            p.setConnectTimeoutMs(Math.max(1000,
                    ((Number) connectTimeoutSpinner.getValue()).intValue() * 1000));
        } catch (RuntimeException ignored) {
            // keep defaults for fields not valid yet
        }
        return p;
    }

    private void showTestResult(boolean success, long elapsedMs, String detail) {
        String text = Constant.messages.getString(success
                ? "crimsonsocks.options.upstream.test.success"
                : "crimsonsocks.options.upstream.test.failure", elapsedMs, detail);
        upstreamTestResultLabel.setText(text);
        upstreamTestResultLabel.setToolTipText(text);
        upstreamTestResultLabel.setForeground(success
                ? UIManager.getColor("Label.foreground") : errorColor());
    }

    private JPanel createAdvancedSection() {
        JPanel panel = createSection("crimsonsocks.options.advanced.title");
        int row = 0;
        handshakeTimeoutSpinner = new JSpinner(new SpinnerNumberModel(10, 1, 300, 1));
        addLabeledRow(panel, row++, "crimsonsocks.options.handshakeTimeout",
                handshakeTimeoutSpinner);

        connectTimeoutSpinner = new JSpinner(new SpinnerNumberModel(10, 1, 300, 1));
        addLabeledRow(panel, row++, "crimsonsocks.options.connectTimeout",
                connectTimeoutSpinner);

        idleTimeoutSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 86400, 30));
        addLabeledRow(panel, row++, "crimsonsocks.options.idleTimeout",
                idleTimeoutSpinner);
        addHintRow(panel, row, "crimsonsocks.options.advanced.hint");
        return panel;
    }

    private void onDependentFieldChanged() {
        if (!populating) {
            updateControls();
        }
    }

    private void updateControls() {
        Choice auth = (Choice) authModeCombo.getSelectedItem();
        boolean authRequired = auth != null
                && CrimsonSocksParam.AUTH_USERNAME_PASSWORD.equals(auth.value);
        usernameField.setEnabled(authRequired);
        passwordField.setEnabled(authRequired);
        showPasswordCheck.setEnabled(authRequired);

        Choice inspection = (Choice) inspectionModeCombo.getSelectedItem();
        boolean inspect = inspection != null
                && CrimsonSocksParam.INSPECT_INSPECT.equals(inspection.value);
        inspectionModeCombo.setEnabled(true);
        boolean tlsAvailable = extension.isTlsAvailable();
        tlsInterceptionCheckbox.setEnabled(inspect && tlsAvailable);
        if (!tlsAvailable) {
            tlsInterceptionCheckbox.setSelected(false);
        }
        caStatusLabel.setText(tlsAvailable
                ? Constant.messages.getString("crimsonsocks.options.ca.available")
                : Constant.messages.getString("crimsonsocks.options.ca.unavailable",
                        extension.getTlsError() != null ? extension.getTlsError() : "?"));
        caStatusLabel.setForeground(tlsAvailable
                ? UIManager.getColor("Label.foreground")
                : errorColor());
        exportCaButton.setEnabled(true);
        feedHistoryCheckbox.setEnabled(inspect);

        Choice upstream = (Choice) upstreamModeCombo.getSelectedItem();
        boolean upstreamEnabled = upstream != null
                && !CrimsonSocksParam.UPSTREAM_DIRECT.equals(upstream.value);
        Choice discovery = (Choice) proxyDiscoveryCombo.getSelectedItem();
        boolean manualMode = discovery != null && "MANUAL".equals(discovery.value);
        upstreamHostField.setEnabled(upstreamEnabled && manualMode);
        upstreamPortSpinner.setEnabled(upstreamEnabled && manualMode);
        // PAC and system modes find the proxy, but the user gives the credentials.
        boolean credentials = upstreamEnabled || !manualMode;
        upstreamAuthModeCombo.setEnabled(credentials);
        upstreamUserField.setEnabled(credentials);
        upstreamPasswordField.setEnabled(credentials);
        showUpstreamPasswordCheck.setEnabled(credentials);
        upstreamAuthHostsField.setEnabled(!manualMode);
        pacUrlField.setEnabled(discovery != null && "PAC".equals(discovery.value));
        upstreamChainField.setEnabled(discovery != null && "MANUAL".equals(discovery.value));
        Choice trust = (Choice) tlsTrustModeCombo.getSelectedItem();
        tlsCaPathField.setEnabled(trust != null && "CUSTOM_CA".equals(trust.value));
        tlsClientCertPathField.setEnabled(true);
        tlsClientKeyPathField.setEnabled(true);
        tlsClientKeyPasswordField.setEnabled(true);
        Choice dnsChoice = (Choice) dnsModeCombo.getSelectedItem();
        boolean customDns = dnsChoice != null && "CUSTOM".equals(dnsChoice.value);
        dnsServersField.setEnabled(customDns);
        dnsTimeoutSpinner.setEnabled(true);
        auditPathField.setEnabled(auditEnabledCheck.isSelected());
        redactionPatternsArea.setEnabled(redactSensitiveCheck.isSelected());

        String bind = bindAddressField.getText() == null ? "" : bindAddressField.getText().trim();
        boolean loopback = isLoopback(bind);
        if (bind.isEmpty()) {
            bindWarningLabel.setText(" ");
        } else if (!loopback && !authRequired) {
            bindWarningLabel.setText(Constant.messages.getString(
                    "crimsonsocks.options.bind.openProxyWarning"));
            bindWarningLabel.setForeground(errorColor());
        } else if (!loopback) {
            bindWarningLabel.setText(Constant.messages.getString(
                    "crimsonsocks.options.bind.nonLoopbackWarning"));
            bindWarningLabel.setForeground(UIManager.getColor("Label.foreground"));
        } else {
            bindWarningLabel.setText(" ");
        }

        refreshStatusLabel();
    }

    private void refreshStatusLabel() {
        String status;
        if (extension.isServerRunning()) {
            status = Constant.messages.getString("crimsonsocks.options.status.running",
                    extension.getParam().getBindAddress(), extension.getParam().getPort());
        } else if (extension.getLastError() != null) {
            status = Constant.messages.getString("crimsonsocks.options.status.error",
                    extension.getLastError());
        } else {
            status = Constant.messages.getString("crimsonsocks.options.status.stopped");
        }
        optionsStatusLabel.setText(status);
    }

    private static Color errorColor() {
        Color bg = UIManager.getColor("Panel.background");
        if (bg == null) {
            return new Color(180, 40, 40);
        }
        double luminance = (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) / 255.0;
        return luminance < 0.5 ? new Color(255, 130, 130) : new Color(170, 30, 30);
    }

    static boolean isLoopback(String host) {
        if (host == null) {
            return false;
        }
        String h = host.trim().toLowerCase(java.util.Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        return "localhost".equals(h) || h.startsWith("127.") || "::1".equals(h)
                || "0:0:0:0:0:0:0:1".equals(h);
    }

    private static <T> void selectChoice(JComboBox<T> combo, String value) {
        for (int i = 0; i < combo.getItemCount(); i++) {
            Object item = combo.getItemAt(i);
            if (item instanceof Choice && equal(((Choice) item).value, value)) {
                combo.setSelectedIndex(i);
                return;
            }
        }
    }

    private static boolean equal(String a, String b) {
        return a == null ? b == null : a.equals(b);
    }

    /** Prompts for a destination and exports ZAP's root CA certificate. */
    public void exportCaCert(Component parent) {
        if (!extension.isTlsAvailable()) {
            JOptionPane.showMessageDialog(parent,
                    Constant.messages.getString("crimsonsocks.options.ca.unavailable",
                            extension.getTlsError() != null ? extension.getTlsError() : "?"),
                    Constant.messages.getString("crimsonsocks.options.exportCa.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(
                Constant.messages.getString("crimsonsocks.options.exportCa.title"));
        chooser.setSelectedFile(new File("zap-root-ca.crt"));
        if (lastExportDir != null) {
            chooser.setCurrentDirectory(lastExportDir);
        }
        if (chooser.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        lastExportDir = file.getParentFile();
        if (lastExportDir != null) {
            uiState.put("export.dir", lastExportDir.getAbsolutePath());
            uiState.save();
        }
        if (file.exists()) {
            int confirm = JOptionPane.showConfirmDialog(parent,
                    Constant.messages.getString("crimsonsocks.export.overwrite", file.getName()),
                    Constant.messages.getString("crimsonsocks.options.exportCa.title"),
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (confirm != JOptionPane.YES_OPTION) {
                return;
            }
        }
        try {
            Path path = file.toPath();
            extension.exportCaCert(path);
            JOptionPane.showMessageDialog(parent,
                    Constant.messages.getString("crimsonsocks.options.exportCa.successPath",
                            path.toAbsolutePath().toString()),
                    Constant.messages.getString("crimsonsocks.options.exportCa.title"),
                    JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(parent,
                    Constant.messages.getString("crimsonsocks.options.exportCa.error")
                            + " " + ex.getMessage(),
                    Constant.messages.getString("crimsonsocks.options.exportCa.title"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    // --- AbstractParamPanel lifecycle ---

    @Override
    public void initParam(Object obj) {
        populating = true;
        CrimsonSocksParam param = extension.getParam();
        enabledCheckbox.setSelected(param.isEnabled());
        bindAddressField.setText(param.getBindAddress());
        portSpinner.setValue(param.getPort());
        selectChoice(authModeCombo, param.getAuthMode());
        usernameField.setText(param.getAuthUsername());
        passwordField.setText(param.getAuthPassword());
        showPasswordCheck.setSelected(false);
        passwordField.setEchoChar(defaultEchoChar);
        selectChoice(inspectionModeCombo, param.getInspectionMode());
        tlsInterceptionCheckbox.setSelected(param.isTlsInterception());
        feedHistoryCheckbox.setSelected(param.isFeedHistory());
        maxCaptureSpinner.setValue(Math.max(0, param.getMaxCaptureBytes() / 1024));
        maxTotalSpinner.setValue((int) Math.max(0, param.getMaxTotalCaptureBytes()
                / (1024 * 1024)));
        maxSessionsSpinner.setValue(param.getMaxSessions());
        selectChoice(upstreamModeCombo, param.getUpstreamMode());
        selectChoice(proxyDiscoveryCombo, param.getProxyDiscoveryMode());
        pacUrlField.setText(param.getPacUrl());
        selectChoice(upstreamAuthModeCombo, param.getUpstreamAuthMode());
        upstreamHostField.setText(param.getUpstreamHost());
        upstreamPortSpinner.setValue(param.getUpstreamPort());
        upstreamUserField.setText(param.getUpstreamUsername());
        upstreamPasswordField.setText(param.getUpstreamPassword());
        showUpstreamPasswordCheck.setSelected(false);
        upstreamPasswordField.setEchoChar(defaultEchoChar);
        upstreamChainField.setText(param.getUpstreamChain());
        upstreamAuthHostsField.setText(param.getUpstreamAuthHosts());
        selectChoice(tlsTrustModeCombo, param.getTlsTrustMode());
        tlsCaPathField.setText(param.getTlsCaPath());
        tlsClientCertPathField.setText(param.getTlsClientCertPath());
        tlsClientKeyPathField.setText(param.getTlsClientKeyPath());
        tlsClientKeyPasswordField.setText(param.getTlsClientKeyPassword());
        upstreamSniOverrideField.setText(param.getUpstreamSniOverride());
        selectChoice(tlsAlpnModeCombo, param.getTlsAlpnMode());
        tlsMinVersionCombo.setSelectedItem(param.getTlsMinVersion());
        tlsMaxVersionCombo.setSelectedItem(param.getTlsMaxVersion());
        selectChoice(dnsModeCombo, param.getDnsMode());
        dnsServersField.setText(param.getDnsServers());
        dnsTimeoutSpinner.setValue(param.getDnsTimeoutMs());
        dnsStaticHostsArea.setText(param.getDnsStaticHosts());
        happyEyeballsCheck.setSelected(param.isDnsHappyEyeballs());
        auditEnabledCheck.setSelected(param.isAuditEnabled());
        auditPathField.setText(param.getAuditPath());
        redactSensitiveCheck.setSelected(param.isRedactSensitive());
        redactionPatternsArea.setText(param.getRedactionPatterns());
        handshakeTimeoutSpinner.setValue(Math.max(1, param.getHandshakeTimeoutMs() / 1000));
        connectTimeoutSpinner.setValue(Math.max(1, param.getConnectTimeoutMs() / 1000));
        idleTimeoutSpinner.setValue(Math.max(0, param.getIdleTimeoutMs() / 1000));
        populating = false;
        updateControls();
        if (scrollPane != null) {
            scrollPane.getVerticalScrollBar().setValue(0);
        }
    }

    private void validateInputs() throws Exception {
        String bind = bindAddressField.getText() == null ? "" : bindAddressField.getText().trim();
        if (bind.isEmpty()) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonsocks.options.error.bindEmpty"));
        }
        if (bind.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonsocks.options.error.bindWhitespace"));
        }
        Choice auth = (Choice) authModeCombo.getSelectedItem();
        boolean authRequired = auth != null
                && CrimsonSocksParam.AUTH_USERNAME_PASSWORD.equals(auth.value);
        String user = usernameField.getText() == null ? "" : usernameField.getText().trim();
        String pass = new String(passwordField.getPassword());
        if (authRequired) {
            if (user.isEmpty()) {
                throw new IllegalArgumentException(
                        Constant.messages.getString("crimsonsocks.options.error.usernameEmpty"));
            }
            if (pass.isEmpty()) {
                throw new IllegalArgumentException(
                        Constant.messages.getString("crimsonsocks.options.error.passwordEmpty"));
            }
        }
        if (enabledCheckbox.isSelected() && !isLoopback(bind) && !authRequired) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonsocks.options.error.openProxy"));
        }
        Choice inspection = (Choice) inspectionModeCombo.getSelectedItem();
        boolean inspect = inspection != null
                && CrimsonSocksParam.INSPECT_INSPECT.equals(inspection.value);
        if (inspect && tlsInterceptionCheckbox.isSelected() && !extension.isTlsAvailable()) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonsocks.options.error.tlsUnavailable",
                            extension.getTlsError() != null ? extension.getTlsError() : "?"));
        }
        Choice upstream = (Choice) upstreamModeCombo.getSelectedItem();
        boolean upstreamEnabled = upstream != null
                && !CrimsonSocksParam.UPSTREAM_DIRECT.equals(upstream.value);
        Choice discovery = (Choice) proxyDiscoveryCombo.getSelectedItem();
        boolean manual = discovery == null || "MANUAL".equals(discovery.value);
        // The proxy host field is off in PAC and system modes.
        if (upstreamEnabled && manual) {
            String upHost = upstreamHostField.getText() == null
                    ? "" : upstreamHostField.getText().trim();
            if (upHost.isEmpty()) {
                throw new IllegalArgumentException(
                        Constant.messages.getString("crimsonsocks.options.error.upstreamHostEmpty"));
            }
        }
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        validateInputs();
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        validateInputs();
        CrimsonSocksParam param = extension.getParam();
        param.setEnabled(enabledCheckbox.isSelected());
        param.setBindAddress(bindAddressField.getText().trim());
        param.setPort((Integer) portSpinner.getValue());
        Choice auth = (Choice) authModeCombo.getSelectedItem();
        param.setAuthMode(auth != null ? auth.value : CrimsonSocksParam.AUTH_NONE);
        param.setAuthUsername(usernameField.getText() == null
                ? "" : usernameField.getText().trim());
        param.setAuthPassword(new String(passwordField.getPassword()));
        Choice inspection = (Choice) inspectionModeCombo.getSelectedItem();
        param.setInspectionMode(inspection != null
                ? inspection.value : CrimsonSocksParam.INSPECT_PASS_THROUGH);
        param.setTlsInterception(tlsInterceptionCheckbox.isSelected());
        param.setFeedHistory(feedHistoryCheckbox.isSelected());
        param.setMaxCaptureBytes(((Number) maxCaptureSpinner.getValue()).intValue() * 1024);
        param.setMaxTotalCaptureBytes(
                ((Number) maxTotalSpinner.getValue()).longValue() * 1024L * 1024L);
        param.setMaxSessions(((Number) maxSessionsSpinner.getValue()).intValue());
        Choice upstream = (Choice) upstreamModeCombo.getSelectedItem();
        param.setUpstreamMode(upstream != null ? upstream.value : CrimsonSocksParam.UPSTREAM_DIRECT);
        param.setUpstreamHost(upstreamHostField.getText() == null
                ? "" : upstreamHostField.getText().trim());
        param.setUpstreamPort((Integer) upstreamPortSpinner.getValue());
        param.setUpstreamUsername(upstreamUserField.getText() == null
                ? "" : upstreamUserField.getText().trim());
        param.setUpstreamPassword(new String(upstreamPasswordField.getPassword()));
        Choice authMode = (Choice) upstreamAuthModeCombo.getSelectedItem();
        param.setUpstreamAuthMode(authMode != null ? authMode.value : "BASIC");
        param.setUpstreamChain(upstreamChainField.getText());
        param.setUpstreamAuthHosts(upstreamAuthHostsField.getText());
        Choice discovery = (Choice) proxyDiscoveryCombo.getSelectedItem();
        param.setProxyDiscoveryMode(discovery != null ? discovery.value : "MANUAL");
        param.setPacUrl(pacUrlField.getText());
        Choice tlsTrust = (Choice) tlsTrustModeCombo.getSelectedItem();
        param.setTlsTrustMode(tlsTrust != null ? tlsTrust.value : "TRUST_ALL");
        param.setTlsCaPath(tlsCaPathField.getText());
        param.setTlsClientCertPath(tlsClientCertPathField.getText());
        param.setTlsClientKeyPath(tlsClientKeyPathField.getText());
        param.setTlsClientKeyPassword(new String(tlsClientKeyPasswordField.getPassword()));
        param.setUpstreamSniOverride(upstreamSniOverrideField.getText());
        Choice alpn = (Choice) tlsAlpnModeCombo.getSelectedItem();
        param.setTlsAlpnMode(alpn != null ? alpn.value : "AUTO");
        param.setTlsMinVersion((String) tlsMinVersionCombo.getSelectedItem());
        param.setTlsMaxVersion((String) tlsMaxVersionCombo.getSelectedItem());
        Choice dns = (Choice) dnsModeCombo.getSelectedItem();
        param.setDnsMode(dns != null ? dns.value : "SYSTEM");
        param.setDnsServers(dnsServersField.getText());
        param.setDnsTimeoutMs(((Number) dnsTimeoutSpinner.getValue()).intValue());
        param.setDnsStaticHosts(dnsStaticHostsArea.getText());
        param.setDnsHappyEyeballs(happyEyeballsCheck.isSelected());
        param.setAuditEnabled(auditEnabledCheck.isSelected());
        param.setAuditPath(auditPathField.getText());
        param.setRedactSensitive(redactSensitiveCheck.isSelected());
        param.setRedactionPatterns(redactionPatternsArea.getText());
        param.setHandshakeTimeoutMs(
                ((Number) handshakeTimeoutSpinner.getValue()).intValue() * 1000);
        param.setConnectTimeoutMs(((Number) connectTimeoutSpinner.getValue()).intValue() * 1000);
        param.setIdleTimeoutMs(((Number) idleTimeoutSpinner.getValue()).intValue() * 1000);

        try {
            extension.applySettings();
        } catch (Exception e) {
            refreshStatusLabel();
            throw e;
        }
        updateControls();
    }

    @Override
    public void onShow() {
        super.onShow();
        updateControls();
        refreshStatusLabel();
    }

    /** Simple combo item with a stable value and localized display label. */
    private static final class Choice {
        final String value;
        final String labelKey;

        Choice(String value, String labelKey) {
            this.value = value;
            this.labelKey = labelKey;
        }

        @Override
        public String toString() {
            return Constant.messages.getString(labelKey);
        }
    }

    /** Small DocumentListener adapter. */
    private static final class SimpleDocumentListener implements javax.swing.event.DocumentListener {
        private final Runnable onChange;

        SimpleDocumentListener(Runnable onChange) {
            this.onChange = onChange;
        }

        @Override
        public void insertUpdate(javax.swing.event.DocumentEvent e) {
            onChange.run();
        }

        @Override
        public void removeUpdate(javax.swing.event.DocumentEvent e) {
            onChange.run();
        }

        @Override
        public void changedUpdate(javax.swing.event.DocumentEvent e) {
            onChange.run();
        }
    }
}
