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
import com.crimsonwall.crimsonsocks.socks.ProbeService;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.table.AbstractTableModel;
import org.parosproxy.paros.Constant;

/** Connectivity probe / matrix dialog using the configured egress routes and TLS policy. */
public class ProbeDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final ExtensionCrimsonSocks extension;
    private final JTextArea targetsArea = new JTextArea(4, 40);
    private final JCheckBox directCheck = new JCheckBox(
            Constant.messages.getString("crimsonsocks.probe.direct"), true);
    private final JCheckBox currentCheck = new JCheckBox(
            Constant.messages.getString("crimsonsocks.probe.current"), true);
    private final JCheckBox tlsCheck = new JCheckBox(
            Constant.messages.getString("crimsonsocks.probe.tryTls"), true);
    private final JButton runButton = new JButton(
            Constant.messages.getString("crimsonsocks.probe.run"));
    private final JLabel statusLabel = new JLabel(" ");
    private final ProbeTableModel tableModel = new ProbeTableModel();
    private final JTable table = new JTable(tableModel);

    public ProbeDialog(Window owner, ExtensionCrimsonSocks extension, StreamSession selected) {
        super(owner, Constant.messages.getString("crimsonsocks.probe.title"),
                ModalityType.MODELESS);
        this.extension = extension;
        setLayout(new BorderLayout());
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        setSize(920, 600);
        setLocationRelativeTo(owner);

        JPanel top = new JPanel(new BorderLayout());
        targetsArea.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12));
        targetsArea.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        if (selected != null && selected.getTarget() != null) {
            targetsArea.setText(selected.getTargetString());
        } else {
            targetsArea.setText("example.com:443");
        }
        JPanel targetsPanel = new JPanel(new BorderLayout());
        targetsPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonsocks.probe.targets")));
        targetsPanel.add(new JScrollPane(targetsArea), BorderLayout.CENTER);
        top.add(targetsPanel, BorderLayout.CENTER);

        JPanel options = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        options.add(directCheck);
        options.add(currentCheck);
        options.add(tlsCheck);
        options.add(runButton);
        top.add(options, BorderLayout.SOUTH);
        add(top, BorderLayout.NORTH);

        table.setFillsViewportHeight(true);
        table.setAutoCreateRowSorter(false);
        table.getColumnModel().getColumn(0).setPreferredWidth(190);
        table.getColumnModel().getColumn(1).setPreferredWidth(190);
        table.getColumnModel().getColumn(2).setPreferredWidth(70);
        table.getColumnModel().getColumn(3).setPreferredWidth(120);
        table.getColumnModel().getColumn(4).setPreferredWidth(300);
        table.getColumnModel().getColumn(5).setPreferredWidth(70);
        add(new JScrollPane(table), BorderLayout.CENTER);

        statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        add(statusLabel, BorderLayout.SOUTH);

        runButton.addActionListener(e -> runProbe());
    }

    private void runProbe() {
        List<Target> targets = parseTargets(targetsArea.getText());
        if (targets.isEmpty()) {
            statusLabel.setText(Constant.messages.getString("crimsonsocks.probe.noTargets"));
            return;
        }
        boolean useDirect = directCheck.isSelected();
        boolean useCurrent = currentCheck.isSelected();
        if (!useDirect && !useCurrent) {
            statusLabel.setText(Constant.messages.getString("crimsonsocks.probe.noRoutes"));
            return;
        }
        tableModel.clear();
        runButton.setEnabled(false);
        statusLabel.setText(Constant.messages.getString("crimsonsocks.probe.running"));
        int timeout = Math.max(1000, extension.getParam().getConnectTimeoutMs());
        new SwingWorker<Integer, ProbeTableModel.Row>() {
            @Override
            protected Integer doInBackground() {
                int count = 0;
                for (Target target : targets) {
                    if (useDirect) {
                        publish(probeTarget(target, "direct",
                                Constant.messages.getString("crimsonsocks.probe.routeDirect"),
                                timeout));
                        count++;
                    }
                    if (useCurrent) {
                        publish(probeTarget(target, "",
                                Constant.messages.getString("crimsonsocks.probe.routeCurrent"),
                                timeout));
                        count++;
                    }
                }
                return count;
            }

            @Override
            protected void process(List<ProbeTableModel.Row> chunks) {
                for (ProbeTableModel.Row row : chunks) {
                    tableModel.add(row);
                }
            }

            @Override
            protected void done() {
                runButton.setEnabled(true);
                try {
                    statusLabel.setText(Constant.messages.getString(
                            "crimsonsocks.probe.done", get()));
                } catch (Exception e) {
                    statusLabel.setText(Constant.messages.getString(
                            "crimsonsocks.probe.done", 0));
                }
            }
        }.execute();
    }

    private ProbeTableModel.Row probeTarget(Target target, String ruleRoute, String routeLabel,
            int timeout) {
        ProbeService.ProbeResult result = ProbeService.probe(extension.getParam(), ruleRoute,
                target.host, target.port, target.tls, timeout);
        String tlsInfo = "";
        if (result.tls) {
            tlsInfo = result.tlsProtocol
                    + (result.alpn.isEmpty() ? "" : " / " + result.alpn);
        }
        String detail = result.error;
        if (result.connected && detail.isEmpty()) {
            detail = result.certSubject;
            if (detail.isEmpty() && result.cipher != null && !result.cipher.isEmpty()) {
                detail = result.cipher;
            }
        }
        return new ProbeTableModel.Row(
                target.host + ":" + target.port + (target.tls ? " (TLS)" : ""),
                routeLabel,
                result.connected ? "OK" : "FAIL",
                tlsInfo,
                detail,
                result.elapsedMs);
    }

    private static List<Target> parseTargets(String text) {
        List<Target> list = new ArrayList<>();
        if (text == null) {
            return list;
        }
        for (String line : text.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            boolean tls = false;
            if (trimmed.toLowerCase(java.util.Locale.ROOT).startsWith("tls://")) {
                tls = true;
                trimmed = trimmed.substring(6);
            }
            String host = trimmed;
            int port = tls ? 443 : 80;
            if (trimmed.startsWith("[")) {
                int end = trimmed.indexOf(']');
                if (end > 0) {
                    host = trimmed.substring(1, end);
                    if (end + 1 < trimmed.length() && trimmed.charAt(end + 1) == ':') {
                        try {
                            port = Integer.parseInt(trimmed.substring(end + 2));
                        } catch (NumberFormatException ignored) {
                            continue;
                        }
                    }
                }
            } else {
                int colon = trimmed.lastIndexOf(':');
                if (colon > 0 && trimmed.indexOf(':') == colon) {
                    host = trimmed.substring(0, colon);
                    try {
                        port = Integer.parseInt(trimmed.substring(colon + 1));
                    } catch (NumberFormatException ignored) {
                        continue;
                    }
                }
            }
            if (!host.isEmpty() && port > 0 && port <= 65535) {
                list.add(new Target(host, port, tls));
            }
        }
        return list;
    }

    private static final class Target {
        final String host;
        final int port;
        final boolean tls;

        Target(String host, int port, boolean tls) {
            this.host = host;
            this.port = port;
            this.tls = tls;
        }
    }

    private static final class ProbeTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        static final class Row {
            final String target;
            final String route;
            final String connected;
            final String tls;
            final String detail;
            final long elapsed;

            Row(String target, String route, String connected, String tls, String detail,
                    long elapsed) {
                this.target = target;
                this.route = route;
                this.connected = connected;
                this.tls = tls;
                this.detail = detail;
                this.elapsed = elapsed;
            }
        }

        private final List<Row> rows = new ArrayList<>();
        private final String[] columns = {
                Constant.messages.getString("crimsonsocks.probe.col.target"),
                Constant.messages.getString("crimsonsocks.probe.col.route"),
                Constant.messages.getString("crimsonsocks.probe.col.connected"),
                Constant.messages.getString("crimsonsocks.probe.col.tls"),
                Constant.messages.getString("crimsonsocks.probe.col.detail"),
                Constant.messages.getString("crimsonsocks.probe.col.elapsed")
        };

        void clear() {
            rows.clear();
            fireTableDataChanged();
        }

        void add(Row row) {
            rows.add(row);
            fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return columns.length;
        }

        @Override
        public String getColumnName(int column) {
            return columns[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Row r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0: return r.target;
                case 1: return r.route;
                case 2: return r.connected;
                case 3: return r.tls;
                case 4: return r.detail;
                case 5: return r.elapsed;
                default: return null;
            }
        }
    }
}
