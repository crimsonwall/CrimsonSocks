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

import org.zaproxy.zap.utils.ZapHtmlLabel;
import com.crimsonwall.crimsonsocks.ExtensionCrimsonSocks;
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.export.PcapWriter;
import com.crimsonwall.crimsonsocks.export.Redactor;
import com.crimsonwall.crimsonsocks.socks.ProbeService;
import com.crimsonwall.crimsonsocks.socks.SocksServer;
import com.crimsonwall.crimsonsocks.socks.StreamSession;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.net.InetSocketAddress;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.EventQueue;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JEditorPane;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.JToolBar;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.SwingConstants;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.TableColumnModelEvent;
import javax.swing.event.TableColumnModelListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableRowSorter;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.extension.manualrequest.ManualRequestEditorDialog;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.extension.AbstractPanel;

/**
 * Main status panel for CrimsonSocks: toolbar with server controls, filter/status row, card-based
 * empty/table area and a detail area with Summary, HTTP exchange viewer and paged hex/text viewers.
 */
public class CrimsonSocksPanel extends AbstractPanel implements SocksServer.SessionListener {

    private static final long serialVersionUID = 1L;
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());
    private static final DateTimeFormatter FULL_TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final ExtensionCrimsonSocks extension;
    private final StreamTableModel tableModel;
    private final JTable streamTable;
    private final CardLayout tableCards = new CardLayout();
    private final JPanel tableCardsPanel = new JPanel(tableCards);
    // The text is fixed. ZAP shows HTML only in this label type.
    private final JLabel emptyTableLabel = new ZapHtmlLabel("");
    private final JLabel statusLabel;
    private final JButton startStopButton;
    private final JToggleButton pauseButton;
    private final JTextField filterField;
    private final JComboBox<String> stateFilter;
    private final JComboBox<String> captureModeCombo;
    private final JCheckBox tlsQuickCheck;
    private boolean syncingQuickControls;
    private final JLabel detailHeader;
    private final SummaryPanel summaryPanel;
    private final HttpPanel httpPanel;
    private final WebSocketPanel webSocketPanel;
    private final DirectionPanel upPanel;
    private final DirectionPanel downPanel;
    private final JTabbedPane detailTabs;

    private final UiStateStore uiState = new UiStateStore();
    private final JSplitPane splitPane;
    private final List<StreamSession> allSessions = new ArrayList<>();
    private final Set<Long> dirtyIds = ConcurrentHashMap.newKeySet();
    private final Map<Long, String> lastSignatures = new HashMap<>();
    private final Timer refreshTimer;
    private final Timer uiSaveTimer;
    private volatile boolean paused;
    private Long selectedSessionId;
    private boolean updatingFilter;
    private volatile SocksServer server;

    @SuppressWarnings("this-escape")
    public CrimsonSocksPanel(ExtensionCrimsonSocks extension) {
        this.extension = extension;
        this.server = extension.getServer();
        setName(Constant.messages.getString("crimsonsocks.panel.title"));
        setLayout(new BorderLayout());

        // --- Top area: toolbar, filter row, status row (kept together so nothing clips) ---
        JPanel north = new JPanel(new BorderLayout());
        JToolBar toolbar = new JToolBar();
        toolbar.setFloatable(false);
        toolbar.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));

        startStopButton = new JButton();
        startStopButton.addActionListener(e -> toggleServer());
        toolbar.add(startStopButton);
        toolbar.addSeparator();

        JButton clearButton = new JButton(Constant.messages.getString("crimsonsocks.button.clear"));
        clearButton.setToolTipText(Constant.messages.getString("crimsonsocks.button.clear.tooltip"));
        clearButton.addActionListener(e -> {
            extension.clearHistory();
            updateStatus();
        });
        toolbar.add(clearButton);

        JButton disconnectButton = new JButton(
                Constant.messages.getString("crimsonsocks.button.disconnectAll"));
        disconnectButton.setToolTipText(
                Constant.messages.getString("crimsonsocks.button.disconnectAll.tooltip"));
        disconnectButton.addActionListener(e -> disconnectAll());
        toolbar.add(disconnectButton);

        pauseButton = new JToggleButton(Constant.messages.getString("crimsonsocks.button.pause"));
        pauseButton.setToolTipText(Constant.messages.getString("crimsonsocks.button.pause.tooltip"));
        pauseButton.addActionListener(e -> {
            paused = pauseButton.isSelected();
            pauseButton.setText(Constant.messages.getString(paused
                    ? "crimsonsocks.button.resume" : "crimsonsocks.button.pause"));
            updateStatus();
        });
        toolbar.add(pauseButton);

        JButton exportButton = new JButton(
                Constant.messages.getString("crimsonsocks.button.export"));
        exportButton.setToolTipText(Constant.messages.getString("crimsonsocks.button.export.tooltip"));
        exportButton.addActionListener(e -> showExportMenu(exportButton));
        toolbar.add(exportButton);

        JButton settingsButton = new JButton(
                Constant.messages.getString("crimsonsocks.button.settings"));
        settingsButton.setToolTipText(Constant.messages.getString("crimsonsocks.button.settings.tooltip"));
        settingsButton.addActionListener(e -> showSettingsMenu(settingsButton));
        toolbar.add(settingsButton);
        north.add(toolbar, BorderLayout.NORTH);

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        filterBar.add(new JLabel(Constant.messages.getString("crimsonsocks.filter.label")));
        filterField = new JTextField(24);
        filterField.setToolTipText(Constant.messages.getString("crimsonsocks.filter.tooltip"));
        filterField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyFilter();
                scheduleUiSave();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyFilter();
                scheduleUiSave();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyFilter();
                scheduleUiSave();
            }
        });
        filterBar.add(filterField);
        stateFilter = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.filter.all"),
                Constant.messages.getString("crimsonsocks.filter.active"),
                Constant.messages.getString("crimsonsocks.filter.closed"),
                Constant.messages.getString("crimsonsocks.filter.errors"),
                Constant.messages.getString("crimsonsocks.filter.inspected"),
                Constant.messages.getString("crimsonsocks.filter.passthrough")
        });
        stateFilter.setToolTipText(Constant.messages.getString("crimsonsocks.filter.stateTooltip"));
        stateFilter.addActionListener(e -> {
            applyFilter();
            scheduleUiSave();
        });
        filterBar.add(stateFilter);

        JButton resetFilter = new JButton(
                Constant.messages.getString("crimsonsocks.filter.reset"));
        resetFilter.setToolTipText(Constant.messages.getString("crimsonsocks.filter.reset.tooltip"));
        resetFilter.addActionListener(e -> resetFilter());
        filterBar.add(resetFilter);
        filterField.getInputMap(JComponent.WHEN_FOCUSED).put(
                KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "resetFilter");
        filterField.getActionMap().put("resetFilter", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                resetFilter();
            }
        });
        north.add(filterBar, BorderLayout.CENTER);

        JPanel statusPanel = new JPanel(new BorderLayout());
        statusLabel = new JLabel(" ");
        statusLabel.setBorder(BorderFactory.createEmptyBorder(2, 6, 4, 6));
        statusPanel.add(statusLabel, BorderLayout.CENTER);

        JPanel quickBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
        JLabel captureLabel = new JLabel(Constant.messages.getString("crimsonsocks.quick.capture"));
        captureLabel.setToolTipText(Constant.messages.getString("crimsonsocks.quick.capture.tooltip"));
        quickBar.add(captureLabel);
        captureModeCombo = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.mode.passthrough"),
                Constant.messages.getString("crimsonsocks.mode.inspect")
        });
        captureModeCombo.setToolTipText(Constant.messages.getString("crimsonsocks.quick.capture.tooltip"));
        captureModeCombo.addActionListener(e -> {
            if (!syncingQuickControls) {
                applyQuickSettings();
            }
        });
        quickBar.add(captureModeCombo);
        tlsQuickCheck = new JCheckBox(Constant.messages.getString("crimsonsocks.quick.tls"));
        tlsQuickCheck.setToolTipText(Constant.messages.getString("crimsonsocks.quick.tls.tooltip"));
        tlsQuickCheck.addActionListener(e -> {
            if (!syncingQuickControls) {
                applyQuickSettings();
            }
        });
        quickBar.add(tlsQuickCheck);
        statusPanel.add(quickBar, BorderLayout.EAST);
        north.add(statusPanel, BorderLayout.SOUTH);
        add(north, BorderLayout.NORTH);

        // --- Table + detail split ---
        splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        splitPane.setResizeWeight(0.45);

        tableModel = new StreamTableModel();
        streamTable = new JTable(tableModel);
        streamTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        streamTable.setAutoCreateRowSorter(false);
        TableRowSorter<StreamTableModel> sorter = new TableRowSorter<>(tableModel);
        streamTable.setRowSorter(sorter);
        streamTable.setDefaultRenderer(Object.class, new StreamCellRenderer());
        streamTable.setFillsViewportHeight(true);
        streamTable.setRowHeight(Math.max(20, streamTable.getRowHeight()));
        int[] widths = {45, 85, 125, 190, 100, 115, 75, 75, 80, 75};
        for (int i = 0; i < widths.length; i++) {
            streamTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        sorter.setSortKeys(Collections.singletonList(new RowSorter.SortKey(0, SortOrder.DESCENDING)));
        streamTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                onSelectionChanged();
            }
        });
        streamTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                maybeShowPopup(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybeShowPopup(e);
            }
        });

        JScrollPane tableScroll = new JScrollPane(streamTable);
        emptyTableLabel.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        emptyTableLabel.setVerticalAlignment(SwingConstants.CENTER);
        emptyTableLabel.setHorizontalAlignment(SwingConstants.CENTER);
        tableCardsPanel.add(tableScroll, "table");
        tableCardsPanel.add(emptyTableLabel, "empty");
        splitPane.setTopComponent(tableCardsPanel);

        // --- Detail area ---
        JPanel detailPanel = new JPanel(new BorderLayout());
        detailHeader = new JLabel(Constant.messages.getString("crimsonsocks.detail.none"));
        detailHeader.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        detailHeader.setFont(detailHeader.getFont().deriveFont(Font.BOLD));
        detailPanel.add(detailHeader, BorderLayout.NORTH);

        detailTabs = new JTabbedPane();
        summaryPanel = new SummaryPanel();
        httpPanel = new HttpPanel();
        webSocketPanel = new WebSocketPanel();
        upPanel = new DirectionPanel();
        downPanel = new DirectionPanel();
        detailTabs.addTab(Constant.messages.getString("crimsonsocks.tab.summary"), summaryPanel);
        detailTabs.addTab(Constant.messages.getString("crimsonsocks.tab.http"), httpPanel);
        detailTabs.addTab(Constant.messages.getString("crimsonsocks.tab.websocket"), webSocketPanel);
        detailTabs.addTab(Constant.messages.getString("crimsonsocks.tab.hex.client"), upPanel);
        detailTabs.addTab(Constant.messages.getString("crimsonsocks.tab.hex.server"), downPanel);
        detailPanel.add(detailTabs, BorderLayout.CENTER);
        splitPane.setBottomComponent(detailPanel);
        splitPane.setDividerLocation(260);

        add(splitPane, BorderLayout.CENTER);
        setIcon(ExtensionCrimsonSocks.getIcon());

        refreshTimer = new Timer(250, e -> flushDirtySessions());
        refreshTimer.setRepeats(true);
        refreshTimer.start();
        uiSaveTimer = new Timer(700, e -> saveUiState());
        uiSaveTimer.setRepeats(false);

        restoreUiState();
        detailTabs.addChangeListener(e -> scheduleUiSave());
        splitPane.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY,
                e -> scheduleUiSave());
        streamTable.getColumnModel().addColumnModelListener(new TableColumnModelListener() {
            @Override
            public void columnAdded(TableColumnModelEvent e) {
                // ignore
            }

            @Override
            public void columnRemoved(TableColumnModelEvent e) {
                // ignore
            }

            @Override
            public void columnMoved(TableColumnModelEvent e) {
                scheduleUiSave();
            }

            @Override
            public void columnMarginChanged(javax.swing.event.ChangeEvent e) {
                scheduleUiSave();
            }

            @Override
            public void columnSelectionChanged(ListSelectionEvent e) {
                // ignore
            }
        });

        updateStatus();
        refreshOnboarding();
        updateTableEmptyState();
    }

    // --- UI state persistence ---

    private void restoreUiState() {
        String filter = uiState.get("panel.filter", "");
        if (!filter.isEmpty()) {
            filterField.setText(filter);
        }
        int stateIdx = uiState.getInt("panel.stateFilter", 0);
        if (stateIdx >= 0 && stateIdx < stateFilter.getItemCount()) {
            stateFilter.setSelectedIndex(stateIdx);
        }
        int tabIdx = uiState.getInt("panel.detailTab", 0);
        if (tabIdx >= 0 && tabIdx < detailTabs.getTabCount()) {
            detailTabs.setSelectedIndex(tabIdx);
        }
        int divider = uiState.getInt("panel.divider", 260);
        if (divider > 40) {
            splitPane.setDividerLocation(divider);
        }
        restoreTableLayout();
    }

    private void restoreTableLayout() {
        TableColumnModel cm = streamTable.getColumnModel();
        int count = cm.getColumnCount();
        String orderStr = uiState.get("panel.columnOrder", "");
        if (!orderStr.isEmpty()) {
            String[] parts = orderStr.split(",");
            if (parts.length == count) {
                int[] order = new int[count];
                boolean[] seen = new boolean[count];
                boolean valid = true;
                for (int i = 0; i < count; i++) {
                    try {
                        int modelIndex = Integer.parseInt(parts[i].trim());
                        if (modelIndex < 0 || modelIndex >= count || seen[modelIndex]) {
                            valid = false;
                            break;
                        }
                        seen[modelIndex] = true;
                        order[i] = modelIndex;
                    } catch (NumberFormatException e) {
                        valid = false;
                        break;
                    }
                }
                if (valid) {
                    for (int target = 0; target < count; target++) {
                        int current = findColumnByModelIndex(cm, order[target]);
                        if (current >= 0 && current != target) {
                            streamTable.moveColumn(current, target);
                        }
                    }
                }
            }
        }
        String widthsStr = uiState.get("panel.columnWidths", "");
        if (!widthsStr.isEmpty()) {
            String[] parts = widthsStr.split(",");
            if (parts.length == count) {
                for (int i = 0; i < count; i++) {
                    try {
                        int width = Integer.parseInt(parts[i].trim());
                        if (width > 0) {
                            cm.getColumn(i).setPreferredWidth(width);
                        }
                    } catch (NumberFormatException ignored) {
                        // keep default width
                    }
                }
            }
        }
    }

    private static int findColumnByModelIndex(TableColumnModel cm, int modelIndex) {
        for (int i = 0; i < cm.getColumnCount(); i++) {
            if (cm.getColumn(i).getModelIndex() == modelIndex) {
                return i;
            }
        }
        return -1;
    }

    private void scheduleUiSave() {
        if (uiSaveTimer != null) {
            uiSaveTimer.restart();
        }
    }

    private void saveUiState() {
        if (filterField == null || stateFilter == null || detailTabs == null) {
            return;
        }
        uiState.put("panel.filter", filterField.getText() != null ? filterField.getText() : "");
        uiState.put("panel.stateFilter", stateFilter.getSelectedIndex());
        uiState.put("panel.detailTab", detailTabs.getSelectedIndex());
        uiState.put("panel.divider", splitPane.getDividerLocation());
        TableColumnModel cm = streamTable.getColumnModel();
        StringBuilder order = new StringBuilder();
        StringBuilder widths = new StringBuilder();
        for (int i = 0; i < cm.getColumnCount(); i++) {
            TableColumn column = cm.getColumn(i);
            if (i > 0) {
                order.append(',');
                widths.append(',');
            }
            order.append(column.getModelIndex());
            widths.append(column.getWidth() > 0 ? column.getWidth() : column.getPreferredWidth());
        }
        uiState.put("panel.columnOrder", order.toString());
        uiState.put("panel.columnWidths", widths.toString());
        uiState.save();
    }

    public void setServer(SocksServer server) {
        this.server = server;
        updateStatus();
    }

    // --- Server controls ---

    private void toggleServer() {
        if (extension.isServerRunning()) {
            extension.stopServer();
        } else {
            try {
                extension.startServer();
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this,
                        Constant.messages.getString("crimsonsocks.error.startFailed",
                                ex.getMessage() != null ? ex.getMessage() : ex.toString()),
                        Constant.messages.getString("crimsonsocks.panel.title"),
                        JOptionPane.ERROR_MESSAGE);
            }
        }
        updateStatus();
        refreshOnboarding();
    }

    private void disconnectAll() {
        int active = extension.getActiveStreamCount();
        if (active > 0) {
            int choice = JOptionPane.showConfirmDialog(this,
                    Constant.messages.getString("crimsonsocks.confirm.disconnectAll", active),
                    Constant.messages.getString("crimsonsocks.panel.title"),
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.OK_OPTION) {
                return;
            }
        }
        extension.disconnectAll();
        selectedSessionId = null;
        showNoSelection();
        updateStatus();
    }

    /** Updates the status row and Start/Stop button. Safe from any thread. */
    public void updateStatus() {
        if (!EventQueue.isDispatchThread()) {
            EventQueue.invokeLater(this::updateStatus);
            return;
        }
        SocksServer s = server != null ? server : extension.getServer();
        boolean running = s != null && s.isRunning();
        startStopButton.setText(Constant.messages.getString(
                running ? "crimsonsocks.button.stop" : "crimsonsocks.button.start"));
        startStopButton.setToolTipText(Constant.messages.getString(
                running ? "crimsonsocks.button.stop.tooltip" : "crimsonsocks.button.start.tooltip"));

        CrimsonSocksParam param = extension.getParam();
        syncQuickControls();
        String pausedSuffix = paused
                ? Constant.messages.getString("crimsonsocks.status.uiPaused") : "";
        if (running && s != null && param != null) {
            java.net.InetSocketAddress addr = s.getListenAddress();
            String addrStr = addr != null
                    ? StreamSession.formatAddress(addr)
                    : param.getBindAddress() + ":" + param.getPort();
            int active = s.getActiveSessionCount();
            int total = s.getSessionCount();
            statusLabel.setText(Constant.messages.getString("crimsonsocks.status.listening",
                    addrStr, active, total) + pausedSuffix);
        } else {
            String err = s != null ? s.getLastError() : null;
            if (err != null && !err.isEmpty()) {
                statusLabel.setText(Constant.messages.getString(
                        "crimsonsocks.status.stoppedError", err) + pausedSuffix);
            } else {
                statusLabel.setText(Constant.messages.getString("crimsonsocks.status.stopped")
                        + pausedSuffix);
            }
        }
        detailHeader.setText(selectedSessionId == null
                ? Constant.messages.getString("crimsonsocks.detail.none")
                : Constant.messages.getString("crimsonsocks.detail.selected", selectedSessionId));
    }

    private void resetFilter() {
        filterField.setText("");
        stateFilter.setSelectedIndex(0);
    }

    private void applyQuickSettings() {
        CrimsonSocksParam param = extension.getParam();
        if (param == null) {
            return;
        }
        boolean inspect = captureModeCombo.getSelectedIndex() == 1;
        if (!inspect || !extension.isTlsAvailable()) {
            syncingQuickControls = true;
            tlsQuickCheck.setSelected(false);
            syncingQuickControls = false;
        }
        param.setInspectionMode(inspect
                ? CrimsonSocksParam.INSPECT_INSPECT : CrimsonSocksParam.INSPECT_PASS_THROUGH);
        param.setTlsInterception(inspect && tlsQuickCheck.isSelected());
        extension.settingsChanged();
    }

    private void syncQuickControls() {
        CrimsonSocksParam param = extension.getParam();
        if (param == null || captureModeCombo == null || tlsQuickCheck == null) {
            return;
        }
        syncingQuickControls = true;
        try {
            captureModeCombo.setSelectedIndex(param.isInspectMode() ? 1 : 0);
            boolean available = extension.isTlsAvailable();
            boolean inspect = param.isInspectMode();
            tlsQuickCheck.setSelected(inspect && param.isTlsInterception() && available);
            tlsQuickCheck.setEnabled(inspect && available);
            tlsQuickCheck.setToolTipText(!available
                    ? Constant.messages.getString("crimsonsocks.quick.tls.unavailable",
                            extension.getTlsError() != null ? extension.getTlsError() : "?")
                    : Constant.messages.getString("crimsonsocks.quick.tls.tooltip"));
        } finally {
            syncingQuickControls = false;
        }
    }

    private void showSettingsMenu(Component anchor) {
        createSettingsMenu().show(anchor, 0, anchor.getHeight());
    }

    /** Builds the settings menu. A test can build it without a window. */
    JPopupMenu createSettingsMenu() {
        JPopupMenu menu = new JPopupMenu();
        JMenuItem options = new JMenuItem(
                Constant.messages.getString("crimsonsocks.settings.options"));
        options.addActionListener(e -> openOptionsPanel(extension.getOptionsPanel().getName()));
        menu.add(options);
        JMenuItem rules = new JMenuItem(
                Constant.messages.getString("crimsonsocks.settings.rules"));
        rules.addActionListener(e -> openOptionsPanel(extension.getHostRulesPanel().getName()));
        menu.add(rules);
        JMenuItem probe = new JMenuItem(
                Constant.messages.getString("crimsonsocks.settings.probe"));
        probe.addActionListener(e -> new ProbeDialog(
                javax.swing.SwingUtilities.getWindowAncestor(this), extension,
                getSelectedSession()).setVisible(true));
        menu.add(probe);
        JMenuItem exportProfile = new JMenuItem(
                Constant.messages.getString("crimsonsocks.settings.exportProfile"));
        exportProfile.addActionListener(e -> exportProfile());
        menu.add(exportProfile);
        JMenuItem importProfile = new JMenuItem(
                Constant.messages.getString("crimsonsocks.settings.importProfile"));
        importProfile.addActionListener(e -> importProfile());
        menu.add(importProfile);
        menu.addSeparator();
        JMenuItem exportCa = new JMenuItem(
                Constant.messages.getString("crimsonsocks.settings.exportCa"));
        exportCa.addActionListener(e -> extension.getOptionsPanel().exportCaCert(this));
        menu.add(exportCa);
        return menu;
    }

    private void openOptionsPanel(String panelName) {
        try {
            Control.getSingleton().getMenuToolsControl().options(panelName);
        } catch (RuntimeException e) {
            showError(Constant.messages.getString("crimsonsocks.settings.openFailed",
                    e.getMessage() != null ? e.getMessage() : e.toString()));
        }
    }

    private void exportProfile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(Constant.messages.getString("crimsonsocks.settings.exportProfile"));
        chooser.setSelectedFile(new File("crimsonsocks-profile.json"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        if (file.getName().indexOf('.') < 0) {
            file = new File(file.getParentFile(), file.getName() + ".json");
        }
        if (file.exists()) {
            int confirm = JOptionPane.showConfirmDialog(this,
                    Constant.messages.getString("crimsonsocks.export.overwrite", file.getName()),
                    Constant.messages.getString("crimsonsocks.settings.exportProfile"),
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (confirm != JOptionPane.YES_OPTION) {
                return;
            }
        }
        try {
            extension.exportProfile(file.toPath());
            showInfo(Constant.messages.getString("crimsonsocks.export.written",
                    file.getAbsolutePath()));
        } catch (Exception ex) {
            showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private void importProfile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(Constant.messages.getString("crimsonsocks.settings.importProfile"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        int confirm = JOptionPane.showConfirmDialog(this,
                Constant.messages.getString("crimsonsocks.profile.confirmImport"),
                Constant.messages.getString("crimsonsocks.settings.importProfile"),
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (confirm != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            extension.importProfile(chooser.getSelectedFile().toPath());
            updateStatus();
            refreshOnboarding();
            showInfo(Constant.messages.getString("crimsonsocks.profile.imported"));
        } catch (Exception ex) {
            showError(Constant.messages.getString("crimsonsocks.profile.importFailed",
                    ex.getMessage() != null ? ex.getMessage() : ex.toString()));
        }
    }

    // --- SessionListener ---

    @Override
    public void onSessionCreated(StreamSession session) {
        EventQueue.invokeLater(() -> {
            allSessions.add(session);
            lastSignatures.put(session.getId(), signature(session));
            applyFilter();
            updateStatus();
        });
    }

    @Override
    public void onSessionClosed(StreamSession session) {
        dirtyIds.add(session.getId());
        EventQueue.invokeLater(this::updateStatus);
    }

    @Override
    public void onSessionUpdated(StreamSession session) {
        dirtyIds.add(session.getId());
    }

    @Override
    public void onSessionRemoved(StreamSession session) {
        EventQueue.invokeLater(() -> {
            allSessions.removeIf(s -> s.getId() == session.getId());
            dirtyIds.remove(session.getId());
            lastSignatures.remove(session.getId());
            if (selectedSessionId != null && selectedSessionId == session.getId()) {
                selectedSessionId = null;
                showNoSelection();
            }
            applyFilter();
            updateStatus();
        });
    }

    private static String signature(StreamSession s) {
        return s.getState().name() + "|" + s.getMode().name();
    }

    private void flushDirtySessions() {
        if (paused || dirtyIds.isEmpty()) {
            return;
        }
        Set<Long> ids = new HashSet<>(dirtyIds);
        dirtyIds.removeAll(ids);
        boolean selectedTouched = false;
        boolean filterNeedsUpdate = false;
        for (Long id : ids) {
            StreamSession session = findSession(id);
            if (session == null) {
                continue;
            }
            String newSig = signature(session);
            String oldSig = lastSignatures.put(id, newSig);
            if (!newSig.equals(oldSig)) {
                filterNeedsUpdate = true;
            }
            tableModel.updateSession(session);
            if (selectedSessionId != null && selectedSessionId.equals(id)) {
                selectedTouched = true;
            }
        }
        if (filterNeedsUpdate) {
            applyFilter();
        }
        if (selectedTouched || filterNeedsUpdate) {
            StreamSession selected = selectedSessionId != null
                    ? findSession(selectedSessionId) : null;
            if (selected != null) {
                updateDetail(selected);
            } else if (selectedSessionId == null) {
                showNoSelection();
            }
        }
        if (!ids.isEmpty()) {
            updateStatus();
        }
    }

    private StreamSession findSession(long id) {
        for (StreamSession s : allSessions) {
            if (s.getId() == id) {
                return s;
            }
        }
        return extension.getStream(id);
    }

    // --- Table/filter ---

    private void applyFilter() {
        if (!EventQueue.isDispatchThread()) {
            EventQueue.invokeLater(this::applyFilter);
            return;
        }
        String query = filterField.getText() == null ? ""
                : filterField.getText().trim().toLowerCase(Locale.ROOT);
        int filterIndex = stateFilter.getSelectedIndex();
        List<StreamSession> visible = new ArrayList<>();
        for (StreamSession s : allSessions) {
            if (!matchesState(s, filterIndex)) {
                continue;
            }
            if (!query.isEmpty() && !matchesQuery(s, query)) {
                continue;
            }
            visible.add(s);
        }
        Long keepSelection = selectedSessionId;
        updatingFilter = true;
        try {
            tableModel.setSessions(visible);
            streamTable.clearSelection();
            if (keepSelection != null) {
                if (restoreSelection(keepSelection)) {
                    selectedSessionId = keepSelection;
                } else {
                    selectedSessionId = null;
                    showNoSelection();
                }
            }
        } finally {
            updatingFilter = false;
        }
        for (StreamSession s : allSessions) {
            lastSignatures.put(s.getId(), signature(s));
        }
        updateTableEmptyState();
        updateDetailTabsHeader();
    }

    private void updateTableEmptyState() {
        if (tableModel.getRowCount() == 0) {
            emptyTableLabel.setText("<html><div style='text-align:center;'>"
                    + Constant.messages.getString(allSessions.isEmpty()
                            ? "crimsonsocks.table.emptyNoSessions"
                            : "crimsonsocks.table.emptyNoMatches")
                    + "</div></html>");
            tableCards.show(tableCardsPanel, "empty");
        } else {
            tableCards.show(tableCardsPanel, "table");
        }
    }

    private static boolean matchesState(StreamSession s, int filterIndex) {
        switch (filterIndex) {
            case 1:
                return !s.isTerminal();
            case 2:
                return s.getState() == StreamSession.State.CLOSED;
            case 3:
                return s.getState() == StreamSession.State.ERROR;
            case 4:
                return s.getMode() != StreamSession.Mode.PASS_THROUGH;
            case 5:
                return s.getMode() == StreamSession.Mode.PASS_THROUGH;
            default:
                return true;
        }
    }

    private static boolean matchesQuery(StreamSession s, String query) {
        String haystack = (s.getId() + " " + s.getSourceString() + " " + s.getTargetString() + " "
                + s.getResolvedTargetString() + " " + (s.getMatchedRule() != null
                ? s.getMatchedRule() : "") + " " + s.getMode() + " " + prettyMode(s) + " "
                + s.getState() + " " + prettyState(s.getState()) + " "
                + (s.getTlsSni() != null ? s.getTlsSni() : "")).toLowerCase(Locale.ROOT);
        return haystack.contains(query);
    }

    private boolean restoreSelection(long id) {
        int modelRow = tableModel.indexOfId(id);
        if (modelRow < 0) {
            return false;
        }
        int viewRow = streamTable.convertRowIndexToView(modelRow);
        if (viewRow >= 0) {
            streamTable.setRowSelectionInterval(viewRow, viewRow);
            streamTable.scrollRectToVisible(streamTable.getCellRect(viewRow, 0, true));
            return true;
        }
        return false;
    }

    private void onSelectionChanged() {
        if (updatingFilter) {
            return;
        }
        int viewRow = streamTable.getSelectedRow();
        if (viewRow < 0) {
            selectedSessionId = null;
            showNoSelection();
            updateStatus();
            return;
        }
        int modelRow = streamTable.convertRowIndexToModel(viewRow);
        StreamSession session = tableModel.getSessionAt(modelRow);
        if (session == null) {
            selectedSessionId = null;
            showNoSelection();
            return;
        }
        selectedSessionId = session.getId();
        updateDetail(session);
        updateStatus();
    }

    private StreamSession getSelectedSession() {
        if (selectedSessionId == null) {
            return null;
        }
        return findSession(selectedSessionId);
    }

    // --- Detail views ---

    private void updateDetailTabsHeader() {
        boolean hasSession = selectedSessionId != null;
        detailTabs.setTitleAt(0, Constant.messages.getString("crimsonsocks.tab.summary"));
        detailTabs.setTitleAt(1, Constant.messages.getString("crimsonsocks.tab.http"));
        detailTabs.setTitleAt(2, Constant.messages.getString("crimsonsocks.tab.websocket"));
        detailTabs.setTitleAt(3, Constant.messages.getString("crimsonsocks.tab.hex.client"));
        detailTabs.setTitleAt(4, Constant.messages.getString("crimsonsocks.tab.hex.server"));
        if (!hasSession) {
            return;
        }
        StreamSession session = findSession(selectedSessionId);
        if (session == null) {
            return;
        }
        int httpCount = session.getHttpExchanges().size();
        if (httpCount > 0) {
            detailTabs.setTitleAt(1, Constant.messages.getString(
                    "crimsonsocks.tab.httpWithCount", httpCount));
        }
        int wsCount = session.getWebSocketMessages().size();
        if (wsCount > 0) {
            detailTabs.setTitleAt(2, Constant.messages.getString(
                    "crimsonsocks.tab.websocketWithCount", wsCount));
        }
        if (session.getCaptureUpLength() > 0) {
            detailTabs.setTitleAt(3, Constant.messages.getString(
                    "crimsonsocks.tab.directionWithBytes",
                    Constant.messages.getString("crimsonsocks.tab.hex.client"),
                    formatBytes(session.getCaptureUpLength())));
        }
        if (session.getCaptureDownLength() > 0) {
            detailTabs.setTitleAt(4, Constant.messages.getString(
                    "crimsonsocks.tab.directionWithBytes",
                    Constant.messages.getString("crimsonsocks.tab.hex.server"),
                    formatBytes(session.getCaptureDownLength())));
        }
    }

    private void showNoSelection() {
        detailHeader.setText(Constant.messages.getString("crimsonsocks.detail.none"));
        summaryPanel.showOnboarding(buildOnboardingHtml(), buildOnboardingCopyText(),
                "crimsonsocks.detail.copySnippet");
        httpPanel.clear(Constant.messages.getString("crimsonsocks.http.empty"));
        webSocketPanel.clear(Constant.messages.getString("crimsonsocks.websocket.empty"));
        upPanel.setSessionData(-1, new byte[0], false,
                Constant.messages.getString("crimsonsocks.detail.empty"));
        downPanel.setSessionData(-1, new byte[0], false,
                Constant.messages.getString("crimsonsocks.detail.empty"));
        updateDetailTabsHeader();
    }

    private void updateDetail(StreamSession session) {
        detailHeader.setText(Constant.messages.getString("crimsonsocks.detail.selectedHeader",
                session.getId(), session.getTargetString(), prettyMode(session)));
        summaryPanel.showSession(session);
        byte[] up = session.getCaptureUpBytes();
        byte[] down = session.getCaptureDownBytes();
        upPanel.setSessionData(session.getId(), up, session.isCaptureUpTruncated(),
                emptyMessage(session, true));
        downPanel.setSessionData(session.getId(), down, session.isCaptureDownTruncated(),
                emptyMessage(session, false));
        httpPanel.setExchanges(session.getId(), session.getHttpExchanges());
        webSocketPanel.setMessages(session.getId(), session.getWebSocketMessages());
        updateDetailTabsHeader();
    }

    private String emptyMessage(StreamSession session, boolean up) {
        if (session.getMode() == StreamSession.Mode.PASS_THROUGH) {
            return Constant.messages.getString("crimsonsocks.detail.passthroughCapture");
        }
        int len = up ? session.getCaptureUpLength() : session.getCaptureDownLength();
        if (len == 0) {
            return Constant.messages.getString(session.isTerminal()
                    ? "crimsonsocks.detail.noDataClosed" : "crimsonsocks.detail.waitingData");
        }
        return "";
    }

    public void refreshOnboarding() {
        if (!EventQueue.isDispatchThread()) {
            EventQueue.invokeLater(this::refreshOnboarding);
            return;
        }
        if (selectedSessionId == null) {
            summaryPanel.showOnboarding(buildOnboardingHtml(), buildOnboardingCopyText(),
                    "crimsonsocks.detail.copySnippet");
        }
    }

    private String buildOnboardingHtml() {
        CrimsonSocksParam p = extension.getParam();
        if (p == null) {
            return "";
        }
        String host = p.getBindAddress();
        int port = p.getPort();
        String auth = p.isAuthRequired()
                ? Constant.messages.getString("crimsonsocks.onboarding.authOn",
                        p.getAuthUsername())
                : Constant.messages.getString("crimsonsocks.onboarding.authOff");
        String tls = !extension.isTlsAvailable()
                ? Constant.messages.getString("crimsonsocks.onboarding.tlsUnavailable",
                        extension.getTlsError() != null ? extension.getTlsError() : "?")
                : (p.isTlsInterception()
                        ? Constant.messages.getString("crimsonsocks.onboarding.tlsOn")
                        : Constant.messages.getString("crimsonsocks.onboarding.tlsOff"));
        String stateText = extension.isServerRunning()
                ? Constant.messages.getString("crimsonsocks.onboarding.running")
                : Constant.messages.getString("crimsonsocks.onboarding.stopped");
        String userPart = p.isAuthRequired() && !p.getAuthUsername().isEmpty()
                ? p.getAuthUsername() + ":<password>@" : "";
        String snippet = "curl --socks5-hostname " + userPart + host + ":" + port
                + " https://target.example/\n"
                + "# proxychains: socks5 " + host + " " + port
                + (p.isAuthRequired() ? " " + p.getAuthUsername() + " <password>" : "");
        return Constant.messages.getString("crimsonsocks.onboarding.html",
                escapeHtml(stateText), escapeHtml(host + ":" + port),
                escapeHtml(auth), escapeHtml(tls), escapeHtml(snippet));
    }

    private String buildOnboardingCopyText() {
        CrimsonSocksParam p = extension.getParam();
        if (p == null) {
            return "";
        }
        String host = p.getBindAddress();
        int port = p.getPort();
        String userPart = p.isAuthRequired() && !p.getAuthUsername().isEmpty()
                ? p.getAuthUsername() + ":<password>@" : "";
        return "curl --socks5-hostname " + userPart + host + ":" + port
                + " https://target.example/\n"
                + "# proxychains: socks5 " + host + " " + port
                + (p.isAuthRequired() ? " " + p.getAuthUsername() + " <password>" : "");
    }

    private static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private void copyConnectionSnippet() {
        CrimsonSocksParam p = extension.getParam();
        String host = p.getBindAddress();
        int port = p.getPort();
        String snippet = Constant.messages.getString("crimsonsocks.onboarding.copySnippet",
                host, port, p.isAuthRequired()
                        ? Constant.messages.getString("crimsonsocks.onboarding.copySnippetAuth",
                                p.getAuthUsername())
                        : "");
        HexDumpView.copyToClipboard(snippet);
    }

    // --- Context menu ---

    private void maybeShowPopup(MouseEvent e) {
        if (!e.isPopupTrigger()) {
            return;
        }
        int viewRow = streamTable.rowAtPoint(e.getPoint());
        if (viewRow >= 0) {
            streamTable.setRowSelectionInterval(viewRow, viewRow);
        }
        StreamSession session = getSelectedSession();
        if (session == null) {
            return;
        }
        createStreamMenu(session).show(streamTable, e.getX(), e.getY());
    }

    /** Builds the context menu of one stream. A test can build it without a window. */
    JPopupMenu createStreamMenu(StreamSession session) {
        JPopupMenu menu = new JPopupMenu();
        JMenuItem copyTarget = new JMenuItem(Constant.messages.getString("crimsonsocks.menu.copyTarget"));
        copyTarget.addActionListener(ev -> HexDumpView.copyToClipboard(session.getTargetString()));
        menu.add(copyTarget);
        JMenuItem copyClient = new JMenuItem(Constant.messages.getString("crimsonsocks.menu.copyClient"));
        copyClient.addActionListener(ev -> HexDumpView.copyToClipboard(session.getSourceString()));
        menu.add(copyClient);
        JMenuItem filterHost = new JMenuItem(Constant.messages.getString("crimsonsocks.menu.filterHost"));
        filterHost.addActionListener(ev -> {
            filterField.setText(session.getTargetString());
            stateFilter.setSelectedIndex(0);
        });
        menu.add(filterHost);
        menu.addSeparator();
        String host = session.getTarget() != null ? session.getTarget().getHostString() : null;
        JMenuItem inspectHost = new JMenuItem(
                Constant.messages.getString("crimsonsocks.menu.ruleInspect"));
        inspectHost.setEnabled(host != null && !host.isEmpty());
        inspectHost.addActionListener(ev -> addHostRule(host, true));
        menu.add(inspectHost);
        JMenuItem passHost = new JMenuItem(
                Constant.messages.getString("crimsonsocks.menu.rulePass"));
        passHost.setEnabled(host != null && !host.isEmpty());
        passHost.addActionListener(ev -> addHostRule(host, false));
        menu.add(passHost);
        JMenuItem manageRules = new JMenuItem(
                Constant.messages.getString("crimsonsocks.menu.manageRules"));
        manageRules.addActionListener(
                ev -> openOptionsPanel(extension.getHostRulesPanel().getName()));
        menu.add(manageRules);
        menu.addSeparator();
        JMenuItem close = new JMenuItem(Constant.messages.getString("crimsonsocks.menu.closeSession"));
        close.setEnabled(!session.isTerminal());
        close.addActionListener(ev -> extension.closeStream(session.getId()));
        menu.add(close);
        List<StreamSession.HttpExchange> exchanges = session.getHttpExchanges();
        int lastHistoryId = -1;
        for (int i = exchanges.size() - 1; i >= 0; i--) {
            if (exchanges.get(i).getHistoryId() > 0) {
                lastHistoryId = exchanges.get(i).getHistoryId();
                break;
            }
        }
        if (lastHistoryId > 0) {
            final int historyId = lastHistoryId;
            JMenuItem openHistory = new JMenuItem(
                    Constant.messages.getString("crimsonsocks.menu.openLastHistory"));
            openHistory.addActionListener(ev -> openInHistory(historyId));
            menu.add(openHistory);
            JMenuItem sendRequester = new JMenuItem(
                    Constant.messages.getString("crimsonsocks.menu.sendLastRequester"));
            sendRequester.addActionListener(ev -> sendToRequester(historyId));
            menu.add(sendRequester);
        }
        JMenuItem exportUp = new JMenuItem(Constant.messages.getString("crimsonsocks.menu.exportUpRaw"));
        exportUp.setEnabled(session.getCaptureUpLength() > 0);
        exportUp.addActionListener(ev -> exportCapture(session, true, false));
        menu.add(exportUp);
        JMenuItem exportDown = new JMenuItem(Constant.messages.getString("crimsonsocks.menu.exportDownRaw"));
        exportDown.setEnabled(session.getCaptureDownLength() > 0);
        exportDown.addActionListener(ev -> exportCapture(session, false, false));
        menu.add(exportDown);
        JMenuItem exportPcap = new JMenuItem(
                Constant.messages.getString("crimsonsocks.menu.exportPcap"));
        exportPcap.setEnabled(session.hasPcapData());
        exportPcap.addActionListener(ev -> exportPcap(session));
        menu.add(exportPcap);
        return menu;
    }

    private void addHostRule(String host, boolean inspect) {
        com.crimsonwall.crimsonsocks.config.HostRule rule =
                extension.addHostRuleForHost(host, inspect);
        if (rule == null) {
            showError(Constant.messages.getString("crimsonsocks.menu.ruleAddFailed"));
            return;
        }
        String action = Constant.messages.getString(inspect
                ? "crimsonsocks.options.hostrules.action.inspect"
                : "crimsonsocks.options.hostrules.action.passthrough");
        showInfo(Constant.messages.getString("crimsonsocks.menu.ruleAdded",
                rule.getName(), action));
    }

    private void openInHistory(int historyId) {
        try {
            ExtensionHistory history = Control.getSingleton()
                    .getExtensionLoader().getExtension(ExtensionHistory.class);
            if (history == null) {
                showError(Constant.messages.getString("crimsonsocks.history.unavailable"));
                return;
            }
            HistoryReference ref = history.getHistoryReference(historyId);
            if (ref == null) {
                showError(Constant.messages.getString("crimsonsocks.history.notFound"));
                return;
            }
            history.showInHistory(ref);
        } catch (RuntimeException e) {
            showError(Constant.messages.getString("crimsonsocks.history.failed",
                    e.getMessage() != null ? e.getMessage() : e.toString()));
        }
    }

    private void sendToRequester(int historyId) {
        try {
            ExtensionHistory history = Control.getSingleton()
                    .getExtensionLoader().getExtension(ExtensionHistory.class);
            if (history == null) {
                showError(Constant.messages.getString("crimsonsocks.history.unavailable"));
                return;
            }
            HistoryReference ref = history.getHistoryReference(historyId);
            if (ref == null) {
                showError(Constant.messages.getString("crimsonsocks.history.notFound"));
                return;
            }
            HttpMessage message = ref.getHttpMessage();
            ManualRequestEditorDialog resend = history.getResendDialog();
            if (resend == null || message == null) {
                showError(Constant.messages.getString("crimsonsocks.requester.unavailable"));
                return;
            }
            resend.setMessage(message.cloneRequest());
            resend.setVisible(true);
        } catch (Exception e) {
            showError(Constant.messages.getString("crimsonsocks.requester.failed",
                    e.getMessage() != null ? e.getMessage() : e.toString()));
        }
    }

    private void replayExchange(long sessionId, StreamSession.HttpExchange exchange) {
        StreamSession session = findSession(sessionId);
        if (session == null || exchange == null) {
            return;
        }
        if (exchange.isRequestTruncated()) {
            // A cut body does not match its Content-Length header.
            showError(Constant.messages.getString("crimsonsocks.http.replayTruncated"));
            return;
        }
        InetSocketAddress target = session.getResolvedTarget() != null
                && session.getResolvedTarget().getAddress() != null
                ? session.getResolvedTarget() : session.getTarget();
        if (target == null || target.getHostString() == null || target.getHostString().isEmpty()) {
            showError(Constant.messages.getString("crimsonsocks.http.replayNoTarget"));
            return;
        }
        String host = target.getHostString();
        int port = target.getPort();
        boolean tls = session.getTlsProtocol() != null || session.getTlsSni() != null
                || session.getMode() == StreamSession.Mode.INSPECT_TLS;
        // The scope lists names. The resolved address can have no name.
        InetSocketAddress named = session.getTarget() != null ? session.getTarget() : target;
        String targetName = named.getHostString();
        String sni = session.getTlsSni() != null ? session.getTlsSni() : targetName;
        String scopeName = ProbeService.isIpAddress(targetName) ? sni : targetName;
        byte[] request = exchange.getRequest();
        CrimsonSocksParam param = extension.getParam();
        String ruleRoute = session.getRuleRoute();
        int timeout = Math.max(1000, param.getConnectTimeoutMs());
        new SwingWorker<ProbeService.ReplayResult, Void>() {
            @Override
            protected ProbeService.ReplayResult doInBackground() {
                return ProbeService.replay(
                        param, ruleRoute, scopeName, host, port, tls, sni, request, timeout);
            }

            @Override
            protected void done() {
                try {
                    ProbeService.ReplayResult result = get();
                    if (!result.success) {
                        showError(Constant.messages.getString("crimsonsocks.http.replayFailed",
                                result.error));
                        return;
                    }
                    String responseText = new String(result.response,
                            StandardCharsets.ISO_8859_1);
                    JTextArea area = new JTextArea(responseText);
                    area.setEditable(false);
                    area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
                    JScrollPane scroll = new JScrollPane(area);
                    scroll.setPreferredSize(new Dimension(760, 480));
                    JOptionPane.showMessageDialog(CrimsonSocksPanel.this, scroll,
                            Constant.messages.getString("crimsonsocks.http.replayResult",
                                    result.elapsedMs), JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showError(Constant.messages.getString("crimsonsocks.http.replayFailed",
                            ex.getMessage() != null ? ex.getMessage() : ex.toString()));
                }
            }
        }.execute();
    }

    // --- Export menu ---    // --- Export menu ---

    private void showExportMenu(Component anchor) {
        createExportMenu(getSelectedSession()).show(anchor, 0, anchor.getHeight());
    }

    /** Builds the export menu. The selected stream can be null. */
    JPopupMenu createExportMenu(StreamSession selected) {
        boolean hasSelection = selected != null;
        JPopupMenu menu = new JPopupMenu();
        JMenuItem json = new JMenuItem(Constant.messages.getString("crimsonsocks.export.sessionsJson"));
        json.addActionListener(e -> exportSessionsJson());
        menu.add(json);

        JMenuItem har = new JMenuItem(Constant.messages.getString("crimsonsocks.export.har"));
        har.addActionListener(e -> exportHar());
        menu.add(har);

        JMenuItem selectedPcap = new JMenuItem(
                Constant.messages.getString("crimsonsocks.export.selectedPcap"));
        selectedPcap.setEnabled(hasSelection && selected.hasPcapData());
        selectedPcap.addActionListener(e -> withSelected(this::exportPcap));
        menu.add(selectedPcap);

        JMenuItem allPcap = new JMenuItem(
                Constant.messages.getString("crimsonsocks.export.allPcap"));
        allPcap.addActionListener(e -> exportPcapAll());
        menu.add(allPcap);

        JMenuItem upRaw = new JMenuItem(Constant.messages.getString("crimsonsocks.export.selectedUpRaw"));
        upRaw.setEnabled(hasSelection && selected.getCaptureUpLength() > 0);
        upRaw.addActionListener(e -> withSelected(s -> exportCapture(s, true, false)));
        menu.add(upRaw);

        JMenuItem downRaw = new JMenuItem(Constant.messages.getString("crimsonsocks.export.selectedDownRaw"));
        downRaw.setEnabled(hasSelection && selected.getCaptureDownLength() > 0);
        downRaw.addActionListener(e -> withSelected(s -> exportCapture(s, false, false)));
        menu.add(downRaw);

        JMenuItem upHex = new JMenuItem(Constant.messages.getString("crimsonsocks.export.selectedUpHex"));
        upHex.setEnabled(hasSelection && selected.getCaptureUpLength() > 0);
        upHex.addActionListener(e -> withSelected(s -> exportCapture(s, true, true)));
        menu.add(upHex);

        JMenuItem downHex = new JMenuItem(Constant.messages.getString("crimsonsocks.export.selectedDownHex"));
        downHex.setEnabled(hasSelection && selected.getCaptureDownLength() > 0);
        downHex.addActionListener(e -> withSelected(s -> exportCapture(s, false, true)));
        menu.add(downHex);

        menu.addSeparator();
        JMenuItem snippet = new JMenuItem(Constant.messages.getString("crimsonsocks.export.copySnippet"));
        snippet.addActionListener(e -> copyConnectionSnippet());
        menu.add(snippet);
        return menu;
    }

    private interface SessionConsumer {
        void accept(StreamSession session);
    }

    private void withSelected(SessionConsumer consumer) {
        StreamSession session = getSelectedSession();
        if (session == null) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonsocks.export.selectFirst"),
                    Constant.messages.getString("crimsonsocks.panel.title"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        consumer.accept(session);
    }

    private void exportCapture(StreamSession session, boolean up, boolean hex) {
        byte[] data = up ? session.getCaptureUpBytes() : session.getCaptureDownBytes();
        if (data.length == 0) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonsocks.export.noCapture"),
                    Constant.messages.getString("crimsonsocks.panel.title"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        String suffix = (up ? "up" : "down") + (hex ? ".hex.txt" : ".bin");
        File target = chooseSaveFile("crimsonsocks-" + session.getId() + "-" + suffix,
                Constant.messages.getString("crimsonsocks.export.chooseCapture"));
        if (target == null) {
            return;
        }
        try {
            if (hex) {
                Files.writeString(target.toPath(), HexDumpView.formatHexDump(data, 0, data.length),
                        StandardCharsets.UTF_8);
            } else {
                Files.write(target.toPath(), data);
            }
            showInfo(Constant.messages.getString("crimsonsocks.export.written",
                    target.getAbsolutePath()));
        } catch (IOException ex) {
            showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private void exportPcap(StreamSession session) {
        if (!session.hasPcapData()) {
            showInfo(Constant.messages.getString("crimsonsocks.export.noCapture"));
            return;
        }
        File target = chooseSaveFile("crimsonsocks-" + session.getId() + ".pcap",
                Constant.messages.getString("crimsonsocks.export.choosePcap"));
        if (target == null) {
            return;
        }
        try {
            PcapWriter.writeSingle(target.toPath(), session);
            showInfo(Constant.messages.getString("crimsonsocks.export.pcapWritten",
                    target.getAbsolutePath()));
        } catch (IOException ex) {
            showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private void exportPcapAll() {
        List<StreamSession> snapshot = new ArrayList<>(allSessions);
        boolean anyCapture = false;
        for (StreamSession session : snapshot) {
            if (session.hasPcapData()) {
                anyCapture = true;
                break;
            }
        }
        if (!anyCapture) {
            showInfo(Constant.messages.getString("crimsonsocks.export.noCapture"));
            return;
        }
        File target = chooseSaveFile("crimsonsocks-all.pcap",
                Constant.messages.getString("crimsonsocks.export.choosePcapAll"));
        if (target == null) {
            return;
        }
        try {
            PcapWriter.write(target.toPath(), snapshot);
            showInfo(Constant.messages.getString("crimsonsocks.export.pcapWritten",
                    target.getAbsolutePath()));
        } catch (IOException ex) {
            showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private void exportSessionsJson() {
        File target = chooseSaveFile("crimsonsocks-sessions.json",
                Constant.messages.getString("crimsonsocks.export.chooseJson"));
        if (target == null) {
            return;
        }
        JSONArray array = new JSONArray();
        for (StreamSession s : new ArrayList<>(allSessions)) {
            JSONObject obj = new JSONObject();
            obj.put("id", s.getId());
            obj.put("startTime", s.getStartTime().toString());
            obj.put("endTime", s.getEndTime() != null ? s.getEndTime().toString() : "");
            obj.put("durationMs", s.getDurationMillis());
            obj.put("source", s.getSourceString());
            obj.put("target", s.getTargetString());
            obj.put("resolvedTarget", s.getResolvedTargetString());
            obj.put("mode", s.getMode().name());
            obj.put("state", s.getState().name());
            obj.put("matchedRule", s.getMatchedRule() != null ? s.getMatchedRule() : "");
            obj.put("bytesUp", s.getBytesUp());
            obj.put("bytesDown", s.getBytesDown());
            obj.put("capturedUp", s.getCaptureUpLength());
            obj.put("capturedDown", s.getCaptureDownLength());
            obj.put("capturedUpTruncated", s.isCaptureUpTruncated());
            obj.put("capturedDownTruncated", s.isCaptureDownTruncated());
            obj.put("tlsSni", s.getTlsSni() != null ? s.getTlsSni() : "");
            obj.put("tlsProtocol", s.getTlsProtocol() != null ? s.getTlsProtocol() : "");
            obj.put("tlsCipher", s.getTlsCipher() != null ? s.getTlsCipher() : "");
            obj.put("detectedProtocol", s.getDetectedProtocol() != null ? s.getDetectedProtocol() : "");
            obj.put("protocolDetails", s.getProtocolDetails() != null ? s.getProtocolDetails() : "");
            obj.put("notice", s.getNotice());
            obj.put("egressRoute", s.getEgressRoute() != null ? s.getEgressRoute() : "");
            obj.put("tlsPolicy", s.getTlsPolicy());
            obj.put("httpExchanges", s.getHttpExchanges().size());
            obj.put("webSocketMessages", s.getWebSocketMessages().size());
            obj.put("error", s.getError() != null ? s.getError() : "");
            array.add(obj);
        }
        try {
            Files.writeString(target.toPath(), array.toString(2), StandardCharsets.UTF_8);
            showInfo(Constant.messages.getString("crimsonsocks.export.written",
                    target.getAbsolutePath()));
        } catch (IOException ex) {
            showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private void exportHar() {
        JSONArray entries = new JSONArray();
        CrimsonSocksParam param = extension.getParam();
        String redaction = param != null && param.isRedactSensitive()
                ? param.getRedactionPatterns() : null;
        for (StreamSession s : new ArrayList<>(allSessions)) {
            String scheme = s.getMode() == StreamSession.Mode.INSPECT_TLS
                    && s.getTlsSni() != null ? "https" : "http";
            for (StreamSession.HttpExchange exchange : s.getHttpExchanges()) {
                try {
                    JSONObject entry = toHarEntry(exchange, scheme, s, redaction);
                    if (entry != null) {
                        entries.add(entry);
                    }
                } catch (RuntimeException ex) {
                    // skip malformed exchange
                }
            }
        }
        if (entries.isEmpty()) {
            showInfo(Constant.messages.getString("crimsonsocks.export.noHar"));
            return;
        }
        File target = chooseSaveFile("crimsonsocks.har",
                Constant.messages.getString("crimsonsocks.export.chooseHar"));
        if (target == null) {
            return;
        }
        JSONObject creator = new JSONObject();
        creator.put("name", "Crimson Socks");
        // The add-on object is not set when a test builds this panel.
        creator.put("version", extension.getAddOn() == null
                ? "unknown" : extension.getAddOn().getVersion().toString());
        JSONObject log = new JSONObject();
        log.put("version", "1.2");
        log.put("creator", creator);
        log.put("entries", entries);
        JSONObject har = new JSONObject();
        har.put("log", log);
        try {
            Files.writeString(target.toPath(), har.toString(2), StandardCharsets.UTF_8);
            showInfo(Constant.messages.getString("crimsonsocks.export.written",
                    target.getAbsolutePath()));
        } catch (IOException ex) {
            showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private static JSONObject toHarEntry(StreamSession.HttpExchange exchange, String scheme,
            StreamSession session, String redaction) {
        String reqText = exchange.getRequestText();
        String respText = exchange.getResponseText();
        int reqEnd = reqText.indexOf("\r\n\r\n");
        int respEnd = respText.indexOf("\r\n\r\n");
        if (reqEnd < 0 || respEnd < 0) {
            return null;
        }
        String[] reqLines = reqText.substring(0, reqEnd).split("\r\n");
        String[] respLines = respText.substring(0, respEnd).split("\r\n");
        if (reqLines.length == 0 || respLines.length == 0) {
            return null;
        }
        String[] first = reqLines[0].split(" ");
        if (first.length < 3) {
            return null;
        }
        String method = first[0];
        String target = first[1];
        String httpVersion = first[2].replace("HTTP/", "");
        String host = "";
        for (int i = 1; i < reqLines.length; i++) {
            int colon = reqLines[i].indexOf(':');
            if (colon > 0 && reqLines[i].substring(0, colon).trim()
                    .equalsIgnoreCase("host")) {
                host = reqLines[i].substring(colon + 1).trim();
                break;
            }
        }
        String url = target.startsWith("http://") || target.startsWith("https://")
                ? target : scheme + "://" + host + (target.startsWith("/") ? target : "/" + target);
        String reqBody = reqText.substring(reqEnd + 4);
        String respBody = respText.substring(respEnd + 4);

        JSONObject request = new JSONObject();
        request.put("method", method);
        request.put("url", redaction != null ? Redactor.redactUrl(url, redaction) : url);
        request.put("httpVersion", httpVersion);
        request.put("headers", toHarHeaders(reqLines, redaction));
        request.put("queryString", new JSONArray());
        request.put("cookies", new JSONArray());
        request.put("headersSize", reqEnd + 4);
        request.put("bodySize", reqBody.length());
        if (!reqBody.isEmpty()) {
            JSONObject postData = new JSONObject();
            postData.put("mimeType", contentType(reqLines));
            putHarText(postData, reqBody, redaction, exchange.isRequestTruncated(), true);
            request.put("postData", postData);
        }

        String[] statusParts = respLines[0].split(" ", 3);
        int status = 0;
        try {
            status = Integer.parseInt(statusParts[1]);
        } catch (RuntimeException ignored) {
            // leave 0
        }
        String reason = statusParts.length > 2 ? statusParts[2] : "";
        JSONObject response = new JSONObject();
        response.put("status", status);
        response.put("statusText", reason);
        response.put("httpVersion", statusParts[0].replace("HTTP/", ""));
        response.put("headers", toHarHeaders(respLines, redaction));
        response.put("cookies", new JSONArray());
        JSONObject content = new JSONObject();
        content.put("size", respBody.length());
        content.put("mimeType", contentType(respLines));
        putHarText(content, respBody, redaction, exchange.isResponseTruncated(), false);
        response.put("content", content);
        response.put("redirectURL", "");
        response.put("headersSize", respEnd + 4);
        response.put("bodySize", respBody.length());

        JSONObject timings = new JSONObject();
        timings.put("send", 0);
        timings.put("wait", 0);
        timings.put("receive", 0);
        JSONObject entry = new JSONObject();
        entry.put("startedDateTime", exchange.getTime().toString());
        entry.put("time", 0);
        entry.put("request", request);
        entry.put("response", response);
        entry.put("cache", new JSONObject());
        entry.put("timings", timings);
        entry.put("serverIPAddress", session.getResolvedTargetString());
        entry.put("comment", "Crimson Socks session #" + session.getId());
        return entry;
    }

    /**
     * Writes a body into a HAR object. The input has one char per byte. UTF-8 text stays text.
     * Other bytes become base64. A binary body cannot be redacted, so redaction removes it.
     *
     * <p>HAR 1.2 has no encoding field for request bodies. A request uses a custom field.
     */
    static void putHarText(JSONObject target, String body, String redaction, boolean truncated,
            boolean requestBody) {
        byte[] bytes = body.getBytes(StandardCharsets.ISO_8859_1);
        // A cut can split the last character. Remove that part, so the text stays text.
        int length = truncated ? completeUtf8Length(bytes) : bytes.length;
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .decode(java.nio.ByteBuffer.wrap(bytes, 0, length)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            if (redaction != null) {
                target.put("text", "[REDACTED binary body]");
                return;
            }
            target.put("text", java.util.Base64.getEncoder().encodeToString(bytes));
            if (requestBody) {
                target.put("_encoding", "base64");
                target.put("comment", "The text is base64. The request body is binary.");
            } else {
                target.put("encoding", "base64");
            }
            return;
        }
        target.put("text", redaction != null ? Redactor.redactValue(text, redaction) : text);
    }

    /** Returns the length without an incomplete UTF-8 character at the end. */
    private static int completeUtf8Length(byte[] bytes) {
        for (int i = bytes.length - 1; i >= Math.max(0, bytes.length - 3); i--) {
            int b = bytes[i] & 0xFF;
            if ((b & 0xC0) != 0x80) {
                int size = b >= 0xF0 ? 4 : b >= 0xE0 ? 3 : b >= 0xC0 ? 2 : 1;
                return i + size > bytes.length ? i : bytes.length;
            }
        }
        return bytes.length;
    }

    private static JSONArray toHarHeaders(String[] lines, String redaction) {
        JSONArray headers = new JSONArray();
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0) {
                String name = lines[i].substring(0, colon).trim();
                String value = lines[i].substring(colon + 1).trim();
                if (redaction != null && Redactor.isSensitiveHeader(name, value, redaction)) {
                    value = "[REDACTED]";
                } else if (redaction != null) {
                    value = Redactor.redactValue(value, redaction);
                }
                JSONObject h = new JSONObject();
                h.put("name", name);
                h.put("value", value);
                headers.add(h);
            }
        }
        return headers;
    }

    private static String contentType(String[] lines) {
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon > 0 && lines[i].substring(0, colon).trim()
                    .equalsIgnoreCase("content-type")) {
                return lines[i].substring(colon + 1).trim();
            }
        }
        return "application/octet-stream";
    }

    private void showInfo(String message) {
        JOptionPane.showMessageDialog(this, message,
                Constant.messages.getString("crimsonsocks.panel.title"),
                JOptionPane.INFORMATION_MESSAGE);
    }

    private File chooseSaveFile(String defaultName, String title) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(title);
        String lastDir = uiState.get("export.dir", "");
        if (!lastDir.isEmpty()) {
            File dir = new File(lastDir);
            if (dir.isDirectory()) {
                chooser.setCurrentDirectory(dir);
            }
        }
        chooser.setSelectedFile(new File(defaultName));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return null;
        }
        File file = chooser.getSelectedFile();
        if (file.getParentFile() != null) {
            uiState.put("export.dir", file.getParentFile().getAbsolutePath());
            uiState.save();
        }
        int dot = defaultName.lastIndexOf('.');
        if (dot >= 0 && file.getName().indexOf('.') < 0) {
            file = new File(file.getParentFile(), file.getName() + defaultName.substring(dot));
        }
        if (file.exists()) {
            int confirm = JOptionPane.showConfirmDialog(this,
                    Constant.messages.getString("crimsonsocks.export.overwrite", file.getName()),
                    title, JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (confirm != JOptionPane.YES_OPTION) {
                return null;
            }
        }
        return file;
    }

    private void showError(String message) {
        JOptionPane.showMessageDialog(this, message,
                Constant.messages.getString("crimsonsocks.panel.title"), JOptionPane.ERROR_MESSAGE);
    }

    public void cleanup() {
        refreshTimer.stop();
        if (uiSaveTimer != null) {
            uiSaveTimer.stop();
        }
        saveUiState();
    }

    // --- Formatting helpers ---

    static String prettyMode(StreamSession session) {
        switch (session.getMode()) {
            case INSPECT:
                return Constant.messages.getString("crimsonsocks.mode.inspect");
            case INSPECT_TLS:
                return Constant.messages.getString("crimsonsocks.mode.inspectTls");
            case PASS_THROUGH:
            default:
                return Constant.messages.getString("crimsonsocks.mode.passthrough");
        }
    }

    static String prettyState(StreamSession.State state) {
        switch (state) {
            case CONNECTING:
                return Constant.messages.getString("crimsonsocks.state.connecting");
            case ACTIVE:
                return Constant.messages.getString("crimsonsocks.state.active");
            case CLOSED:
                return Constant.messages.getString("crimsonsocks.state.closed");
            case ERROR:
            default:
                return Constant.messages.getString("crimsonsocks.state.error");
        }
    }

    static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        } else if (bytes < 1024 * 1024) {
            return String.format(Locale.ROOT, "%.1f KiB", bytes / 1024.0);
        } else if (bytes < 1024L * 1024 * 1024) {
            return String.format(Locale.ROOT, "%.1f MiB", bytes / (1024.0 * 1024.0));
        }
        return String.format(Locale.ROOT, "%.1f GiB", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    static String formatDuration(long millis) {
        if (millis < 1000) {
            return millis + " ms";
        }
        long seconds = millis / 1000;
        if (seconds < 60) {
            return seconds + " s";
        }
        long minutes = seconds / 60;
        long remSeconds = seconds % 60;
        if (minutes < 60) {
            return minutes + "m " + remSeconds + "s";
        }
        return (minutes / 60) + "h " + (minutes % 60) + "m";
    }

    // --- Inner classes ---

    private static class StreamTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private final String[] columns = {
                Constant.messages.getString("crimsonsocks.panel.col.id"),
                Constant.messages.getString("crimsonsocks.panel.col.time"),
                Constant.messages.getString("crimsonsocks.panel.col.client"),
                Constant.messages.getString("crimsonsocks.panel.col.target"),
                Constant.messages.getString("crimsonsocks.panel.col.rule"),
                Constant.messages.getString("crimsonsocks.panel.col.mode"),
                Constant.messages.getString("crimsonsocks.panel.col.bytesUp"),
                Constant.messages.getString("crimsonsocks.panel.col.bytesDown"),
                Constant.messages.getString("crimsonsocks.panel.col.state"),
                Constant.messages.getString("crimsonsocks.panel.col.duration")
        };
        private List<StreamSession> sessions = new ArrayList<>();

        @Override
        public int getRowCount() {
            return sessions.size();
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
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                case 1:
                case 6:
                case 7:
                case 9:
                    return Long.class;
                default:
                    return String.class;
            }
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            StreamSession s = sessions.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return s.getId();
                case 1:
                    return s.getStartTime().toEpochMilli();
                case 2:
                    return s.getSourceString();
                case 3:
                    return s.getTargetString();
                case 4:
                    return s.getMatchedRule() != null ? s.getMatchedRule() : "";
                case 5:
                    return prettyMode(s);
                case 6:
                    return s.getBytesUp();
                case 7:
                    return s.getBytesDown();
                case 8:
                    return prettyState(s.getState());
                case 9:
                    return s.getDurationMillis();
                default:
                    return null;
            }
        }

        void setSessions(List<StreamSession> newSessions) {
            this.sessions = new ArrayList<>(newSessions);
            fireTableDataChanged();
        }

        void updateSession(StreamSession session) {
            for (int i = 0; i < sessions.size(); i++) {
                if (sessions.get(i).getId() == session.getId()) {
                    fireTableRowsUpdated(i, i);
                    return;
                }
            }
        }

        StreamSession getSessionAt(int row) {
            return row >= 0 && row < sessions.size() ? sessions.get(row) : null;
        }

        int indexOfId(long id) {
            for (int i = 0; i < sessions.size(); i++) {
                if (sessions.get(i).getId() == id) {
                    return i;
                }
            }
            return -1;
        }
    }

    private static class StreamCellRenderer extends DefaultTableCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            Object display = value;
            int modelColumn = table.convertColumnIndexToModel(column);
            if (value instanceof Long) {
                long v = (Long) value;
                switch (modelColumn) {
                    case 1:
                        display = TIME_FMT.format(Instant.ofEpochMilli(v));
                        break;
                    case 6:
                    case 7:
                        display = formatBytes(v);
                        break;
                    case 9:
                        display = formatDuration(v);
                        break;
                    default:
                        break;
                }
            }
            Component c = super.getTableCellRendererComponent(
                    table, display, isSelected, hasFocus, row, column);
            if (modelColumn == 1 && value instanceof Long) {
                setToolTipText(FULL_TIME_FMT.format(Instant.ofEpochMilli((Long) value)));
            } else {
                setToolTipText(value != null ? value.toString() : null);
            }
            int modelRow = table.convertRowIndexToModel(row);
            StreamTableModel model = (StreamTableModel) table.getModel();
            StreamSession session = model.getSessionAt(modelRow);
            if (session != null && modelColumn == 8) {
                StreamSession.State state = session.getState();
                c.setFont(c.getFont().deriveFont(
                        state == StreamSession.State.ACTIVE || state == StreamSession.State.ERROR
                                ? Font.BOLD : Font.PLAIN));
            }
            return c;
        }
    }

    /** Onboarding/detail summary panel using structured key/value rows. */
    private final class SummaryPanel extends JPanel {
        private static final long serialVersionUID = 1L;
        private final JEditorPane onboardingPane = new JEditorPane();
        private final JPanel detailsPanel = new JPanel(new GridBagLayout());
        private final JButton copyInfoButton = new JButton();
        private final JButton optionsButton = new JButton();
        private final JButton rulesButton = new JButton();
        private final JButton exportCaButton = new JButton();
        private final JPanel southPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        private String lastInfoText = "";

        SummaryPanel() {
            setLayout(new BorderLayout());
            onboardingPane.setContentType("text/html");
            onboardingPane.setEditable(false);
            onboardingPane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
            java.awt.Color bg = UIManager.getColor("Panel.background");
            if (bg != null) {
                onboardingPane.setBackground(bg);
            }
            copyInfoButton.addActionListener(e -> HexDumpView.copyToClipboard(lastInfoText));
            optionsButton.setText(Constant.messages.getString("crimsonsocks.detail.openOptions"));
            optionsButton.addActionListener(
                    e -> openOptionsPanel(extension.getOptionsPanel().getName()));
            rulesButton.setText(Constant.messages.getString("crimsonsocks.detail.openRules"));
            rulesButton.addActionListener(
                    e -> openOptionsPanel(extension.getHostRulesPanel().getName()));
            exportCaButton.setText(Constant.messages.getString("crimsonsocks.detail.exportCa"));
            exportCaButton.addActionListener(
                    e -> extension.getOptionsPanel().exportCaCert(CrimsonSocksPanel.this));
            southPanel.add(copyInfoButton);
            southPanel.add(optionsButton);
            southPanel.add(rulesButton);
            southPanel.add(exportCaButton);
            add(onboardingPane, BorderLayout.CENTER);
            add(southPanel, BorderLayout.SOUTH);
        }

        void showOnboarding(String html, String copyText, String buttonKey) {
            removeAll();
            add(onboardingPane, BorderLayout.CENTER);
            add(southPanel, BorderLayout.SOUTH);
            onboardingPane.setText(html);
            onboardingPane.setCaretPosition(0);
            copyInfoButton.setEnabled(true);
            copyInfoButton.setText(Constant.messages.getString(buttonKey));
            optionsButton.setVisible(true);
            rulesButton.setVisible(true);
            exportCaButton.setVisible(true);
            exportCaButton.setEnabled(extension.isTlsAvailable());
            exportCaButton.setToolTipText(extension.isTlsAvailable()
                    ? Constant.messages.getString("crimsonsocks.options.exportCa.tooltip")
                    : Constant.messages.getString("crimsonsocks.options.ca.unavailable",
                            extension.getTlsError() != null ? extension.getTlsError() : "?"));
            lastInfoText = copyText != null ? copyText : "";
            revalidate();
            repaint();
        }

        void showSession(StreamSession s) {
            removeAll();
            detailsPanel.removeAll();
            GridBagConstraints gbc = new GridBagConstraints();
            gbc.insets = new Insets(2, 8, 2, 8);
            gbc.anchor = GridBagConstraints.NORTHWEST;
            gbc.fill = GridBagConstraints.HORIZONTAL;
            gbc.gridx = 0;
            gbc.gridy = 0;
            gbc.weightx = 0;
            StringBuilder info = new StringBuilder();
            addRow(gbc, "crimsonsocks.panel.detail.sessionId", String.valueOf(s.getId()), info);
            addRow(gbc, "crimsonsocks.panel.detail.state", prettyState(s.getState()), info);
            addRow(gbc, "crimsonsocks.panel.detail.source", s.getSourceString(), info);
            addRow(gbc, "crimsonsocks.panel.detail.target", s.getTargetString(), info);
            String resolved = s.getResolvedTargetString();
            if (!resolved.isEmpty()) {
                addRow(gbc, "crimsonsocks.panel.detail.resolved", resolved, info);
            }
            addRow(gbc, "crimsonsocks.panel.detail.mode", prettyMode(s), info);
            if (s.getMatchedRule() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.matchedRule", s.getMatchedRule(), info);
            }
            if (s.getEgressRoute() != null && !s.getEgressRoute().isEmpty()) {
                addRow(gbc, "crimsonsocks.panel.detail.route", s.getEgressRoute(), info);
            }
            addRow(gbc, "crimsonsocks.panel.detail.tlsPolicy", s.getTlsPolicy(), info);
            addRow(gbc, "crimsonsocks.panel.detail.detected", s.getDetectedProtocol() != null
                    ? s.getDetectedProtocol() : "", info);
            if (s.getProtocolDetails() != null && !s.getProtocolDetails().isEmpty()) {
                addRow(gbc, "crimsonsocks.panel.detail.protocolDetails",
                        s.getProtocolDetails(), info);
            }
            if (!s.getNotice().isEmpty()) {
                addRow(gbc, "crimsonsocks.panel.detail.notice", s.getNotice(), info);
            }
            addRow(gbc, "crimsonsocks.panel.detail.startTime",
                    FULL_TIME_FMT.format(s.getStartTime()), info);
            if (s.getEndTime() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.endTime",
                        FULL_TIME_FMT.format(s.getEndTime()), info);
            }
            addRow(gbc, "crimsonsocks.panel.detail.duration",
                    formatDuration(s.getDurationMillis()), info);
            addRow(gbc, "crimsonsocks.panel.detail.bytesUp", formatBytes(s.getBytesUp()), info);
            addRow(gbc, "crimsonsocks.panel.detail.bytesDown", formatBytes(s.getBytesDown()), info);
            addRow(gbc, "crimsonsocks.panel.detail.capturedUp",
                    formatBytes(s.getCaptureUpLength())
                            + (s.isCaptureUpTruncated() ? " (truncated)" : ""), info);
            addRow(gbc, "crimsonsocks.panel.detail.capturedDown",
                    formatBytes(s.getCaptureDownLength())
                            + (s.isCaptureDownTruncated() ? " (truncated)" : ""), info);
            if (s.getTlsSni() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.tlsSni", s.getTlsSni(), info);
            }
            if (s.getTlsProtocol() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.tlsProtocol", s.getTlsProtocol(), info);
            }
            if (s.getTlsCipher() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.tlsCipher", s.getTlsCipher(), info);
            }
            if (s.getTlsCertSubject() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.tlsCert", s.getTlsCertSubject(), info);
            }
            if (s.getTlsAlpn() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.tlsAlpn", s.getTlsAlpn(), info);
            }
            addRow(gbc, "crimsonsocks.panel.detail.httpExchanges",
                    String.valueOf(s.getHttpExchanges().size()), info);
            addRow(gbc, "crimsonsocks.panel.detail.wsMessages",
                    String.valueOf(s.getWebSocketMessages().size()), info);
            if (s.getError() != null) {
                addRow(gbc, "crimsonsocks.panel.detail.error", s.getError(), info);
            }
            lastInfoText = info.toString();
            copyInfoButton.setText(Constant.messages.getString("crimsonsocks.detail.copyInfo"));
            copyInfoButton.setVisible(true);
            optionsButton.setVisible(false);
            rulesButton.setVisible(false);
            exportCaButton.setVisible(false);
            JScrollPane scroll = new JScrollPane(detailsPanel);
            scroll.setBorder(BorderFactory.createEmptyBorder());
            add(scroll, BorderLayout.CENTER);
            add(southPanel, BorderLayout.SOUTH);
            copyInfoButton.setEnabled(true);
            revalidate();
            repaint();
        }

        private void addRow(GridBagConstraints gbc, String key, String value, StringBuilder info) {
            JLabel keyLabel = new JLabel(Constant.messages.getString(key));
            keyLabel.setFont(keyLabel.getFont().deriveFont(Font.BOLD));
            String text = value == null || value.isEmpty() ? " " : value;
            JLabel valueLabel = new JLabel(text);
            valueLabel.setToolTipText(text);
            gbc.gridx = 0;
            gbc.weightx = 0;
            detailsPanel.add(keyLabel, gbc);
            gbc.gridx = 1;
            gbc.weightx = 1;
            detailsPanel.add(valueLabel, gbc);
            gbc.gridy++;
            info.append(Constant.messages.getString(key)).append(": ").append(value).append('\n');
        }
    }

    /** Structured HTTP exchange viewer: exchange selector plus request/response panes. */
    private final class HttpPanel extends JPanel {
        private static final long serialVersionUID = 1L;
        private final JComboBox<String> exchangeCombo = new JComboBox<>();
        private final JTextArea requestArea = new JTextArea();
        private final JTextArea responseArea = new JTextArea();
        private final JButton copyRequestButton = new JButton();
        private final JButton copyResponseButton = new JButton();
        private final JButton openHistoryButton = new JButton();
        private final JButton sendRequesterButton = new JButton();
        private final JButton replayButton = new JButton();
        private List<StreamSession.HttpExchange> exchanges = new ArrayList<>();
        private long lastSessionId = -1;
        private int lastCount = -1;
        private boolean updatingCombo;

        HttpPanel() {
            setLayout(new BorderLayout());
            JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            bar.add(new JLabel(Constant.messages.getString("crimsonsocks.http.exchangeLabel")));
            exchangeCombo.setPreferredSize(new Dimension(360, 26));
            exchangeCombo.addActionListener(e -> {
                if (!updatingCombo) {
                    showSelectedExchange();
                }
            });
            bar.add(exchangeCombo);
            openHistoryButton.setText(
                    Constant.messages.getString("crimsonsocks.http.openHistory"));
            openHistoryButton.setToolTipText(
                    Constant.messages.getString("crimsonsocks.http.openHistory.tooltip"));
            openHistoryButton.addActionListener(e -> {
                int id = selectedHistoryId();
                if (id > 0) {
                    openInHistory(id);
                }
            });
            bar.add(openHistoryButton);
            sendRequesterButton.setText(
                    Constant.messages.getString("crimsonsocks.http.sendRequester"));
            sendRequesterButton.setToolTipText(
                    Constant.messages.getString("crimsonsocks.http.sendRequester.tooltip"));
            sendRequesterButton.addActionListener(e -> {
                int id = selectedHistoryId();
                if (id > 0) {
                    sendToRequester(id);
                }
            });
            bar.add(sendRequesterButton);
            replayButton.setText(Constant.messages.getString("crimsonsocks.http.replay"));
            replayButton.setToolTipText(
                    Constant.messages.getString("crimsonsocks.http.replay.tooltip"));
            replayButton.addActionListener(e -> {
                int index = exchangeCombo.getSelectedIndex();
                if (index >= 0 && index < exchanges.size()) {
                    replayExchange(selectedSessionId, exchanges.get(index));
                }
            });
            bar.add(replayButton);
            add(bar, BorderLayout.NORTH);

            configureArea(requestArea);
            configureArea(responseArea);
            JPanel requestPanel = new JPanel(new BorderLayout());
            JPanel requestHeader = new JPanel(new BorderLayout());
            requestHeader.add(new JLabel(" "
                    + Constant.messages.getString("crimsonsocks.http.request")),
                    BorderLayout.WEST);
            copyRequestButton.setText(Constant.messages.getString("crimsonsocks.http.copyRequest"));
            copyRequestButton.addActionListener(e -> HexDumpView.copyToClipboard(requestArea.getText()));
            requestHeader.add(copyRequestButton, BorderLayout.EAST);
            requestPanel.add(requestHeader, BorderLayout.NORTH);
            requestPanel.add(new JScrollPane(requestArea), BorderLayout.CENTER);
            JPanel responsePanel = new JPanel(new BorderLayout());
            JPanel responseHeader = new JPanel(new BorderLayout());
            responseHeader.add(new JLabel(" "
                    + Constant.messages.getString("crimsonsocks.http.response")),
                    BorderLayout.WEST);
            copyResponseButton.setText(Constant.messages.getString("crimsonsocks.http.copyResponse"));
            copyResponseButton.addActionListener(e -> HexDumpView.copyToClipboard(responseArea.getText()));
            responseHeader.add(copyResponseButton, BorderLayout.EAST);
            responsePanel.add(responseHeader, BorderLayout.NORTH);
            responsePanel.add(new JScrollPane(responseArea), BorderLayout.CENTER);
            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, requestPanel, responsePanel);
            split.setResizeWeight(0.5);
            split.setDividerLocation(140);
            add(split, BorderLayout.CENTER);
            clear(Constant.messages.getString("crimsonsocks.http.empty"));
        }

        private void configureArea(JTextArea area) {
            area.setEditable(false);
            area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            area.setLineWrap(false);
            area.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        }

        void clear(String message) {
            exchanges = new ArrayList<>();
            lastSessionId = -1;
            lastCount = -1;
            updatingCombo = true;
            exchangeCombo.removeAllItems();
            exchangeCombo.setEnabled(false);
            requestArea.setText(message);
            responseArea.setText(message);
            requestArea.setCaretPosition(0);
            responseArea.setCaretPosition(0);
            updatingCombo = false;
            copyRequestButton.setEnabled(false);
            copyResponseButton.setEnabled(false);
        }

        void setExchanges(long sessionId, List<StreamSession.HttpExchange> newExchanges) {
            int newCount = newExchanges.size();
            if (sessionId == lastSessionId && newCount == lastCount) {
                return;
            }
            int oldCount = lastCount;
            lastSessionId = sessionId;
            lastCount = newCount;
            exchanges = new ArrayList<>(newExchanges);
            updatingCombo = true;
            int keepIndex = exchangeCombo.getSelectedIndex();
            boolean wasAtLast = oldCount <= 0 || keepIndex < 0 || keepIndex == oldCount - 1;
            exchangeCombo.removeAllItems();
            if (exchanges.isEmpty()) {
                exchangeCombo.setEnabled(false);
                requestArea.setText(Constant.messages.getString("crimsonsocks.http.empty"));
                responseArea.setText(Constant.messages.getString("crimsonsocks.http.empty"));
                copyRequestButton.setEnabled(false);
                copyResponseButton.setEnabled(false);
                openHistoryButton.setEnabled(false);
                sendRequesterButton.setEnabled(false);
                replayButton.setEnabled(false);
            } else {
                for (int i = 0; i < exchanges.size(); i++) {
                    exchangeCombo.addItem((i + 1) + "/" + exchanges.size() + " · "
                            + exchanges.get(i).getSummary());
                }
                exchangeCombo.setEnabled(true);
                int select = wasAtLast || keepIndex < 0 || keepIndex >= exchanges.size()
                        ? exchanges.size() - 1 : keepIndex;
                exchangeCombo.setSelectedIndex(select);
                updatingCombo = false;
                showSelectedExchange();
                return;
            }
            updatingCombo = false;
        }

        private void showSelectedExchange() {
            int index = exchangeCombo.getSelectedIndex();
            if (index < 0 || index >= exchanges.size()) {
                return;
            }
            StreamSession.HttpExchange exchange = exchanges.get(index);
            requestArea.setText(exchange.getRequestText());
            responseArea.setText(exchange.getResponseText());
            requestArea.setCaretPosition(0);
            responseArea.setCaretPosition(0);
            copyRequestButton.setEnabled(true);
            copyResponseButton.setEnabled(true);
            boolean hasHistory = exchange.getHistoryId() > 0;
            openHistoryButton.setEnabled(hasHistory);
            sendRequesterButton.setEnabled(hasHistory);
            replayButton.setEnabled(true);
            String disabledTip = Constant.messages.getString(
                    "crimsonsocks.http.notInHistory");
            openHistoryButton.setToolTipText(hasHistory
                    ? Constant.messages.getString("crimsonsocks.http.openHistory.tooltip")
                    : disabledTip);
            sendRequesterButton.setToolTipText(hasHistory
                    ? Constant.messages.getString("crimsonsocks.http.sendRequester.tooltip")
                    : disabledTip);
        }

        private int selectedHistoryId() {
            int index = exchangeCombo.getSelectedIndex();
            if (index < 0 || index >= exchanges.size()) {
                return -1;
            }
            return exchanges.get(index).getHistoryId();
        }
    }

    /** WebSocket messages viewer: table of reassembled messages and selected payload preview. */
    private final class WebSocketPanel extends JPanel {
        private static final long serialVersionUID = 1L;
        private final WebSocketTableModel tableModel = new WebSocketTableModel();
        private final JTable table = new JTable(tableModel);
        private final JTextArea payloadArea = new JTextArea();
        private final JComboBox<String> viewCombo = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.websocket.view.auto"),
                Constant.messages.getString("crimsonsocks.websocket.view.text"),
                Constant.messages.getString("crimsonsocks.websocket.view.hex")
        });
        private final JButton copyPayloadButton = new JButton();
        private List<StreamSession.WebSocketMessage> messages = new ArrayList<>();
        private long lastSessionId = -1;
        private int lastCount = -1;
        private String emptyMessage = "";

        WebSocketPanel() {
            setLayout(new BorderLayout());
            table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            table.setAutoCreateRowSorter(false);
            table.setFillsViewportHeight(true);
            table.getColumnModel().getColumn(0).setPreferredWidth(90);
            table.getColumnModel().getColumn(1).setPreferredWidth(120);
            table.getColumnModel().getColumn(2).setPreferredWidth(70);
            table.getColumnModel().getColumn(3).setPreferredWidth(80);
            table.getSelectionModel().addListSelectionListener(e -> {
                if (!e.getValueIsAdjusting()) {
                    showSelectedPayload();
                }
            });

            JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            bar.add(new JLabel(Constant.messages.getString("crimsonsocks.websocket.view")));
            viewCombo.addActionListener(e -> showSelectedPayload());
            bar.add(viewCombo);
            copyPayloadButton.setText(
                    Constant.messages.getString("crimsonsocks.websocket.copyPayload"));
            copyPayloadButton.addActionListener(e -> HexDumpView.copyToClipboard(payloadArea.getText()));
            bar.add(copyPayloadButton);

            payloadArea.setEditable(false);
            payloadArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            payloadArea.setLineWrap(false);
            payloadArea.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));

            JPanel payloadPanel = new JPanel(new BorderLayout());
            payloadPanel.add(new JLabel(" " + Constant.messages.getString(
                    "crimsonsocks.websocket.payload")), BorderLayout.NORTH);
            payloadPanel.add(new JScrollPane(payloadArea), BorderLayout.CENTER);

            JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                    new JScrollPane(table), payloadPanel);
            split.setResizeWeight(0.45);
            split.setDividerLocation(140);
            add(bar, BorderLayout.NORTH);
            add(split, BorderLayout.CENTER);
            clear(Constant.messages.getString("crimsonsocks.websocket.empty"));
        }

        void clear(String message) {
            emptyMessage = message;
            messages = new ArrayList<>();
            lastSessionId = -1;
            lastCount = -1;
            tableModel.setMessages(messages);
            payloadArea.setText(message);
            copyPayloadButton.setEnabled(false);
        }

        void setMessages(long sessionId, List<StreamSession.WebSocketMessage> newMessages) {
            int count = newMessages.size();
            if (sessionId == lastSessionId && count == lastCount) {
                return;
            }
            int oldCount = lastCount;
            int keepViewRow = table.getSelectedRow();
            int keepModelRow = keepViewRow >= 0
                    ? table.convertRowIndexToModel(keepViewRow) : -1;
            boolean wasAtLast = oldCount <= 0 || keepModelRow < 0 || keepModelRow == oldCount - 1;
            lastSessionId = sessionId;
            lastCount = count;
            messages = new ArrayList<>(newMessages);
            tableModel.setMessages(messages);
            if (messages.isEmpty()) {
                payloadArea.setText(emptyMessage);
                payloadArea.setCaretPosition(0);
                copyPayloadButton.setEnabled(false);
                return;
            }
            int selectRow = wasAtLast || keepModelRow < 0 || keepModelRow >= messages.size()
                    ? messages.size() - 1 : keepModelRow;
            table.setRowSelectionInterval(selectRow, selectRow);
            table.scrollRectToVisible(table.getCellRect(selectRow, 0, true));
            showSelectedPayload();
        }

        private void showSelectedPayload() {
            int viewRow = table.getSelectedRow();
            if (viewRow < 0) {
                payloadArea.setText("");
                copyPayloadButton.setEnabled(false);
                return;
            }
            int row = table.convertRowIndexToModel(viewRow);
            if (row < 0 || row >= messages.size()) {
                return;
            }
            StreamSession.WebSocketMessage message = messages.get(row);
            int mode = viewCombo.getSelectedIndex();
            byte[] payload = message.getPayload();
            boolean useHex;
            if (mode == 1) {
                useHex = false;
            } else if (mode == 2) {
                useHex = true;
            } else {
                useHex = !("Text".equals(message.getType()) || "Close".equals(message.getType()));
            }
            if (useHex) {
                payloadArea.setText(HexDumpView.formatHexDump(payload, 0, payload.length));
            } else {
                payloadArea.setText(new String(payload, StandardCharsets.UTF_8));
            }
            payloadArea.setCaretPosition(0);
            copyPayloadButton.setEnabled(true);
        }

        private final class WebSocketTableModel extends AbstractTableModel {
            private static final long serialVersionUID = 1L;
            private final String[] columns = {
                    Constant.messages.getString("crimsonsocks.websocket.col.time"),
                    Constant.messages.getString("crimsonsocks.websocket.col.direction"),
                    Constant.messages.getString("crimsonsocks.websocket.col.type"),
                    Constant.messages.getString("crimsonsocks.websocket.col.size")
            };
            private List<StreamSession.WebSocketMessage> rows = new ArrayList<>();

            void setMessages(List<StreamSession.WebSocketMessage> list) {
                rows = new ArrayList<>(list);
                fireTableDataChanged();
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
            public Class<?> getColumnClass(int columnIndex) {
                return columnIndex == 3 ? Long.class : String.class;
            }

            @Override
            public Object getValueAt(int rowIndex, int columnIndex) {
                StreamSession.WebSocketMessage m = rows.get(rowIndex);
                switch (columnIndex) {
                    case 0:
                        return TIME_FMT.format(m.getTime());
                    case 1:
                        return Constant.messages.getString(m.isClientToServer()
                                ? "crimsonsocks.websocket.direction.up"
                                : "crimsonsocks.websocket.direction.down");
                    case 2:
                        return m.getType();
                    case 3:
                        return (long) m.getOriginalSize();
                    default:
                        return null;
                }
            }
        }
    }

    /** Per-direction viewer with mode toggle, find, follow tail, copy and export controls. */
    private final class DirectionPanel extends JPanel {
        private static final long serialVersionUID = 1L;
        private final HexDumpView view = new HexDumpView();
        private final JComboBox<String> modeCombo = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.direction.hex"),
                Constant.messages.getString("crimsonsocks.direction.text")
        });
        private final JTextField findField = new JTextField(12);
        private final JCheckBox followCheck = new JCheckBox(
                Constant.messages.getString("crimsonsocks.direction.follow"), true);
        private long lastSessionId = -1;
        private int lastLength = -1;
        private boolean lastTruncated;
        private String currentEmpty = "";
        private boolean syncingFollow;

        DirectionPanel() {
            setLayout(new BorderLayout());
            JPanel toolbars = new JPanel();
            toolbars.setLayout(new javax.swing.BoxLayout(toolbars, javax.swing.BoxLayout.Y_AXIS));

            JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            row1.add(new JLabel(Constant.messages.getString("crimsonsocks.direction.view")));
            modeCombo.addActionListener(e -> view.setDisplayMode(
                    modeCombo.getSelectedIndex() == 0
                            ? HexDumpView.DisplayMode.HEX : HexDumpView.DisplayMode.TEXT));
            row1.add(modeCombo);
            followCheck.setToolTipText(Constant.messages.getString("crimsonsocks.direction.follow.tooltip"));
            followCheck.addActionListener(e -> {
                if (!syncingFollow) {
                    view.setFollowTail(followCheck.isSelected());
                }
            });
            row1.add(followCheck);
            JButton copyButton = new JButton(Constant.messages.getString("crimsonsocks.direction.copy"));
            copyButton.addActionListener(e -> view.copyAll());
            row1.add(copyButton);
            JButton exportButton = new JButton(Constant.messages.getString("crimsonsocks.direction.export"));
            exportButton.addActionListener(e -> exportDisplayed());
            row1.add(exportButton);

            JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
            row2.add(new JLabel(Constant.messages.getString("crimsonsocks.direction.find")));
            row2.add(findField);
            JButton findButton = new JButton(Constant.messages.getString("crimsonsocks.direction.findNext"));
            findButton.addActionListener(e -> {
                if (!view.find(findField.getText(), true)) {
                    Toolkit.getDefaultToolkit().beep();
                }
            });
            findField.addActionListener(e -> findButton.doClick());
            row2.add(findButton);

            toolbars.add(row1);
            toolbars.add(row2);
            view.setFollowTailListener(() -> {
                syncingFollow = true;
                followCheck.setSelected(view.isFollowTail());
                syncingFollow = false;
            });
            add(toolbars, BorderLayout.NORTH);
            add(view, BorderLayout.CENTER);
        }

        void setSessionData(long sessionId, byte[] data, boolean truncated, String emptyMessage) {
            int length = data != null ? data.length : 0;
            if (sessionId == lastSessionId && length == lastLength
                    && truncated == lastTruncated && emptyMessage.equals(currentEmpty)) {
                return;
            }
            if (lastSessionId != -1 && sessionId != lastSessionId) {
                view.clear();
            }
            lastSessionId = sessionId;
            lastLength = length;
            lastTruncated = truncated;
            currentEmpty = emptyMessage;
            view.setEmptyMessage(emptyMessage);
            view.setData(data != null ? data : new byte[0], truncated);
        }

        private void exportDisplayed() {
            File target = chooseSaveFile("crimsonsocks-capture.txt",
                    Constant.messages.getString("crimsonsocks.export.chooseCapture"));
            if (target == null) {
                return;
            }
            try {
                Files.writeString(target.toPath(), view.getFullText(), StandardCharsets.UTF_8);
                showInfo(Constant.messages.getString("crimsonsocks.export.written",
                        target.getAbsolutePath()));
            } catch (IOException ex) {
                showError(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
            }
        }
    }
}
