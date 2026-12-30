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
import com.crimsonwall.crimsonsocks.config.CrimsonSocksParam;
import com.crimsonwall.crimsonsocks.config.HostRule;
import com.crimsonwall.crimsonsocks.config.HostRuleStorage;
import com.crimsonwall.crimsonsocks.socks.EgressRoute;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.ActionEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import javax.swing.AbstractAction;
import javax.swing.AbstractCellEditor;
import javax.swing.BorderFactory;
import javax.swing.DefaultCellEditor;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableCellEditor;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumn;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.AbstractParamPanel;

/**
 * Host routing rule editor. Edits are made on a draft copy and applied atomically only when the
 * Options dialog is saved; Cancel leaves the live rules untouched.
 */
public class OptionsHostRulesPanel extends AbstractParamPanel implements TableCellRenderer {

    private static final long serialVersionUID = 1L;
    private static final int MAX_RULES = 500;

    private final ExtensionCrimsonSocks extension;
    private RuleTableModel tableModel;
    private JTable rulesTable;
    private JTextField testHostField;
    private JLabel testResultLabel;
    private JButton editButton;
    private JButton duplicateButton;
    private JButton removeButton;
    private JButton upButton;
    private JButton downButton;
    private File lastDir;
    private final UiStateStore uiState = new UiStateStore();

    @SuppressWarnings("this-escape")
    public OptionsHostRulesPanel(ExtensionCrimsonSocks extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsonsocks.options.hostrules.title"));
        String savedDir = uiState.get("rules.dir", "");
        if (!savedDir.isEmpty()) {
            lastDir = new File(savedDir);
        }
        initComponents();
    }

    private void initComponents() {
        setLayout(new BorderLayout());
        JPanel content = new JPanel(new BorderLayout());
        content.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        tableModel = new RuleTableModel();
        rulesTable = new JTable(tableModel);
        rulesTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        rulesTable.setDefaultEditor(String.class, new RuleCellEditor());
        rulesTable.setFillsViewportHeight(true);

        TableColumn actionColumn = rulesTable.getColumnModel().getColumn(1);
        actionColumn.setCellRenderer(this);
        actionColumn.setCellEditor(new ActionEditor());
        TableColumn tlsColumn = rulesTable.getColumnModel().getColumn(2);
        tlsColumn.setCellRenderer(new TlsModeRenderer());
        tlsColumn.setCellEditor(new TlsModeEditor());
        rulesTable.setDefaultEditor(String.class, new RuleCellEditor());

        rulesTable.getColumnModel().getColumn(0).setPreferredWidth(55);
        rulesTable.getColumnModel().getColumn(1).setPreferredWidth(90);
        rulesTable.getColumnModel().getColumn(2).setPreferredWidth(85);
        rulesTable.getColumnModel().getColumn(3).setPreferredWidth(130);
        rulesTable.getColumnModel().getColumn(4).setPreferredWidth(280);
        rulesTable.getColumnModel().getColumn(5).setPreferredWidth(160);
        rulesTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                updateButtonStates();
            }
        });

        JPanel tablePanel = new JPanel(new BorderLayout());
        tablePanel.add(new JScrollPane(rulesTable), BorderLayout.CENTER);

        JPanel buttons = new JPanel();
        buttons.setLayout(new javax.swing.BoxLayout(buttons, javax.swing.BoxLayout.Y_AXIS));
        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        row1.add(button("crimsonsocks.options.hostrules.button.add", e -> addRule()));
        editButton = button("crimsonsocks.options.hostrules.button.edit", e -> editRule());
        row1.add(editButton);
        duplicateButton = button("crimsonsocks.options.hostrules.button.duplicate", e -> duplicateRule());
        row1.add(duplicateButton);
        removeButton = button("crimsonsocks.options.hostrules.button.remove", e -> removeRule());
        row1.add(removeButton);
        upButton = button("crimsonsocks.options.hostrules.button.up", e -> moveRule(-1));
        row1.add(upButton);
        downButton = button("crimsonsocks.options.hostrules.button.down", e -> moveRule(1));
        row1.add(downButton);
        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        row2.add(button("crimsonsocks.options.hostrules.button.restore", e -> restoreDefaults()));
        row2.add(button("crimsonsocks.options.hostrules.button.import", e -> importRules()));
        row2.add(button("crimsonsocks.options.hostrules.button.export", e -> exportRules()));
        buttons.add(row1);
        buttons.add(row2);
        tablePanel.add(buttons, BorderLayout.SOUTH);

        content.add(tablePanel, BorderLayout.CENTER);

        JPanel footer = new JPanel(new GridBagLayout());
        footer.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonsocks.options.hostrules.test.title")));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 4, 3, 4);
        gbc.gridx = 0;
        gbc.gridy = 0;
        footer.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.hostrules.test.host")), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        testHostField = new JTextField(24);
        testHostField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.hostrules.test.host.tooltip"));
        testHostField.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override
            public void insertUpdate(javax.swing.event.DocumentEvent e) {
                updateTestResult();
            }

            @Override
            public void removeUpdate(javax.swing.event.DocumentEvent e) {
                updateTestResult();
            }

            @Override
            public void changedUpdate(javax.swing.event.DocumentEvent e) {
                updateTestResult();
            }
        });
        footer.add(testHostField, gbc);
        gbc.gridx = 2;
        gbc.weightx = 0;
        JButton testButton = new JButton(
                Constant.messages.getString("crimsonsocks.options.hostrules.test.button"));
        testButton.addActionListener(e -> updateTestResult());
        footer.add(testButton, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.gridwidth = 3;
        gbc.weightx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        testResultLabel = new JLabel(" ");
        footer.add(testResultLabel, gbc);

        gbc.gridy = 2;
        gbc.weightx = 1;
        JTextArea hint = new JTextArea(Constant.messages.getString(
                "crimsonsocks.options.hostrules.semantics"));
        hint.setEditable(false);
        hint.setFocusable(false);
        hint.setLineWrap(true);
        hint.setWrapStyleWord(true);
        hint.setOpaque(false);
        hint.setBorder(null);
        hint.setRows(3);
        hint.setFont(hint.getFont().deriveFont(hint.getFont().getSize2D() - 1f));
        java.awt.Color hintFg = javax.swing.UIManager.getColor("Label.foreground");
        if (hintFg != null) {
            hint.setForeground(hintFg);
        }
        footer.add(hint, gbc);

        content.add(footer, BorderLayout.SOUTH);
        add(content, BorderLayout.CENTER);
    }

    private JButton button(String key, java.awt.event.ActionListener listener) {
        JButton b = new JButton(Constant.messages.getString(key));
        b.addActionListener(listener);
        return b;
    }

    private void addRule() {
        if (tableModel.getRowCount() >= MAX_RULES) {
            showWarning(Constant.messages.getString(
                    "crimsonsocks.options.hostrules.maxRules", MAX_RULES));
            return;
        }
        HostRule result = showRuleDialog(
                new HostRule("", "", true, true), -1);
        if (result != null) {
            tableModel.addRule(result);
            updateTestResult();
            updateButtonStates();
        }
    }

    private void editRule() {
        int row = rulesTable.getSelectedRow();
        if (row < 0) {
            return;
        }
        int modelRow = rulesTable.convertRowIndexToModel(row);
        HostRule existing = tableModel.getRule(modelRow);
        HostRule result = showRuleDialog(existing.copy(), modelRow);
        if (result != null) {
            tableModel.setRule(modelRow, result);
            rulesTable.setRowSelectionInterval(row, row);
            updateTestResult();
            updateButtonStates();
        }
    }

    private void duplicateRule() {
        int row = rulesTable.getSelectedRow();
        if (row < 0) {
            return;
        }
        if (tableModel.getRowCount() >= MAX_RULES) {
            showWarning(Constant.messages.getString(
                    "crimsonsocks.options.hostrules.maxRules", MAX_RULES));
            return;
        }
        HostRule copy = tableModel.getRule(rulesTable.convertRowIndexToModel(row)).copy();
        String base = copy.getName() + " " + Constant.messages.getString(
                "crimsonsocks.options.hostrules.copySuffix");
        String candidate = base;
        int n = 2;
        while (tableModel.hasDuplicateName(candidate, -1)) {
            candidate = base + " " + n++;
        }
        copy.setName(candidate);
        tableModel.addRule(copy);
        updateTestResult();
        updateButtonStates();
    }

    private void removeRule() {
        int row = rulesTable.getSelectedRow();
        if (row < 0) {
            return;
        }
        int modelRow = rulesTable.convertRowIndexToModel(row);
        tableModel.removeRule(modelRow);
        if (tableModel.getRowCount() > 0) {
            int newRow = Math.min(modelRow, tableModel.getRowCount() - 1);
            int viewRow = rulesTable.convertRowIndexToView(newRow);
            if (viewRow >= 0) {
                rulesTable.setRowSelectionInterval(viewRow, viewRow);
            }
        }
        updateTestResult();
        updateButtonStates();
    }

    private void moveRule(int delta) {
        int row = rulesTable.getSelectedRow();
        if (row < 0) {
            return;
        }
        int modelRow = rulesTable.convertRowIndexToModel(row);
        int newRow = modelRow + delta;
        if (newRow < 0 || newRow >= tableModel.getRowCount()) {
            return;
        }
        tableModel.moveRule(modelRow, newRow);
        int viewRow = rulesTable.convertRowIndexToView(newRow);
        if (viewRow >= 0) {
            rulesTable.setRowSelectionInterval(viewRow, viewRow);
        }
        updateTestResult();
        updateButtonStates();
    }

    private void restoreDefaults() {
        int confirm = JOptionPane.showConfirmDialog(this,
                Constant.messages.getString("crimsonsocks.options.hostrules.confirmRestore"),
                Constant.messages.getString("crimsonsocks.options.hostrules.title"),
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
        if (confirm != JOptionPane.OK_OPTION) {
            return;
        }
        tableModel.setRules(HostRuleStorage.createDefaults());
        updateTestResult();
        updateButtonStates();
    }

    private void exportRules() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(Constant.messages.getString(
                "crimsonsocks.options.hostrules.export.title"));
        chooser.setSelectedFile(new File("crimsonsocks-host-rules.json"));
        if (lastDir != null) {
            chooser.setCurrentDirectory(lastDir);
        }
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        if (file.getName().indexOf('.') < 0) {
            file = new File(file.getParentFile(), file.getName() + ".json");
        }
        lastDir = file.getParentFile();
        saveRulesDir();
        JSONArray array = new JSONArray();
        for (HostRule rule : tableModel.getRules()) {
            JSONObject obj = new JSONObject();
            obj.put("name", rule.getName());
            obj.put("pattern", rule.getPattern());
            obj.put("enabled", rule.isEnabled());
            obj.put("inspect", rule.isInspect());
            obj.put("tlsMode", rule.getTlsMode());
            obj.put("route", rule.getRoute());
            array.add(obj);
        }
        try {
            Files.writeString(file.toPath(), array.toString(2), StandardCharsets.UTF_8);
            showInfo(Constant.messages.getString("crimsonsocks.export.written",
                    file.getAbsolutePath()));
        } catch (IOException ex) {
            showWarning(Constant.messages.getString("crimsonsocks.export.failed", ex.getMessage()));
        }
    }

    private void importRules() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(Constant.messages.getString(
                "crimsonsocks.options.hostrules.import.title"));
        if (lastDir != null) {
            chooser.setCurrentDirectory(lastDir);
        }
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        lastDir = file.getParentFile();
        saveRulesDir();
        try {
            String text = Files.readString(file.toPath(), StandardCharsets.UTF_8);
            JSONArray array = JSONArray.fromObject(text);
            List<HostRule> imported = new ArrayList<>();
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
                    throw new IllegalArgumentException(Constant.messages.getString(
                            "crimsonsocks.options.hostrules.invalidRegex", rule.getPattern()));
                }
                imported.add(rule);
            }
            if (tableModel.getRowCount() > 0) {
                String[] options = new String[] {
                        Constant.messages.getString("crimsonsocks.options.hostrules.import.append"),
                        Constant.messages.getString("crimsonsocks.options.hostrules.import.replace"),
                        Constant.messages.getString("crimsonsocks.options.hostrules.import.cancel")
                };
                int choice = JOptionPane.showOptionDialog(this,
                        Constant.messages.getString("crimsonsocks.options.hostrules.import.prompt",
                                imported.size(), tableModel.getRowCount()),
                        Constant.messages.getString("crimsonsocks.options.hostrules.import.title"),
                        JOptionPane.YES_NO_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE,
                        null, options, options[0]);
                if (choice == 1) {
                    if (imported.size() > MAX_RULES) {
                        throw new IllegalArgumentException(Constant.messages.getString(
                                "crimsonsocks.options.hostrules.maxRules", MAX_RULES));
                    }
                    tableModel.setRules(imported);
                    updateTestResult();
                    updateButtonStates();
                    return;
                } else if (choice != 0) {
                    return;
                }
            }
            int room = MAX_RULES - tableModel.getRowCount();
            if (imported.size() > room) {
                throw new IllegalArgumentException(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.maxRules", MAX_RULES));
            }
            tableModel.addRules(imported);
            updateTestResult();
            updateButtonStates();
        } catch (Exception ex) {
            showWarning(Constant.messages.getString("crimsonsocks.options.hostrules.import.error",
                    ex.getMessage()));
        }
    }

    private HostRule showRuleDialog(HostRule initial, int editingModelRow) {
        JTextField nameField = new JTextField(initial.getName(), 24);
        JTextField patternField = new JTextField(initial.getPattern(), 40);
        JCheckBox enabledBox = new JCheckBox(Constant.messages.getString(
                "crimsonsocks.options.hostrules.checkbox.enabled"), initial.isEnabled());
        JComboBox<String> actionCombo = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.options.hostrules.action.inspect"),
                Constant.messages.getString("crimsonsocks.options.hostrules.action.passthrough")
        });
        actionCombo.setSelectedIndex(initial.isInspect() ? 0 : 1);
        JComboBox<String> tlsCombo = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.options.hostrules.tls.default"),
                Constant.messages.getString("crimsonsocks.options.hostrules.tls.mitm"),
                Constant.messages.getString("crimsonsocks.options.hostrules.tls.noMitm")
        });
        tlsCombo.setSelectedIndex(HostRule.TLS_MITM.equals(initial.getTlsMode()) ? 1
                : HostRule.TLS_NO_MITM.equals(initial.getTlsMode()) ? 2 : 0);
        JTextField routeField = new JTextField(initial.getRoute(), 40);
        routeField.setToolTipText(Constant.messages.getString(
                "crimsonsocks.options.hostrules.label.route.tooltip"));

        JPanel dialogPanel = new JPanel(new GridBagLayout());
        GridBagConstraints dc = new GridBagConstraints();
        dc.fill = GridBagConstraints.HORIZONTAL;
        dc.anchor = GridBagConstraints.WEST;
        dc.insets = new Insets(4, 4, 4, 4);
        dc.gridx = 0;
        dc.gridy = 0;
        dialogPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.hostrules.label.name")), dc);
        dc.gridx = 1;
        dc.weightx = 1;
        dialogPanel.add(nameField, dc);
        dc.gridx = 0;
        dc.gridy = 1;
        dc.weightx = 0;
        dialogPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.hostrules.label.pattern")), dc);
        dc.gridx = 1;
        dc.weightx = 1;
        dialogPanel.add(patternField, dc);
        dc.gridx = 0;
        dc.gridy = 2;
        dc.weightx = 0;
        dialogPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.hostrules.label.action")), dc);
        dc.gridx = 1;
        dc.weightx = 1;
        dialogPanel.add(actionCombo, dc);
        dc.gridx = 0;
        dc.gridy = 3;
        dc.weightx = 0;
        dialogPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.hostrules.label.tls")), dc);
        dc.gridx = 1;
        dc.weightx = 1;
        dialogPanel.add(tlsCombo, dc);
        dc.gridx = 0;
        dc.gridy = 4;
        dc.weightx = 0;
        dialogPanel.add(new JLabel(Constant.messages.getString(
                "crimsonsocks.options.hostrules.label.route")), dc);
        dc.gridx = 1;
        dc.weightx = 1;
        dialogPanel.add(routeField, dc);
        dc.gridx = 0;
        dc.gridy = 5;
        dc.weightx = 0;
        dc.gridwidth = 2;
        dialogPanel.add(enabledBox, dc);

        String title = Constant.messages.getString(editingModelRow >= 0
                ? "crimsonsocks.options.hostrules.dialog.editTitle"
                : "crimsonsocks.options.hostrules.dialog.title");
        while (true) {
            int result = JOptionPane.showConfirmDialog(this, dialogPanel, title,
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (result != JOptionPane.OK_OPTION) {
                return null;
            }
            String name = nameField.getText() == null ? "" : nameField.getText().trim();
            String pattern = patternField.getText() == null ? "" : patternField.getText().trim();
            String route = routeField.getText() == null ? "" : routeField.getText().trim();
            if (name.isEmpty()) {
                showWarning(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.error.nameEmpty"));
                continue;
            }
            if (tableModel.hasDuplicateName(name, editingModelRow)) {
                showWarning(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.error.duplicateName", name));
                continue;
            }
            if (pattern.isEmpty()) {
                showWarning(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.error.patternEmpty"));
                continue;
            }
            try {
                Pattern.compile(pattern);
            } catch (PatternSyntaxException ex) {
                showWarning(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.invalidRegex", ex.getMessage()));
                continue;
            }
            if (!route.isEmpty()) {
                try {
                    EgressRoute.parseChain(route, extension.getParam(), "rule route");
                } catch (RuntimeException ex) {
                    showWarning(Constant.messages.getString(
                            "crimsonsocks.options.hostrules.error.invalidRoute", ex.getMessage()));
                    continue;
                }
            }
            String tlsMode = tlsCombo.getSelectedIndex() == 1 ? HostRule.TLS_MITM
                    : tlsCombo.getSelectedIndex() == 2 ? HostRule.TLS_NO_MITM
                    : HostRule.TLS_DEFAULT;
            return new HostRule(name, pattern, enabledBox.isSelected(),
                    actionCombo.getSelectedIndex() == 0, tlsMode, route);
        }
    }

    private void updateTestResult() {
        String host = testHostField.getText() == null ? "" : testHostField.getText().trim();
        if (host.isEmpty()) {
            testResultLabel.setText(" ");
            testResultLabel.setToolTipText(null);
            return;
        }
        HostRule matched = null;
        for (HostRule rule : tableModel.getRules()) {
            if (rule.isEnabled() && rule.isValidPattern() && rule.matches(host)) {
                matched = rule;
                break;
            }
        }
        CrimsonSocksParam param = extension.getParam();
        if (matched != null) {
            String action = Constant.messages.getString(matched.isInspect()
                    ? "crimsonsocks.options.hostrules.action.inspect"
                    : "crimsonsocks.options.hostrules.action.passthrough");
            testResultLabel.setText(Constant.messages.getString(
                    "crimsonsocks.options.hostrules.test.matched", host, matched.getName(), action));
        } else {
            String fallback = Constant.messages.getString(param.isInspectMode()
                    ? "crimsonsocks.options.hostrules.action.inspect"
                    : "crimsonsocks.options.hostrules.action.passthrough");
            testResultLabel.setText(Constant.messages.getString(
                    "crimsonsocks.options.hostrules.test.noMatch", host, fallback));
        }
        testResultLabel.setToolTipText(testResultLabel.getText());
    }

    private void saveRulesDir() {
        if (lastDir != null) {
            uiState.put("rules.dir", lastDir.getAbsolutePath());
            uiState.save();
        }
    }

    private void showWarning(String message) {
        JOptionPane.showMessageDialog(this, message,
                Constant.messages.getString("crimsonsocks.options.hostrules.title"),
                JOptionPane.WARNING_MESSAGE);
    }

    private void showInfo(String message) {
        JOptionPane.showMessageDialog(this, message,
                Constant.messages.getString("crimsonsocks.options.hostrules.title"),
                JOptionPane.INFORMATION_MESSAGE);
    }

    @Override
    public void initParam(Object obj) {
        tableModel.setRules(extension.getHostRules());
        updateTestResult();
        updateButtonStates();
    }

    private void updateButtonStates() {
        int viewRow = rulesTable.getSelectedRow();
        int modelRow = viewRow >= 0 ? rulesTable.convertRowIndexToModel(viewRow) : -1;
        boolean selected = modelRow >= 0;
        if (editButton != null) {
            editButton.setEnabled(selected);
            duplicateButton.setEnabled(selected);
            removeButton.setEnabled(selected);
            upButton.setEnabled(selected && modelRow > 0);
            downButton.setEnabled(selected && modelRow < tableModel.getRowCount() - 1);
        }
    }

    private void validateDraft() throws Exception {
        for (HostRule rule : tableModel.getRules()) {
            if (rule.getName() == null || rule.getName().trim().isEmpty()) {
                throw new IllegalArgumentException(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.error.nameEmpty"));
            }
            if (!rule.isValidPattern()) {
                throw new IllegalArgumentException(Constant.messages.getString(
                        "crimsonsocks.options.hostrules.invalidRegex", rule.getPattern()));
            }
        }
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        validateDraft();
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        validateDraft();
        extension.setHostRules(tableModel.getRules());
        extension.saveHostRules();
    }

    @Override
    public String getHelpIndex() {
        return "crimsonsocks.hostrules";
    }

    // --- Action column renderer/editor ---

    @Override
    public Component getTableCellRendererComponent(JTable table, Object value,
            boolean isSelected, boolean hasFocus, int row, int column) {
        JLabel label = new JLabel();
        label.setOpaque(true);
        boolean inspect = value instanceof Boolean && (Boolean) value;
        label.setText(Constant.messages.getString(inspect
                ? "crimsonsocks.options.hostrules.action.inspect"
                : "crimsonsocks.options.hostrules.action.passthrough"));
        label.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
        if (isSelected) {
            label.setBackground(table.getSelectionBackground());
            label.setForeground(table.getSelectionForeground());
        } else {
            label.setBackground(table.getBackground());
            label.setForeground(table.getForeground());
        }
        return label;
    }

    private static final class TlsModeRenderer extends javax.swing.JLabel
            implements TableCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            String mode = value != null ? value.toString() : HostRule.TLS_DEFAULT;
            setText(Constant.messages.getString(HostRule.TLS_MITM.equals(mode)
                    ? "crimsonsocks.options.hostrules.tls.mitm"
                    : HostRule.TLS_NO_MITM.equals(mode)
                            ? "crimsonsocks.options.hostrules.tls.noMitm"
                            : "crimsonsocks.options.hostrules.tls.default"));
            setOpaque(true);
            setBorder(BorderFactory.createEmptyBorder(0, 4, 0, 4));
            if (isSelected) {
                setBackground(table.getSelectionBackground());
                setForeground(table.getSelectionForeground());
            } else {
                setBackground(table.getBackground());
                setForeground(table.getForeground());
            }
            return this;
        }
    }

    private static final class TlsModeEditor extends AbstractCellEditor implements TableCellEditor {
        private static final long serialVersionUID = 1L;
        private final JComboBox<String> combo = new JComboBox<>(new String[] {
                HostRule.TLS_DEFAULT, HostRule.TLS_MITM, HostRule.TLS_NO_MITM
        });
        private final javax.swing.DefaultListCellRenderer renderer =
                new javax.swing.DefaultListCellRenderer() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public Component getListCellRendererComponent(javax.swing.JList<?> list,
                            Object value, int index, boolean isSelected, boolean cellHasFocus) {
                        String mode = value != null ? value.toString() : HostRule.TLS_DEFAULT;
                        String label = Constant.messages.getString(
                                HostRule.TLS_MITM.equals(mode)
                                        ? "crimsonsocks.options.hostrules.tls.mitm"
                                        : HostRule.TLS_NO_MITM.equals(mode)
                                                ? "crimsonsocks.options.hostrules.tls.noMitm"
                                                : "crimsonsocks.options.hostrules.tls.default");
                        return super.getListCellRendererComponent(list, label, index,
                                isSelected, cellHasFocus);
                    }
                };

        TlsModeEditor() {
            combo.setRenderer(renderer);
        }

        @Override
        public Component getTableCellEditorComponent(JTable table, Object value,
                boolean isSelected, int row, int column) {
            String mode = value != null ? value.toString() : HostRule.TLS_DEFAULT;
            combo.setSelectedItem(HostRule.TLS_MITM.equals(mode) ? HostRule.TLS_MITM
                    : HostRule.TLS_NO_MITM.equals(mode) ? HostRule.TLS_NO_MITM
                    : HostRule.TLS_DEFAULT);
            return combo;
        }

        @Override
        public Object getCellEditorValue() {
            return combo.getSelectedItem();
        }
    }

    private static final class ActionEditor extends AbstractCellEditor implements TableCellEditor {
        private final JComboBox<String> combo = new JComboBox<>(new String[] {
                Constant.messages.getString("crimsonsocks.options.hostrules.action.inspect"),
                Constant.messages.getString("crimsonsocks.options.hostrules.action.passthrough")
        });

        @Override
        public Component getTableCellEditorComponent(JTable table, Object value,
                boolean isSelected, int row, int column) {
            boolean inspect = value instanceof Boolean && (Boolean) value;
            combo.setSelectedIndex(inspect ? 0 : 1);
            return combo;
        }

        @Override
        public Object getCellEditorValue() {
            return combo.getSelectedIndex() == 0;
        }
    }

    // --- Inner model/editor ---

    private class RuleTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private final String[] columnNames = {
                Constant.messages.getString("crimsonsocks.options.hostrules.col.enabled"),
                Constant.messages.getString("crimsonsocks.options.hostrules.col.action"),
                Constant.messages.getString("crimsonsocks.options.hostrules.col.tls"),
                Constant.messages.getString("crimsonsocks.options.hostrules.col.name"),
                Constant.messages.getString("crimsonsocks.options.hostrules.col.pattern"),
                Constant.messages.getString("crimsonsocks.options.hostrules.col.route")
        };
        private List<HostRule> rules = new ArrayList<>();

        @Override
        public int getRowCount() {
            return rules.size();
        }

        @Override
        public int getColumnCount() {
            return columnNames.length;
        }

        @Override
        public String getColumnName(int column) {
            return columnNames[column];
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return true;
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return (columnIndex == 0 || columnIndex == 1) ? Boolean.class : String.class;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            HostRule rule = rules.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return rule.isEnabled();
                case 1:
                    return rule.isInspect();
                case 2:
                    return rule.getTlsMode();
                case 3:
                    return rule.getName();
                case 4:
                    return rule.getPattern();
                case 5:
                    return rule.getRoute();
                default:
                    return null;
            }
        }

        @Override
        public void setValueAt(Object value, int rowIndex, int columnIndex) {
            HostRule rule = rules.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    rule.setEnabled(Boolean.TRUE.equals(value));
                    break;
                case 1:
                    rule.setInspect(Boolean.TRUE.equals(value));
                    break;
                case 2:
                    rule.setTlsMode(value == null ? HostRule.TLS_DEFAULT : value.toString());
                    break;
                case 3: {
                    String name = value == null ? "" : value.toString().trim();
                    if (name.isEmpty()) {
                        showWarning(Constant.messages.getString(
                                "crimsonsocks.options.hostrules.error.nameEmpty"));
                        fireTableCellUpdated(rowIndex, columnIndex);
                        return;
                    }
                    if (hasDuplicateName(name, rowIndex)) {
                        showWarning(Constant.messages.getString(
                                "crimsonsocks.options.hostrules.error.duplicateName", name));
                        fireTableCellUpdated(rowIndex, columnIndex);
                        return;
                    }
                    rule.setName(name);
                    break;
                }
                case 4: {
                    String pattern = value == null ? "" : value.toString().trim();
                    if (pattern.isEmpty()) {
                        showWarning(Constant.messages.getString(
                                "crimsonsocks.options.hostrules.error.patternEmpty"));
                        fireTableCellUpdated(rowIndex, columnIndex);
                        return;
                    }
                    try {
                        Pattern.compile(pattern);
                    } catch (PatternSyntaxException ex) {
                        showWarning(Constant.messages.getString(
                                "crimsonsocks.options.hostrules.invalidRegex", ex.getMessage()));
                        fireTableCellUpdated(rowIndex, columnIndex);
                        return;
                    }
                    rule.setPattern(pattern);
                    break;
                }
                case 5: {
                    String route = value == null ? "" : value.toString().trim();
                    if (!route.isEmpty()) {
                        try {
                            EgressRoute.parseChain(route, extension.getParam(), "rule route");
                        } catch (RuntimeException ex) {
                            showWarning(Constant.messages.getString(
                                    "crimsonsocks.options.hostrules.error.invalidRoute",
                                    ex.getMessage()));
                            fireTableCellUpdated(rowIndex, columnIndex);
                            return;
                        }
                    }
                    rule.setRoute(route);
                    break;
                }
                default:
                    return;
            }
            fireTableCellUpdated(rowIndex, columnIndex);
            updateTestResult();
        }

        void addRule(HostRule rule) {
            rules.add(rule);
            fireTableRowsInserted(rules.size() - 1, rules.size() - 1);
        }

        void addRules(List<HostRule> newRules) {
            int start = rules.size();
            rules.addAll(newRules);
            fireTableRowsInserted(start, rules.size() - 1);
        }

        void setRule(int row, HostRule rule) {
            rules.set(row, rule);
            fireTableRowsUpdated(row, row);
        }

        void removeRule(int row) {
            rules.remove(row);
            fireTableRowsDeleted(row, row);
        }

        void moveRule(int from, int to) {
            HostRule rule = rules.remove(from);
            rules.add(to, rule);
            fireTableDataChanged();
        }

        void setRules(List<HostRule> newRules) {
            List<HostRule> copies = new ArrayList<>();
            if (newRules != null) {
                for (HostRule rule : newRules) {
                    copies.add(rule.copy());
                }
            }
            this.rules = copies;
            fireTableDataChanged();
        }

        boolean hasDuplicateName(String name, int excludeRow) {
            for (int i = 0; i < rules.size(); i++) {
                if (i == excludeRow) {
                    continue;
                }
                if (rules.get(i).getName().equalsIgnoreCase(name)) {
                    return true;
                }
            }
            return false;
        }

        List<HostRule> getRules() {
            return new ArrayList<>(rules);
        }

        HostRule getRule(int row) {
            return rules.get(row);
        }
    }

    private static class RuleCellEditor extends DefaultCellEditor {
        private static final long serialVersionUID = 1L;

        RuleCellEditor() {
            super(new JTextField());
        }
    }
}
