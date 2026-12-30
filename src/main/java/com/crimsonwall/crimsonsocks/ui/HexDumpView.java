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

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.UIManager;
import javax.swing.text.DefaultCaret;
import org.parosproxy.paros.Constant;

/**
 * Reusable paged hex/text viewer with continuous offsets, truncation banner, empty-state message,
 * find across pages, preserved scroll position on live updates and theme-aware colours.
 */
public class HexDumpView extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final int BYTES_PER_LINE = 16;
    private static final int PAGE_BYTES = 32768;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    public enum DisplayMode {
        HEX,
        TEXT
    }

    private final JTextArea textArea;
    private final JLabel infoLabel;
    private final JLabel pageLabel;
    private final JButton prevButton;
    private final JButton nextButton;
    private final JPanel navPanel;
    private byte[] data = new byte[0];
    private boolean truncated;
    private String emptyMessage = "";
    private DisplayMode displayMode = DisplayMode.HEX;
    private boolean followTail = true;
    private int page;
    private Runnable followTailListener;

    public HexDumpView() {
        setLayout(new BorderLayout());

        infoLabel = new JLabel(" ");
        prevButton = new JButton(Constant.messages.getString("crimsonsocks.hex.prev"));
        nextButton = new JButton(Constant.messages.getString("crimsonsocks.hex.next"));
        pageLabel = new JLabel(" ");
        prevButton.addActionListener(e -> previousPage());
        nextButton.addActionListener(e -> nextPage());

        JPanel header = new JPanel(new BorderLayout());
        header.add(infoLabel, BorderLayout.CENTER);
        navPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 2, 0));
        navPanel.add(prevButton);
        navPanel.add(pageLabel);
        navPanel.add(nextButton);
        header.add(navPanel, BorderLayout.EAST);
        header.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        add(header, BorderLayout.NORTH);

        textArea = new JTextArea();
        textArea.setEditable(false);
        textArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        textArea.setLineWrap(false);
        textArea.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        DefaultCaret caret = (DefaultCaret) textArea.getCaret();
        caret.setUpdatePolicy(DefaultCaret.NEVER_UPDATE);

        JScrollPane scrollPane = new JScrollPane(textArea);
        add(scrollPane, BorderLayout.CENTER);
        applyTheme();
        updateNav();
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (textArea != null) {
            applyTheme();
        }
    }

    /** Re-reads colours from the current Look & Feel. */
    public void applyTheme() {
        java.awt.Color bg = UIManager.getColor("TextArea.background");
        java.awt.Color fg = UIManager.getColor("TextArea.foreground");
        if (bg != null) {
            textArea.setBackground(bg);
        }
        if (fg != null) {
            textArea.setForeground(fg);
            textArea.setCaretColor(fg);
        }
        java.awt.Color labelFg = UIManager.getColor("Label.foreground");
        if (labelFg != null) {
            infoLabel.setForeground(labelFg);
            pageLabel.setForeground(labelFg);
        }
    }

    public void setDisplayMode(DisplayMode mode) {
        if (mode == null || mode == displayMode) {
            return;
        }
        displayMode = mode;
        render(false, true);
    }

    public DisplayMode getDisplayMode() {
        return displayMode;
    }

    public void setFollowTailListener(Runnable listener) {
        this.followTailListener = listener;
    }

    private void notifyFollowChanged() {
        Runnable listener = followTailListener;
        if (listener != null) {
            listener.run();
        }
    }

    public void setFollowTail(boolean follow) {
        this.followTail = follow;
        if (follow && data.length > 0) {
            int newPage = pageCount() - 1;
            if (newPage != page) {
                page = newPage;
                render(false, true);
            }
        }
    }

    public boolean isFollowTail() {
        return followTail;
    }

    /** Sets the raw data to display (the array is copied defensively). */
    public void setData(byte[] bytes, boolean isTruncated) {
        boolean hadData = data.length > 0;
        int oldPage = page;
        boolean wasLastPage = page == pageCount() - 1;
        this.data = bytes != null ? bytes.clone() : new byte[0];
        this.truncated = isTruncated;
        int pages = pageCount();
        if (!hadData || followTail) {
            page = pages - 1;
        } else if (wasLastPage) {
            page = pages - 1;
        } else {
            page = Math.min(oldPage, pages - 1);
        }
        boolean samePage = hadData && page == oldPage;
        render(samePage, samePage);
    }

    /** Backwards-compatible helper: formats a byte slice directly as hex. */
    public void setData(byte[] bytes, int offset, int length) {
        if (bytes == null || offset < 0 || length <= 0 || offset + length > bytes.length) {
            setData(new byte[0], false);
            return;
        }
        byte[] copy = new byte[length];
        System.arraycopy(bytes, offset, copy, 0, length);
        setData(copy, false);
    }

    /** Sets the message shown when there is no captured data. */
    public void setEmptyMessage(String message) {
        this.emptyMessage = message == null ? "" : message;
        if (data.length == 0) {
            render(false, false);
        }
    }

    public byte[] getData() {
        return data.clone();
    }

    public boolean isTruncated() {
        return truncated;
    }

    public int getPage() {
        return page;
    }

    public int getPageCount() {
        return pageCount();
    }

    private int pageCount() {
        if (data.length == 0) {
            return 1;
        }
        return (data.length + PAGE_BYTES - 1) / PAGE_BYTES;
    }

    public void previousPage() {
        if (page > 0) {
            page--;
            if (followTail) {
                followTail = false;
                notifyFollowChanged();
            }
            render(false, true);
        }
    }

    public void nextPage() {
        if (page < pageCount() - 1) {
            page++;
            if (page == pageCount() - 1 && !followTail) {
                followTail = true;
                notifyFollowChanged();
            }
            render(false, true);
        }
    }

    private void updateNav() {
        int pages = pageCount();
        boolean multi = data.length > PAGE_BYTES;
        navPanel.setVisible(multi);
        prevButton.setEnabled(page > 0);
        nextButton.setEnabled(page < pages - 1);
        pageLabel.setText(multi
                ? Constant.messages.getString("crimsonsocks.hex.page", page + 1, pages)
                : " ");
    }

    private String pageText(int pageIndex) {
        int start = pageIndex * PAGE_BYTES;
        int end = Math.min(data.length, start + PAGE_BYTES);
        if (displayMode == DisplayMode.HEX) {
            return formatHexDump(data, start, end - start, start);
        }
        return new String(data, start, end - start, StandardCharsets.UTF_8);
    }

    private void render(boolean preserveScroll, boolean preserveCaret) {
        updateNav();
        if (data.length == 0) {
            textArea.setText(emptyMessage);
            if (!preserveScroll) {
                textArea.setCaretPosition(0);
            }
            infoLabel.setText(" ");
            return;
        }
        JScrollPane scrollPane = (JScrollPane) textArea.getParent().getParent();
        JScrollBar vbar = scrollPane.getVerticalScrollBar();
        int savedScroll = preserveScroll ? vbar.getValue() : 0;
        int savedCaret = preserveCaret ? textArea.getCaretPosition() : 0;

        textArea.setText(pageText(page));
        if (preserveScroll) {
            vbar.setValue(Math.min(savedScroll, vbar.getMaximum()));
            if (preserveCaret) {
                textArea.setCaretPosition(Math.min(savedCaret, textArea.getDocument().getLength()));
            }
        } else {
            textArea.setCaretPosition(0);
        }
        int start = page * PAGE_BYTES;
        int end = Math.min(data.length, start + PAGE_BYTES);
        String suffix = truncated ? Constant.messages.getString("crimsonsocks.hex.truncated") : "";
        infoLabel.setText(Constant.messages.getString("crimsonsocks.hex.info",
                start, Math.max(start, end - 1), data.length, suffix));
    }

    public String getDisplayedText() {
        return textArea.getText();
    }

    /** Returns the complete capture formatted in the current display mode (all pages). */
    public String getFullText() {
        if (data.length == 0) {
            return "";
        }
        if (displayMode == DisplayMode.HEX) {
            return formatHexDump(data, 0, data.length, 0);
        }
        return new String(data, StandardCharsets.UTF_8);
    }

    /**
     * Finds the next/previous occurrence of the query, wrapping across pages.
     */
    public boolean find(String query, boolean forward) {
        if (query == null || query.isEmpty() || data.length == 0) {
            return false;
        }
        String lowerQuery = query.toLowerCase(Locale.ROOT);
        int pages = pageCount();
        int searchStartPage = page;
        for (int step = 0; step < pages; step++) {
            int p;
            if (forward) {
                p = (searchStartPage + step) % pages;
            } else {
                p = (searchStartPage - step + pages) % pages;
            }
            String text = pageText(p);
            String lowerText = text.toLowerCase(Locale.ROOT);
            int index;
            if (step == 0) {
                if (forward) {
                    int from = Math.max(textArea.getSelectionEnd(), 0);
                    index = lowerText.indexOf(lowerQuery, from);
                    if (index < 0 && from > 0) {
                        index = lowerText.indexOf(lowerQuery, 0);
                        if (index >= from) {
                            index = -1;
                        }
                    }
                } else {
                    int from = Math.max(textArea.getSelectionStart() - 1, 0);
                    index = lowerText.lastIndexOf(lowerQuery, from);
                    if (index < 0) {
                        index = lowerText.lastIndexOf(lowerQuery);
                        if (index >= textArea.getSelectionStart()) {
                            index = -1;
                        }
                    }
                }
            } else {
                index = forward ? lowerText.indexOf(lowerQuery) : lowerText.lastIndexOf(lowerQuery);
            }
            if (index >= 0) {
                if (p != page) {
                    page = p;
                    boolean nowFollow = p == pages - 1;
                    if (nowFollow != followTail) {
                        followTail = nowFollow;
                        notifyFollowChanged();
                    }
                    render(false, true);
                }
                textArea.select(index, index + query.length());
                try {
                    textArea.scrollRectToVisible(textArea.modelToView2D(index).getBounds());
                } catch (Exception ignored) {
                    // selection is still useful without scrolling
                }
                return true;
            }
        }
        return false;
    }

    public void copyAll() {
        copyToClipboard(getFullText());
    }

    public static void copyToClipboard(String text) {
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(text), null);
        } catch (RuntimeException ignored) {
            // Headless or clipboard unavailable
        }
    }

    /** Clears the display. */
    public void clear() {
        setData(new byte[0], false);
        render(false, false);
    }

    /**
     * Formats raw bytes as a continuous classic offset/hex/ASCII dump.
     */
    public static String formatHexDump(byte[] data, int offset, int length) {
        return formatHexDump(data, offset, length, 0);
    }

    public static String formatHexDump(byte[] data, int offset, int length, int baseOffset) {
        if (data == null || length <= 0) {
            return "";
        }
        int safeOffset = Math.max(0, offset);
        int safeLength = Math.min(length, data.length - safeOffset);
        StringBuilder sb = new StringBuilder(safeLength / 16 * 80 + 80);
        for (int i = 0; i < safeLength; i += BYTES_PER_LINE) {
            int lineLen = Math.min(BYTES_PER_LINE, safeLength - i);
            appendHexInt(sb, baseOffset + i);
            sb.append("  ");
            for (int j = 0; j < BYTES_PER_LINE; j++) {
                if (j < lineLen) {
                    int b = data[safeOffset + i + j] & 0xFF;
                    sb.append(HEX[b >>> 4]).append(HEX[b & 0x0F]).append(' ');
                } else {
                    sb.append("   ");
                }
                if (j == 7) {
                    sb.append(' ');
                }
            }
            sb.append(" |");
            for (int j = 0; j < lineLen; j++) {
                int b = data[safeOffset + i + j] & 0xFF;
                sb.append(b >= 32 && b < 127 ? (char) b : '.');
            }
            sb.append("|\n");
        }
        return sb.toString();
    }

    public static String formatHexDump(byte[] data) {
        return data == null ? "" : formatHexDump(data, 0, data.length, 0);
    }

    private static void appendHexInt(StringBuilder sb, int value) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            sb.append(HEX[(value >>> shift) & 0x0F]);
        }
    }
}
