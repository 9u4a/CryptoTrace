package com.cryptotrace;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * "JS scan" sub-tab of the CryptoTrace tab: crypto calls found in JavaScript responses by the server's static
 * scan (right-click > Scan JS for crypto). A row whose key/IV decrypted a ciphertext seen in Proxy history is
 * marked verified. "Open in Workbench" copies a row into the Workbench form.
 */
public final class ScanTab {
    static final long TIMEOUT_MS = 15000;
    static final int MAX_SCRIPT = 3 * 1024 * 1024;
    static final int MAX_SAMPLES = 50;
    private static final Color OK = new Color(0x18, 0x80, 0x38);

    private final ServerClient server;
    private final JPanel root = new JPanel(new BorderLayout(0, 6));
    private final List<JsonObject> rows = new ArrayList<>();
    final DefaultTableModel model = new DefaultTableModel(
            new String[]{"Source", "Line", "Call", "Cipher", "Key", "IV", "Verified"}, 0) {
        @Override
        public boolean isCellEditable(int r, int c) {
            return false;
        }
    };
    private final JTable table = new JTable(model);
    private final JTextArea detail = new JTextArea(8, 80);
    private final JLabel status = new JLabel("Right-click JavaScript responses (Proxy / Target / Repeater) > Scan JS for crypto (CryptoTrace).");
    private Consumer<JsonObject> onOpen = f -> { };
    private Runnable onResults = () -> { };

    public ScanTab(ServerClient server) {
        this.server = server;
        build();
    }

    public Component component() {
        return root;
    }

    public void onOpen(Consumer<JsonObject> c) {
        onOpen = c;
    }

    public void onResults(Runnable r) {
        onResults = r;
    }

    private void build() {
        root.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        JButton open = new JButton("Open in Workbench");
        open.setToolTipText("Copy the selected row's cipher, key and IV into the Workbench form");
        open.addActionListener(e -> {
            int i = table.getSelectedRow();
            if (i >= 0) onOpen.accept(rows.get(table.convertRowIndexToModel(i)));
        });
        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> {
            rows.clear();
            model.setRowCount(0);
            detail.setText("");
        });
        JLabel note = new JLabel("Reads responses already in Burp; sends nothing to the target.");
        note.setForeground(Color.GRAY);
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        bar.add(open);
        bar.add(clear);
        bar.add(status);
        JPanel top = new JPanel(new BorderLayout());
        top.add(bar, BorderLayout.NORTH);
        top.add(note, BorderLayout.SOUTH);
        note.setBorder(BorderFactory.createEmptyBorder(2, 8, 0, 0));
        status.setFont(status.getFont().deriveFont(Font.BOLD));

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
        table.setRowHeight(table.getRowHeight() + 6);
        int[] widths = {260, 50, 130, 150, 220, 160, 220};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getColumnModel().getColumn(6).setCellRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, focus, r, c);
                if (!sel) comp.setForeground(String.valueOf(v).startsWith("yes") ? OK : Color.GRAY);
                return comp;
            }
        });
        table.getSelectionModel().addListSelectionListener(e -> {
            int i = table.getSelectedRow();
            detail.setText(i < 0 ? "" : describe(rows.get(table.convertRowIndexToModel(i))));
            detail.setCaretPosition(0);
        });
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                int i = table.getSelectedRow();
                if (e.getClickCount() == 2 && i >= 0) onOpen.accept(rows.get(table.convertRowIndexToModel(i)));
            }
        });
        detail.setEditable(false);
        detail.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        detail.setLineWrap(true);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), new JScrollPane(detail));
        split.setResizeWeight(0.65);
        split.setBorder(null);
        root.add(top, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
    }

    /** One script: ask the server, then add its findings (call off the UI thread). */
    public void scan(String url, String source, List<String> samples) {
        if (source.length() > MAX_SCRIPT) {
            say(false, "skipped " + shortUrl(url) + ": larger than 3 MiB");
            return;
        }
        JsonObject a = new JsonObject();
        a.addProperty("url", url);
        a.addProperty("source", source);
        JsonArray s = new JsonArray();
        samples.forEach(s::add);
        a.add("samples", s);
        try {
            JsonObject r = server.call("staticScan", a, TIMEOUT_MS);
            JsonArray fs = r.getAsJsonArray("findings");
            List<JsonObject> found = new ArrayList<>();
            for (JsonElement e : fs) {
                JsonObject f = e.getAsJsonObject();
                f.addProperty("url", url);
                found.add(f);
            }
            long verified = found.stream().filter(f -> f.has("verified")).count();
            SwingUtilities.invokeLater(() -> {
                for (JsonObject f : found) add(f);
                say(verified > 0 ? Boolean.TRUE : null, shortUrl(url) + ": " + found.size() + " crypto call(s)"
                        + (verified > 0 ? ", " + verified + " verified against traffic" : samples.isEmpty() ? " (no ciphertext samples from this host)" : ""));
                onResults.run();
            });
        } catch (ServerClient.ServerException ex) {
            String m = ex.getMessage();
            say(false, "scan failed: " + (m.contains("not running") ? "start the crypto server first (Start / Reload)" : m));
        }
    }

    void add(JsonObject f) {
        rows.add(f);
        model.addRow(new Object[]{shortUrl(str(f, "url")), f.has("line") ? f.get("line").getAsInt() : 0, str(f, "call"),
                cipherText(f), keyText(f.get("key")), keyText(f.get("iv")), verifiedText(f)});
    }

    private void say(Boolean ok, String text) {
        SwingUtilities.invokeLater(() -> {
            status.setForeground(ok == null ? new JLabel().getForeground() : ok ? OK : new Color(0xc0, 0x20, 0x20));
            status.setText(text);
        });
    }

    // ---- text helpers ----

    static String str(JsonObject o, String k) {
        return o != null && o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsString() : "";
    }

    static String shortUrl(String url) {
        String u = url.replaceFirst("^https?://", "");
        int q = u.indexOf('?');
        if (q > 0) u = u.substring(0, q);
        return u.length() > 60 ? "..." + u.substring(u.length() - 57) : u;
    }

    static String cipherText(JsonObject f) {
        JsonObject c = f.has("cipher") && f.get("cipher").isJsonObject() ? f.getAsJsonObject("cipher") : null;
        if (c == null) return f.has("digest") ? "hmac-" + str(f, "digest") : str(f, "webcrypto");
        String s = str(c, "alg");
        if (c.has("kdf")) s += " (passphrase)";
        else if (c.has("padding") && !str(c, "padding").equals("pkcs7")) s += " / " + str(c, "padding");
        return s;
    }

    static String keyText(JsonElement k) {
        if (k == null || !k.isJsonObject()) return "";
        JsonObject o = k.getAsJsonObject();
        if (o.has("from")) return str(o, "from");
        String v = str(o, "value");
        String enc = str(o, "encoding");
        return (v.length() > 40 ? v.substring(0, 37) + "..." : v) + (enc.isEmpty() || enc.equals("utf8") ? "" : "  (" + enc + ")");
    }

    static String verifiedText(JsonObject f) {
        if (f.has("verified")) return "yes: " + str(f.getAsJsonObject("verified"), "preview").replaceAll("\\s+", " ");
        JsonArray u = f.has("unknown") ? f.getAsJsonArray("unknown") : new JsonArray();
        return u.isEmpty() ? "" : "unknown: " + join(u);
    }

    private static String join(JsonArray a) {
        List<String> s = new ArrayList<>();
        a.forEach(e -> s.add(e.getAsString()));
        return String.join(", ", s);
    }

    static String describe(JsonObject f) {
        StringBuilder b = new StringBuilder();
        b.append(str(f, "url")).append("  line ").append(f.has("line") ? f.get("line").getAsInt() : 0).append('\n');
        b.append("call:     ").append(str(f, "call")).append('\n');
        b.append("cipher:   ").append(f.has("cipher") ? f.get("cipher").toString() : "-").append('\n');
        b.append("key:      ").append(f.has("key") && f.get("key").isJsonObject() ? f.get("key").toString() : "-").append('\n');
        if (f.has("iv")) b.append("iv:       ").append(f.get("iv")).append('\n');
        if (f.has("passphrase")) b.append("note:     a string key is a CryptoJS passphrase: key and IV are derived per message\n");
        if (f.has("unknown") && !f.getAsJsonArray("unknown").isEmpty()) b.append("unknown:  ").append(join(f.getAsJsonArray("unknown"))).append('\n');
        if (f.has("verified")) {
            JsonObject v = f.getAsJsonObject("verified");
            b.append("verified: decrypted a ciphertext seen in traffic -> ").append(str(v, "preview")).append('\n');
        }
        b.append("\n").append(str(f, "snippet"));
        return b.toString();
    }

    // ---- ciphertext samples from traffic ----

    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9+/_-]{16,}={0,2}");

    /** Strings in traffic that may be ciphertexts: long base64 / base64url / hex runs with digits and letters. */
    static List<String> samples(Iterable<String> texts) {
        Set<String> out = new LinkedHashSet<>();
        for (String t : texts) {
            if (t == null || t.isEmpty()) continue;
            String s = t.replace("\\/", "/").replace("%2B", "+").replace("%2b", "+").replace("%2F", "/").replace("%2f", "/")
                    .replace("%3D", "=").replace("%3d", "=");
            Matcher m = TOKEN.matcher(s);
            while (m.find() && out.size() < MAX_SAMPLES) {
                String v = m.group();
                if (v.length() > 65536 || !v.matches(".*\\d.*") || !v.matches(".*[A-Za-z].*")) continue;
                if (v.matches("[0-9a-fA-F]+") && v.length() < 32) continue; // short hex ids
                if (v.chars().filter(ch -> ch == '/').count() > 3) continue; // a path, not base64
                out.add(v);
            }
            if (out.size() >= MAX_SAMPLES) break;
        }
        return new ArrayList<>(out);
    }
}
