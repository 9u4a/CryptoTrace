package com.cryptotrace;

import com.google.gson.JsonObject;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;

/**
 * "Workbench" sub-tab of the CryptoTrace tab: encrypt / decrypt / HMAC / hash / verify with a cipher typed by
 * hand, through the crypto server's "adhoc" op. For keys found outside the browser (an app, a WebView, a script
 * read offline). Keys are kept only in this tab, never saved to Burp's preferences.
 */
public final class WorkbenchTab {
    static final long TIMEOUT_MS = 3000; // same as the Decrypted tab
    private static final Color OK = new Color(0x18, 0x80, 0x38);
    private static final Color BAD = new Color(0xc0, 0x20, 0x20);
    private static final int LABEL_W = 84;
    private static final int FIELD_W = 360; // key / IV / signature: wide enough for a 256-bit hex key

    private final ServerClient server;
    private final JPanel root = new JPanel(new BorderLayout(0, 8));
    private Runnable onReceive = () -> { };

    final JComboBox<String> alg = editable("aes-128-cbc", "aes-192-cbc", "aes-256-cbc", "aes-128-ecb", "aes-256-ecb",
            "aes-128-gcm", "aes-256-gcm", "aes-128-ctr", "aes-256-ctr", "seed-cbc", "seed-ecb", "aria-128-cbc", "rsa");
    final JComboBox<String> padding = new JComboBox<>(new String[]{"pkcs7", "none", "zero", "ansix923", "iso10126", "iso7816", "oaep", "pkcs1"});
    final JComboBox<String> kdf = new JComboBox<>(new String[]{"none", "CryptoJS passphrase"});
    final JTextArea key = new JTextArea(1, 40);
    final JComboBox<String> keyEnc = new JComboBox<>(new String[]{"utf8", "hex", "base64", "base64url"});
    final JComboBox<String> ivMode = new JComboBox<>(new String[]{"static", "prefix", "field", "none"});
    final JTextField iv = new JTextField(32);
    final JComboBox<String> ivEnc = new JComboBox<>(new String[]{"utf8", "hex", "base64", "base64url"});
    final JComboBox<String> textEnc = new JComboBox<>(new String[]{"utf8", "hex", "base64", "latin1"});
    final JComboBox<String> ctEnc = new JComboBox<>(new String[]{"base64", "hex", "hex-upper", "base64url", "base32"});
    final JComboBox<String> digestAlg = new JComboBox<>(new String[]{"sha256", "sha1", "sha384", "sha512", "md5"});
    final JComboBox<String> digestEnc = new JComboBox<>(new String[]{"hex", "hex-upper", "base64", "base64url"});
    final JTextField signature = new JTextField(40);
    final JTextArea input = new JTextArea(6, 40);
    final JTextArea output = new JTextArea(6, 40);
    final JLabel status = new JLabel("Ready. The crypto server must be running (Start / Reload).");
    private final JLabel keyHint = hint("");
    private final JScrollPane keyScroll = new JScrollPane(key);

    public WorkbenchTab(ServerClient server) {
        this.server = server;
        build();
    }

    public Component component() {
        return root;
    }

    /** Called after the context menu delivered a selection (the CryptoTrace tab selects this sub-tab). */
    public void onReceive(Runnable r) {
        onReceive = r == null ? () -> { } : r;
    }

    /** Context menu "Send selection to CryptoTrace Workbench": the selected text becomes the input. */
    public void receive(String text, String from) {
        SwingUtilities.invokeLater(() -> {
            input.setText(text);
            input.setCaretPosition(0);
            say(null, "Received " + text.length() + " chars from " + from + ".");
            onReceive.run();
        });
    }

    /** "Open in Workbench" from the JS scan: fill the form from one finding (cipher, key, IV / digest). */
    public void load(JsonObject f) {
        SwingUtilities.invokeLater(() -> {
            JsonObject c = f.has("cipher") && f.get("cipher").isJsonObject() ? f.getAsJsonObject("cipher") : null;
            JsonObject k = f.has("key") && f.get("key").isJsonObject() ? f.getAsJsonObject("key") : null;
            key.setText(k == null ? "" : ScanTab.str(k, "value"));
            if (k != null) pick(keyEnc, ScanTab.str(k, "encoding"));
            if (c != null) {
                String a = ScanTab.str(c, "alg");
                alg.setSelectedItem(a);
                alg.getEditor().setItem(a);
                if (c.has("padding")) pick(padding, ScanTab.str(c, "padding"));
                kdf.setSelectedIndex(c.has("kdf") ? 1 : 0);
                if (c.has("outEncoding")) pick(ctEnc, ScanTab.str(c, "outEncoding"));
                JsonObject v = c.has("iv") && c.get("iv").isJsonObject() ? c.getAsJsonObject("iv") : null;
                if (a.endsWith("-ecb")) ivMode.setSelectedIndex(3);
                else if (v != null && "prefix".equals(ScanTab.str(v, "from"))) ivMode.setSelectedIndex(1);
                else {
                    ivMode.setSelectedIndex(0);
                    iv.setText(v == null ? "" : ScanTab.str(v, "value"));
                    if (v != null) pick(ivEnc, ScanTab.str(v, "encoding"));
                }
            }
            if (f.has("digest")) pick(digestAlg, ScanTab.str(f, "digest"));
            refreshEnabled();
            String unknown = f.has("unknown") && !f.getAsJsonArray("unknown").isEmpty() ? " -- not found statically: "
                    + f.getAsJsonArray("unknown").toString().replaceAll("[\\[\\]\"]", "").replace(",", ", ") : "";
            say(null, "Loaded " + ScanTab.str(f, "call") + " (line " + (f.has("line") ? f.get("line").getAsInt() : 0) + ")" + unknown);
            onReceive.run();
        });
    }

    private static void pick(JComboBox<String> box, String value) {
        for (int i = 0; i < box.getItemCount(); i++) {
            if (box.getItemAt(i).equalsIgnoreCase(value)) {
                box.setSelectedIndex(i);
                return;
            }
        }
    }

    // ---- layout ----

    private void build() {
        root.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        Font mono = new Font(Font.MONOSPACED, Font.PLAIN, 12);
        for (JTextArea a : new JTextArea[]{key, input, output}) {
            a.setFont(mono);
            a.setLineWrap(true);
        }
        iv.setFont(mono);
        signature.setFont(mono);
        output.setEditable(false);
        status.setFont(status.getFont().deriveFont(Font.BOLD));

        alg.setToolTipText("Any OpenSSL cipher name Node knows, plus seed-* and rsa");
        key.setToolTipText("Key text in the chosen encoding. RSA: paste a PEM (public key encrypts, private key decrypts)");
        ivMode.setToolTipText("static: the IV here. prefix: the first bytes of the ciphertext. field: an IV sent"
                + " in another field (paste it here to decrypt; Encrypt writes the fresh one here). none: ECB");
        padding.setToolTipText("Block padding; oaep / pkcs1 are for rsa");
        kdf.setToolTipText("CryptoJS passphrase: AES.encrypt(text, \"string\") -- key and IV derived from the passphrase (OpenSSL Salted__ format)");
        signature.setToolTipText("The signature as sent: hex, base64, base64url, \"sha256=...\" or \"t=..,v1=...\"");

        iv.setPreferredSize(new Dimension(FIELD_W - ivMode.getPreferredSize().width - 6, iv.getPreferredSize().height));
        signature.setPreferredSize(new Dimension(FIELD_W, signature.getPreferredSize().height));
        keyScroll.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
        keyScroll.setPreferredSize(new Dimension(FIELD_W, iv.getPreferredSize().height + 4));

        JPanel cipher = section("Cipher", "Encrypt / Decrypt");
        cipher.add(line("Algorithm", alg, label("Padding"), padding, label("KDF"), kdf));
        cipher.add(line("Key", keyScroll, label("as"), keyEnc));
        cipher.add(line("", keyHint));
        cipher.add(line("IV", ivMode, iv, label("as"), ivEnc));
        cipher.add(line("Plaintext", textEnc, label("Ciphertext"), ctEnc));

        JPanel sig = section("Signature", "HMAC / Hash / Verify -- uses the key above; without a key, a plain hash");
        sig.add(line("Digest", digestAlg, label("written as"), digestEnc));
        sig.add(line("Signature", signature, hint("(for Verify)")));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        actions.add(button("Encrypt", "Encrypt the input with the cipher above", () -> run("encrypt")));
        actions.add(button("Decrypt", "Decrypt the input with the cipher above", () -> run("decrypt")));
        actions.add(divider());
        actions.add(button("HMAC", "HMAC of the input with the key above", () -> run("hmac")));
        actions.add(button("Hash", "Plain digest of the input (no key)", () -> run("hash")));
        actions.add(button("Verify", "Does the signature match the HMAC of the input? With no key: a plain hash", () -> run("verify")));
        actions.add(divider());
        actions.add(button("Output → Input", "Move the output into the input", () -> {
            input.setText(output.getText());
            output.setText("");
        }));
        actions.add(button("Copy output", "Copy the output to the clipboard", () -> java.awt.Toolkit.getDefaultToolkit()
                .getSystemClipboard().setContents(new java.awt.datatransfer.StringSelection(output.getText()), null)));
        actions.add(button("Clear", "Empty input and output", () -> {
            input.setText("");
            output.setText("");
            say(null, "Ready.");
        }));
        JPanel statusRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        statusRow.add(status);

        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        for (JComponent c : new JComponent[]{cipher, sig, actions, statusRow}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            if (c == cipher || c == sig) c.setMaximumSize(new Dimension(c.getPreferredSize().width, Integer.MAX_VALUE));
            top.add(c);
            top.add(Box.createVerticalStrut(4));
        }

        JSplitPane io = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, titled("Input", input), titled("Output", output));
        io.setResizeWeight(0.5);
        io.setBorder(null);
        root.add(top, BorderLayout.NORTH);
        root.add(io, BorderLayout.CENTER);

        java.awt.event.ActionListener refresh = e -> refreshEnabled();
        alg.addActionListener(refresh);
        kdf.addActionListener(refresh);
        ivMode.addActionListener(refresh);
        refreshEnabled();
    }

    /** Grey out what the chosen cipher ignores, and say why next to the key. */
    void refreshEnabled() {
        String a = sel(alg).toLowerCase();
        boolean rsa = a.equals("rsa");
        boolean passphrase = kdf.getSelectedIndex() == 1;
        boolean ecb = a.endsWith("-ecb");
        boolean ivUsed = !rsa && !passphrase && !ecb;
        int m = ivMode.getSelectedIndex();
        String pad = sel(padding);
        boolean rsaPad = pad.equals("oaep") || pad.equals("pkcs1");
        if (rsa && !rsaPad) padding.setSelectedItem("oaep");
        if (!rsa && rsaPad) padding.setSelectedItem("pkcs7");
        kdf.setEnabled(!rsa);
        keyEnc.setEnabled(!rsa);
        ivMode.setEnabled(ivUsed);
        iv.setEnabled(ivUsed && (m == 0 || m == 2));
        ivEnc.setEnabled(ivUsed && (m == 0 || m == 2));
        keyScroll.setPreferredSize(new Dimension(FIELD_W, rsa ? 76 : iv.getPreferredSize().height + 4));
        keyHint.setText(rsa ? "RSA: paste a PEM. A public key encrypts only; decrypting needs the private key."
                : passphrase ? "Passphrase mode: key and IV come from the passphrase and the salt in the ciphertext."
                : ecb ? "ECB: no IV." : "");
        keyHint.setVisible(!keyHint.getText().isEmpty());
        root.revalidate();
    }

    /** A box with a bold title and a grey one-line explanation; its border hugs the content. */
    private static JPanel section(String title, String what) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        javax.swing.border.TitledBorder tb = BorderFactory.createTitledBorder(title);
        Font f = new JLabel().getFont();
        tb.setTitleFont(f.deriveFont(Font.BOLD, f.getSize2D() + 1f));
        p.setBorder(BorderFactory.createCompoundBorder(tb, BorderFactory.createEmptyBorder(0, 6, 4, 6)));
        JLabel w = hint(what);
        w.setAlignmentX(Component.LEFT_ALIGNMENT);
        w.setBorder(BorderFactory.createEmptyBorder(0, 0, 4, 0));
        p.add(w);
        return p;
    }

    /** One form line: a fixed-width label, then the cells left to right at their own size. */
    private static JPanel line(String label, Component... cells) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        JLabel l = new JLabel(label);
        l.setPreferredSize(new Dimension(LABEL_W, l.getPreferredSize().height));
        p.add(l);
        for (Component c : cells) p.add(c);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }

    private static JLabel label(String text) {
        return new JLabel(text);
    }

    private static JLabel hint(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(Color.GRAY);
        return l;
    }

    private static Component divider() {
        JSeparator s = new JSeparator(SwingConstants.VERTICAL);
        s.setPreferredSize(new Dimension(8, 22));
        return s;
    }

    private static JPanel titled(String title, JTextArea area) {
        JPanel p = new JPanel(new BorderLayout(0, 2));
        JLabel l = new JLabel(title);
        l.setFont(l.getFont().deriveFont(Font.BOLD));
        p.add(l, BorderLayout.NORTH);
        p.add(new JScrollPane(area), BorderLayout.CENTER);
        return p;
    }

    private static JButton button(String text, String tip, Runnable action) {
        JButton b = new JButton(text);
        b.setToolTipText(tip);
        b.addActionListener(e -> action.run());
        return b;
    }

    private static JComboBox<String> editable(String... items) {
        JComboBox<String> c = new JComboBox<>(items);
        c.setEditable(true);
        return c;
    }

    private static String sel(JComboBox<String> c) {
        Object v = c.isEditable() ? c.getEditor().getItem() : c.getSelectedItem();
        return v == null ? "" : v.toString().trim();
    }

    /** Status line: green = ok / match, red = failure / no match, default colour = neutral. */
    private void say(Boolean ok, String text) {
        status.setForeground(ok == null ? new JLabel().getForeground() : ok ? OK : BAD);
        status.setText(text);
    }

    // ---- request ----

    private JsonObject keyJson() {
        JsonObject k = new JsonObject();
        k.addProperty("value", "rsa".equalsIgnoreCase(sel(alg)) ? key.getText() : key.getText().trim());
        k.addProperty("encoding", sel(keyEnc));
        return k;
    }

    /** The "adhoc" request for one action, from the form (package-private for tests). */
    JsonObject args(String action) {
        JsonObject a = new JsonObject();
        a.addProperty("action", action);
        a.addProperty("value", input.getText());
        if (action.equals("encrypt") || action.equals("decrypt")) {
            JsonObject c = new JsonObject();
            String name = sel(alg).toLowerCase();
            c.addProperty("alg", name);
            c.addProperty("padding", sel(padding));
            c.addProperty("inEncoding", sel(textEnc));
            c.addProperty("outEncoding", sel(ctEnc));
            if (kdf.getSelectedIndex() == 1) c.addProperty("kdf", "openssl-md5");
            if (!name.equals("rsa") && kdf.getSelectedIndex() == 0) {
                JsonObject ivSpec = new JsonObject();
                switch (ivMode.getSelectedIndex()) {
                    case 0:
                        ivSpec.addProperty("value", iv.getText().trim());
                        ivSpec.addProperty("encoding", sel(ivEnc));
                        c.add("iv", ivSpec);
                        break;
                    case 1:
                        ivSpec.addProperty("from", "prefix");
                        c.add("iv", ivSpec);
                        break;
                    case 2: // the server only needs a place to read it from / write it to; the value travels as "iv"
                        ivSpec.addProperty("from", "field");
                        ivSpec.addProperty("in", "header");
                        ivSpec.addProperty("name", "X-IV");
                        ivSpec.addProperty("encoding", sel(ivEnc));
                        c.add("iv", ivSpec);
                        if (action.equals("decrypt")) a.addProperty("iv", iv.getText().trim());
                        break;
                    default: // none (ECB)
                }
            }
            a.add("cipher", c);
            a.add("key", keyJson());
        } else {
            a.addProperty("alg", sel(digestAlg));
            a.addProperty("outEncoding", sel(digestEnc));
            if (!action.equals("hash") && !key.getText().isBlank()) a.add("key", keyJson());
            if (action.equals("verify")) a.addProperty("signature", signature.getText().trim());
        }
        return a;
    }

    private void run(String action) {
        JsonObject a = args(action);
        say(null, action + "...");
        new Thread(() -> {
            String out = null;
            String msg;
            boolean ok;
            try {
                JsonObject r = server.call("adhoc", a, TIMEOUT_MS);
                if (action.equals("verify")) {
                    ok = r.get("matched").getAsBoolean();
                    out = r.get("computed").getAsString();
                    msg = (ok ? "MATCH — " : "NO MATCH — ") + r.get("note").getAsString();
                } else {
                    ok = true;
                    out = r.get("value").getAsString();
                    msg = action + ": OK";
                    if (r.has("iv")) {
                        String fresh = r.get("iv").getAsString();
                        SwingUtilities.invokeLater(() -> iv.setText(fresh));
                        msg += " (fresh IV written to the IV field)";
                    }
                }
            } catch (ServerClient.ServerException ex) {
                ok = false;
                String m = ex.getMessage();
                msg = action + " failed: " + (m.contains("not running") ? "start the crypto server first (Start / Reload above)" : m);
            }
            final String o = out, s = msg;
            final boolean good = ok;
            SwingUtilities.invokeLater(() -> {
                if (o != null) output.setText(o);
                say(good, s);
            });
        }, "cryptotrace-workbench").start();
    }
}
