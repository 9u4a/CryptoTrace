package com.cryptotrace;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Workbench builds without Burp and turns its form into the server's "adhoc" request. */
class WorkbenchTabTest {
    private static WorkbenchTab tab() {
        System.setProperty("java.awt.headless", "true");
        return new WorkbenchTab(new ServerClient(line -> { }, 1000));
    }

    @Test
    void cipherRequestFromTheForm() {
        WorkbenchTab t = tab();
        assertNotNull(t.component());
        t.alg.getEditor().setItem("aes-256-cbc");
        t.key.setText(" 00112233 ");
        t.keyEnc.setSelectedItem("hex");
        t.iv.setText("abc");
        t.input.setText("{\"a\":1}");
        JsonObject a = t.args("encrypt");
        assertEquals("encrypt", a.get("action").getAsString());
        assertEquals("{\"a\":1}", a.get("value").getAsString());
        JsonObject c = a.getAsJsonObject("cipher");
        assertEquals("aes-256-cbc", c.get("alg").getAsString());
        assertEquals("abc", c.getAsJsonObject("iv").get("value").getAsString());
        assertEquals("00112233", a.getAsJsonObject("key").get("value").getAsString());
        assertEquals("hex", a.getAsJsonObject("key").get("encoding").getAsString());

        t.ivMode.setSelectedIndex(1);
        assertEquals("prefix", t.args("decrypt").getAsJsonObject("cipher").getAsJsonObject("iv").get("from").getAsString());
        t.ivMode.setSelectedIndex(2);
        JsonObject field = t.args("decrypt");
        assertEquals("field", field.getAsJsonObject("cipher").getAsJsonObject("iv").get("from").getAsString());
        assertEquals("abc", field.get("iv").getAsString());
        t.ivMode.setSelectedIndex(3);
        assertFalse(t.args("decrypt").getAsJsonObject("cipher").has("iv"));
        t.ivMode.setSelectedIndex(0);
        t.kdf.setSelectedIndex(1);
        JsonObject pass = t.args("decrypt").getAsJsonObject("cipher");
        assertEquals("openssl-md5", pass.get("kdf").getAsString());
        assertFalse(pass.has("iv"), "passphrase mode derives the IV");
    }

    @Test
    void digestRequestFromTheForm() {
        WorkbenchTab t = tab();
        t.input.setText("body");
        t.signature.setText(" sha256=ab ");
        t.digestAlg.setSelectedItem("sha1");
        assertFalse(t.args("verify").has("key"), "no key: a plain hash is verified");
        t.key.setText("k");
        JsonObject v = t.args("verify");
        assertEquals("sha1", v.get("alg").getAsString());
        assertEquals("sha256=ab", v.get("signature").getAsString());
        assertTrue(v.has("key"));
        assertFalse(t.args("hash").has("key"));
    }
}
