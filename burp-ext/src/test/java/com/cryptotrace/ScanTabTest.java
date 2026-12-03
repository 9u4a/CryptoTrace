package com.cryptotrace;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** JS scan sub-tab: ciphertext samples from traffic, table text, and "Open in Workbench". */
class ScanTabTest {
    @Test
    void samplesFromTraffic() {
        List<String> s = ScanTab.samples(List.of(
                "{\"data\":\"yNhtoM+xUy0nWyOwTncMQ9nonee21iKP8VG42i397b8=\",\"id\":\"1234\"}", // leakcheck:allow (ciphertext of a made-up test key)
                "q=yNhtoM%2BxUy0nWyOwTncMQ9nonee21iKP8VG42i397b8%3D&t=abc",
                "{\"u\":\"https:\\/\\/cdn.test\\/a\\/b\\/c\\/d\\/e.js\"}",
                "deadbeef12345678",
                "plain words only here without digits"));
        assertEquals(List.of("yNhtoM+xUy0nWyOwTncMQ9nonee21iKP8VG42i397b8="), s, "deduped, URL-decoded; paths, short hex and words dropped"); // leakcheck:allow (same made-up sample)
    }

    @Test
    void rowTextAndWorkbenchLoad() {
        System.setProperty("java.awt.headless", "true");
        ScanTab tab = new ScanTab(new ServerClient(line -> { }, 1000));
        JsonObject f = JsonParser.parseString("{\"url\":\"https://app.test/static/app.js?v=3\",\"line\":7,\"call\":\"AES.encrypt\","
                + "\"cipher\":{\"alg\":\"aes-128-cbc\",\"padding\":\"pkcs7\",\"iv\":{\"value\":\"fedcba9876543210\",\"encoding\":\"utf8\"},\"outEncoding\":\"base64\"},"
                + "\"key\":{\"value\":\"0123456789abcdef\",\"encoding\":\"utf8\"},\"iv\":{\"value\":\"fedcba9876543210\",\"encoding\":\"utf8\"},"
                + "\"unknown\":[],\"verified\":{\"sample\":0,\"preview\":\"{\\\"a\\\":1}\"}}").getAsJsonObject();
        tab.add(f);
        assertEquals("app.test/static/app.js", tab.model.getValueAt(0, 0));
        assertEquals("aes-128-cbc", tab.model.getValueAt(0, 3));
        assertTrue(String.valueOf(tab.model.getValueAt(0, 6)).startsWith("yes"));
        assertTrue(ScanTab.describe(f).contains("verified"));

        WorkbenchTab wb = new WorkbenchTab(new ServerClient(line -> { }, 1000));
        wb.load(f);
        try {
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        JsonObject a = wb.args("decrypt");
        assertEquals("aes-128-cbc", a.getAsJsonObject("cipher").get("alg").getAsString());
        assertEquals("fedcba9876543210", a.getAsJsonObject("cipher").getAsJsonObject("iv").get("value").getAsString());
        assertEquals("0123456789abcdef", a.getAsJsonObject("key").get("value").getAsString());

        JsonObject pass = JsonParser.parseString("{\"call\":\"AES.encrypt\",\"cipher\":{\"alg\":\"aes-256-cbc\",\"kdf\":\"openssl-md5\"},"
                + "\"key\":{\"value\":\"pw\",\"encoding\":\"utf8\"},\"unknown\":[]}").getAsJsonObject();
        wb.load(pass);
        try {
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        JsonObject p = wb.args("decrypt").getAsJsonObject("cipher");
        assertEquals("openssl-md5", p.get("kdf").getAsString());
        assertFalse(p.has("iv"));
    }
}
