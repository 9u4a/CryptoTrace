package com.cryptotrace;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/**
 * Right-click menu. "Send to Repeater (Plain)": decrypt, add X-CT-Plain, open in Repeater.
 * "Send selection to CryptoTrace Workbench": the text selected in a message editor becomes the Workbench input.
 */
public final class PlainContextMenu implements ContextMenuItemsProvider {
    private final MontoyaApi api;
    private final Crypto crypto;
    private final WorkbenchTab workbench;
    private final ScanTab jsScan;

    public PlainContextMenu(MontoyaApi api, Crypto crypto) {
        this(api, crypto, null, null);
    }

    public PlainContextMenu(MontoyaApi api, Crypto crypto, WorkbenchTab workbench, ScanTab jsScan) {
        this.api = api;
        this.crypto = crypto;
        this.workbench = workbench;
        this.jsScan = jsScan;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> items = new ArrayList<>();
        List<HttpRequest> requests = new ArrayList<>();
        event.messageEditorRequestResponse().ifPresent(m -> requests.add(m.requestResponse().request()));
        for (HttpRequestResponse rr : event.selectedRequestResponses()) requests.add(rr.request());
        if (!requests.isEmpty()) {
            JMenuItem item = new JMenuItem("Send to Repeater (Plain)");
            item.addActionListener(e -> new Thread(() -> send(requests), "cryptotrace-send").start());
            items.add(item);
        }
        if (jsScan != null) {
            List<HttpRequestResponse> withBody = new ArrayList<>();
            event.messageEditorRequestResponse().ifPresent(m -> { if (m.requestResponse().response() != null) withBody.add(m.requestResponse()); });
            for (HttpRequestResponse rr : event.selectedRequestResponses()) if (rr.response() != null) withBody.add(rr);
            if (!withBody.isEmpty()) {
                JMenuItem scan = new JMenuItem("Scan JS for crypto (CryptoTrace)");
                scan.addActionListener(e -> new Thread(() -> scanJs(withBody), "cryptotrace-jsscan").start());
                items.add(scan);
            }
        }
        if (workbench != null) {
            event.messageEditorRequestResponse().ifPresent(m -> {
                String text = selection(m);
                if (text == null || text.isEmpty()) return;
                JMenuItem toBench = new JMenuItem("Send selection to CryptoTrace Workbench");
                toBench.addActionListener(e -> workbench.receive(text, event.invocationType().name().toLowerCase().replace('_', ' ')));
                items.add(toBench);
            });
        }
        return items;
    }

    /**
     * Static scan of the selected responses. Ciphertext samples for the check come from this host's Proxy history
     * (request bodies and query strings, non-script response bodies): only what Burp already has, nothing is sent.
     */
    private void scanJs(List<HttpRequestResponse> items) {
        java.util.Map<String, List<String>> samplesByHost = new java.util.HashMap<>();
        for (HttpRequestResponse rr : items) {
            String host = rr.request().httpService().host();
            List<String> samples = samplesByHost.computeIfAbsent(host, h -> {
                List<String> texts = new ArrayList<>();
                List<burp.api.montoya.proxy.ProxyHttpRequestResponse> hist = api.proxy().history(p -> p.finalRequest().httpService().host().equalsIgnoreCase(h));
                for (int i = hist.size() - 1; i >= 0 && i >= hist.size() - 1500; i--) {
                    burp.api.montoya.proxy.ProxyHttpRequestResponse p = hist.get(i);
                    texts.add(p.finalRequest().query());
                    texts.add(p.finalRequest().bodyToString());
                    if (p.hasResponse() && p.response().body().length() < 262144) {
                        String mime = String.valueOf(p.mimeType());
                        if (!mime.equals("SCRIPT") && !mime.startsWith("IMAGE") && !mime.equals("CSS")) texts.add(p.response().bodyToString());
                    }
                }
                return ScanTab.samples(texts);
            });
            jsScan.scan(rr.request().url(), rr.response().bodyToString(), samples);
        }
    }

    /** The selected text of a message editor (request or response side), or null. */
    static String selection(MessageEditorHttpRequestResponse m) {
        Range r = m.selectionOffsets().orElse(null);
        if (r == null || r.endIndexExclusive() <= r.startIndexInclusive()) return null;
        boolean response = m.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.RESPONSE;
        if (response && m.requestResponse().response() == null) return null;
        byte[] all = response ? m.requestResponse().response().toByteArray().getBytes() : m.requestResponse().request().toByteArray().getBytes();
        int from = Math.max(0, r.startIndexInclusive());
        int to = Math.min(all.length, r.endIndexExclusive());
        return from < to ? new String(all, from, to - from, java.nio.charset.StandardCharsets.UTF_8) : null;
    }

    private void send(List<HttpRequest> requests) {
        for (HttpRequest req : requests) {
            try {
                Crypto.Result<HttpRequest> dec = crypto.decryptRequest(req);
                if (dec.matched() == null) {
                    api.logging().logToError("CryptoTrace: no profile matches " + req.url());
                    continue;
                }
                if (!dec.allOk()) api.logging().logToError("CryptoTrace partial decrypt: " + dec.errors());
                HttpRequest plain = dec.message().withAddedHeader(Crypto.PLAIN_MARKER, "1");
                api.repeater().sendToRepeater(plain, "CT " + dec.matched());
            } catch (ServerClient.ServerException ex) {
                api.logging().logToError("CryptoTrace: " + ex.getMessage());
            }
        }
    }
}
