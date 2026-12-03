package com.cryptotrace;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/** Entry point. Wires the local crypto server into Burp's editors, HTTP pipeline, Scanner and context menu. */
public final class CryptoTraceExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("CryptoTrace");
        Settings settings = new Settings(api.persistence().preferences(), api.extension().filename());

        final SettingsTab[] tab = new SettingsTab[1];
        ServerClient server = new ServerClient(line -> {
            api.logging().logToOutput(line);
            if (tab[0] != null) tab[0].append(line);
        }, 12000); // > the server's 8 s wait for a browser-oracle answer
        Scopes scopes = new Scopes();
        Crypto crypto = new Crypto(server, scopes);
        SessionKeys sessionKeys = new SessionKeys();
        tab[0] = new SettingsTab(settings, server, sessionKeys, scopes);

        api.userInterface().registerSuiteTab("CryptoTrace", tab[0].component());
        WorkbenchTab workbench = new WorkbenchTab(server);
        tab[0].addWorkbench(workbench); // a sub-tab of the CryptoTrace tab
        ScanTab jsScan = new ScanTab(server);
        tab[0].addScan(jsScan, workbench);
        api.userInterface().registerHttpRequestEditorProvider(PlainEditors.requests(api, crypto));
        api.userInterface().registerHttpResponseEditorProvider(PlainEditors.responses(api, crypto));
        api.userInterface().registerContextMenuItemsProvider(new PlainContextMenu(api, crypto, workbench, jsScan));
        CryptoHttpHandler handler = new CryptoHttpHandler(api, crypto, settings, server, sessionKeys);
        handler.onBlocked(tab[0]::blocked);
        api.http().registerHttpHandler(handler);
        api.scanner().registerInsertionPointProvider(new PlainInsertionPoints(api, crypto));
        SettingsTab settingsTab = tab[0];
        api.extension().registerUnloadingHandler(() -> {
            settingsTab.stopBridge();
            settingsTab.shutdown();
        });
        settingsTab.restartBridge();   // browser bridge: Send to Burp from the DevTools panel

        // Auto-start when a launcher and configs were saved previously.
        if (!settings.configs().isEmpty()) new Thread(() -> tab[0].startServer(), "cryptotrace-autostart").start();
        api.logging().logToOutput("CryptoTrace loaded. Configure the server in the CryptoTrace tab.");
    }
}
