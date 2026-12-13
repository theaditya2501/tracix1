package com.tracix.ui;

import com.tracix.ai.ConfigLoader;
import com.tracix.ai.providers.GroqProvider;
import com.tracix.security.WhitelistEntry;
import com.tracix.security.WhitelistManager;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Stage;

import java.util.List;

public class SettingsDialog {

    public static void show(WhitelistManager whitelistManager, Runnable onSave) {
        Stage stage = new Stage();
        stage.setTitle("Tracix — System Settings");

        VBox root = new VBox(15);
        root.setPadding(new Insets(16));
        root.setStyle("-fx-background-color: #070707;");

        TabPane tabPane = new TabPane();
        tabPane.setStyle("-fx-background-color: transparent;");

        // ==========================================
        // 1. GENERAL TAB (Items 44, 45)
        // ==========================================
        VBox generalBox = new VBox(14);
        generalBox.setPadding(new Insets(16));
        generalBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label genHeading = new Label("General Platform Preferences");
        genHeading.setStyle("-fx-font-size: 14px; -fx-font-weight: 800; -fx-text-fill: #D6B875;");

        GridPane genGrid = new GridPane();
        genGrid.setHgap(12);
        genGrid.setVgap(12);

        Label autoStartLabel = new Label("Startup Auto-Start:");
        autoStartLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        CheckBox autoStartCheck = new CheckBox("Automatically begin packet capture on application launch");
        autoStartCheck.setSelected(ConfigLoader.isAutoStartEnabled());
        autoStartCheck.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 12px;");

        Label dnsResolveLabel = new Label("DNS Resolution:");
        dnsResolveLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        CheckBox dnsResolveCheck = new CheckBox("Perform passive background reverse-DNS lookups for discovered LAN hosts");
        dnsResolveCheck.setSelected(ConfigLoader.isPassiveDnsEnabled());
        dnsResolveCheck.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 12px;");

        CheckBox activeDiscoveryCheck = new CheckBox("Enable active discovery and OS fingerprint probes");
        activeDiscoveryCheck.setSelected(ConfigLoader.isActiveDiscoveryEnabled());
        activeDiscoveryCheck.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 12px;");
        Label activeDiscoveryNotice = new Label(
                "Opt-in: sends local multicast discovery plus limited ICMP, TCP, and SNMP probes. " +
                "Targets are restricted to the selected capture-interface subnet.");
        activeDiscoveryNotice.setWrapText(true);
        activeDiscoveryNotice.setStyle("-fx-text-fill: #F59E0B; -fx-font-size: 10px;");

        Label exportFolderLabel = new Label("Reports Folder:");
        exportFolderLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        TextField exportFolderField = new TextField(ConfigLoader.getExportFolder());
        exportFolderField.setPrefWidth(350);
        exportFolderField.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        genGrid.add(autoStartLabel, 0, 0);
        genGrid.add(autoStartCheck, 1, 0);
        genGrid.add(dnsResolveLabel, 0, 1);
        genGrid.add(dnsResolveCheck, 1, 1);
        genGrid.add(exportFolderLabel, 0, 2);
        genGrid.add(exportFolderField, 1, 2);

        generalBox.getChildren().addAll(genHeading, genGrid, activeDiscoveryCheck, activeDiscoveryNotice);
        Tab generalTab = new Tab("General");
        generalTab.setContent(generalBox);
        generalTab.setClosable(false);

        // ==========================================
        // 2. CAPTURE TAB (Items 8, 15)
        // ==========================================
        VBox captureBox = new VBox(14);
        captureBox.setPadding(new Insets(16));
        captureBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label capHeading = new Label("Packet Capture Engine");
        capHeading.setStyle("-fx-font-size: 14px; -fx-font-weight: 800; -fx-text-fill: #D6B875;");

        GridPane capGrid = new GridPane();
        capGrid.setHgap(12);
        capGrid.setVgap(12);

        Label ifaceLabel = new Label("Default Interface:");
        ifaceLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        TextField ifaceField = new TextField(ConfigLoader.getDefaultInterface());
        ifaceField.setPrefWidth(340);
        ifaceField.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        Label modeLabel = new Label("Capture Mode:");
        modeLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        ChoiceBox<String> modeChoice = new ChoiceBox<>();
        modeChoice.getItems().addAll("Standard (Host Monitoring)", "Promiscuous (LAN Security Monitoring)");
        String currentMode = ConfigLoader.getCaptureMode();
        modeChoice.setValue(currentMode.equalsIgnoreCase("PROMISCUOUS") ? "Promiscuous (LAN Security Monitoring)" : "Standard (Host Monitoring)");
        modeChoice.setStyle("-fx-background-color: #131E2F; -fx-mark-color: #D6B875;");

        Label modeHint = new Label("• Standard: Captures host-targeted packets without special privileges.\n• Promiscuous: Inspects all wire traffic on subnet (Requires Npcap driver and Admin rights).");
        modeHint.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px;");

        capGrid.add(ifaceLabel, 0, 0);
        capGrid.add(ifaceField, 1, 0);
        capGrid.add(modeLabel, 0, 1);
        capGrid.add(modeChoice, 1, 1);
        capGrid.add(new Label(), 0, 2);
        capGrid.add(modeHint, 1, 2);

        captureBox.getChildren().addAll(capHeading, capGrid);
        Tab captureTab = new Tab("Capture");
        captureTab.setContent(captureBox);
        captureTab.setClosable(false);

        // ==========================================
        // 3. PERFORMANCE TAB (Items 17, 18)
        // ==========================================
        VBox perfBox = new VBox(14);
        perfBox.setPadding(new Insets(16));
        perfBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label perfHeading = new Label("UI Performance & Memory Limits");
        perfHeading.setStyle("-fx-font-size: 14px; -fx-font-weight: 800; -fx-text-fill: #D6B875;");

        GridPane perfGrid = new GridPane();
        perfGrid.setHgap(12);
        perfGrid.setVgap(12);

        Label limitLabel = new Label("Packet History Retention:");
        limitLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        ChoiceBox<String> limitChoice = new ChoiceBox<>();
        limitChoice.getItems().addAll(
                "Unlimited (All Captured Packets)",
                "10,000 packets (Minimal Memory)",
                "50,000 packets",
                "100,000 packets (Recommended)",
                "250,000 packets (High Throughput)"
        );
        int curLimit = ConfigLoader.getMaxPacketsInUi();
        if (curLimit <= 0) limitChoice.setValue("Unlimited (All Captured Packets)");
        else if (curLimit <= 10000) limitChoice.setValue("10,000 packets (Minimal Memory)");
        else if (curLimit <= 50000) limitChoice.setValue("50,000 packets");
        else if (curLimit <= 100000) limitChoice.setValue("100,000 packets (Recommended)");
        else limitChoice.setValue("250,000 packets (High Throughput)");
        limitChoice.setStyle("-fx-background-color: #131E2F; -fx-mark-color: #D6B875;");

        Label limitHint = new Label("Every packet is retained in the automatic session PCAP.\nThe table keeps every packet up to this limit, then drops the oldest rows.");
        limitHint.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px;");

        Label refreshLabel = new Label("UI Refresh Interval:");
        refreshLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        Label refreshValue = new Label("250 ms (responsive batch queue)");
        refreshValue.setStyle("-fx-text-fill: #D6B875; -fx-font-family: monospace;");

        perfGrid.add(limitLabel, 0, 0);
        perfGrid.add(limitChoice, 1, 0);
        perfGrid.add(new Label(), 0, 1);
        perfGrid.add(limitHint, 1, 1);
        perfGrid.add(refreshLabel, 0, 2);
        perfGrid.add(refreshValue, 1, 2);

        perfBox.getChildren().addAll(perfHeading, perfGrid);
        Tab perfTab = new Tab("Performance");
        perfTab.setContent(perfBox);
        perfTab.setClosable(false);

        // ==========================================
        // 4. AI TAB (Items 23, 24, 25, 26)
        // ==========================================
        VBox aiBox = new VBox(14);
        aiBox.setPadding(new Insets(16));
        aiBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label aiHeading = new Label("External AI Security Analysis Engine (Optional)");
        aiHeading.setStyle("-fx-font-size: 14px; -fx-font-weight: 800; -fx-text-fill: #D6B875;");

        CheckBox externalAiEnabled = new CheckBox("Enable external AI processing");
        externalAiEnabled.setSelected(ConfigLoader.isExternalAiEnabled());
        externalAiEnabled.setStyle("-fx-text-fill: #F8FAFC; -fx-font-weight: bold;");

        CheckBox maskLocalAddresses = new CheckBox("Mask local IP and MAC addresses (replace with HOST_1 / MAC_1)");
        maskLocalAddresses.setSelected(ConfigLoader.isMaskLocalAddressesEnabled());
        maskLocalAddresses.setStyle("-fx-text-fill: #CBD5E1; -fx-font-size: 12px;");

        Label privacyNotice = new Label(
                "When enabled, AI actions send network metadata to Groq: IPs, MACs, hostnames, " +
                "domains, user agents, fingerprints, services, and threat details. Packet payload bytes are not sent.");
        privacyNotice.setWrapText(true);
        privacyNotice.setMaxWidth(720);
        privacyNotice.setStyle("-fx-text-fill: #F59E0B; -fx-font-size: 11px;");

        GridPane aiGrid = new GridPane();
        aiGrid.setHgap(12);
        aiGrid.setVgap(12);

        Label keyLabel = new Label("Groq API Key(s):");
        keyLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");

        String currentKeys = ConfigLoader.getGroqKeys();
        PasswordField keyFieldMasked = new PasswordField();
        keyFieldMasked.setText(currentKeys);
        keyFieldMasked.setPrefWidth(280);
        keyFieldMasked.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        TextField keyFieldPlain = new TextField(currentKeys);
        keyFieldPlain.setPrefWidth(280);
        keyFieldPlain.setVisible(false);
        keyFieldPlain.setManaged(false);
        keyFieldPlain.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        keyFieldMasked.textProperty().addListener((obs, o, n) -> {
            if (!keyFieldPlain.isVisible()) keyFieldPlain.setText(n);
        });
        keyFieldPlain.textProperty().addListener((obs, o, n) -> {
            if (keyFieldPlain.isVisible()) keyFieldMasked.setText(n);
        });

        Button toggleKeyBtn = new Button("Show");
        toggleKeyBtn.setStyle("-fx-background-color: rgba(255, 255, 255, 0.05); -fx-text-fill: #D6B875; -fx-font-size: 11px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-cursor: hand;");
        toggleKeyBtn.setOnAction(e -> {
            boolean show = "Show".equals(toggleKeyBtn.getText());
            if (show) {
                keyFieldPlain.setText(keyFieldMasked.getText());
                keyFieldMasked.setVisible(false);
                keyFieldMasked.setManaged(false);
                keyFieldPlain.setVisible(true);
                keyFieldPlain.setManaged(true);
                toggleKeyBtn.setText("Hide");
            } else {
                keyFieldMasked.setText(keyFieldPlain.getText());
                keyFieldPlain.setVisible(false);
                keyFieldPlain.setManaged(false);
                keyFieldMasked.setVisible(true);
                keyFieldMasked.setManaged(true);
                toggleKeyBtn.setText("Show");
            }
        });

        Label validateStatusLabel = new Label();
        validateStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold;");

        Button validateBtn = new Button("Validate Key");
        validateBtn.setStyle("-fx-background-color: rgba(16, 185, 129, 0.15); -fx-text-fill: #34D399; -fx-font-size: 11px; -fx-border-color: rgba(16, 185, 129, 0.3); -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-cursor: hand;");
        validateBtn.setOnAction(e -> {
            String candidateKey = keyFieldPlain.isVisible() ? keyFieldPlain.getText().trim() : keyFieldMasked.getText().trim();
            if (candidateKey.isEmpty()) {
                validateStatusLabel.setText("No key specified");
                validateStatusLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #EF4444; -fx-font-weight: bold;");
                return;
            }
            validateBtn.setDisable(true);
            validateStatusLabel.setText("Testing key connectivity...");
            validateStatusLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #D6B875; -fx-font-weight: bold;");
            Thread t = new Thread(() -> {
                String firstKey = candidateKey.split(",")[0].trim();
                GroqProvider testProvider = new GroqProvider(firstKey, ConfigLoader.getGroqModel());
                String resp = testProvider.generateText("Ping test");
                Platform.runLater(() -> {
                    validateBtn.setDisable(false);
                    if (resp != null && !resp.isBlank()) {
                        validateStatusLabel.setText("✓ Key verified active");
                        validateStatusLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #10B981; -fx-font-weight: bold;");
                    } else {
                        validateStatusLabel.setText("✗ " + testProvider.getLastErrorMessage());
                        validateStatusLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #EF4444; -fx-font-weight: bold;");
                    }
                });
            }, "tracix-groq-validator");
            t.setDaemon(true);
            t.start();
        });

        HBox keyRow = new HBox(8, keyFieldMasked, keyFieldPlain, toggleKeyBtn, validateBtn);
        keyRow.setAlignment(Pos.CENTER_LEFT);

        Label keyHint = new Label("Comma-separate multiple keys for automatic failover.\n" +
                "Entered keys remain in memory for this session only. For persistent setup, use GROQ_API_KEY.");
        keyHint.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px;");

        Label modelLabel = new Label("AI Model:");
        modelLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        TextField modelField = new TextField(ConfigLoader.getGroqModel());
        modelField.setPrefWidth(350);
        modelField.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        aiGrid.add(keyLabel, 0, 0);
        aiGrid.add(keyRow, 1, 0);
        aiGrid.add(new Label(), 0, 1);
        aiGrid.add(validateStatusLabel, 1, 1);
        aiGrid.add(new Label(), 0, 2);
        aiGrid.add(keyHint, 1, 2);
        aiGrid.add(modelLabel, 0, 3);
        aiGrid.add(modelField, 1, 3);

        aiBox.getChildren().addAll(aiHeading, externalAiEnabled, maskLocalAddresses, privacyNotice, aiGrid);
        Tab aiTab = new Tab("External AI");
        aiTab.setContent(aiBox);
        aiTab.setClosable(false);

        // ==========================================
        // 5. SECURITY TAB (Items 4, 5, 9)
        // ==========================================
        VBox secBox = new VBox(14);
        secBox.setPadding(new Insets(16));
        secBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label secHeading = new Label("Threat Detection & Scoring Thresholds");
        secHeading.setStyle("-fx-font-size: 14px; -fx-font-weight: 800; -fx-text-fill: #D6B875;");

        GridPane secGrid = new GridPane();
        secGrid.setHgap(12);
        secGrid.setVgap(12);

        Label teleMinLabel = new Label("Telemetry Baseline Guard:");
        teleMinLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        Label teleMinValue = new Label("25 packets required before declaring security posture");
        teleMinValue.setStyle("-fx-text-fill: #E2E8F0;");

        Label synThreshLabel = new Label("SYN Flood Thresholds:");
        synThreshLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        Label synThreshValue = new Label("Single Source: 35 SYNs/min  ·  Distributed Attack: 75 SYNs/min");
        synThreshValue.setStyle("-fx-text-fill: #E2E8F0;");

        Label dnsSpoofLabel = new Label("DNS Anomaly Policy:");
        dnsSpoofLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        Label dnsSpoofValue = new Label("Split-Horizon & Pi-hole gateway tolerance active (Reduced false positives)");
        dnsSpoofValue.setStyle("-fx-text-fill: #E2E8F0;");

        Label scoreLevelsLabel = new Label("Posture Status Scale:");
        scoreLevelsLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold;");
        Label scoreLevelsValue = new Label("95-100: SECURE  |  80-94: LOW RISK  |  60-79: ELEVATED  |  40-59: HIGH  |  <40: CRITICAL");
        scoreLevelsValue.setStyle("-fx-text-fill: #10B981; -fx-font-family: monospace;");

        secGrid.add(teleMinLabel, 0, 0);
        secGrid.add(teleMinValue, 1, 0);
        secGrid.add(synThreshLabel, 0, 1);
        secGrid.add(synThreshValue, 1, 1);
        secGrid.add(dnsSpoofLabel, 0, 2);
        secGrid.add(dnsSpoofValue, 1, 2);
        secGrid.add(scoreLevelsLabel, 0, 3);
        secGrid.add(scoreLevelsValue, 1, 3);

        secBox.getChildren().addAll(secHeading, secGrid);
        Tab secTab = new Tab("Security");
        secTab.setContent(secBox);
        secTab.setClosable(false);

        // ==========================================
        // 6. WHITELIST TAB (Item 8)
        // ==========================================
        VBox whitelistBox = new VBox(12);
        whitelistBox.setPadding(new Insets(16));
        whitelistBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label wlHeading = new Label("Security IP Whitelist Management");
        wlHeading.setStyle("-fx-font-size: 14px; -fx-font-weight: 800; -fx-text-fill: #D6B875;");
        Label wlSub = new Label("Whitelisted IP addresses will not trigger security alerts or penalize posture score.");
        wlSub.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px;");

        TableView<WhitelistEntry> wlTable = new TableView<>();
        ObservableList<WhitelistEntry> wlData = FXCollections.observableArrayList();
        if (whitelistManager != null) {
            wlData.setAll(whitelistManager.getEntries());
        }
        wlTable.setItems(wlData);
        wlTable.setPrefHeight(180);

        TableColumn<WhitelistEntry, String> wlIpCol = new TableColumn<>("IP Address");
        wlIpCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getIp()));
        wlIpCol.setPrefWidth(120);

        TableColumn<WhitelistEntry, String> wlHostCol = new TableColumn<>("Hostname");
        wlHostCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getHostname()));
        wlHostCol.setPrefWidth(120);

        TableColumn<WhitelistEntry, String> wlReasonCol = new TableColumn<>("Reason");
        wlReasonCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getReason()));
        wlReasonCol.setPrefWidth(160);

        TableColumn<WhitelistEntry, String> wlExpCol = new TableColumn<>("Expiration");
        wlExpCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getExpiresAtString()));
        wlExpCol.setPrefWidth(140);

        wlTable.getColumns().addAll(wlIpCol, wlHostCol, wlReasonCol, wlExpCol);

        // Add Entry Form
        HBox addRow = new HBox(8);
        addRow.setAlignment(Pos.CENTER_LEFT);

        TextField addIpField = new TextField();
        addIpField.setPromptText("IP Address");
        addIpField.setPrefWidth(120);
        addIpField.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        TextField addReasonField = new TextField();
        addReasonField.setPromptText("Reason (e.g. Gateway/DNS)");
        addReasonField.setPrefWidth(160);
        addReasonField.setStyle("-fx-background-color: #070707; -fx-text-fill: #FFFFFF; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 6;");

        ChoiceBox<String> durationChoice = new ChoiceBox<>();
        durationChoice.getItems().addAll("Permanent", "1 Hour", "24 Hours", "7 Days");
        durationChoice.setValue("Permanent");
        durationChoice.setStyle("-fx-background-color: #131E2F; -fx-mark-color: #D6B875;");

        Button addBtn = new Button("+ Add to Whitelist");
        addBtn.setStyle("-fx-background-color: #A88A4B; -fx-text-fill: #FFFFFF; -fx-font-weight: bold; -fx-cursor: hand;");
        addBtn.setOnAction(e -> {
            String ip = addIpField.getText().trim();
            if (!ip.isEmpty() && whitelistManager != null) {
                String reason = addReasonField.getText().trim();
                if (reason.isEmpty()) reason = "Manual Admin Whitelist";
                String dur = durationChoice.getValue();

                WhitelistEntry entry;
                if ("1 Hour".equals(dur)) {
                    entry = WhitelistEntry.temporary(ip, "-", reason, 3600);
                } else if ("24 Hours".equals(dur)) {
                    entry = WhitelistEntry.temporary(ip, "-", reason, 86400);
                } else if ("7 Days".equals(dur)) {
                    entry = WhitelistEntry.temporary(ip, "-", reason, 604800);
                } else {
                    entry = WhitelistEntry.permanent(ip, "-", reason);
                }
                whitelistManager.addEntry(entry);
                wlData.setAll(whitelistManager.getEntries());
                addIpField.clear();
                addReasonField.clear();
            }
        });

        Button removeBtn = new Button("Remove Selected");
        removeBtn.setStyle("-fx-background-color: rgba(239, 68, 68, 0.15); -fx-text-fill: #EF4444; -fx-border-color: rgba(239, 68, 68, 0.3); -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-cursor: hand;");
        removeBtn.setOnAction(e -> {
            WhitelistEntry selected = wlTable.getSelectionModel().getSelectedItem();
            if (selected != null && whitelistManager != null) {
                whitelistManager.removeEntry(selected.getIp());
                wlData.setAll(whitelistManager.getEntries());
            }
        });

        addRow.getChildren().addAll(addIpField, addReasonField, durationChoice, addBtn, removeBtn);
        whitelistBox.getChildren().addAll(wlHeading, wlSub, wlTable, addRow);

        Tab wlTab = new Tab("Whitelist");
        wlTab.setContent(whitelistBox);
        wlTab.setClosable(false);

        // ==========================================
        // 7. ABOUT TAB (Item 45)
        // ==========================================
        VBox aboutBox = new VBox(12);
        aboutBox.setPadding(new Insets(18));
        aboutBox.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        Label brandLabel = new Label("TRACIX");
        brandLabel.setStyle("-fx-font-size: 24px; -fx-font-weight: 900; -fx-text-fill: #D6B875; -fx-letter-spacing: 1px;");

        Label descLabel = new Label("Network Security & Intelligence Platform");
        descLabel.setStyle("-fx-font-size: 13px; -fx-font-weight: bold; -fx-text-fill: #E2E8F0;");

        Label verLabel = new Label("Version 2.4.0 (Enterprise Client Build)");
        verLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #94A3B8;");

        VBox featureList = new VBox(4);
        featureList.setPadding(new Insets(8, 0, 8, 10));
        featureList.getChildren().addAll(
                new Label("• High-performance live packet capture and offline PCAP replay"),
                new Label("• Evidence-based host profiling (OS, TCP options, TTL, JA3 TLS fingerprinting)"),
                new Label("• Deterministic threat detection & lifecycle management (New, Investigating, Confirmed, Resolved)"),
                new Label("• Explainable security scoring with telemetry threshold guards"),
                new Label("• Network topology labels system-route, captured, and inferred evidence separately"),
                new Label("• Comprehensive security intelligence synthesis and executive reporting")
        );
        for (javafx.scene.Node n : featureList.getChildren()) {
            n.setStyle("-fx-font-size: 11px; -fx-text-fill: #CBD5E1;");
        }

        Label copyrightLabel = new Label("© 2026 Tracix Security. Engineered for professional network intelligence.");
        copyrightLabel.setStyle("-fx-font-size: 10px; -fx-text-fill: #64748B;");

        aboutBox.getChildren().addAll(brandLabel, descLabel, verLabel, new Separator(), featureList, new Separator(), copyrightLabel);
        Tab aboutTab = new Tab("About");
        aboutTab.setContent(aboutBox);
        aboutTab.setClosable(false);

        tabPane.getTabs().addAll(generalTab, captureTab, perfTab, aiTab, secTab, wlTab, aboutTab);

        // Bottom Action Bar
        HBox actions = new HBox(12);
        actions.setAlignment(Pos.CENTER_RIGHT);

        Button saveButton = new Button("Apply & Save All Settings");
        saveButton.setStyle("-fx-background-color: linear-gradient(to bottom right, #A88A4B 0%, #D6B875 100%); -fx-text-fill: #070707; -fx-font-weight: 800; -fx-padding: 8 20; -fx-background-radius: 8px; -fx-cursor: hand; -fx-effect: dropshadow(gaussian, rgba(214, 184, 117, 0.35), 10, 0.2, 0, 0);");
        saveButton.setOnAction(e -> {
            String updatedKey = keyFieldPlain.isVisible() ? keyFieldPlain.getText().trim() : keyFieldMasked.getText().trim();
            ConfigLoader.saveSetting("groq.api.keys", updatedKey);
            ConfigLoader.saveSetting("ai.external.enabled", String.valueOf(externalAiEnabled.isSelected()));
            ConfigLoader.saveSetting("ai.mask.local.addresses", String.valueOf(maskLocalAddresses.isSelected()));
            ConfigLoader.saveSetting("groq.model", modelField.getText().trim());
            ConfigLoader.saveSetting("capture.default.interface", ifaceField.getText().trim());

            String selectedMode = modeChoice.getValue();
            ConfigLoader.saveSetting("capture.mode", selectedMode.contains("Promiscuous") ? "PROMISCUOUS" : "STANDARD");

            String limitVal = limitChoice.getValue();
            int limitNum = 0;
            if (limitVal != null) {
                if (limitVal.startsWith("Unlimited")) limitNum = 0;
                else if (limitVal.startsWith("10,000")) limitNum = 10000;
                else if (limitVal.startsWith("50,000")) limitNum = 50000;
                else if (limitVal.startsWith("100,000")) limitNum = 100000;
                else if (limitVal.startsWith("250,000")) limitNum = 250000;
            }
            ConfigLoader.saveSetting("ui.max.packets", String.valueOf(limitNum));

            ConfigLoader.saveSetting("startup.auto.start", autoStartCheck.isSelected() ? "true" : "false");
            ConfigLoader.saveSetting("dns.passive.resolution", dnsResolveCheck.isSelected() ? "true" : "false");
            ConfigLoader.saveSetting("discovery.active.enabled", activeDiscoveryCheck.isSelected() ? "true" : "false");
            ConfigLoader.saveSetting("reports.export.folder", exportFolderField.getText().trim());

            if (onSave != null) {
                onSave.run();
            }
            stage.close();
        });

        Button cancelButton = new Button("Cancel");
        cancelButton.setStyle("-fx-background-color: rgba(255, 255, 255, 0.05); -fx-text-fill: #94A3B8; -fx-padding: 8 16; -fx-background-radius: 8px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 8px; -fx-cursor: hand;");
        cancelButton.setOnAction(e -> stage.close());

        actions.getChildren().addAll(cancelButton, saveButton);

        root.getChildren().addAll(tabPane, actions);

        Scene scene = new Scene(root, 700, 520);
        try {
            scene.getStylesheets().add(SettingsDialog.class.getResource("/dark-theme.css").toExternalForm());
        } catch (Exception ignored) {}
        stage.setScene(scene);
        stage.show();
    }

    public static void show(Runnable onSave) {
        show(null, onSave);
    }

    public static void show() {
        show(null, null);
    }
}
