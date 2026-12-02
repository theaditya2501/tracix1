package com.tracix.ui;

import com.tracix.model.WifiInfo;
import com.tracix.service.WifiService;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Modality;
import javafx.stage.Stage;

public class WifiDetailsDialog {

    public static void show() {
        Stage stage = new Stage();
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("Wi-Fi Interface Intelligence");

        VBox root = new VBox(16);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #070707;");
        root.setPrefWidth(460);

        // Header
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);

        Label wifiBadge = new Label("WLAN");
        wifiBadge.setStyle("-fx-font-size: 11px; -fx-font-weight: 800; -fx-text-fill: #D6B875; -fx-background-color: rgba(214, 184, 117, 0.15); -fx-padding: 6 10; -fx-background-radius: 6px; -fx-border-color: #A88A4B; -fx-border-radius: 6px; -fx-border-width: 0.5px;");

        VBox titleBox = new VBox(2);
        Label title = new Label("Wireless Link Telemetry");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: 900; -fx-text-fill: #F8FAFC;");
        Label subtitle = new Label("Physical 802.11 link parameters & signal metrics");
        subtitle.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748B;");
        titleBox.getChildren().addAll(title, subtitle);

        Region headerSpacer = new Region();
        HBox.setHgrow(headerSpacer, Priority.ALWAYS);

        header.getChildren().addAll(wifiBadge, titleBox, headerSpacer);

        // Grid of Parameters
        GridPane grid = new GridPane();
        grid.setHgap(14);
        grid.setVgap(10);
        grid.setPadding(new Insets(14));
        grid.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-background-radius: 14px; -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");

        VBox contentContainer = new VBox(12);

        Button refreshBtn = new Button("Refresh Live Metrics");
        refreshBtn.getStyleClass().addAll("button", "btn-primary");

        java.util.function.Consumer<Boolean> fetchMetricsAsync = (isRefresh) -> {
            refreshBtn.setDisable(true);
            if (isRefresh) {
                refreshBtn.setText("Refreshing...");
            } else {
                contentContainer.getChildren().clear();
                Label loadingLbl = new Label("Querying 802.11 link parameters & telemetry...");
                loadingLbl.setStyle("-fx-text-fill: #94A3B8; -fx-font-size: 12px; -fx-padding: 10 0;");
                contentContainer.getChildren().add(loadingLbl);
            }

            java.util.concurrent.CompletableFuture.supplyAsync(WifiService::fetchLiveWindowsWifi)
                .thenAccept(info -> javafx.application.Platform.runLater(() -> {
                    refreshBtn.setDisable(false);
                    refreshBtn.setText("Refresh Live Metrics");
                    grid.getChildren().clear();
                    contentContainer.getChildren().clear();

                    if (!info.isConnected()) {
                        Label noWifi = new Label("Wi-Fi telemetry unavailable: No active Wi-Fi connection detected.\nEnsure Wi-Fi is connected on this machine.");
                        noWifi.setStyle("-fx-text-fill: #EF4444; -fx-font-size: 13px; -fx-font-weight: bold;");
                        contentContainer.getChildren().add(noWifi);
                        return;
                    }

                    // Signal Meter Bar
                    VBox signalBox = new VBox(4);
                    HBox signalLabels = new HBox();
                    Label sigTitle = new Label("Signal Quality & RSSI");
                    sigTitle.setStyle("-fx-font-size: 11px; -fx-text-fill: #94A3B8; -fx-font-weight: bold;");
                    Region sp = new Region();
                    HBox.setHgrow(sp, Priority.ALWAYS);
                    Label sigVal = new Label(String.format("%d%% (%d dBm)", info.getSignalPercent(), info.getRssiDbm()));
                    String sigColor = info.getSignalPercent() >= 75 ? "#22C55E" : (info.getSignalPercent() >= 45 ? "#F59E0B" : "#EF4444");
                    sigVal.setStyle("-fx-font-size: 12px; -fx-text-fill: " + sigColor + "; -fx-font-weight: 800;");
                    signalLabels.getChildren().addAll(sigTitle, sp, sigVal);

                    ProgressBar sigBar = new ProgressBar(info.getSignalPercent() / 100.0);
                    sigBar.setPrefWidth(420);
                    sigBar.setPrefHeight(8);
                    sigBar.setStyle("-fx-accent: " + sigColor + "; -fx-background-color: rgba(255, 255, 255, 0.08); -fx-background-radius: 4px;");
                    signalBox.getChildren().addAll(signalLabels, sigBar);

                    // Metrics Table
                    int r = 0;
                    addGridRow(grid, r++, "SSID (Network Name)", info.getSsid(), "#D6B875");
                    addGridRow(grid, r++, "Access Point BSSID", info.getBssid(), "#E2E8F0");
                    addGridRow(grid, r++, "Frequency Band", info.getBand(), "#A855F7");
                    addGridRow(grid, r++, "Channel", String.valueOf(info.getChannel()), "#E2E8F0");
                    addGridRow(grid, r++, "Radio Standard", info.getRadioType(), "#10B981");
                    addGridRow(grid, r++, "Security / Cipher", info.getAuthentication() + " (" + info.getCipher() + ")", "#E2E8F0");
                    addGridRow(grid, r++, "Transmit Rate", String.format("%.1f Mbps", info.getTxRateMbps()), "#D6B875");
                    addGridRow(grid, r++, "Receive Rate", String.format("%.1f Mbps", info.getRxRateMbps()), "#D6B875");
                    addGridRow(grid, r++, "Hardware Adapter", info.getAdapterDescription(), "#94A3B8");

                    contentContainer.getChildren().addAll(signalBox, grid);
                }))
                .exceptionally(ex -> {
                    javafx.application.Platform.runLater(() -> {
                        refreshBtn.setDisable(false);
                        refreshBtn.setText("Refresh Live Metrics");
                        contentContainer.getChildren().clear();
                        Label errLbl = new Label("Wi-Fi telemetry unavailable: Failed querying wireless adapter telemetry.");
                        errLbl.setStyle("-fx-text-fill: #EF4444; -fx-font-size: 12px;");
                        contentContainer.getChildren().add(errLbl);
                    });
                    return null;
                });
        };

        fetchMetricsAsync.accept(false);
        refreshBtn.setOnAction(e -> fetchMetricsAsync.accept(true));

        Button closeBtn = new Button("Close");
        closeBtn.getStyleClass().addAll("button", "btn-secondary");
        closeBtn.setOnAction(e -> stage.close());

        HBox footer = new HBox(10, refreshBtn, closeBtn);
        footer.setAlignment(Pos.CENTER_RIGHT);

        root.getChildren().addAll(header, contentContainer, footer);

        Scene scene = new Scene(root);
        try {
            scene.getStylesheets().add(WifiDetailsDialog.class.getResource("/dark-theme.css").toExternalForm());
        } catch (Exception ignored) {}

        stage.setScene(scene);
        stage.setResizable(false);
        stage.show();
    }

    private static void addGridRow(GridPane grid, int row, String label, String value, String colorHex) {
        Label lbl = new Label(label);
        lbl.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px; -fx-font-weight: bold;");

        Label val = new Label(value != null ? value : "-");
        val.setStyle("-fx-text-fill: " + colorHex + "; -fx-font-size: 11px; -fx-font-weight: bold; -fx-font-family: monospace;");

        grid.add(lbl, 0, row);
        grid.add(val, 1, row);
    }
}
