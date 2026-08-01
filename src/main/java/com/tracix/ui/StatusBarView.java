package com.tracix.ui;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;

public class StatusBarView {

    private final HBox root;
    private final Label stateLabel;
    private final Label interfaceLabel;
    private final Label packetsLabel;
    private final Label rateLabel;
    private final Label throughputLabel;
    private final Label avgSizeLabel;

    public StatusBarView() {

        stateLabel = createMetricLabel("● Ready");
        stateLabel.setStyle("-fx-text-fill:green; -fx-font-weight:bold;");

        interfaceLabel = createMetricLabel("Interface: —");
        packetsLabel = createMetricLabel("Packets: 0");
        rateLabel = createMetricLabel("Rate: 0 pkt/s");
        throughputLabel = createMetricLabel("Throughput: 0 B/s");
        avgSizeLabel = createMetricLabel("Avg size: 0 B");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Label version = new Label("Tracix v1.0");
        version.setStyle("-fx-text-fill:#888888;");

        root = new HBox(
                16,
                stateLabel,
                interfaceLabel,
                packetsLabel,
                rateLabel,
                throughputLabel,
                avgSizeLabel,
                spacer,
                version
        );
        root.setAlignment(Pos.CENTER_LEFT);
        root.setPadding(new Insets(8, 12, 8, 12));
        root.setStyle("-fx-background-color:#f0f0f0; -fx-border-color:#d0d0d0; -fx-border-width:1 0 0 0;");
    }

    public HBox getView() {
        return root;
    }

    public void updateCaptureState(String state, String color) {
        stateLabel.setText("● " + state);
        stateLabel.setStyle("-fx-text-fill:" + color + "; -fx-font-weight:bold;");
    }

    public void updateMetrics(
            String interfaceName,
            int totalPackets,
            double packetsPerSecond,
            double bytesPerSecond,
            double averagePacketSize
    ) {

        interfaceLabel.setText("Interface: " + safe(interfaceName));
        packetsLabel.setText("Packets: " + totalPackets);
        rateLabel.setText(String.format("Rate: %.1f pkt/s", packetsPerSecond));
        throughputLabel.setText("Throughput: " + formatBytesPerSecond(bytesPerSecond));
        avgSizeLabel.setText(String.format("Avg size: %.0f B", averagePacketSize));
    }

    private Label createMetricLabel(String text) {
        Label label = new Label(text);
        label.setStyle("-fx-font-size:12px;");
        return label;
    }

    private String formatBytesPerSecond(double bytesPerSecond) {

        if (bytesPerSecond >= 1_048_576) {
            return String.format("%.2f MB/s", bytesPerSecond / 1_048_576);
        }

        if (bytesPerSecond >= 1024) {
            return String.format("%.2f KB/s", bytesPerSecond / 1024);
        }

        return String.format("%.0f B/s", bytesPerSecond);
    }

    private String safe(String value) {

        if (value == null || value.isBlank()) {
            return "—";
        }

        return value;
    }
}
