package com.tracix.ui;

import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.util.Duration;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Compact, commercial-grade status bar.
 * Presents key capture state, network link telemetry, packet volume, and timestamp cleanly,
 * while preserving complete technical parameters on hover tooltips.
 */
public class StatusBarView {

    private final HBox root;
    private final Label stateLabel;
    private final Label linkLabel;
    private final Label packetsLabel;
    private final Label droppedLabel;
    private final Label dateTimeLabel;

    private String lastIfaceName = "N/A";
    private String lastIp = "N/A";
    private String lastSpeed = "N/A";
    private String lastMtu = "N/A";
    private String lastWifiSummary = null;

    public StatusBarView() {
        stateLabel = new Label("● STANDBY");
        stateLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: 800; -fx-font-size: 10.5px; -fx-background-color: rgba(255, 255, 255, 0.04); -fx-padding: 2 8; -fx-border-color: rgba(255, 255, 255, 0.1); -fx-border-radius: 10px; -fx-background-radius: 10px;");
        stateLabel.setMinWidth(Region.USE_PREF_SIZE);

        linkLabel = new Label("Network · Standby");
        linkLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: 600; -fx-text-fill: #94A3B8;");
        linkLabel.setMinWidth(Region.USE_PREF_SIZE);

        packetsLabel = new Label("0 packets");
        packetsLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: 600; -fx-text-fill: #E2E8F0;");
        packetsLabel.setMinWidth(Region.USE_PREF_SIZE);

        droppedLabel = new Label("0 dropped");
        droppedLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: 600; -fx-text-fill: #64748B;");
        droppedLabel.setMinWidth(Region.USE_PREF_SIZE);

        Label madeByLabel = new Label("Made by logdev");
        madeByLabel.setStyle("-fx-font-size: 10px; -fx-text-fill: #64748B; -fx-font-weight: 700; -fx-letter-spacing: 0.6px;");
        madeByLabel.setMinWidth(Region.USE_PREF_SIZE);

        dateTimeLabel = new Label("");
        dateTimeLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: 600; -fx-text-fill: #94A3B8;");
        dateTimeLabel.setMinWidth(Region.USE_PREF_SIZE);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        root = new HBox(12,
                stateLabel,
                createDivider(),
                linkLabel,
                createDivider(),
                packetsLabel,
                createDivider(),
                droppedLabel,
                spacer,
                madeByLabel,
                createDivider(),
                dateTimeLabel
        );
        root.setAlignment(Pos.CENTER_LEFT);
        root.setPadding(new Insets(5, 14, 5, 14));
        root.setStyle("-fx-background-color: rgba(7, 10, 18, 0.95); -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-width: 1px 0 0 0;");

        DateTimeFormatter dtf = DateTimeFormatter.ofPattern("HH:mm · dd MMM yyyy", Locale.ENGLISH);
        DateTimeFormatter tooltipDtf = DateTimeFormatter.ofPattern("HH:mm:ss · yyyy-MM-dd", Locale.ENGLISH);

        Timeline clock = new Timeline(new KeyFrame(Duration.ZERO, e -> {
            LocalDateTime now = LocalDateTime.now();
            dateTimeLabel.setText(now.format(dtf));
            dateTimeLabel.setTooltip(new Tooltip("Local System Time: " + now.format(tooltipDtf)));
        }), new KeyFrame(Duration.seconds(1)));
        clock.setCycleCount(Timeline.INDEFINITE);
        clock.play();
    }

    public HBox getView() { return root; }

    public void updateCaptureState(String state, String color) {
        stateLabel.setText("● " + state.toUpperCase(Locale.ROOT));
        stateLabel.setStyle("-fx-text-fill: " + color + "; -fx-font-weight: 800; -fx-font-size: 10.5px; -fx-background-color: #0D1527; -fx-padding: 2 8; -fx-border-color: " + color + "; -fx-border-radius: 10px; -fx-background-radius: 10px;");
    }

    public void updateMetrics(boolean isCapturing, long runningTimeSeconds, int totalPackets, int droppedPackets, String ifaceName, String ip, String linkSpeed, String mtu) {
        this.lastIfaceName = ifaceName != null ? ifaceName : "N/A";
        this.lastIp = ip != null ? ip : "N/A";
        this.lastSpeed = linkSpeed != null ? linkSpeed : "N/A";
        this.lastMtu = mtu != null ? mtu : "N/A";

        packetsLabel.setText(String.format("%,d packets", totalPackets));

        if (droppedPackets > 0) {
            droppedLabel.setText(droppedPackets + " dropped");
            droppedLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: 700; -fx-text-fill: #EF4444;");
        } else {
            droppedLabel.setText("0 dropped");
            droppedLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: 600; -fx-text-fill: #64748B;");
        }

        refreshLinkDisplay();
    }

    public void updateWifiSignal(String wifiSummary) {
        this.lastWifiSummary = wifiSummary;
        refreshLinkDisplay();
    }

    private void refreshLinkDisplay() {
        String shortIface = abbreviateIface(lastIfaceName);
        String ifaceDisplay = shortIface + (!"N/A".equals(lastIp) ? " (" + lastIp + ")" : "");

        String display;
        if (lastWifiSummary != null && !lastWifiSummary.contains("N/A") && lastWifiSummary.startsWith("WIFI:")) {
            String content = lastWifiSummary.substring(5).trim();
            int parenIdx = content.indexOf('(');
            String ssid = parenIdx > 0 ? content.substring(0, parenIdx).trim() : content;
            if (ssid.length() > 28) ssid = ssid.substring(0, 26) + "…";

            String lower = lastIfaceName.toLowerCase(Locale.ROOT);
            if (lower.contains("wi-fi") || lower.contains("wireless") || lower.contains("wlan")) {
                display = "Capturing: Wi-Fi · " + ssid + (!"N/A".equals(lastIp) ? " (" + lastIp + ")" : "");
            } else {
                display = "Capturing: " + ifaceDisplay + " │ Wi-Fi: " + ssid;
            }
        } else {
            display = "Capturing: " + ifaceDisplay;
        }

        linkLabel.setText(display);
        linkLabel.setTooltip(new Tooltip(String.format(
                "Active Capture Interface: %s\nAssigned IP: %s\nLink Speed: %s\nMTU: %s%s",
                lastIfaceName, lastIp, lastSpeed, lastMtu,
                lastWifiSummary != null && !lastWifiSummary.contains("N/A") ? "\nWi-Fi Connection: " + lastWifiSummary : ""
        )));
    }

    private static Label createDivider() {
        Label sep = new Label("│");
        sep.setStyle("-fx-text-fill: rgba(255, 255, 255, 0.1); -fx-font-size: 10px;");
        return sep;
    }

    private static String abbreviateIface(String name) {
        if (name == null) return "N/A";
        if (name.length() <= 24) return name;
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.contains("wi-fi") || lower.contains("wireless")) {
            return "Wi-Fi";
        }
        if (lower.contains("ethernet") || lower.contains("gigabit")) {
            return "Ethernet";
        }
        return name.length() > 28 ? name.substring(0, 26) + "…" : name;
    }
}