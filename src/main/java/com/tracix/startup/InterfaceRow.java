package com.tracix.startup;

import com.tracix.model.InterfaceInfo;
import com.tracix.ui.SparklineChart;
import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.css.PseudoClass;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.OverrunStyle;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;

/** A compact, selectable network-interface summary card. */
public class InterfaceRow extends HBox {

    private static final PseudoClass SELECTED = PseudoClass.getPseudoClass("selected");

    private final InterfaceInfo interfaceInfo;
    private final Label selectionBadge;
    private boolean selected;

    public InterfaceRow(InterfaceInfo info) {
        this.interfaceInfo = info;

        getStyleClass().add("interface-card");
        setPadding(new Insets(15, 16, 15, 16));
        setSpacing(16);
        setAlignment(Pos.CENTER_LEFT);
        setMinHeight(104);

        InterfaceInfo.InterfaceCategory category = info.getCategory() == null
                ? InterfaceInfo.InterfaceCategory.OTHER
                : info.getCategory();

        Label typeBadge = new Label(categoryLabel(category));
        typeBadge.getStyleClass().addAll("interface-type-badge", "interface-type-" + category.name().toLowerCase());
        typeBadge.setMinWidth(58);
        typeBadge.setAlignment(Pos.CENTER);

        Label nameLabel = new Label(info.getDisplayName());
        nameLabel.getStyleClass().add("interface-name");

        HBox nameRow = new HBox(10, nameLabel);
        nameRow.setAlignment(Pos.CENTER_LEFT);

        if (info.isActiveRoute() || info.isRecommended()) {
            Label recommendation = new Label(info.isActiveRoute() ? "Primary route" : "Recommended");
            recommendation.getStyleClass().add("interface-recommendation");
            nameRow.getChildren().add(recommendation);
        }

        Label description = new Label(info.getAdapterDescription());
        description.getStyleClass().add("interface-description");
        description.setMaxWidth(380);
        description.setTextOverrun(OverrunStyle.ELLIPSIS);

        StringBuilder address = new StringBuilder(info.getIp().equals("-") ? "No IPv4 address" : info.getIp());
        if (info.getMacAddress() != null && !info.getMacAddress().equals("-") && !info.getMacAddress().equals("N/A")) {
            address.append("  |  ").append(info.getMacAddress());
        }
        if (info.getMtu() > 0) {
            address.append("  |  MTU ").append(info.getMtu());
        }
        Label addressLabel = new Label(address.toString());
        addressLabel.getStyleClass().add("interface-address");
        addressLabel.setMaxWidth(420);
        addressLabel.setTextOverrun(OverrunStyle.ELLIPSIS);

        VBox identityText = new VBox(4, nameRow, description, addressLabel);
        HBox identityBox = new HBox(16, typeBadge, identityText);
        identityBox.setAlignment(Pos.CENTER_LEFT);
        identityBox.setPrefWidth(420);
        identityBox.setMinWidth(300);

        Label statusLabel = new Label(info.isUp() ? "Connected" : "Disconnected");
        statusLabel.getStyleClass().add(info.isUp() ? "interface-status-up" : "interface-status-down");
        info.statusMessageProperty().addListener((obs, oldValue, newValue) -> {
            if (newValue != null && !newValue.isBlank()) {
                Platform.runLater(() -> {
                    statusLabel.setText(newValue);
                    statusLabel.getStyleClass().removeAll("interface-status-up", "interface-status-down");
                    statusLabel.getStyleClass().add("interface-status-warning");
                });
            }
        });

        String speed = info.getLinkSpeedMbps() > 0
                ? info.getLinkSpeedMbps() + " Mbps"
                : (info.isUp() ? "Link active" : "No carrier");
        Label speedLabel = new Label(speed);
        speedLabel.getStyleClass().add("interface-speed");

        Label classLabel = new Label(categoryDescription(category));
        classLabel.getStyleClass().add("interface-meta");

        VBox statusBox = new VBox(5, statusLabel, speedLabel, classLabel);
        statusBox.setPrefWidth(135);
        statusBox.setMinWidth(110);

        Color graphColor = info.isUp() ? Color.web("#F5F5F5") : Color.web("#525252");
        SparklineChart sparkline = new SparklineChart(info.getTrafficHistory(), 160, 34, graphColor);

        Label rateLabel = new Label();
        rateLabel.textProperty().bind(Bindings.concat(
                info.packetsPerSecondProperty(), " pps   Down ",
                Bindings.format("%.1f", info.downMbpsProperty()), "   Up ",
                Bindings.format("%.1f", info.upMbpsProperty()), " Mbps"
        ));
        rateLabel.getStyleClass().add("interface-rate");

        VBox trafficBox = new VBox(6, sparkline, rateLabel);
        trafficBox.setPrefWidth(195);
        trafficBox.setMinWidth(160);
        trafficBox.setAlignment(Pos.CENTER_LEFT);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        selectionBadge = new Label("Select");
        selectionBadge.getStyleClass().add("interface-select-badge");
        selectionBadge.setMinWidth(86);
        selectionBadge.setAlignment(Pos.CENTER);

        getChildren().addAll(identityBox, statusBox, trafficBox, spacer, selectionBadge);
        setDeselectedStyle();
    }

    private static String categoryLabel(InterfaceInfo.InterfaceCategory category) {
        return switch (category) {
            case WIFI -> "WI-FI";
            case ETHERNET -> "LAN";
            case VIRTUAL -> "VIRTUAL";
            case VPN -> "VPN";
            case LOOPBACK -> "LOCAL";
            default -> "NET";
        };
    }

    private static String categoryDescription(InterfaceInfo.InterfaceCategory category) {
        return switch (category) {
            case WIFI -> "Wireless adapter";
            case ETHERNET -> "Ethernet adapter";
            case VIRTUAL -> "Virtual interface";
            case VPN -> "VPN tunnel";
            case LOOPBACK -> "Loopback interface";
            default -> "Network interface";
        };
    }

    public void setSelectedStyle() {
        selected = true;
        pseudoClassStateChanged(SELECTED, true);
        selectionBadge.setText("Selected");
    }

    public void setDeselectedStyle() {
        selected = false;
        pseudoClassStateChanged(SELECTED, false);
        selectionBadge.setText("Select");
    }

    public InterfaceInfo getInterfaceInfo() {
        return interfaceInfo;
    }

    public boolean isSelected() {
        return selected;
    }
}
