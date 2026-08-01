package com.tracix.ui;

import com.tracix.model.CapturedPacket;
import com.tracix.model.InspectionResult;
import com.tracix.service.PacketInspectionService;
import javafx.geometry.Insets;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;

import java.util.Map;

public class PacketDetailsView {

    private final VBox root;
    private final VBox content;
    private final PacketInspectionService inspectionService = new PacketInspectionService();

    public PacketDetailsView() {

        Label heading = new Label("Packet Details");
        heading.setStyle("-fx-font-size:18px; -fx-font-weight:bold;");

        content = new VBox(12);
        content.setPadding(new Insets(10));

        ScrollPane scrollPane = new ScrollPane(content);
        scrollPane.setFitToWidth(true);
        scrollPane.setStyle("-fx-background-color:transparent;");

        root = new VBox(10, heading, scrollPane);
        root.setPadding(new Insets(10));
        root.setPrefWidth(360);
        root.setMinWidth(320);

        clear();
    }

    public void showPacket(CapturedPacket capturedPacket) {

        content.getChildren().clear();

        if (capturedPacket == null) {
            clear();
            return;
        }

        // Let the engine do the heavy lifting
        InspectionResult result = inspectionService.inspect(capturedPacket);

        // Loop through the layers (Frame, Ethernet, IPv4, TCP, etc.)
        for (Map.Entry<String, Map<String, String>> layer : result.getLayers().entrySet()) {

            String layerName = layer.getKey();
            Map<String, String> fields = layer.getValue();

            if (fields != null && !fields.isEmpty()) {
                addSection(layerName, fields);
            }
        }
    }

    public void clear() {
        content.getChildren().clear();
        Label empty = new Label("Select a packet to see details.");
        empty.setStyle("-fx-text-fill:#666666;");
        content.getChildren().add(empty);
    }

    public Parent getView() {
        return root;
    }

    private void addSection(String title, Map<String, String> fields) {

        Label titleLabel = new Label(title);
        titleLabel.setStyle("-fx-font-weight:bold; -fx-font-size:14px;");

        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(6);

        int rowIndex = 0;
        for (Map.Entry<String, String> entry : fields.entrySet()) {
            Label nameLabel = new Label(entry.getKey() + ":");
            nameLabel.setStyle("-fx-font-weight:bold;");

            Label valueLabel = new Label(entry.getValue());
            valueLabel.setWrapText(true);

            grid.add(nameLabel, 0, rowIndex);
            grid.add(valueLabel, 1, rowIndex);
            rowIndex++;
        }

        VBox section = new VBox(6, titleLabel, grid);
        section.setPadding(new Insets(10));
        section.setStyle(
                "-fx-border-color:#d0d0d0;"
                        + "-fx-border-radius:6;"
                        + "-fx-background-radius:6;"
                        + "-fx-background-color:#f8f8f8;"
        );

        content.getChildren().add(section);
    }
}