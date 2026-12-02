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
        heading.setStyle("-fx-font-size: 14px; -fx-font-weight: bold; -fx-text-fill: #FFFFFF; -fx-padding: 5 0;");

        content = new VBox(12);
        content.setPadding(new Insets(10));

        ScrollPane scrollPane = new ScrollPane(content);
        scrollPane.setFitToWidth(true);
        scrollPane.setStyle("-fx-background-color: transparent;");

        root = new VBox(5, heading, scrollPane);
        root.setPadding(new Insets(10));
        root.setStyle("-fx-background-color: #0B1220;");

        clear();
    }

    public void showPacket(CapturedPacket capturedPacket) {
        content.getChildren().clear();
        if (capturedPacket == null) {
            clear();
            return;
        }

        InspectionResult result = inspectionService.inspect(capturedPacket);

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
        empty.setStyle("-fx-text-fill: #7A8A9A;");
        content.getChildren().add(empty);
    }

    public Parent getView() { return root; }

    private void addSection(String title, Map<String, String> fields) {
        Label titleLabel = new Label("▼ " + title);
        titleLabel.setStyle("-fx-font-weight: bold; -fx-font-size: 13px; -fx-text-fill: #C9AE71;");

        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(6);
        grid.setPadding(new Insets(5, 10, 5, 10));

        int rowIndex = 0;
        for (Map.Entry<String, String> entry : fields.entrySet()) {
            Label nameLabel = new Label(entry.getKey() + ":");
            nameLabel.setStyle("-fx-font-weight: bold; -fx-text-fill: #B8C5D6; -fx-font-size: 12px;");

            String val = entry.getValue();
            if (val == null || val.trim().isEmpty() || val.trim().equalsIgnoreCase("null")) {
                val = "Not available";
            }
            Label valueLabel = new Label(val);
            valueLabel.setWrapText(true);
            valueLabel.setStyle("-fx-text-fill: #FFFFFF; -fx-font-size: 12px;");

            grid.add(nameLabel, 0, rowIndex);
            grid.add(valueLabel, 1, rowIndex);
            rowIndex++;
        }

        VBox section = new VBox(6, titleLabel, grid);
        section.setPadding(new Insets(10));
        section.setStyle(
                "-fx-border-color: #243244;" +
                        "-fx-border-radius: 8;" +
                        "-fx-background-radius: 8;" +
                        "-fx-background-color: #111827;"
        );

        content.getChildren().add(section);
    }
}