package com.tracix.ui;

import com.tracix.model.CapturedPacket;
import com.tracix.model.InspectionResult;
import com.tracix.service.PacketInspectionService;
import javafx.geometry.Insets;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.layout.VBox;

import java.util.Map;

public class PacketTreeView {

    private final VBox root;
    private final TreeView<String> treeView;
    private final PacketInspectionService inspectionService = new PacketInspectionService();

    public PacketTreeView() {
        Label heading = new Label("Packet Tree");
        heading.setStyle("-fx-font-size: 14px; -fx-font-weight: bold; -fx-text-fill: #FFFFFF; -fx-padding: 5 0;");

        treeView = new TreeView<>();
        treeView.setShowRoot(true);
        treeView.setStyle("-fx-background-color: #111827; -fx-border-color: #243244; -fx-border-radius: 8; -fx-text-fill: #FFFFFF;");

        root = new VBox(5, heading, treeView);
        root.setPadding(new Insets(10));
        root.setStyle("-fx-background-color: #0B1220;");

        clear();
    }

    public void showPacket(CapturedPacket capturedPacket) {
        if (capturedPacket == null) {
            clear();
            return;
        }

        InspectionResult result = inspectionService.inspect(capturedPacket);

        TreeItem<String> rootItem = new TreeItem<>("Frame " + capturedPacket.getNumber() + " (" + capturedPacket.getLength() + " bytes)");
        rootItem.setExpanded(true);

        for (Map.Entry<String, Map<String, String>> layer : result.getLayers().entrySet()) {
            String layerName = layer.getKey();
            Map<String, String> fields = layer.getValue();

            if ("Frame".equals(layerName)) {
                continue;
            }

            if (fields != null && !fields.isEmpty()) {
                TreeItem<String> layerItem = new TreeItem<>("▼ " + layerName);
                layerItem.setExpanded(true);

                for (Map.Entry<String, String> field : fields.entrySet()) {
                    String val = field.getValue();
                    if (val == null || val.trim().isEmpty() || val.trim().equalsIgnoreCase("null")) {
                        val = "Not available";
                    }
                    layerItem.getChildren().add(new TreeItem<>(field.getKey() + ": " + val));
                }

                rootItem.getChildren().add(layerItem);
            }
        }

        treeView.setRoot(rootItem);
    }

    public void clear() {
        TreeItem<String> emptyRoot = new TreeItem<>("Select a packet to see protocol tree.");
        emptyRoot.setExpanded(true);
        treeView.setRoot(emptyRoot);
    }

    public Parent getView() { return root; }
}