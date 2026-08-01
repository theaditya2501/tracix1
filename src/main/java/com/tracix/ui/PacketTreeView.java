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
        heading.setStyle("-fx-font-size:18px; -fx-font-weight:bold;");

        treeView = new TreeView<>();
        treeView.setShowRoot(true);

        root = new VBox(10, heading, treeView);
        root.setPadding(new Insets(10));
        root.setPrefWidth(420);
        root.setMinWidth(360);

        clear();
    }

    public void showPacket(CapturedPacket capturedPacket) {

        if (capturedPacket == null) {
            clear();
            return;
        }

        // Let the engine do the heavy lifting
        InspectionResult result = inspectionService.inspect(capturedPacket);

        // Create the Root Node (Frame)
        TreeItem<String> rootItem = new TreeItem<>(
                "Frame " + capturedPacket.getNumber() + " - " + capturedPacket.getLength() + " bytes"
        );
        rootItem.setExpanded(true);

        // Loop through the layers (Ethernet, IPv4, TCP, etc.) and build the tree
        for (Map.Entry<String, Map<String, String>> layer : result.getLayers().entrySet()) {

            String layerName = layer.getKey();
            Map<String, String> fields = layer.getValue();

            // Skip the "Frame" layer because we already used its data for the rootItem
            if ("Frame".equals(layerName)) {
                continue;
            }

            if (fields != null && !fields.isEmpty()) {
                TreeItem<String> layerItem = new TreeItem<>(layerName);
                layerItem.setExpanded(true);

                // Add fields as children of this layer
                for (Map.Entry<String, String> field : fields.entrySet()) {
                    layerItem.getChildren().add(new TreeItem<>(field.getKey() + ": " + field.getValue()));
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

    public Parent getView() {
        return root;
    }
}