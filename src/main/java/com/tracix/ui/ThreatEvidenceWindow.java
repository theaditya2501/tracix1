package com.tracix.ui;

import com.tracix.model.CapturedPacket;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

public class ThreatEvidenceWindow {

    public static void show(CapturedPacket evidencePacket, String threatDescription) {
        Stage stage = new Stage();
        stage.setTitle("Threat Evidence Inspector");

        VBox root = new VBox(10);
        root.setPadding(new Insets(10));
        root.setStyle("-fx-background-color: #0B1220;");

        Label heading = new Label("Threat Evidence");
        heading.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #FFFFFF;");

        Label descLabel = new Label("Alert: " + threatDescription);
        descLabel.setStyle("-fx-font-size: 14px; -fx-text-fill: #FF5A5F; -fx-wrap-text: true;");

        PacketDetailsView packetDetailsView = new PacketDetailsView();
        PacketTreeView packetTreeView = new PacketTreeView();
        HexViewerView hexViewerView = new HexViewerView();

        packetDetailsView.showPacket(evidencePacket);
        packetTreeView.showPacket(evidencePacket);
        hexViewerView.showPacket(evidencePacket);

        SplitPane packetInspector = new SplitPane();
        packetInspector.setOrientation(Orientation.VERTICAL);
        packetInspector.getItems().addAll(
                packetDetailsView.getView(),
                packetTreeView.getView(),
                hexViewerView.getView()
        );
        packetInspector.setDividerPositions(0.33, 0.66);
        packetInspector.setStyle("-fx-background-color: #0B1220;");

        root.getChildren().addAll(heading, descLabel, packetInspector);

        Scene scene = new Scene(root, 800, 600);
        scene.setFill(javafx.scene.paint.Color.web("#0B1220"));

        String css = ThreatEvidenceWindow.class.getResource("/dark-theme.css").toExternalForm();
        scene.getStylesheets().add(css);

        stage.setScene(scene);
        stage.show();
    }
}