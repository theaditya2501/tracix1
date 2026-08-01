package com.tracix.ui;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;

public class ToolbarView {

    private final HBox toolbar;

    private final Label title;
    private final Label status;

    public ToolbarView() {

        title = new Label("Tracix");
        title.setStyle("-fx-font-size:24px; -fx-font-weight:bold;");

        status = new Label("● Ready");
        status.setStyle("-fx-text-fill:green;");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        toolbar = new HBox(10);

        toolbar.getChildren().addAll(
                title,
                spacer,
                status
        );

        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.setPadding(new Insets(10));
    }

    public HBox getView() {
        return toolbar;
    }

    public Label getStatusLabel() {
        return status;
    }
}