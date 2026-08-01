package com.tracix;

import com.tracix.ui.DashboardView;
import javafx.application.Application;
import javafx.scene.Scene;
import javafx.stage.Stage;

public class Main extends Application {

    @Override
    public void start(Stage stage) {

        DashboardView dashboard = new DashboardView();

        Scene scene = new Scene(dashboard.createView(), 1200, 700);

        stage.setTitle("Tracix");
        stage.setScene(scene);

        // Allow resizing
        stage.setResizable(true);

        // Open maximized
        stage.setMaximized(true);

        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}