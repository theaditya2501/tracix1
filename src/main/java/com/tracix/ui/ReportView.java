package com.tracix.ui;

import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import javafx.geometry.Insets;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.VBox;

public class ReportView {

    private final VBox root;
    private final Button generateButton;
    private final Button exportHtmlButton;
    private final VBox reportContentBox;
    private AIReport currentReport;

    public ReportView() {
        root = new VBox(16);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #080808;");

        Label heading = new Label("Network Security Assessment");
        heading.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-padding: 0 0 2 0;");

        Label subheading = new Label("Comprehensive network security posture, asset inventory, and deterministic evidence-based telemetry.");
        subheading.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B; -fx-padding: 0 0 10 0;");

        generateButton = new Button("Compile Security Assessment");
        generateButton.getStyleClass().addAll("button", "btn-ai");
        generateButton.setStyle("-fx-font-size: 12px; -fx-pref-width: 250px; -fx-pref-height: 36px; -fx-background-color: #6D28D9; -fx-text-fill: #FFFFFF; -fx-border-color: #7C3AED; -fx-cursor: hand;");

        exportHtmlButton = new Button("Export HTML Report");
        exportHtmlButton.getStyleClass().addAll("button", "btn-secondary");
        exportHtmlButton.setStyle("-fx-font-size: 12px; -fx-pref-width: 180px; -fx-pref-height: 36px;");
        exportHtmlButton.setDisable(true);

        javafx.scene.layout.HBox actionBox = new javafx.scene.layout.HBox(12, generateButton, exportHtmlButton);
        actionBox.setAlignment(javafx.geometry.Pos.CENTER_LEFT);

        VBox reportCard = new VBox(14);
        reportCard.setPadding(new Insets(18));
        reportCard.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-width: 1px; -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 14, 0.1, 0, 4);");
        reportCard.setMaxWidth(Double.MAX_VALUE);

        reportContentBox = new VBox(10);
        Label placeholder = new Label("Click the button above to compile a comprehensive network telemetry report.");
        placeholder.setStyle("-fx-font-size: 13px; -fx-text-fill: #64748B;");
        reportContentBox.getChildren().add(placeholder);

        reportCard.getChildren().add(reportContentBox);

        root.getChildren().addAll(heading, subheading, actionBox, reportCard);
    }

    public Button getGenerateButton() { return generateButton; }
    public Button getExportHtmlButton() { return exportHtmlButton; }
    public AIReport getCurrentReport() { return currentReport; }

    public void setAiReport(AIReport report) {
        this.currentReport = report;
        exportHtmlButton.setDisable(report == null || report.getInsights().isEmpty());
        reportContentBox.getChildren().clear();
        if (report == null || report.getInsights().isEmpty()) {
            Label emptyLbl = new Label("No report data generated.");
            emptyLbl.setStyle("-fx-font-size: 13px; -fx-text-fill: #64748B;");
            reportContentBox.getChildren().add(emptyLbl);
            return;
        }

        Label title = new Label(report.getTitle());
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #C9AE71;");
        reportContentBox.getChildren().add(title);

        for (AIInsight insight : report.getInsights()) {
            Label bullet = new Label("• " + insight.getContent());
            bullet.setWrapText(true);
            bullet.setStyle("-fx-font-size: 13px; -fx-text-fill: #E2E8F0;");
            reportContentBox.getChildren().add(bullet);
        }
    }

    public void setReportLoading(String text) {
        reportContentBox.getChildren().clear();
        Label loading = new Label(text);
        loading.setWrapText(true);
        loading.setStyle("-fx-font-size: 14px; -fx-text-fill: #98A7BF;");
        reportContentBox.getChildren().add(loading);
    }

    public Parent getView() {
        ScrollPane scrollPane = new ScrollPane(root);
        scrollPane.setFitToWidth(true);
        scrollPane.setStyle("-fx-background: #0B1220; -fx-background-color: #0B1220;");
        return scrollPane;
    }
}