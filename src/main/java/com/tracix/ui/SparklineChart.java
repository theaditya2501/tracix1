package com.tracix.ui;

import javafx.collections.ListChangeListener;
import javafx.collections.ObservableList;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.paint.Color;

import java.util.List;

public class SparklineChart extends Canvas {

    private final Color lineColor;
    private final Color fillColor;

    public SparklineChart(List<Double> data, double width, double height, Color color) {
        setWidth(width);
        setHeight(height);
        this.lineColor = color;
        this.fillColor = Color.color(color.getRed(), color.getGreen(), color.getBlue(), 0.15); // 15% opacity
        draw(data);
    }

    public SparklineChart(ObservableList<Double> data, double width, double height, Color color) {
        this((List<Double>) data, width, height, color);
        if (data != null) {
            data.addListener((ListChangeListener<Double>) c -> draw(data));
        }
    }

    public void updateData(List<Double> data) {
        draw(data);
    }

    private void draw(List<Double> data) {
        GraphicsContext gc = getGraphicsContext2D();
        gc.clearRect(0, 0, getWidth(), getHeight());

        if (data == null || data.isEmpty()) return;

        double max = data.stream().mapToDouble(Double::doubleValue).max().orElse(1);
        if (max <= 0) max = 1;

        double stepX = getWidth() / (Math.max(data.size() - 1, 1));

        // Draw Fill
        gc.beginPath();
        gc.moveTo(0, getHeight());
        for (int i = 0; i < data.size(); i++) {
            double x = i * stepX;
            double y = getHeight() - (data.get(i) / max * (getHeight() - 2));
            gc.lineTo(x, y);
        }
        gc.lineTo((data.size() - 1) * stepX, getHeight());
        gc.closePath();
        gc.setFill(fillColor);
        gc.fill();

        // Draw Line
        gc.setStroke(lineColor);
        gc.setLineWidth(1.8);
        gc.beginPath();
        for (int i = 0; i < data.size(); i++) {
            double x = i * stepX;
            double y = getHeight() - (data.get(i) / max * (getHeight() - 2));
            if (i == 0) gc.moveTo(x, y);
            else gc.lineTo(x, y);
        }
        gc.stroke();
    }
}