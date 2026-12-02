package com.tracix.ai.model;

import java.time.LocalDateTime;
import java.util.List;

public class AIReport {
    private final String title;
    private final List<AIInsight> insights;
    private final LocalDateTime generatedAt;

    public AIReport(String title, List<AIInsight> insights) {
        this.title = title;
        this.insights = insights;
        this.generatedAt = LocalDateTime.now();
    }

    public String getTitle() { return title; }
    public List<AIInsight> getInsights() { return insights; }
    public LocalDateTime getGeneratedAt() { return generatedAt; }
}