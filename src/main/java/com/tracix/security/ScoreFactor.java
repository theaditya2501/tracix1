package com.tracix.security;

public class ScoreFactor {
    private final int points;
    private final String category;
    private final String description;

    public ScoreFactor(int points, String category, String description) {
        this.points = points;
        this.category = category;
        this.description = description;
    }

    public int getPoints() { return points; }
    public String getCategory() { return category; }
    public String getDescription() { return description; }

    public boolean isDeduction() {
        return points < 0;
    }

    public String getFormattedBadge() {
        if (points > 0) {
            return "+" + points;
        }
        return String.valueOf(points);
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (%s)", getFormattedBadge(), description, category);
    }
}
