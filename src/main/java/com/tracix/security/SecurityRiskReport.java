package com.tracix.security;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class SecurityRiskReport {
    private int securityScore = 100;
    private boolean assessmentAvailable = true;
    private String postureStatus = "SECURE";
    private int totalThreats;
    private int criticalCount;
    private int highCount;
    private int mediumCount;
    private int lowCount;
    private int infoCount;

    // Explainable factor metrics
    private int criticalThreatsCount;
    private int highRiskHostsCount;
    private int activeAnomaliesCount;
    private int weakTlsCount;
    private int suspiciousDnsCount;

    private final List<ScoreFactor> scoreFactors = new ArrayList<>();

    public int getSecurityScore() { return securityScore; }
    public void setSecurityScore(int securityScore) { this.securityScore = securityScore; }

    public boolean isAssessmentAvailable() { return assessmentAvailable; }
    public void setAssessmentAvailable(boolean assessmentAvailable) { this.assessmentAvailable = assessmentAvailable; }

    public String getPostureStatus() { return postureStatus; }
    public void setPostureStatus(String postureStatus) { this.postureStatus = postureStatus; }

    public int getTotalThreats() { return totalThreats; }
    public void setTotalThreats(int totalThreats) { this.totalThreats = totalThreats; }

    public int getCriticalCount() { return criticalCount; }
    public void setCriticalCount(int criticalCount) { this.criticalCount = criticalCount; }

    public int getHighCount() { return highCount; }
    public void setHighCount(int highCount) { this.highCount = highCount; }

    public int getMediumCount() { return mediumCount; }
    public void setMediumCount(int mediumCount) { this.mediumCount = mediumCount; }

    public int getLowCount() { return lowCount; }
    public void setLowCount(int lowCount) { this.lowCount = lowCount; }

    public int getInfoCount() { return infoCount; }
    public void setInfoCount(int infoCount) { this.infoCount = infoCount; }

    public int getCriticalThreatsCount() { return criticalThreatsCount; }
    public void setCriticalThreatsCount(int criticalThreatsCount) { this.criticalThreatsCount = criticalThreatsCount; }

    public int getHighRiskHostsCount() { return highRiskHostsCount; }
    public void setHighRiskHostsCount(int highRiskHostsCount) { this.highRiskHostsCount = highRiskHostsCount; }

    public int getActiveAnomaliesCount() { return activeAnomaliesCount; }
    public void setActiveAnomaliesCount(int activeAnomaliesCount) { this.activeAnomaliesCount = activeAnomaliesCount; }

    public int getWeakTlsCount() { return weakTlsCount; }
    public void setWeakTlsCount(int weakTlsCount) { this.weakTlsCount = weakTlsCount; }

    public int getSuspiciousDnsCount() { return suspiciousDnsCount; }
    public void setSuspiciousDnsCount(int suspiciousDnsCount) { this.suspiciousDnsCount = suspiciousDnsCount; }

    public List<ScoreFactor> getScoreFactors() {
        return Collections.unmodifiableList(scoreFactors);
    }

    public void addScoreFactor(ScoreFactor factor) {
        if (factor != null) {
            scoreFactors.add(factor);
        }
    }

    public void clearScoreFactors() {
        scoreFactors.clear();
    }
}