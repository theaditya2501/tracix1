package com.tracix.analytics;

import com.tracix.analytics.app.AppInfo;
import com.tracix.analytics.app.ApplicationClassifier;

import java.util.ArrayList;
import java.util.List;

public class BehaviorEngine {

    public static List<TimelineEvent> classifySessions(List<Session> sessions) {
        List<TimelineEvent> newEvents = new ArrayList<>();
        if (sessions == null) return newEvents;

        for (Session session : sessions) {
            String domain = session.getDomain() != null ? session.getDomain().toLowerCase() : "";
            long upBytes = session.getUploadBytes();
            long downBytes = session.getDownloadBytes();
            long durationSec = session.getDurationSeconds();

            AppInfo app = session.getAppInfo();
            if (app == null) {
                app = ApplicationClassifier.classifyDomain(domain);
                if (app != null) {
                    session.setAppInfo(app);
                }
            }

            String inferredActivity;
            if (app != null) {
                inferredActivity = app.inferActivity(upBytes, downBytes, durationSec);
            } else {
                inferredActivity = inferFallbackActivity(domain, upBytes, downBytes);
            }

            session.setActivity(inferredActivity);

            if (!inferredActivity.equals(session.getLastLoggedActivity())) {
                session.setLastLoggedActivity(inferredActivity);
                if (session.getHostIp() != null) {
                    newEvents.add(new TimelineEvent(
                            session.getHostIp(), inferredActivity, session.getDomain(), session.getLastSeen()));
                }
            }
        }
        return newEvents;
    }

    private static String inferFallbackActivity(String domain, long upBytes, long downBytes) {
        if (domain.contains("googlevideo") || domain.contains("ytimg") || domain.contains("youtube")) {
            return (downBytes > 1_000_000) ? "Watching YouTube" : "Browsing YouTube";
        }
        if (domain.contains("nflxvideo") || domain.contains("netflix")) {
            return (downBytes > 5_000_000) ? "Streaming Netflix" : "Browsing Netflix";
        }
        if (domain.contains("steam")) {
            return (downBytes > 50_000_000) ? "Steam Game Download" : "Browsing Steam Store";
        }
        if (domain.contains("windowsupdate") || domain.contains("microsoft.com")) {
            if (downBytes > 50_000_000) return "Windows Update Download";
        }
        return "Browsing";
    }
}
