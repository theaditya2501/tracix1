package com.tracix.analytics;

import java.time.LocalTime;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public class TimelineEvent {
    private final String hostIp;
    private final String activity;
    private final String domain;
    private final long timestamp;
    private final String timeString;

    public TimelineEvent(String hostIp, String activity, String domain) {
        this(hostIp, activity, domain, System.currentTimeMillis());
    }

    public TimelineEvent(String hostIp, String activity, String domain, long timestamp) {
        this.hostIp = hostIp;
        this.activity = activity;
        this.domain = domain;
        this.timestamp = timestamp;
        this.timeString = LocalTime.ofInstant(Instant.ofEpochMilli(timestamp), ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("HH:mm:ss"));
    }

    public String getHostIp() { return hostIp; }
    public String getActivity() { return activity; }
    public String getDomain() { return domain; }
    public long getTimestamp() { return timestamp; }

    public String getTimeString() { return timeString; }

    // Format for easy display in ListView
    @Override
    public String toString() {
        return timeString + "  -  " + activity + " (" + domain + ")";
    }
}
