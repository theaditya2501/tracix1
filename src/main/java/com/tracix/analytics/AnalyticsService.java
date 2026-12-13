package com.tracix.analytics;

import com.tracix.analytics.app.AppInfo;
import com.tracix.analytics.app.ApplicationClassifier;
import com.tracix.analytics.dns.DNSResolver;
import com.tracix.model.CapturedPacket;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

public class AnalyticsService {

    private final ConnectionManager connectionManager = new ConnectionManager();
    private final DomainManager domainManager = new DomainManager();
    private final HostManager hostManager = new HostManager();
    private final SessionManager sessionManager;
    private final List<TimelineEvent> timelineEvents = new CopyOnWriteArrayList<>();

    public AnalyticsService() {
        this.sessionManager = new SessionManager(domainManager);
    }

    public void processPacket(CapturedPacket packet) {
        if (packet == null) return;

        // 1. Process DNS Query/Response
        String[] resolution = DNSResolver.extractResolution(packet);
        if (resolution != null) {
            domainManager.addResolution(resolution[0], resolution[1]);
        }

        // 2. Deep payload inspection for SNI or HTTP Host Header
        String extractedDomain = ApplicationClassifier.extractDomain(packet);
        if (extractedDomain != null && !extractedDomain.isBlank()) {
            domainManager.addResolution(packet.getDestination(), extractedDomain);
        }

        // 3. Process Connection flow & classify Application
        Connection conn = connectionManager.processPacket(packet);
        AppInfo app = null;
        if (conn != null) {
            String domain = conn.getDomain();
            if (domain == null || domain.isBlank()) {
                if (extractedDomain != null) {
                    domain = extractedDomain;
                } else {
                    domain = domainManager.getDomain(conn.getDestinationIp());
                    if (domain == null) domain = domainManager.getDomain(conn.getSourceIp());
                }
                if (domain != null) {
                    conn.setDomain(domain);
                }
            }

            app = conn.getApplication();
            if (app == null) {
                if (domain != null) {
                    app = ApplicationClassifier.classifyDomain(domain);
                }
                if (app == null) {
                    app = ApplicationClassifier.classifyPacket(packet, extractedDomain);
                }
                if (app != null) {
                    conn.setApplication(app);
                }
            }

            if (app != null) {
                conn.setActivity(app.inferActivity(conn.getUploadBytes(), conn.getDownloadBytes(), conn.getDurationSeconds()));
            }
        }

        // 4. Process Hosts and record application bandwidth
        hostManager.processPacket(packet);
        AppInfo hostApp = app != null ? app : ApplicationClassifier.classifyPacket(packet, extractedDomain);
        if (hostApp != null) {
            HostStat srcHost = hostManager.getHost(packet.getSource());
            if (srcHost != null) {
                srcHost.recordApplicationTraffic(hostApp, packet.getLength());
            }
            HostStat dstHost = hostManager.getHost(packet.getDestination());
            if (dstHost != null) {
                dstHost.recordApplicationTraffic(hostApp, packet.getLength());
            }
        }

        // 5. Process Sessions
        sessionManager.processPacket(packet);
    }

    public List<HostStat> getActiveHosts() {
        List<HostStat> hosts = hostManager.getActiveHosts();
        java.util.Collection<Connection> conns = connectionManager.getActiveConnectionsView();

        // O(H + C) linear pre-aggregation instead of O(H * C) quadratic loop
        Map<String, Integer> connCounts = new HashMap<>(hosts.size() * 2);
        for (Connection conn : conns) {
            String src = conn.getSourceIp();
            String dst = conn.getDestinationIp();
            if (src != null) connCounts.merge(src, 1, Integer::sum);
            if (dst != null) connCounts.merge(dst, 1, Integer::sum);
        }

        for (HostStat host : hosts) {
            host.setConnectionCount(connCounts.getOrDefault(host.getIp(), 0));
        }

        com.tracix.utils.LiveSort.sortDescending(hosts, HostStat::getTotalBytes);
        return hosts;
    }

    public long getDeviceAttributedPacketCount() {
        return hostManager.getDeviceAttributedPacketCount();
    }

    public void setGatewayIp(String gatewayIp) {
        hostManager.setGatewayIp(gatewayIp);
    }

    public long getHostAnalysisPacketCount() {
        return hostManager.getProcessedPacketCount();
    }

    public List<DomainStat> getTopDomains() {
        Map<String, DomainStat> domainStats = new HashMap<>();

        for (Connection conn : connectionManager.getActiveConnectionsView()) {
            String srcDomain = domainManager.getDomain(conn.getSourceIp());
            String dstDomain = domainManager.getDomain(conn.getDestinationIp());

            if (dstDomain != null) {
                DomainStat stat = domainStats.computeIfAbsent(dstDomain, DomainStat::new);
                stat.addBytes(conn.getTotalBytes());
                stat.incrementConnections();
            } else if (srcDomain != null) {
                DomainStat stat = domainStats.computeIfAbsent(srcDomain, DomainStat::new);
                stat.addBytes(conn.getTotalBytes());
                stat.incrementConnections();
            }
        }

        List<DomainStat> sortedList = new ArrayList<>(domainStats.values());
        com.tracix.utils.LiveSort.sortDescending(sortedList, DomainStat::getTotalBytes);

        return sortedList;
    }

    public List<Connection> getActiveConnections() {
        return connectionManager.getActiveConnections();
    }

    public java.util.Collection<Connection> getActiveConnectionsReadOnly() {
        return connectionManager.getActiveConnectionsView();
    }

    public List<Session> getActiveSessions() {
        List<Session> sessions = sessionManager.getActiveSessions();

        // Run engine and save the new events
        List<TimelineEvent> newEvents = BehaviorEngine.classifySessions(sessions);
        timelineEvents.addAll(newEvents);

        // Keep timeline from growing infinitely (max 500 events)
        while (timelineEvents.size() > 500) {
            timelineEvents.remove(0);
        }

        return sessions;
    }

    public List<TimelineEvent> getTimelineForHost(String hostIp) {
        List<TimelineEvent> hostEvents = new ArrayList<>();
        for (TimelineEvent event : timelineEvents) {
            if (event.getHostIp().equals(hostIp)) {
                hostEvents.add(event);
            }
        }
        // Reverse it so newest is at the top
        Collections.reverse(hostEvents);
        return hostEvents;
    }

    public String getDomainForIp(String ip) {
        return domainManager.getDomain(ip);
    }

    public void clear() {
        connectionManager.clear();
        domainManager.clear();
        hostManager.clear();
        sessionManager.clear();
        timelineEvents.clear();
    }
}
