package com.tracix.ai.prompt;

import com.tracix.analytics.Connection;
import com.tracix.analytics.HostStat;
import com.tracix.security.Threat;

import java.util.List;
import java.util.Map;

public class HostPrompt {

    public static String build(HostStat host, List<Connection> conns, List<Threat> threats, Map<String, Long> domainTraffic) {
        StringBuilder sb = new StringBuilder();
        sb.append("You are a network device intelligence analyst.\n");
        sb.append("STRICT EVIDENCE GROUNDING RULES:\n");
        sb.append("1. Base your device summary strictly on the measured network telemetry below.\n");
        sb.append("2. Do not invent unobserved services, OS versions, or compromise states.\n");
        sb.append("3. Provide exactly 5 to 7 concise bullet points without markdown bolding (no asterisks).\n\n");

        sb.append("Device Telemetry & Fingerprint Evidence:\n");
        sb.append("- IP Address: ").append(host.getIp()).append("\n");
        sb.append("- Hostname: ").append(host.getHostname()).append("\n");
        sb.append("- Inferred OS: ").append(host.getOperatingSystem()).append(" (Evidence strength: ").append(host.getConfidenceString()).append(")\n");
        sb.append("- Hardware Vendor: ").append(host.getVendor()).append("\n");
        sb.append("- Device Classification: ").append(host.getDeviceType()).append("\n");
        sb.append("- TLS Client Family / JA3: ").append(host.getClientFamily()).append(" (JA3: ").append(host.getTlsFingerprint()).append(")\n");
        sb.append("- Active Services Observed: ").append(host.getActiveServicesSummary()).append("\n");
        sb.append("- Total Packets: ").append(host.getPacketCount()).append("\n");
        sb.append("- Upload: ").append(formatBytes(host.getUploadBytes())).append(" | Download: ").append(formatBytes(host.getDownloadBytes())).append("\n");
        sb.append("- Active Connections: ").append(host.getConnectionCount()).append("\n");

        if (!host.getOsEvidence().isEmpty()) {
            sb.append("- Fingerprint Evidence Collected:\n");
            host.getOsEvidence().stream().limit(5).forEach(e -> sb.append("  ").append(e).append("\n"));
        }

        // Protocol Breakdown
        sb.append("- Protocol Usage: ");
        host.getProtocolBytes().forEach((proto, bytes) -> sb.append(proto).append(" (").append(formatBytes(bytes)).append("), "));
        sb.append("\n");

        if (!domainTraffic.isEmpty()) {
            sb.append("- Top Visited Domains: ");
            domainTraffic.entrySet().stream().limit(4).forEach(entry ->
                    sb.append(entry.getKey()).append(" (").append(formatBytes(entry.getValue())).append("), ")
            );
            sb.append("\n");
        }

        if (!threats.isEmpty()) {
            sb.append("- Security Threats Attributed to This Device:\n");
            threats.forEach(t -> sb.append("  * ").append(t.getType().toString().replace("_", " ")).append(": ").append(t.getDescription()).append("\n"));
        } else {
            sb.append("- Security State: Clean (No threats or anomalies detected for this host).\n");
        }

        sb.append("\nGenerate the device summary bullet points now.");
        return sb.toString();
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }
}
