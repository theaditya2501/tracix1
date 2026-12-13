package com.tracix.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tracix.ai.model.AIInsight;
import com.tracix.analytics.Connection;
import com.tracix.analytics.HostStat;
import com.tracix.model.CapturedPacket;
import com.tracix.security.ScoreFactor;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.Threat;
import org.pcap4j.core.PcapDumper;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.namednumber.DataLinkType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Function;

public class ExportService {
    private static final Logger logger = LoggerFactory.getLogger(ExportService.class);
    private static final ObjectMapper objectMapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * Item 28: Export raw captured packets to standard PCAP format.
     */
    public static void exportToPcap(String filePath, List<CapturedPacket> packets) throws IOException {
        if (packets == null || packets.isEmpty()) {
            logger.warn("PCAP export skipped: packet list is empty.");
            return;
        }

        PcapHandle deadHandle = null;
        PcapDumper dumper = null;

        try {
            DataLinkType linkType = DataLinkType.EN10MB;
            for (CapturedPacket cp : packets) {
                if (cp != null && cp.getDataLinkType() != null) {
                    linkType = cp.getDataLinkType();
                    break;
                }
            }
            deadHandle = Pcaps.openDead(linkType, 65536);
            dumper = deadHandle.dumpOpen(filePath);

            for (CapturedPacket capturedPacket : packets) {
                if (capturedPacket.getRawPacket() != null) {
                    Instant timestamp = capturedPacket.getTimestamp() != null ? capturedPacket.getTimestamp() : Instant.now();
                    dumper.dump(capturedPacket.getRawPacket(), Timestamp.from(timestamp));
                }
            }

            logger.info("Successfully exported {} packets to {}", packets.size(), filePath);
        } catch (Exception e) {
            logger.error("Failed to export PCAP to {}: {}", filePath, e.getMessage(), e);
            if (e instanceof IOException io) throw io;
            throw new IOException("Failed to export PCAP: " + e.getMessage(), e);
        } finally {
            if (dumper != null) {
                try { dumper.close(); } catch (Exception ignored) {}
            }
            if (deadHandle != null) {
                try { deadHandle.close(); } catch (Exception ignored) {}
            }
        }
    }

    /**
     * Item 28: Export discovered hosts and asset metadata to CSV format.
     */
    public static void exportHostsToCsv(String filePath, List<HostStat> hosts) {
        if (hosts == null) return;
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filePath, StandardCharsets.UTF_8))) {
            writer.write("IP,Hostname,Vendor,Device Type,Operating System,Evidence Strength,Upload Bytes,Download Bytes,Total Bytes,Packets,Active Services,First Seen,Last Seen\n");
            for (HostStat host : hosts) {
                writer.write(String.format("\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",%d,%d,%d,%d,\"%s\",\"%s\",\"%s\"\n",
                        escapeCsv(host.getIp()),
                        escapeCsv(host.getHostname()),
                        escapeCsv(host.getVendor()),
                        escapeCsv(host.getDeviceType()),
                        escapeCsv(host.getOperatingSystem()),
                        escapeCsv(host.getConfidenceString()),
                        host.getUploadBytes(),
                        host.getDownloadBytes(),
                        host.getTotalBytes(),
                        host.getPacketCount(),
                        escapeCsv(host.getActiveServicesSummary()),
                        escapeCsv(host.getFirstSeenString()),
                        escapeCsv(host.getLastSeenString())
                ));
            }
            logger.info("Successfully exported {} hosts to CSV: {}", hosts.size(), filePath);
        } catch (IOException e) {
            logger.error("Failed to export hosts CSV to {}: {}", filePath, e.getMessage(), e);
        }
    }

    /**
     * Item 28: Export active network connections / flows to CSV format.
     */
    public static void exportFlowsToCsv(String filePath, List<Connection> flows, Function<String, String> domainResolver) {
        if (flows == null) return;
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filePath, StandardCharsets.UTF_8))) {
            writer.write("Source IP,Source Port,Destination IP,Destination Port,Domain,Protocol,Packets,Upload Bytes,Download Bytes,Total Bytes\n");
            for (Connection flow : flows) {
                String domain = domainResolver != null ? domainResolver.apply(flow.getDestinationIp()) : "-";
                if (domain == null || domain.isBlank()) domain = "-";

                writer.write(String.format("\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",%d,%d,%d,%d\n",
                        escapeCsv(flow.getSourceIp()),
                        escapeCsv(flow.getSourcePort()),
                        escapeCsv(flow.getDestinationIp()),
                        escapeCsv(flow.getDestinationPort()),
                        escapeCsv(domain),
                        escapeCsv(flow.getProtocol()),
                        flow.getPacketCount(),
                        flow.getUploadBytes(),
                        flow.getDownloadBytes(),
                        flow.getTotalBytes()
                ));
            }
            logger.info("Successfully exported {} flows to CSV: {}", flows.size(), filePath);
        } catch (IOException e) {
            logger.error("Failed to export flows CSV to {}: {}", filePath, e.getMessage(), e);
        }
    }

    /**
     * Item 28: Export security threats to structured JSON format.
     */
    public static void exportThreatsToJson(String filePath, List<Threat> threats) {
        if (threats == null) return;
        try {
            ArrayNode arrayNode = objectMapper.createArrayNode();
            for (Threat t : threats) {
                ObjectNode node = objectMapper.createObjectNode();
                node.put("type", t.getType().name());
                node.put("level", t.getLevel().name());
                node.put("status", t.getStatus().name());
                node.put("sourceIp", t.getSourceIp());
                node.put("description", t.getDescription());
                node.put("remediationAdvice", t.getRemediationAdvice());
                node.put("timestamp", t.getTimestamp());
                node.put("occurrences", t.getOccurrences());
                node.put("firstSeenMillis", t.getFirstSeenTimestampMillis());
                node.put("lastSeenMillis", t.getLastSeenTimestampMillis());
                node.put("correlationKey", t.getCorrelationKey());
                node.put("resolved", t.isResolved());
                arrayNode.add(node);
            }

            objectMapper.writerWithDefaultPrettyPrinter().writeValue(new File(filePath), arrayNode);
            logger.info("Successfully exported {} threats to JSON: {}", threats.size(), filePath);
        } catch (IOException e) {
            logger.error("Failed to export threats JSON to {}: {}", filePath, e.getMessage(), e);
        }
    }

    /**
     * Item 28: Export executive security report to styled HTML format.
     */
    public static void exportExecutiveReportHtml(
            String filePath,
            String reportTitle,
            List<AIInsight> insights,
            SecurityRiskReport riskReport,
            List<Threat> threats,
            List<HostStat> topHosts
    ) {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filePath, StandardCharsets.UTF_8))) {
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            int score = riskReport != null ? riskReport.getSecurityScore() : 100;
            String scoreColor = score >= 80 ? "#22c55e" : (score >= 50 ? "#f59e0b" : "#ef4444");

            StringBuilder sb = new StringBuilder();
            sb.append("<!DOCTYPE html>\n")
              .append("<html lang=\"en\">\n<head>\n")
              .append("<meta charset=\"UTF-8\">\n")
              .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
              .append("<title>").append(escapeHtml(reportTitle)).append(" - TRACIX Security</title>\n")
              .append("<style>\n")
              .append("  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #080D1A; color: #E2E8F0; margin: 0; padding: 32px; }\n")
              .append("  .container { max-width: 1100px; margin: 0 auto; background: #0D1527; border: 1px solid #1E293B; border-radius: 12px; padding: 32px; box-shadow: 0 8px 30px rgba(0,0,0,0.5); }\n")
              .append("  .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1E293B; padding-bottom: 20px; margin-bottom: 28px; }\n")
              .append("  .brand { font-size: 24px; font-weight: 900; color: #38BDF8; letter-spacing: 1px; }\n")
              .append("  .subtitle { font-size: 13px; color: #64748B; margin-top: 4px; }\n")
              .append("  .score-card { text-align: right; }\n")
              .append("  .score-num { font-size: 38px; font-weight: 900; color: ").append(scoreColor).append("; }\n")
              .append("  .score-label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #94A3B8; }\n")
              .append("  h2 { font-size: 18px; color: #F8FAFC; border-left: 4px solid #38BDF8; padding-left: 10px; margin-top: 32px; margin-bottom: 16px; }\n")
              .append("  .insight-box { background: rgba(56, 189, 248, 0.05); border: 1px solid rgba(56, 189, 248, 0.2); border-radius: 8px; padding: 16px; margin-bottom: 20px; }\n")
              .append("  .insight-item { font-size: 14px; line-height: 1.6; margin-bottom: 10px; }\n")
              .append("  .badge-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }\n")
              .append("  .stat-card { background: #090E1B; border: 1px solid #1E293B; border-radius: 8px; padding: 14px; text-align: center; }\n")
              .append("  .stat-card .val { font-size: 22px; font-weight: bold; margin-top: 4px; }\n")
              .append("  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }\n")
              .append("  th { background: #090E1B; color: #94A3B8; text-align: left; padding: 10px 12px; font-weight: 600; border-bottom: 1px solid #1E293B; }\n")
              .append("  td { padding: 10px 12px; border-bottom: 1px solid #141F36; }\n")
              .append("  tr:hover { background: rgba(255,255,255,0.02); }\n")
              .append("  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; }\n")
              .append("  .badge-crit { background: rgba(239,68,68,0.2); color: #EF4444; border: 1px solid #EF4444; }\n")
              .append("  .badge-high { background: rgba(249,115,22,0.2); color: #F97316; border: 1px solid #F97316; }\n")
              .append("  .badge-med { background: rgba(245,158,11,0.2); color: #F59E0B; border: 1px solid #F59E0B; }\n")
              .append("  .badge-low { background: rgba(59,130,246,0.2); color: #3B82F6; border: 1px solid #3B82F6; }\n")
              .append("  .footer { margin-top: 40px; text-align: center; font-size: 11px; color: #475569; border-top: 1px solid #1E293B; padding-top: 16px; }\n")
              .append("</style>\n</head>\n<body>\n")
              .append("<div class=\"container\">\n")
              .append("  <div class=\"header\">\n")
              .append("    <div>\n")
              .append("      <div class=\"brand\">TRACIX NETWORK SECURITY & INTELLIGENCE</div>\n")
              .append("      <div class=\"subtitle\">Generated: ").append(timestamp).append(" | Scope: Active Telemetry</div>\n")
              .append("    </div>\n")
              .append("    <div class=\"score-card\">\n")
              .append("      <div class=\"score-num\">").append(score).append("/100</div>\n")
              .append("      <div class=\"score-label\">Security Posture Score</div>\n")
              .append("    </div>\n")
              .append("  </div>\n");

            // Posture Factors & Stats
            sb.append("  <div class=\"badge-grid\">\n")
              .append("    <div class=\"stat-card\"><div class=\"score-label\">Total Threats</div><div class=\"val\" style=\"color: #EF4444;\">")
              .append(riskReport != null ? riskReport.getTotalThreats() : 0).append("</div></div>\n")
              .append("    <div class=\"stat-card\"><div class=\"score-label\">Critical</div><div class=\"val\" style=\"color: #EF4444;\">")
              .append(riskReport != null ? riskReport.getCriticalCount() : 0).append("</div></div>\n")
              .append("    <div class=\"stat-card\"><div class=\"score-label\">High Risk</div><div class=\"val\" style=\"color: #F97316;\">")
              .append(riskReport != null ? riskReport.getHighCount() : 0).append("</div></div>\n")
              .append("    <div class=\"stat-card\"><div class=\"score-label\">Medium Risk</div><div class=\"val\" style=\"color: #F59E0B;\">")
              .append(riskReport != null ? riskReport.getMediumCount() : 0).append("</div></div>\n")
              .append("  </div>\n");

            // Score explanation factors if available
            if (riskReport != null && !riskReport.getScoreFactors().isEmpty()) {
                sb.append("  <h2>Posture Score Factors</h2>\n  <ul>\n");
                for (ScoreFactor sf : riskReport.getScoreFactors()) {
                    sb.append("    <li style=\"margin-bottom: 6px; font-size: 13px;\"><strong>")
                      .append(sf.getFormattedBadge()).append(" pts:</strong> ")
                      .append(escapeHtml(sf.getDescription()))
                      .append(" <span style=\"color:#64748B;\">(").append(escapeHtml(sf.getCategory())).append(")</span></li>\n");
                }
                sb.append("  </ul>\n");
            }

            // Insights Section
            if (insights != null && !insights.isEmpty()) {
                sb.append("  <h2>Executive Intelligence Synthesis</h2>\n")
                  .append("  <div class=\"insight-box\">\n");
                for (AIInsight insight : insights) {
                    sb.append("    <div class=\"insight-item\">• ").append(escapeHtml(insight.getContent())).append("</div>\n");
                }
                sb.append("  </div>\n");
            }

            // Active Threats Section
            if (threats != null && !threats.isEmpty()) {
                sb.append("  <h2>Detected Security Threats</h2>\n")
                  .append("  <table>\n")
                  .append("    <thead><tr><th>Type</th><th>Severity</th><th>Source IP</th><th>Status</th><th>Occurrences</th><th>Description</th></tr></thead>\n")
                  .append("    <tbody>\n");
                for (Threat t : threats) {
                    String badgeClass = switch (t.getLevel()) {
                        case CRITICAL -> "badge-crit";
                        case HIGH -> "badge-high";
                        case MEDIUM -> "badge-med";
                        default -> "badge-low";
                    };
                    sb.append("      <tr>\n")
                      .append("        <td><strong>").append(escapeHtml(t.getType().name())).append("</strong></td>\n")
                      .append("        <td><span class=\"badge ").append(badgeClass).append("\">").append(t.getLevel()).append("</span></td>\n")
                      .append("        <td><code>").append(escapeHtml(t.getSourceIp())).append("</code></td>\n")
                      .append("        <td>").append(t.getStatus()).append("</td>\n")
                      .append("        <td>").append(t.getOccurrences()).append("</td>\n")
                      .append("        <td>").append(escapeHtml(t.getDescription())).append("</td>\n")
                      .append("      </tr>\n");
                }
                sb.append("    </tbody>\n  </table>\n");
            }

            // Top Host Assets
            if (topHosts != null && !topHosts.isEmpty()) {
                sb.append("  <h2>Key Network Assets</h2>\n")
                  .append("  <table>\n")
                  .append("    <thead><tr><th>Device IP</th><th>Hostname</th><th>Operating System</th><th>Vendor</th><th>Evidence Strength</th><th>Total Traffic</th></tr></thead>\n")
                  .append("    <tbody>\n");
                for (HostStat h : topHosts) {
                    sb.append("      <tr>\n")
                      .append("        <td><code>").append(escapeHtml(h.getIp())).append("</code></td>\n")
                      .append("        <td>").append(escapeHtml(h.getHostname())).append("</td>\n")
                      .append("        <td>").append(escapeHtml(h.getOperatingSystem())).append("</td>\n")
                      .append("        <td>").append(escapeHtml(h.getVendor())).append("</td>\n")
                      .append("        <td>").append(escapeHtml(h.getConfidenceString())).append("</td>\n")
                      .append("        <td>").append(formatBytes(h.getTotalBytes())).append("</td>\n")
                      .append("      </tr>\n");
                }
                sb.append("    </tbody>\n  </table>\n");
            }

            sb.append("  <div class=\"footer\">Confidential — TRACIX Automated Security Analysis</div>\n")
              .append("</div>\n</body>\n</html>\n");

            writer.write(sb.toString());
            logger.info("Successfully exported executive HTML report: {}", filePath);
        } catch (IOException e) {
            logger.error("Failed to export HTML executive report to {}: {}", filePath, e.getMessage(), e);
        }
    }

    static String escapeCsv(String val) {
        if (val == null) return "";
        String sanitized = val;
        if (!sanitized.isEmpty() && !"-".equals(sanitized)) {
            char first = sanitized.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                sanitized = "'" + sanitized;
            }
        }
        return sanitized.replace("\"", "\"\"");
    }

    private static String escapeHtml(String val) {
        if (val == null) return "";
        return val.replace("&", "&amp;")
                  .replace("<", "&lt;")
                  .replace(">", "&gt;")
                  .replace("\"", "&quot;")
                  .replace("'", "&#39;");
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }
}
