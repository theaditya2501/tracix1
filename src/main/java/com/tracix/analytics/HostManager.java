package com.tracix.analytics;

import com.tracix.analytics.os.OSIdentifier;
import com.tracix.model.CapturedPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

public class HostManager {
    private static final Logger logger = LoggerFactory.getLogger(HostManager.class);

    private final ConcurrentHashMap<String, HostStat> hosts = new ConcurrentHashMap<>();
    private final OSIdentifier osIdentifier = new OSIdentifier();

    private record MacBinding(String ip, long lastEvidenceMillis) {}
    private static final long MAC_MERGE_EXPIRY_MS = 30 * 60 * 1000L; // 30 minutes

    // Item 6: O(1) MAC to IP mapping index for instantaneous host correlation
    private final ConcurrentHashMap<String, MacBinding> macToPrimaryIp = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> verifiedIpMacEvidence = new ConcurrentHashMap<>();
    private final AtomicLong processedPackets = new AtomicLong();
    private final AtomicLong deviceAttributedPackets = new AtomicLong();
    private volatile String gatewayIp;

    public static final int MAX_HOSTS = 2_000;

    public void processPacket(CapturedPacket packet) {
        if (packet == null) return;

        String srcIp = packet.getSource();
        String dstIp = packet.getDestination();
        int bytes = packet.getLength();
        String protocol = packet.getProtocol();
        long packetTime = packet.getTimestamp() != null
                ? packet.getTimestamp().toEpochMilli() : System.currentTimeMillis();
        processedPackets.incrementAndGet();

        boolean sourceIsDevice = com.tracix.utils.NetworkUtils.isPhysicalHostIp(srcIp);
        boolean destinationIsDevice = com.tracix.utils.NetworkUtils.isPhysicalHostIp(dstIp);
        if (sourceIsDevice || destinationIsDevice) {
            // Count the frame once even when two local devices are endpoints.
            deviceAttributedPackets.incrementAndGet();
        }

        if (hosts.size() >= MAX_HOSTS) {
            enforceHostCapacity();
        }

        boolean hasArpOrDhcp = hasArpOrDhcpEvidence(packet, protocol);

        if (sourceIsDevice) {
            HostStat srcHost = hosts.computeIfAbsent(srcIp, ip -> {
                logger.debug("Discovered new local device: {}", ip);
                return new HostStat(ip, packetTime);
            });
            srcHost.addUpload(bytes, protocol, packetTime);
            osIdentifier.processPacket(packet, srcHost);
            applyAuthoritativeIdentity(srcHost);
            recordVerifiedMacIfEligible(srcHost, hasArpOrDhcp, packetTime);
            correlateHostByMac(srcHost, packetTime);
        }
        if (destinationIsDevice) {
            HostStat dstHost = hosts.computeIfAbsent(dstIp, ip -> {
                logger.debug("Discovered new local device: {}", ip);
                return new HostStat(ip, packetTime);
            });
            dstHost.addDownload(bytes, protocol, packetTime);
            osIdentifier.processPacket(packet, dstHost);
            applyAuthoritativeIdentity(dstHost);
            recordVerifiedMacIfEligible(dstHost, hasArpOrDhcp, packetTime);
            correlateHostByMac(dstHost, packetTime);
        }
    }

    public synchronized void setGatewayIp(String gatewayIp) {
        String previousGateway = this.gatewayIp;
        this.gatewayIp = gatewayIp == null ? null : gatewayIp.trim();
        if (previousGateway != null && !previousGateway.equalsIgnoreCase(String.valueOf(this.gatewayIp))) {
            HostStat previous = hosts.get(previousGateway);
            if (previous != null) previous.clearDefaultGateway();
        }
        if (this.gatewayIp == null || this.gatewayIp.isBlank()) return;
        HostStat existing = hosts.get(this.gatewayIp);
        if (existing != null) applyAuthoritativeIdentity(existing);
    }

    private void applyAuthoritativeIdentity(HostStat host) {
        if (host == null) return;
        if (gatewayIp != null && gatewayIp.equalsIgnoreCase(host.getIp())) host.markAsDefaultGateway();
        DeviceAliasStore.apply(host);
    }

    private void enforceHostCapacity() {
        List<HostStat> uniqueHosts = new ArrayList<>(new HashSet<>(hosts.values()));
        if (uniqueHosts.size() >= MAX_HOSTS) {
            com.tracix.utils.LiveSort.sortAscending(uniqueHosts, HostStat::getTotalBytes);
            int toRemove = Math.min(200, uniqueHosts.size());
            for (int i = 0; i < toRemove; i++) {
                HostStat removed = uniqueHosts.get(i);
                hosts.entrySet().removeIf(entry -> entry.getValue() == removed);
                if (removed.getMacAddress() != null) {
                    macToPrimaryIp.remove(removed.getMacAddress().toUpperCase(Locale.ROOT));
                }
            }
        }
    }

    private static boolean hasArpOrDhcpEvidence(CapturedPacket packet, String protocol) {
        if ("ARP".equalsIgnoreCase(protocol) || "DHCP".equalsIgnoreCase(protocol)) return true;
        String sp = packet.getSourcePort();
        String dp = packet.getDestinationPort();
        if ("67".equals(sp) || "68".equals(sp) || "67".equals(dp) || "68".equals(dp)) return true;
        org.pcap4j.packet.Packet raw = packet.getRawPacket();
        return raw != null && raw.contains(org.pcap4j.packet.ArpPacket.class);
    }

    private void recordVerifiedMacIfEligible(HostStat host, boolean hasArpOrDhcp, long packetTime) {
        if (host == null || !hasArpOrDhcp) return;
        if (!com.tracix.utils.NetworkUtils.isLocalIp(host.getIp())) return;
        String mac = host.getMacAddress();
        if (mac == null || mac.equals("-") || mac.isEmpty()) return;
        verifiedIpMacEvidence.put(host.getIp() + "|" + mac.toUpperCase(Locale.ROOT), packetTime);
    }

    // Item 6: O(1) lookup plus canonical record merge. A device with IPv4,
    // global IPv6 and link-local IPv6 addresses is exposed as one HostStat.
    private synchronized HostStat correlateHostByMac(HostStat currentHost, long packetTime) {
        if (!com.tracix.utils.NetworkUtils.isLocalIp(currentHost.getIp())) return currentHost;
        String mac = currentHost.getMacAddress();
        if (mac == null || mac.equals("-") || mac.isEmpty()) return currentHost;

        String cleanMac = mac.toUpperCase(Locale.ROOT);
        Long evidenceTime = verifiedIpMacEvidence.get(currentHost.getIp() + "|" + cleanMac);
        if (evidenceTime == null || (packetTime - evidenceTime) > MAC_MERGE_EXPIRY_MS) {
            return currentHost;
        }

        MacBinding existing = macToPrimaryIp.get(cleanMac);
        if (existing == null || (packetTime - existing.lastEvidenceMillis()) > MAC_MERGE_EXPIRY_MS) {
            macToPrimaryIp.put(cleanMac, new MacBinding(currentHost.getIp(), packetTime));
            return currentHost;
        }

        String primaryIp = existing.ip();
        if (primaryIp != null && !primaryIp.equals(currentHost.getIp())) {
            HostStat counterpart = hosts.get(primaryIp);
            if (counterpart != null && counterpart != currentHost) {
                HostStat canonical = chooseCanonicalHost(counterpart, currentHost);
                HostStat duplicate = canonical == counterpart ? currentHost : counterpart;

                canonical.addObservedAddress(duplicate.getIp());
                duplicate.addObservedAddress(canonical.getIp());
                canonical.mergeFrom(duplicate);

                // Redirect every known address of the duplicate to the one
                // canonical object. Existing callers can still resolve by IP.
                hosts.replaceAll((ip, host) -> host == duplicate ? canonical : host);
                for (String address : canonical.getObservedAddresses()) {
                    hosts.put(address, canonical);
                }
                hosts.put(currentHost.getIp(), canonical);
                macToPrimaryIp.put(cleanMac, new MacBinding(canonical.getIp(), packetTime));
                return canonical;
            }
        }
        macToPrimaryIp.put(cleanMac, new MacBinding(primaryIp, packetTime));
        return currentHost;
    }

    private static HostStat chooseCanonicalHost(HostStat existing, HostStat candidate) {
        boolean existingIpv4 = !existing.getIp().contains(":");
        boolean candidateIpv4 = !candidate.getIp().contains(":");
        if (existingIpv4 != candidateIpv4) return candidateIpv4 ? candidate : existing;
        if (candidate.hasMeaningfulHostname() && !existing.hasMeaningfulHostname()) return candidate;
        return existing;
    }

    private void syncHostAttributes(HostStat a, HostStat b) {
        // Propagate OS if one is known and the other is still detecting
        if (!b.getOperatingSystem().equals("Detecting...") && a.getOperatingSystem().equals("Detecting...")) {
            a.setOperatingSystem(b.getOperatingSystem(), b.getOsConfidence(), b.getOsDetails(), b.getDetectionMethod());
            a.setOsConfidencePercent(b.getOsConfidencePercent());
            a.setDeviceType(b.getDeviceType());
        } else if (!a.getOperatingSystem().equals("Detecting...") && b.getOperatingSystem().equals("Detecting...")) {
            b.setOperatingSystem(a.getOperatingSystem(), a.getOsConfidence(), a.getOsDetails(), a.getDetectionMethod());
            b.setOsConfidencePercent(a.getOsConfidencePercent());
            b.setDeviceType(a.getDeviceType());
        }

        // Propagate Hostname
        if (!b.getHostname().equals("-") && a.getHostname().equals("-")) {
            a.setHostname(b.getHostname());
        } else if (!a.getHostname().equals("-") && b.getHostname().equals("-")) {
            b.setHostname(a.getHostname());
        }

        // Propagate Vendor
        if (!b.getVendor().equals("Unknown") && a.getVendor().equals("Unknown")) {
            a.setVendor(b.getVendor());
        } else if (!a.getVendor().equals("Unknown") && b.getVendor().equals("Unknown")) {
            b.setVendor(a.getVendor());
        }

        // Propagate TLS Fingerprint
        if (!b.getTlsFingerprint().equals("-") && a.getTlsFingerprint().equals("-")) {
            a.setTlsFingerprint(b.getTlsFingerprint());
            a.setClientFamily(b.getClientFamily());
        } else if (!a.getTlsFingerprint().equals("-") && b.getTlsFingerprint().equals("-")) {
            b.setTlsFingerprint(a.getTlsFingerprint());
            b.setClientFamily(a.getClientFamily());
        }

        // Propagate the best known commercial identity.
        if ("-".equals(a.getDeviceBrand()) && !"-".equals(b.getDeviceBrand())) a.setDeviceBrand(b.getDeviceBrand());
        if ("-".equals(b.getDeviceBrand()) && !"-".equals(a.getDeviceBrand())) b.setDeviceBrand(a.getDeviceBrand());
        if ("-".equals(a.getDeviceModel()) && !"-".equals(b.getDeviceModel())) a.setDeviceModel(b.getDeviceModel());
        if ("-".equals(b.getDeviceModel()) && !"-".equals(a.getDeviceModel())) b.setDeviceModel(a.getDeviceModel());

        for (String address : b.getObservedAddresses()) a.addObservedAddress(address);
        for (String address : a.getObservedAddresses()) b.addObservedAddress(address);
    }

    public boolean isLocalIp(String ip) {
        return com.tracix.utils.NetworkUtils.isLocalIp(ip);
    }

    public List<HostStat> getActiveHosts() {
        List<HostStat> hostList = new ArrayList<>(new HashSet<>(hosts.values()));
        // Filter out phantom unconfirmed IPs that only received an outbound sweep probe and never transmitted or responded
        hostList.removeIf(h -> !h.isConfirmed() && h.getUploadBytes() == 0 &&
                (h.getMacAddress() == null || h.getMacAddress().equals("-") || h.getMacAddress().isEmpty()));
        // Sort by total bandwidth descending
        com.tracix.utils.LiveSort.sortDescending(hostList, HostStat::getTotalBytes);
        return hostList;
    }

    public HostStat getHost(String ip) {
        return hosts.get(ip);
    }

    public OSIdentifier getOsIdentifier() {
        return osIdentifier;
    }

    public void clear() {
        hosts.clear();
        macToPrimaryIp.clear();
        verifiedIpMacEvidence.clear();
        processedPackets.set(0);
        deviceAttributedPackets.set(0);
        gatewayIp = null;
    }

    public long getProcessedPacketCount() {
        return processedPackets.get();
    }

    public long getDeviceAttributedPacketCount() {
        return deviceAttributedPackets.get();
    }
}
