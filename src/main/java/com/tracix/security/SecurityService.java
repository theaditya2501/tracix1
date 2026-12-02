package com.tracix.security;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.detectors.*;

import java.util.List;

public class SecurityService {

    private final ThreatEngine threatEngine;

    // Detectors
    private final PortScanDetector portScanDetector;
    private final SynFloodDetector synFloodDetector;
    private final ArpSpoofDetector arpSpoofDetector;
    private final DnsSpoofDetector dnsSpoofDetector;
    private final HttpWarningDetector httpWarningDetector;
    private final WeakTlsDetector weakTlsDetector;
    private final DataExfiltrationDetector dataExfiltrationDetector;
    private final BeaconDetector beaconDetector;
    private final MitmDetector mitmDetector;
    private final RogueDeviceDetector rogueDeviceDetector;
    private final BaselineAnomalyDetector baselineAnomalyDetector;

    public SecurityService() {
        this(new ThreatEngine());
    }

    public SecurityService(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine != null ? threatEngine : new ThreatEngine();
        this.portScanDetector = new PortScanDetector(this.threatEngine);
        this.synFloodDetector = new SynFloodDetector(this.threatEngine);
        this.arpSpoofDetector = new ArpSpoofDetector(this.threatEngine);
        this.dnsSpoofDetector = new DnsSpoofDetector(this.threatEngine);
        this.httpWarningDetector = new HttpWarningDetector(this.threatEngine);
        this.weakTlsDetector = new WeakTlsDetector(this.threatEngine);
        this.dataExfiltrationDetector = new DataExfiltrationDetector(this.threatEngine);
        this.beaconDetector = new BeaconDetector(this.threatEngine);
        this.mitmDetector = new MitmDetector(this.threatEngine);
        this.rogueDeviceDetector = new RogueDeviceDetector(this.threatEngine);
        this.baselineAnomalyDetector = new BaselineAnomalyDetector(this.threatEngine);
    }

    private final java.util.concurrent.atomic.AtomicLong totalProcessedPackets = new java.util.concurrent.atomic.AtomicLong();

    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null) return;
        totalProcessedPackets.incrementAndGet();

        // Isolate detector failures so one malformed packet cannot suppress later engines.
        processSafely(portScanDetector, packet, activeConnections);
        processSafely(synFloodDetector, packet, activeConnections);
        processSafely(arpSpoofDetector, packet, activeConnections);
        processSafely(dnsSpoofDetector, packet, activeConnections);
        processSafely(httpWarningDetector, packet, activeConnections);
        processSafely(weakTlsDetector, packet, activeConnections);
        processSafely(dataExfiltrationDetector, packet, activeConnections);
        processSafely(beaconDetector, packet, activeConnections);
        processSafely(mitmDetector, packet, activeConnections);
        processSafely(rogueDeviceDetector, packet, activeConnections);
        processSafely(baselineAnomalyDetector, packet, activeConnections);
    }

    private void processSafely(RuleEngine detector, CapturedPacket packet, List<Connection> activeConnections) {
        try {
            detector.processPacket(packet, activeConnections);
        } catch (RuntimeException e) {
            org.slf4j.LoggerFactory.getLogger(SecurityService.class).warn(
                    "{} failed on packet {}; remaining detectors will continue: {}",
                    detector.getClass().getSimpleName(), packet.getNumber(), e.getMessage());
        }
    }

    public List<Threat> getActiveThreats() {
        return threatEngine.getActiveThreats();
    }

    public SecurityRiskReport getRiskReport() {
        return RiskEngine.calculateRisk(threatEngine.getActiveThreats(), totalProcessedPackets.get());
    }

    public long getTotalProcessedPackets() {
        return totalProcessedPackets.get();
    }

    public void setThreatStatus(Threat threat, ThreatStatus status) {
        threatEngine.setThreatStatus(threat, status);
    }

    public void resolveThreat(Threat threat) {
        threatEngine.resolveThreat(threat);
    }

    public void whitelistIp(String ip) {
        threatEngine.whitelistIp(ip);
    }

    public void whitelistIp(String ip, String hostname, String reason) {
        threatEngine.whitelistIp(ip, hostname, reason);
    }

    public void whitelistIpTemporary(String ip, String hostname, String reason, long durationSeconds) {
        threatEngine.whitelistIpTemporary(ip, hostname, reason, durationSeconds);
    }

    public void removeWhitelistIp(String ip) {
        threatEngine.removeWhitelistIp(ip);
    }

    public boolean isWhitelisted(String ip) {
        return threatEngine.isWhitelisted(ip);
    }

    public WhitelistManager getWhitelistManager() {
        return threatEngine.getWhitelistManager();
    }

    public ThreatEngine getThreatEngine() {
        return threatEngine;
    }

    public void clear() {
        totalProcessedPackets.set(0);
        threatEngine.clear();
        portScanDetector.clear();
        synFloodDetector.clear();
        arpSpoofDetector.clear();
        dnsSpoofDetector.clear();
        httpWarningDetector.clear();
        weakTlsDetector.clear();
        dataExfiltrationDetector.clear();
        beaconDetector.clear();
        mitmDetector.clear();
        rogueDeviceDetector.clear();
        baselineAnomalyDetector.clear();
    }
}
