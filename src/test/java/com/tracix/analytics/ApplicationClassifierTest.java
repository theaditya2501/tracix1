package com.tracix.analytics;

import com.tracix.analytics.app.AppInfo;
import com.tracix.analytics.app.ApplicationClassifier;
import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class ApplicationClassifierTest {
    private CapturedPacket tcpPacket(int destinationPort, String payload) throws Exception {
        Inet4Address source = (Inet4Address) InetAddress.getByName("192.168.1.10");
        Inet4Address destination = (Inet4Address) InetAddress.getByName("192.168.1.20");
        byte[] payloadBytes = payload.getBytes(StandardCharsets.US_ASCII);

        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 49152))
                .dstPort(TcpPort.getInstance((short) destinationPort))
                .srcAddr(source)
                .dstAddr(destination)
                .sequenceNumber(1)
                .acknowledgmentNumber(0)
                .syn(payloadBytes.length == 0)
                .ack(false)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(payloadBytes));

        IpV4Packet.Builder ipv4 = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64)
                .protocol(IpNumber.TCP)
                .srcAddr(source)
                .dstAddr(destination)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp);
        Packet raw = ipv4.build();
        return new CapturedPacket(1, "12:00:00", source.getHostAddress(), "49152",
                destination.getHostAddress(), String.valueOf(destinationPort), "TCP", "test",
                raw.length(), raw);
    }


    @Test
    @DisplayName("Classify YouTube and Google Video domains and subdomains")
    void testYouTubeClassification() {
        AppInfo app1 = ApplicationClassifier.classifyDomain("youtube.com");
        assertNotNull(app1);
        assertEquals("YouTube", app1.getName());
        assertEquals("Streaming Video", app1.getCategory());
        assertEquals("#EF4444", app1.getColorHex());
        assertEquals("YT", app1.getMonogram());

        AppInfo app2 = ApplicationClassifier.classifyDomain("www.youtube.com");
        assertNotNull(app2);
        assertEquals("YouTube", app2.getName());

        AppInfo app3 = ApplicationClassifier.classifyDomain("rr2---sn-4g5edn67.googlevideo.com");
        assertNotNull(app3);
        assertEquals("YouTube", app3.getName());

        AppInfo app4 = ApplicationClassifier.classifyDomain("i.ytimg.com");
        assertNotNull(app4);
        assertEquals("YouTube", app4.getName());
    }

    @Test
    @DisplayName("Classify Netflix streaming domains")
    void testNetflixClassification() {
        AppInfo app = ApplicationClassifier.classifyDomain("netflix.com");
        assertNotNull(app);
        assertEquals("Netflix", app.getName());
        assertEquals("Streaming Video", app.getCategory());

        AppInfo cdn = ApplicationClassifier.classifyDomain("ipv4-c001-ams001-ix.1.oca.nflxvideo.net");
        assertNotNull(cdn);
        assertEquals("Netflix", cdn.getName());
    }

    @Test
    @DisplayName("Classify Discord chat and gateway domains")
    void testDiscordClassification() {
        AppInfo app = ApplicationClassifier.classifyDomain("discord.com");
        assertNotNull(app);
        assertEquals("Discord", app.getName());
        assertEquals("Chat & VoIP", app.getCategory());

        AppInfo gateway = ApplicationClassifier.classifyDomain("gateway.discord.gg");
        assertNotNull(gateway);
        assertEquals("Discord", gateway.getName());
    }

    @Test
    @DisplayName("Classify Spotify audio streaming domains")
    void testSpotifyClassification() {
        AppInfo app = ApplicationClassifier.classifyDomain("spotify.com");
        assertNotNull(app);
        assertEquals("Spotify", app.getName());
        assertEquals("Music & Audio", app.getCategory());

        AppInfo cdn = ApplicationClassifier.classifyDomain("audio-ak.spotify.com");
        assertNotNull(cdn);
        assertEquals("Spotify", cdn.getName());
    }

    @Test
    @DisplayName("Classify GitHub and developer tooling domains")
    void testDeveloperDomains() {
        AppInfo gh = ApplicationClassifier.classifyDomain("github.com");
        assertNotNull(gh);
        assertEquals("GitHub", gh.getName());
        assertEquals("Developer Tools", gh.getCategory());

        AppInfo raw = ApplicationClassifier.classifyDomain("raw.githubusercontent.com");
        assertNotNull(raw);
        assertEquals("GitHub", raw.getName());

        AppInfo npm = ApplicationClassifier.classifyDomain("registry.npmjs.org");
        assertNotNull(npm);
        assertEquals("npm Registry", npm.getName());

        AppInfo docker = ApplicationClassifier.classifyDomain("registry-1.docker.io");
        assertNotNull(docker);
        assertEquals("Docker", docker.getName());
    }

    @Test
    @DisplayName("Classify Steam and gaming platforms")
    void testGamingPlatforms() {
        AppInfo steam = ApplicationClassifier.classifyDomain("steamcommunity.com");
        assertNotNull(steam);
        assertEquals("Steam", steam.getName());
        assertEquals("Gaming", steam.getCategory());

        AppInfo cdn = ApplicationClassifier.classifyDomain("client-download.steampowered.com");
        assertNotNull(cdn);
        assertEquals("Steam", cdn.getName());

        AppInfo epic = ApplicationClassifier.classifyDomain("epicgames.com");
        assertNotNull(epic);
        assertEquals("Epic Games", epic.getName());
    }

    @Test
    @DisplayName("Classify AI & LLM platforms (ChatGPT, Gemini, Claude)")
    void testAiPlatforms() {
        AppInfo gpt = ApplicationClassifier.classifyDomain("chatgpt.com");
        assertNotNull(gpt);
        assertEquals("ChatGPT / OpenAI", gpt.getName());
        assertEquals("AI & LLMs", gpt.getCategory());

        AppInfo oai = ApplicationClassifier.classifyDomain("api.openai.com");
        assertNotNull(oai);
        assertEquals("ChatGPT / OpenAI", oai.getName());

        AppInfo claude = ApplicationClassifier.classifyDomain("claude.ai");
        assertNotNull(claude);
        assertEquals("Claude AI", claude.getName());

        AppInfo gemini = ApplicationClassifier.classifyDomain("gemini.google.com");
        assertNotNull(gemini);
        assertEquals("Google Gemini", gemini.getName());
    }

    @Test
    @DisplayName("Classify Meetings and VoIP (Zoom, Teams, Meet)")
    void testMeetingsAndVoip() {
        AppInfo zoom = ApplicationClassifier.classifyDomain("us05web.zoom.us");
        assertNotNull(zoom);
        assertEquals("Zoom", zoom.getName());
        assertEquals("Meetings & VoIP", zoom.getCategory());

        AppInfo teams = ApplicationClassifier.classifyDomain("teams.microsoft.com");
        assertNotNull(teams);
        assertEquals("Microsoft Teams", teams.getName());

        AppInfo wa = ApplicationClassifier.classifyDomain("web.whatsapp.com");
        assertNotNull(wa);
        assertEquals("WhatsApp", wa.getName());
    }

    @Test
    @DisplayName("Infer granular behavioral activity for YouTube")
    void testYouTubeActivityInference() {
        AppInfo yt = ApplicationClassifier.YOUTUBE;

        // Low bandwidth -> Browsing
        String browse = yt.inferActivity(5_000, 50_000, 10);
        assertEquals("Browsing YouTube", browse);

        // High download volume -> HD Video Stream
        String stream = yt.inferActivity(50_000, 5_000_000, 15);
        assertEquals("Watching YouTube (HD Video Stream)", stream);
    }

    @Test
    @DisplayName("Infer granular behavioral activity for Netflix")
    void testNetflixActivityInference() {
        AppInfo netflix = ApplicationClassifier.NETFLIX;

        String browse = netflix.inferActivity(1_000, 20_000, 5);
        assertEquals("Browsing Netflix", browse);

        String stream = netflix.inferActivity(20_000, 10_000_000, 20);
        assertEquals("Streaming Netflix (Video Playback)", stream);
    }

    @Test
    @DisplayName("Infer granular behavioral activity for Discord (VoIP vs Chat)")
    void testDiscordActivityInference() {
        AppInfo discord = ApplicationClassifier.DISCORD;

        // Chat message (low bidirectional bandwidth)
        String chat = discord.inferActivity(2_000, 5_000, 30);
        assertEquals("Discord Chat & Messaging", chat);

        // Active voice call (bidirectional sustained stream)
        String voice = discord.inferActivity(500_000, 600_000, 20);
        assertEquals("Discord Voice Call (Active VoIP)", voice);
    }

    @Test
    @DisplayName("Infer granular behavioral activity for GitHub (Push vs Clone vs Browse)")
    void testGitHubActivityInference() {
        AppInfo gh = ApplicationClassifier.GITHUB;

        // Browse
        String browse = gh.inferActivity(10_000, 50_000, 10);
        assertEquals("Browsing GitHub", browse);

        // Git Push (large upload)
        String push = gh.inferActivity(2_000_000, 50_000, 10);
        assertEquals("Git Push / Code Upload", push);

        // Git Clone (large download)
        String clone = gh.inferActivity(50_000, 5_000_000, 10);
        assertEquals("Git Clone / Repository Pull", clone);
    }

    @Test
    @DisplayName("Infer granular behavioral activity for Steam (Download vs Gaming)")
    void testSteamActivityInference() {
        AppInfo steam = ApplicationClassifier.STEAM;

        // Store browsing
        String browse = steam.inferActivity(10_000, 50_000, 10);
        assertEquals("Browsing Steam Store / Community", browse);

        // Game Download (> 25MB)
        String download = steam.inferActivity(500_000, 50_000_000, 30);
        assertEquals("Steam Game Download / Update", download);

        // Multiplayer gaming (bidirectional balanced UDP/TCP)
        String gaming = steam.inferActivity(200_000, 300_000, 60);
        assertEquals("Steam Multiplayer Gaming", gaming);
    }

    @Test
    @DisplayName("Classify well-known ports to AppInfo models")
    void testPortClassification() {
        AppInfo dns = ApplicationClassifier.classifyPort(53, "UDP");
        assertNotNull(dns);
        assertEquals("DNS", dns.getName());
        assertEquals("Core Network", dns.getCategory());

        AppInfo mdns = ApplicationClassifier.classifyPort(5353, "UDP");
        assertNotNull(mdns);
        assertEquals("mDNS / Bonjour", mdns.getName());

        AppInfo upnp = ApplicationClassifier.classifyPort(1900, "UDP");
        assertNotNull(upnp);
        assertEquals("SSDP / UPnP", upnp.getName());

        AppInfo ssh = ApplicationClassifier.classifyPort(22, "TCP");
        assertNotNull(ssh);
        assertEquals("SSH Remote Shell", ssh.getName());

        AppInfo wg = ApplicationClassifier.classifyPort(51820, "UDP");
        assertNotNull(wg);
        assertEquals("WireGuard VPN", wg.getName());
    }

    @Test
    @DisplayName("AppInfo fallback and null-safety")
    void testAppInfoNullSafety() {
        AppInfo unknown = ApplicationClassifier.classifyDomain("unknown-random-domain-xyz.local");
        assertNull(unknown);

        assertNull(ApplicationClassifier.classifyDomain(null));
        assertNull(ApplicationClassifier.classifyDomain(""));
        assertNull(ApplicationClassifier.classifyDomain("   "));
    }

    @Test
    @DisplayName("Classify IP camera cloud domains and platforms")
    void testCameraCloudClassification() {
        AppInfo hik = ApplicationClassifier.classifyDomain("dev.hik-connect.com");
        assertNotNull(hik);
        assertEquals("Hikvision / EZVIZ", hik.getName());
        assertEquals("Cameras & IoT", hik.getCategory());

        AppInfo dh = ApplicationClassifier.classifyDomain("device.dahuacloud.com");
        assertNotNull(dh);
        assertEquals("Dahua / Imou", dh.getName());

        AppInfo tapo = ApplicationClassifier.classifyDomain("aps1-device-api.tplinknbu.com");
        assertNotNull(tapo);
        assertEquals("TP-Link Tapo Camera", tapo.getName());

        AppInfo wyze = ApplicationClassifier.classifyDomain("api.wyzecam.com");
        assertNotNull(wyze);
        assertEquals("Wyze Camera", wyze.getName());

        AppInfo ring = ApplicationClassifier.classifyDomain("prd.ring.com");
        assertNotNull(ring);
        assertEquals("Ring / Blink", ring.getName());

        AppInfo reo = ApplicationClassifier.classifyDomain("push.reolink.com");
        assertNotNull(reo);
        assertEquals("Reolink Camera", reo.getName());

        AppInfo tuya = ApplicationClassifier.classifyDomain("a1.tuyaeu.com");
        assertNotNull(tuya);
        assertEquals("Tuya Smart IoT / Cam", tuya.getName());
    }

    @Test
    @DisplayName("Classify camera streaming and discovery ports")
    void testCameraPorts() {
        AppInfo rtsp = ApplicationClassifier.classifyPort(554, "TCP");
        assertNotNull(rtsp);
        assertEquals("RTSP Camera Stream", rtsp.getName());
        assertEquals("Cameras & IoT", rtsp.getCategory());

        AppInfo onvif = ApplicationClassifier.classifyPort(3702, "UDP");
        assertNotNull(onvif);
        assertEquals("ONVIF Camera Discovery", onvif.getName());
        assertEquals("Cameras & IoT", onvif.getCategory());

        AppInfo rtmp = ApplicationClassifier.classifyPort(1935, "TCP");
        assertNotNull(rtmp);
        assertEquals("RTMP Video Stream", rtmp.getName());

        AppInfo camMgmt = ApplicationClassifier.classifyPort(8000, "TCP");
        assertNotNull(camMgmt);
        assertEquals("Camera Management / DVR", camMgmt.getName());
    }

    @Test
    @DisplayName("A bare TCP probe to the RTSP port is not classified as camera traffic")
    void testBareRtspPortProbeIsNotCameraTraffic() throws Exception {
        CapturedPacket probe = tcpPacket(554, "");
        assertNull(ApplicationClassifier.classifyPacket(probe));

        CapturedPacket rtspResponse = tcpPacket(554, "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        AppInfo app = ApplicationClassifier.classifyPacket(rtspResponse);
        assertNotNull(app);
        assertEquals("RTSP Camera Stream", app.getName());
    }

    @Test
    @DisplayName("Infer RTSP and IP Camera behavioral activities")
    void testCameraActivityInference() {
        AppInfo rtsp = ApplicationClassifier.RTSP_STREAM;
        String setup = rtsp.inferActivity(1_000, 5_000, 10);
        assertEquals("RTSP Stream Setup / Control Session", setup);

        String stream = rtsp.inferActivity(10_000, 5_000_000, 30);
        assertEquals("Live IP Camera Video Streaming (RTSP)", stream);

        AppInfo tapo = ApplicationClassifier.TAPO_CAM;
        String heartbeat = tapo.inferActivity(2_000, 4_000, 60);
        assertEquals("Camera Heartbeat / P2P Keepalive", heartbeat);

        String liveFeed = tapo.inferActivity(50_000, 3_000_000, 15);
        assertEquals("Camera Live View / Cloud Recording", liveFeed);
    }
}
