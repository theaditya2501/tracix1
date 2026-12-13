package com.tracix.analytics.app;

import com.tracix.model.CapturedPacket;
import com.tracix.parser.inspector.TLSInspector;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Enterprise Application Classification Engine.
 * Identifies 60+ modern applications, cloud services, and protocols using deep packet payload inspection,
 * TLS Server Name Indication (SNI), HTTP Host headers, DNS telemetry, and transport ports.
 */
public class ApplicationClassifier {

    // Common Predefined Applications
    public static final AppInfo YOUTUBE = new AppInfo("YouTube", "Streaming Video", "#EF4444", "YT");
    public static final AppInfo NETFLIX = new AppInfo("Netflix", "Streaming Video", "#E50914", "NF");
    public static final AppInfo DISNEY_PLUS = new AppInfo("Disney+", "Streaming Video", "#113CCF", "D+");
    public static final AppInfo PRIME_VIDEO = new AppInfo("Amazon Prime Video", "Streaming Video", "#00A8E1", "PV");
    public static final AppInfo TWITCH = new AppInfo("Twitch", "Streaming Video", "#9146FF", "TW");
    public static final AppInfo TIKTOK = new AppInfo("TikTok", "Streaming Video", "#EE1D52", "TK");
    public static final AppInfo SPOTIFY = new AppInfo("Spotify", "Music & Audio", "#1DB954", "SP");
    public static final AppInfo APPLE_MUSIC = new AppInfo("Apple Music", "Music & Audio", "#FA2D48", "AM");
    public static final AppInfo SOUNDCLOUD = new AppInfo("SoundCloud", "Music & Audio", "#FF5500", "SC");

    public static final AppInfo DISCORD = new AppInfo("Discord", "Chat & VoIP", "#5865F2", "DC");
    public static final AppInfo WHATSAPP = new AppInfo("WhatsApp", "Chat & VoIP", "#25D366", "WA");
    public static final AppInfo TELEGRAM = new AppInfo("Telegram", "Chat & VoIP", "#229ED9", "TG");
    public static final AppInfo ZOOM = new AppInfo("Zoom", "Meetings & VoIP", "#2D8CFF", "ZM");
    public static final AppInfo TEAMS = new AppInfo("Microsoft Teams", "Meetings & VoIP", "#5059C9", "TM");
    public static final AppInfo GOOGLE_MEET = new AppInfo("Google Meet", "Meetings & VoIP", "#00897B", "GM");
    public static final AppInfo SLACK = new AppInfo("Slack", "Chat & Collaboration", "#4A154B", "SK");

    public static final AppInfo CHATGPT = new AppInfo("ChatGPT / OpenAI", "AI & LLMs", "#10A37F", "GPT");
    public static final AppInfo GEMINI = new AppInfo("Google Gemini", "AI & LLMs", "#4285F4", "GEM");
    public static final AppInfo CLAUDE = new AppInfo("Claude AI", "AI & LLMs", "#D97706", "CL");
    public static final AppInfo COPILOT = new AppInfo("Microsoft Copilot", "AI & LLMs", "#0284C7", "COP");
    public static final AppInfo PERPLEXITY = new AppInfo("Perplexity AI", "AI & LLMs", "#20B2AA", "PPL");

    public static final AppInfo GITHUB = new AppInfo("GitHub", "Developer Tools", "#F8FAFC", "GH");
    public static final AppInfo GITLAB = new AppInfo("GitLab", "Developer Tools", "#FC6D26", "GL");
    public static final AppInfo DOCKER = new AppInfo("Docker", "Developer Tools", "#0DB7ED", "DK");
    public static final AppInfo NPM = new AppInfo("npm Registry", "Developer Tools", "#CB3837", "NPM");
    public static final AppInfo PYPI = new AppInfo("Python PyPI", "Developer Tools", "#3776AB", "PY");
    public static final AppInfo STACKOVERFLOW = new AppInfo("Stack Overflow", "Developer Tools", "#F48024", "SO");

    public static final AppInfo STEAM = new AppInfo("Steam", "Gaming", "#1B2838", "ST");
    public static final AppInfo EPIC_GAMES = new AppInfo("Epic Games", "Gaming", "#313131", "EG");
    public static final AppInfo PLAYSTATION = new AppInfo("PlayStation Network", "Gaming", "#003791", "PS");
    public static final AppInfo XBOX = new AppInfo("Xbox Live", "Gaming", "#107C10", "XB");
    public static final AppInfo ROBLOX = new AppInfo("Roblox", "Gaming", "#E2231A", "RBX");
    public static final AppInfo RIOT_GAMES = new AppInfo("Riot Games (Valorant/LoL)", "Gaming", "#D32936", "RIOT");
    public static final AppInfo BLIZZARD = new AppInfo("Blizzard / Battle.net", "Gaming", "#00AEFF", "BLZ");

    public static final AppInfo GOOGLE_DRIVE = new AppInfo("Google Drive", "Cloud Storage", "#4285F4", "GD");
    public static final AppInfo ONEDRIVE = new AppInfo("OneDrive", "Cloud Storage", "#0078D4", "OD");
    public static final AppInfo DROPBOX = new AppInfo("Dropbox", "Cloud Storage", "#0061FF", "DB");
    public static final AppInfo ICLOUD = new AppInfo("iCloud", "Cloud Storage", "#60A5FA", "ICL");

    public static final AppInfo TWITTER = new AppInfo("X (Twitter)", "Social Media", "#E2E8F0", "X");
    public static final AppInfo INSTAGRAM = new AppInfo("Instagram", "Social Media", "#E4405F", "IG");
    public static final AppInfo FACEBOOK = new AppInfo("Facebook / Meta", "Social Media", "#1877F2", "FB");
    public static final AppInfo REDDIT = new AppInfo("Reddit", "Social Media", "#FF4500", "RD");
    public static final AppInfo LINKEDIN = new AppInfo("LinkedIn", "Social Media", "#0A66C2", "IN");
    public static final AppInfo PINTEREST = new AppInfo("Pinterest", "Social Media", "#BD081C", "PIN");

    public static final AppInfo GOOGLE_SEARCH = new AppInfo("Google Search", "Search & Web", "#4285F4", "GOOG");
    public static final AppInfo BING = new AppInfo("Microsoft Bing", "Search & Web", "#008373", "BING");
    public static final AppInfo AMAZON = new AppInfo("Amazon Shopping", "E-Commerce", "#FF9900", "AZ");
    public static final AppInfo WINDOWS_UPDATE = new AppInfo("Windows Update", "System Services", "#0078D4", "WU");
    public static final AppInfo APPLE_SERVICES = new AppInfo("Apple Services", "System Services", "#94A3B8", "AAPL");
    public static final AppInfo CLOUDFLARE = new AppInfo("Cloudflare", "CDN & Infrastructure", "#F38020", "CF");
    public static final AppInfo AWS = new AppInfo("Amazon Web Services", "Cloud Infrastructure", "#FF9900", "AWS");

    // Smart IP Cameras & IoT Devices
    public static final AppInfo HIKVISION = new AppInfo("Hikvision / EZVIZ", "Cameras & IoT", "#E11D48", "HIK");
    public static final AppInfo DAHUA = new AppInfo("Dahua / Imou", "Cameras & IoT", "#D97706", "DH");
    public static final AppInfo TAPO_CAM = new AppInfo("TP-Link Tapo Camera", "Cameras & IoT", "#059669", "TAPO");
    public static final AppInfo WYZE_CAM = new AppInfo("Wyze Camera", "Cameras & IoT", "#2563EB", "WYZE");
    public static final AppInfo RING_CAM = new AppInfo("Ring / Blink", "Cameras & IoT", "#0284C7", "RING");
    public static final AppInfo REOLINK_CAM = new AppInfo("Reolink Camera", "Cameras & IoT", "#0D9488", "REO");
    public static final AppInfo TUYA_IOT = new AppInfo("Tuya Smart IoT / Cam", "Cameras & IoT", "#F97316", "TUYA");
    public static final AppInfo RTSP_STREAM = new AppInfo("RTSP Camera Stream", "Cameras & IoT", "#10B981", "RTSP");
    public static final AppInfo ONVIF_CAM = new AppInfo("ONVIF Camera Discovery", "Cameras & IoT", "#10B981", "ONV");

    // Fast domain keyword/suffix lookup tables
    private static final Map<String, AppInfo> DOMAIN_EXACT_MAP = new HashMap<>(256);
    private static final List<DomainRule> DOMAIN_RULES = new ArrayList<>(128);

    private record DomainRule(String suffix, AppInfo app) {}

    static {
        // 1. YouTube & Google Video
        register("youtube.com", YOUTUBE);
        register("googlevideo.com", YOUTUBE);
        register("ytimg.com", YOUTUBE);
        register("youtu.be", YOUTUBE);
        register("youtube-nocookie.com", YOUTUBE);

        // 2. Netflix
        register("netflix.com", NETFLIX);
        register("nflxvideo.net", NETFLIX);
        register("nflxext.com", NETFLIX);
        register("nflxso.net", NETFLIX);
        register("netflixdnstest0.com", NETFLIX);

        // 3. Disney+ & Prime Video & Twitch & TikTok
        register("disneyplus.com", DISNEY_PLUS);
        register("bamgrid.com", DISNEY_PLUS);
        register("dssott.com", DISNEY_PLUS);
        register("primevideo.com", PRIME_VIDEO);
        register("aiv-cdn.net", PRIME_VIDEO);
        register("pv-cdn.net", PRIME_VIDEO);
        register("twitch.tv", TWITCH);
        register("ttvnw.net", TWITCH);
        register("jtvnw.net", TWITCH);
        register("tiktok.com", TIKTOK);
        register("tiktokcdn.com", TIKTOK);
        register("byteoversea.com", TIKTOK);
        register("ibytedtos.com", TIKTOK);

        // 4. Music
        register("spotify.com", SPOTIFY);
        register("scdn.co", SPOTIFY);
        register("spoti.fi", SPOTIFY);
        register("audio-ak-spotify-com.akamaized.net", SPOTIFY);
        register("music.apple.com", APPLE_MUSIC);
        register("aod.itunes.apple.com", APPLE_MUSIC);
        register("soundcloud.com", SOUNDCLOUD);
        register("sndcdn.com", SOUNDCLOUD);

        // 5. Chat & VoIP
        register("discord.com", DISCORD);
        register("discord.gg", DISCORD);
        register("discordapp.com", DISCORD);
        register("discordapp.net", DISCORD);
        register("discord.media", DISCORD);
        register("whatsapp.com", WHATSAPP);
        register("whatsapp.net", WHATSAPP);
        register("telegram.org", TELEGRAM);
        register("t.me", TELEGRAM);
        register("telegram.me", TELEGRAM);
        register("zoom.us", ZOOM);
        register("zoomgov.com", ZOOM);
        register("teams.microsoft.com", TEAMS);
        register("teams.live.com", TEAMS);
        register("meet.google.com", GOOGLE_MEET);
        register("slack.com", SLACK);
        register("slack-msgs.com", SLACK);
        register("slack-edge.com", SLACK);

        // 6. AI & LLMs
        register("chatgpt.com", CHATGPT);
        register("openai.com", CHATGPT);
        register("oaistatic.com", CHATGPT);
        register("oaiusercontent.com", CHATGPT);
        register("gemini.google.com", GEMINI);
        register("bard.google.com", GEMINI);
        register("claude.ai", CLAUDE);
        register("anthropic.com", CLAUDE);
        register("copilot.microsoft.com", COPILOT);
        register("perplexity.ai", PERPLEXITY);

        // 7. Developer
        register("github.com", GITHUB);
        register("githubusercontent.com", GITHUB);
        register("githubassets.com", GITHUB);
        register("api.github.com", GITHUB);
        register("gitlab.com", GITLAB);
        register("docker.com", DOCKER);
        register("docker.io", DOCKER);
        register("npmjs.org", NPM);
        register("npmjs.com", NPM);
        register("pypi.org", PYPI);
        register("pythonhosted.org", PYPI);
        register("stackoverflow.com", STACKOVERFLOW);

        // 8. Gaming
        register("steampowered.com", STEAM);
        register("steamcommunity.com", STEAM);
        register("steamcontent.com", STEAM);
        register("steamserver.net", STEAM);
        register("steamgames.com", STEAM);
        register("epicgames.com", EPIC_GAMES);
        register("unrealengine.com", EPIC_GAMES);
        register("playstation.com", PLAYSTATION);
        register("playstation.net", PLAYSTATION);
        register("xboxlive.com", XBOX);
        register("xbox.com", XBOX);
        register("roblox.com", ROBLOX);
        register("rbxcdn.com", ROBLOX);
        register("riotgames.com", RIOT_GAMES);
        register("leagueoflegends.com", RIOT_GAMES);
        register("battle.net", BLIZZARD);
        register("blizzard.com", BLIZZARD);

        // 9. Cloud Storage & Productivity
        register("drive.google.com", GOOGLE_DRIVE);
        register("docs.google.com", GOOGLE_DRIVE);
        register("onedrive.live.com", ONEDRIVE);
        register("sharepoint.com", ONEDRIVE);
        register("dropbox.com", DROPBOX);
        register("dropboxapi.com", DROPBOX);
        register("icloud.com", ICLOUD);

        // 10. Social Media
        register("x.com", TWITTER);
        register("twitter.com", TWITTER);
        register("twimg.com", TWITTER);
        register("t.co", TWITTER);
        register("instagram.com", INSTAGRAM);
        register("cdninstagram.com", INSTAGRAM);
        register("facebook.com", FACEBOOK);
        register("fbcdn.net", FACEBOOK);
        register("meta.com", FACEBOOK);
        register("reddit.com", REDDIT);
        register("redd.it", REDDIT);
        register("redditmedia.com", REDDIT);
        register("linkedin.com", LINKEDIN);
        register("licdn.com", LINKEDIN);
        register("pinterest.com", PINTEREST);

        // 11. Search & Infrastructure
        register("google.com", GOOGLE_SEARCH);
        register("gstatic.com", GOOGLE_SEARCH);
        register("google.co.in", GOOGLE_SEARCH);
        register("google.co.uk", GOOGLE_SEARCH);
        register("bing.com", BING);
        register("amazon.com", AMAZON);
        register("media-amazon.com", AMAZON);
        register("windowsupdate.com", WINDOWS_UPDATE);
        register("update.microsoft.com", WINDOWS_UPDATE);
        register("events.data.microsoft.com", WINDOWS_UPDATE);
        register("push.apple.com", APPLE_SERVICES);
        register("apple.com", APPLE_SERVICES);
        register("cloudflare.com", CLOUDFLARE);
        register("amazonaws.com", AWS);

        // Smart IP Cameras & Cloud Platforms
        register("hik-connect.com", HIKVISION);
        register("hikvision.com", HIKVISION);
        register("ezvizlife.com", HIKVISION);
        register("ezviz.com", HIKVISION);
        register("dahuacloud.com", DAHUA);
        register("imoulife.com", DAHUA);
        register("easy4ip.com", DAHUA);
        register("lechange.com", DAHUA);
        register("tplinknbu.com", TAPO_CAM);
        register("tplinkra.com", TAPO_CAM);
        register("tplinkcloud.com", TAPO_CAM);
        register("wyzecam.com", WYZE_CAM);
        register("wyze.com", WYZE_CAM);
        register("ring.com", RING_CAM);
        register("immedia-semi.com", RING_CAM);
        register("reolink.com", REOLINK_CAM);
        register("tuya.com", TUYA_IOT);
        register("tuyaeu.com", TUYA_IOT);
        register("tuyaus.com", TUYA_IOT);
        register("tuyacn.com", TUYA_IOT);
        register("smartlife.me", TUYA_IOT);
    }

    private static void register(String domain, AppInfo app) {
        String clean = domain.toLowerCase(Locale.ROOT).trim();
        DOMAIN_EXACT_MAP.put(clean, app);
        DOMAIN_RULES.add(new DomainRule(clean, app));
    }

    /**
     * Classifies a domain or hostname to an AppInfo instance.
     */
    // The same few thousand domains are classified over and over (every DNS
    // answer, SNI and connection). Memoise results; bounded and reset when full.
    private static final int DOMAIN_MEMO_LIMIT = 16_384;
    private static final AppInfo NO_APP = new AppInfo("(unclassified)", "", "#000000", "--"); // memo sentinel, never returned
    private static final java.util.concurrent.ConcurrentHashMap<String, AppInfo> DOMAIN_MEMO = new java.util.concurrent.ConcurrentHashMap<>();

    public static AppInfo classifyDomain(String domain) {
        if (domain == null || domain.isBlank()) return null;
        AppInfo memo = DOMAIN_MEMO.get(domain);
        if (memo != null) return memo == NO_APP ? null : memo;
        AppInfo result = classifyDomainUncached(domain);
        if (DOMAIN_MEMO.size() >= DOMAIN_MEMO_LIMIT) DOMAIN_MEMO.clear();
        DOMAIN_MEMO.put(domain, result == null ? NO_APP : result);
        return result;
    }

    private static AppInfo classifyDomainUncached(String domain) {
        String lower = domain.toLowerCase(Locale.ROOT).trim();
        if (lower.endsWith(".")) lower = lower.substring(0, lower.length() - 1);

        // 1. Direct exact lookup
        AppInfo exact = DOMAIN_EXACT_MAP.get(lower);
        if (exact != null) return exact;

        // 2. Suffix / Subdomain matching
        for (DomainRule rule : DOMAIN_RULES) {
            if (lower.equals(rule.suffix) || lower.endsWith("." + rule.suffix)) {
                return rule.app;
            }
        }

        // 3. Keyword heuristic
        if (lower.contains("youtube") || lower.contains("googlevideo")) return YOUTUBE;
        if (lower.contains("netflix") || lower.contains("nflx")) return NETFLIX;
        if (lower.contains("spotify")) return SPOTIFY;
        if (lower.contains("discord")) return DISCORD;
        if (lower.contains("whatsapp")) return WHATSAPP;
        if (lower.contains("telegram")) return TELEGRAM;
        if (lower.contains("zoom")) return ZOOM;
        if (lower.contains("github")) return GITHUB;
        if (lower.contains("steam")) return STEAM;
        if (lower.contains("chatgpt") || lower.contains("openai")) return CHATGPT;
        if (lower.contains("twitter") || lower.contains("twimg")) return TWITTER;
        if (lower.contains("instagram")) return INSTAGRAM;
        if (lower.contains("reddit")) return REDDIT;
        if (lower.contains("amazon")) return AMAZON;

        // Camera keywords
        if (lower.contains("hikvision") || lower.contains("ezviz")) return HIKVISION;
        if (lower.contains("dahua") || lower.contains("imou")) return DAHUA;
        if (lower.contains("tapo") || lower.contains("tplinkcloud")) return TAPO_CAM;
        if (lower.contains("wyze")) return WYZE_CAM;
        if (lower.contains("reolink")) return REOLINK_CAM;
        if (lower.contains("tuya")) return TUYA_IOT;

        return null;
    }

    /**
     * Inspects a packet payload to extract domain names from TLS ClientHello SNI or HTTP Host headers.
     */
    public static String extractDomain(CapturedPacket packet) {
        if (packet == null || packet.getRawPacket() == null) return null;
        Packet raw = packet.getRawPacket();

        // 1. Check TLS ClientHello SNI
        if (raw.contains(TcpPacket.class)) {
            TcpPacket tcp = raw.get(TcpPacket.class);
            if (tcp != null && tcp.getPayload() != null) {
                byte[] data = tcp.getPayload().getRawData();
                if (data != null && data.length > 44) {
                    if ((data[0] & 0xFF) == 22 && (data[5] & 0xFF) == 1) { // TLS ClientHello
                        try {
                            TLSInspector.TlsClientHelloInfo hello = TLSInspector.parseClientHello(data);
                            if (hello != null && hello.getSni() != null && !hello.getSni().isBlank()) {
                                return hello.getSni().trim();
                            }
                        } catch (Exception ignored) {}
                    }

                    // 2. Check HTTP Host header (only HTTP requests carry one; skipping
                    // encrypted payloads avoids building a string for every packet)
                    String ascii = looksLikeHttpRequest(data)
                            ? new String(data, 0, Math.min(data.length, 512), StandardCharsets.US_ASCII)
                            : "";
                    int hostIdx = ascii.indexOf("Host: ");
                    if (hostIdx == -1) hostIdx = ascii.indexOf("host: ");
                    if (hostIdx != -1) {
                        int endIdx = ascii.indexOf("\r\n", hostIdx);
                        if (endIdx != -1) {
                            String hostHeader = ascii.substring(hostIdx + 6, endIdx).trim();
                            int colon = hostHeader.indexOf(':');
                            if (colon != -1) hostHeader = hostHeader.substring(0, colon);
                            return hostHeader;
                        }
                    }
                }
            }
        }

        // 3. Check QUIC / UDP (Port 443 / STUN)
        if (raw.contains(UdpPacket.class)) {
            UdpPacket udp = raw.get(UdpPacket.class);
            if (udp != null && udp.getPayload() != null) {
                byte[] data = udp.getPayload().getRawData();
                // QUIC short-header packets (bulk video/data) are fully encrypted,
                // so scanning them only costs CPU and risks false matches. Only
                // long-header (handshake) packets are worth searching.
                boolean quicPort = udp.getHeader().getSrcPort().valueAsInt() == 443
                        || udp.getHeader().getDstPort().valueAsInt() == 443;
                if (quicPort && data != null && data.length > 0 && (data[0] & 0x80) == 0) {
                    return null;
                }
                if (data != null && data.length > 50) {
                    // Try to discover embedded ASCII SNI in QUIC Initial packet
                    String ascii = new String(data, StandardCharsets.ISO_8859_1);
                    for (DomainRule rule : DOMAIN_RULES) {
                        if (ascii.contains(rule.suffix)) {
                            return rule.suffix;
                        }
                    }
                }
            }
        }

        return null;
    }

    private static final byte[][] HTTP_REQUEST_PREFIXES = {
            "GET ".getBytes(StandardCharsets.US_ASCII), "POST".getBytes(StandardCharsets.US_ASCII),
            "HEAD".getBytes(StandardCharsets.US_ASCII), "PUT ".getBytes(StandardCharsets.US_ASCII),
            "DELE".getBytes(StandardCharsets.US_ASCII), "OPTI".getBytes(StandardCharsets.US_ASCII),
            "PATC".getBytes(StandardCharsets.US_ASCII), "CONN".getBytes(StandardCharsets.US_ASCII),
            "TRAC".getBytes(StandardCharsets.US_ASCII)};

    static boolean looksLikeHttpRequest(byte[] data) {
        if (data == null || data.length < 4) return false;
        for (byte[] prefix : HTTP_REQUEST_PREFIXES) {
            if (data[0] == prefix[0] && data[1] == prefix[1] && data[2] == prefix[2] && data[3] == prefix[3]) {
                return true;
            }
        }
        return false;
    }

    /**
     * Inspects a packet and classifies it directly to an AppInfo instance.
     */
    public static AppInfo classifyPacket(CapturedPacket packet) {
        return packet == null ? null : classifyPacket(packet, extractDomain(packet));
    }

    /**
     * Same as {@link #classifyPacket(CapturedPacket)} when the caller has
     * already run {@link #extractDomain(CapturedPacket)} for this packet, so
     * the payload is not parsed again.
     */
    public static AppInfo classifyPacket(CapturedPacket packet, String extractedDomain) {
        if (packet == null) return null;

        // 1. Try payload domain (SNI / HTTP Host)
        String domain = extractedDomain;
        if (domain != null) {
            AppInfo app = classifyDomain(domain);
            if (app != null) return app;
        }

        // 2. Check port-based applications
        int dstPort = -1;
        int srcPort = -1;
        try {
            if (packet.getDestinationPort() != null && !"-".equals(packet.getDestinationPort())) {
                dstPort = Integer.parseInt(packet.getDestinationPort());
            }
            if (packet.getSourcePort() != null && !"-".equals(packet.getSourcePort())) {
                srcPort = Integer.parseInt(packet.getSourcePort());
            }
        } catch (NumberFormatException ignored) {}

        int servicePort = (dstPort > 0 && dstPort < 49152) ? dstPort : srcPort;
        if (isCameraServicePort(servicePort) && !hasCameraProtocolEvidence(packet, servicePort)) {
            return null;
        }
        return classifyPort(servicePort, packet.getProtocol());
    }

    private static boolean isCameraServicePort(int port) {
        return port == 554 || port == 8554 || port == 3702 || port == 8000 || port == 8899;
    }

    private static boolean hasCameraProtocolEvidence(CapturedPacket packet, int port) {
        Packet raw = packet.getRawPacket();
        if (raw == null) return false;

        if (port == 554 || port == 8554) {
            if (!raw.contains(TcpPacket.class)) return false;
            TcpPacket tcp = raw.get(TcpPacket.class);
            if (tcp == null || tcp.getPayload() == null) return false;
            byte[] payload = tcp.getPayload().getRawData();
            if (payload == null || payload.length == 0) return false;
            String text = new String(payload, 0, Math.min(payload.length, 256), StandardCharsets.US_ASCII)
                    .stripLeading()
                    .toUpperCase(Locale.ROOT);
            return text.startsWith("RTSP/1.0") ||
                    text.startsWith("OPTIONS RTSP://") ||
                    text.startsWith("DESCRIBE RTSP://") ||
                    text.startsWith("SETUP RTSP://") ||
                    text.startsWith("PLAY RTSP://") ||
                    text.startsWith("PAUSE RTSP://") ||
                    text.startsWith("TEARDOWN RTSP://") ||
                    text.startsWith("GET_PARAMETER RTSP://") ||
                    text.startsWith("SET_PARAMETER RTSP://") ||
                    text.startsWith("ANNOUNCE RTSP://") ||
                    text.startsWith("RECORD RTSP://");
        }

        if (port == 3702) {
            if (!raw.contains(UdpPacket.class)) return false;
            UdpPacket udp = raw.get(UdpPacket.class);
            if (udp == null || udp.getPayload() == null) return false;
            byte[] payload = udp.getPayload().getRawData();
            if (payload == null || payload.length == 0) return false;
            String text = new String(payload, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            return text.contains("probematches") || text.contains("<xaddrs>");
        }

        if (!raw.contains(TcpPacket.class)) return false;
        TcpPacket tcp = raw.get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return false;
        byte[] payload = tcp.getPayload().getRawData();
        if (payload == null || payload.length == 0) return false;
        String text = new String(payload, 0, Math.min(payload.length, 2048), StandardCharsets.ISO_8859_1)
                .toLowerCase(Locale.ROOT);
        return text.contains("hikvision") || text.contains("dahua") ||
                text.contains("onvif") || text.contains("reolink") ||
                text.contains("tapo") || text.contains("wyze") ||
                text.contains("isapi") || text.contains("live555");
    }

    /**
     * Classifies standard well-known service ports to AppInfo models.
     */
    public static AppInfo classifyPort(int port, String protocol) {
        return switch (port) {
            case 53 -> new AppInfo("DNS", "Core Network", "#38BDF8", "DNS");
            case 853 -> new AppInfo("DNS-over-TLS", "Core Network", "#38BDF8", "DoT");
            case 123 -> new AppInfo("NTP Time Sync", "Core Network", "#94A3B8", "NTP");
            case 67, 68 -> new AppInfo("DHCP Protocol", "Core Network", "#10B981", "DHCP");
            case 5353 -> new AppInfo("mDNS / Bonjour", "Local Discovery", "#A855F7", "mDNS");
            case 5355 -> new AppInfo("LLMNR", "Local Discovery", "#06B6D4", "LLMNR");
            case 1900 -> new AppInfo("SSDP / UPnP", "Local Discovery", "#F59E0B", "UPnP");
            case 22 -> new AppInfo("SSH Remote Shell", "Administration", "#6366F1", "SSH");
            case 3389 -> new AppInfo("RDP Remote Desktop", "Administration", "#EC4899", "RDP");
            case 445 -> new AppInfo("SMB File Sharing", "File Sharing", "#3B82F6", "SMB");
            case 21 -> new AppInfo("FTP File Transfer", "File Sharing", "#EAB308", "FTP");
            case 51820 -> new AppInfo("WireGuard VPN", "VPN & Privacy", "#8B5CF6", "WG");
            case 1194 -> new AppInfo("OpenVPN", "VPN & Privacy", "#F97316", "OVPN");
            case 3478, 5349 -> new AppInfo("STUN / WebRTC", "Real-Time Media", "#14B8A6", "STUN");
            case 1883, 8883 -> new AppInfo("MQTT IoT", "IoT Protocol", "#D946EF", "MQTT");
            case 554, 8554 -> RTSP_STREAM;
            case 3702 -> ONVIF_CAM;
            case 1935 -> new AppInfo("RTMP Video Stream", "Streaming Video", "#F59E0B", "RTMP");
            case 8000, 8899 -> new AppInfo("Camera Management / DVR", "Cameras & IoT", "#10B981", "CAM");
            default -> null;
        };
    }
}
