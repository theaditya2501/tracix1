package com.tracix.analytics.app;

import java.util.Objects;

/**
 * Represents a classified network application or service (e.g. YouTube, Netflix, Discord, Spotify, GitHub, Steam).
 * Encapsulates application metadata, category taxonomy, branding colors, and dynamic behavioral inference.
 */
public class AppInfo {

    private final String name;
    private final String category;
    private final String colorHex;
    private final String monogram;

    public AppInfo(String name, String category, String colorHex, String monogram) {
        this.name = name;
        this.category = category;
        this.colorHex = colorHex != null ? colorHex : "#38BDF8";
        this.monogram = monogram != null ? monogram : name.substring(0, Math.min(2, name.length())).toUpperCase();
    }

    public String getName() { return name; }
    public String getCategory() { return category; }
    public String getColorHex() { return colorHex; }
    public String getMonogram() { return monogram; }

    /**
     * Infers a fine-grained user activity description based on flow bandwidth, transfer volume, and duration.
     */
    public String inferActivity(long upBytes, long downBytes, long durationSec) {
        double duration = Math.max(1, durationSec);
        double downRateBps = downBytes / duration;
        double upRateBps = upBytes / duration;

        return switch (name) {
            case "YouTube" -> {
                if (downBytes > 1_500_000 || downRateBps > 150_000) yield "Watching YouTube (HD Video Stream)";
                else yield "Browsing YouTube";
            }
            case "Netflix" -> {
                if (downBytes > 3_000_000 || downRateBps > 200_000) yield "Streaming Netflix (Video Playback)";
                else yield "Browsing Netflix";
            }
            case "Spotify" -> {
                if (downBytes > 1_000_000 || downRateBps > 40_000) yield "Streaming Spotify (Music Playback)";
                else yield "Browsing Spotify";
            }
            case "Apple Music" -> {
                if (downBytes > 1_000_000) yield "Streaming Apple Music";
                else yield "Browsing Apple Music";
            }
            case "Twitch" -> {
                if (downBytes > 2_000_000 || downRateBps > 250_000) yield "Watching Twitch Live Stream";
                else yield "Browsing Twitch";
            }
            case "TikTok" -> {
                if (downBytes > 1_000_000) yield "Watching TikTok Short Videos";
                else yield "Browsing TikTok";
            }
            case "Disney+" -> {
                if (downBytes > 3_000_000) yield "Streaming Disney+";
                else yield "Browsing Disney+";
            }
            case "Amazon Prime Video" -> {
                if (downBytes > 3_000_000) yield "Streaming Prime Video";
                else yield "Browsing Prime Video";
            }
            case "Discord" -> {
                if (upBytes > 250_000 && downBytes > 250_000 && upRateBps > 10_000) yield "Discord Voice Call (Active VoIP)";
                else yield "Discord Chat & Messaging";
            }
            case "WhatsApp" -> {
                if (upBytes > 150_000 && downBytes > 150_000 && upRateBps > 8_000) yield "WhatsApp Voice / Video Call";
                else yield "WhatsApp Messaging";
            }
            case "Telegram" -> {
                if (downBytes > 2_000_000) yield "Telegram Media Download";
                else yield "Telegram Messaging";
            }
            case "Zoom" -> {
                if (upBytes > 300_000 && downBytes > 300_000) yield "Zoom Video Conference Meeting";
                else yield "Connecting to Zoom";
            }
            case "Microsoft Teams" -> {
                if (upBytes > 300_000 && downBytes > 300_000) yield "Microsoft Teams Meeting";
                else yield "Teams Chat / Collaboration";
            }
            case "Google Meet" -> {
                if (upBytes > 300_000 && downBytes > 300_000) yield "Google Meet Video Call";
                else yield "Connecting to Google Meet";
            }
            case "Steam" -> {
                if (downBytes > 25_000_000 || downRateBps > 500_000) yield "Steam Game Download / Update";
                else if (upBytes > 100_000 && downBytes > 100_000) yield "Steam Multiplayer Gaming";
                else yield "Browsing Steam Store / Community";
            }
            case "Epic Games" -> {
                if (downBytes > 25_000_000) yield "Epic Games Download / Update";
                else yield "Epic Games Launcher";
            }
            case "PlayStation Network" -> {
                if (downBytes > 25_000_000) yield "PlayStation Game Download";
                else yield "PlayStation Online Gaming";
            }
            case "Xbox Live" -> {
                if (downBytes > 25_000_000) yield "Xbox Game Download / Update";
                else yield "Xbox Live Gaming";
            }
            case "Roblox" -> "Roblox Online Gameplay";
            case "GitHub" -> {
                if (upBytes > 500_000) yield "Git Push / Code Upload";
                else if (downBytes > 1_500_000) yield "Git Clone / Repository Pull";
                else yield "Browsing GitHub";
            }
            case "GitLab" -> {
                if (upBytes > 500_000) yield "GitLab Push / Upload";
                else yield "Browsing GitLab";
            }
            case "ChatGPT / OpenAI" -> {
                if (upBytes > 20_000 || downBytes > 20_000) yield "ChatGPT AI Query & Generation";
                else yield "Browsing ChatGPT";
            }
            case "Google Gemini" -> "Gemini AI Conversation";
            case "Claude AI" -> "Claude AI Conversation";
            case "Perplexity AI" -> "Perplexity AI Search Query";
            case "Google Drive" -> {
                if (upBytes > 2_000_000) yield "Google Drive Upload";
                else if (downBytes > 2_000_000) yield "Google Drive Download";
                else yield "Browsing Google Drive";
            }
            case "OneDrive" -> {
                if (upBytes > 2_000_000) yield "OneDrive File Sync (Upload)";
                else if (downBytes > 2_000_000) yield "OneDrive File Sync (Download)";
                else yield "Browsing OneDrive";
            }
            case "Dropbox" -> {
                if (upBytes > 2_000_000) yield "Dropbox Sync (Upload)";
                else if (downBytes > 2_000_000) yield "Dropbox Sync (Download)";
                else yield "Browsing Dropbox";
            }
            case "Windows Update" -> {
                if (downBytes > 10_000_000) yield "Windows System Update Download";
                else yield "Windows Update Verification";
            }
            case "Apple Services" -> {
                if (downBytes > 10_000_000) yield "Apple System Update / Sync";
                else yield "Apple Cloud Telemetry";
            }
            case "RTSP Camera Stream" -> {
                if (downBytes > 500_000 || upBytes > 500_000) yield "Live IP Camera Video Streaming (RTSP)";
                else yield "RTSP Stream Setup / Control Session";
            }
            case "ONVIF Camera Discovery" -> "ONVIF Camera Discovery / Management";
            case "Hikvision / EZVIZ", "Dahua / Imou", "TP-Link Tapo Camera", "Wyze Camera", "Ring / Blink", "Reolink Camera", "Tuya Smart IoT / Cam" -> {
                if (downBytes > 500_000 || upBytes > 500_000) yield "Camera Live View / Cloud Recording";
                else yield "Camera Heartbeat / P2P Keepalive";
            }
            default -> {
                if (category.equals("Streaming Video")) yield "Streaming Video (" + name + ")";
                if (category.equals("Music & Audio")) yield "Listening to Audio (" + name + ")";
                if (category.equals("Gaming")) yield "Online Gaming (" + name + ")";
                if (category.equals("Meetings & VoIP")) yield "VoIP / Meeting (" + name + ")";
                if (category.equals("Developer Tools")) yield "Developer Activity (" + name + ")";
                if (category.equals("AI & LLMs")) yield "AI Interactive Session (" + name + ")";
                if (category.equals("Cameras & IoT")) yield "Camera / IoT Traffic (" + name + ")";
                yield "Using " + name;
            }
        };
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        AppInfo appInfo = (AppInfo) o;
        return Objects.equals(name, appInfo.name);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name);
    }

    @Override
    public String toString() {
        return name + " [" + category + "]";
    }
}
