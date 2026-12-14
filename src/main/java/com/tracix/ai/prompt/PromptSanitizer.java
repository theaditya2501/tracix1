package com.tracix.ai.prompt;

import com.tracix.ai.ConfigLoader;
import com.tracix.utils.NetworkUtils;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Sanitizes untrusted network strings (hostnames, domains, SNI, user agents)
 * before placing them into LLM prompts and optionally masks local IPs and MACs.
 */
public final class PromptSanitizer {
    private static final int MAX_FIELD_LEN = 80;
    private static final Pattern CONTROL_CHARS = Pattern.compile("[\\p{Cntrl}]");
    private static final Pattern IPV4_PATTERN = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern IPV6_LOCAL_PATTERN = Pattern.compile("(?i)(?:\\b(?:fe80|fd[0-9a-f]{2}|fc[0-9a-f]{2}):[0-9a-f:]+\\b|(?<![0-9a-f:])::(?:1)?(?![0-9a-f:]))");
    private static final Pattern MAC_PATTERN = Pattern.compile("(?i)\\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\\b");
    private static final Pattern TOKEN_PATTERN = Pattern.compile("\\b(?:HOST|MAC)_\\d+\\b");

    private final Map<String, String> ipTokens = new LinkedHashMap<>();
    private final Map<String, String> macTokens = new LinkedHashMap<>();
    private final Map<String, String> tokenToOriginal = new LinkedHashMap<>();

    public static String cleanField(String value) {
        if (value == null) return "-";
        String stripped = CONTROL_CHARS.matcher(value).replaceAll(" ")
                .replace("<TELEMETRY_DATA>", "")
                .replace("</TELEMETRY_DATA>", "")
                .replaceAll("\\s+", " ")
                .trim();
        if (stripped.isEmpty()) return "-";
        if (stripped.length() > MAX_FIELD_LEN) {
            return stripped.substring(0, MAX_FIELD_LEN) + "...";
        }
        return stripped;
    }

    public String formatIp(String ip) {
        String cleaned = cleanField(ip);
        if ("-".equals(cleaned) || !ConfigLoader.isMaskLocalAddressesEnabled()) {
            return cleaned;
        }
        if (isLocalAddress(cleaned)) {
            return tokenForIp(cleaned);
        }
        return cleaned;
    }

    public String formatMac(String mac) {
        String cleaned = cleanField(mac);
        if ("-".equals(cleaned) || !ConfigLoader.isMaskLocalAddressesEnabled()) {
            return cleaned;
        }
        return tokenForMac(cleaned);
    }

    private String tokenForIp(String ip) {
        return ipTokens.computeIfAbsent(ip, k -> {
            String tok = "HOST_" + (ipTokens.size() + 1);
            tokenToOriginal.put(tok, k);
            return tok;
        });
    }

    private String tokenForMac(String mac) {
        String upper = mac.toUpperCase();
        return macTokens.computeIfAbsent(upper, k -> {
            String tok = "MAC_" + (macTokens.size() + 1);
            tokenToOriginal.put(tok, k);
            return tok;
        });
    }

    private static boolean isLocalAddress(String ip) {
        if (NetworkUtils.isLocalIp(ip)) return true;
        String lower = ip.toLowerCase();
        return lower.startsWith("fe80:") || lower.startsWith("fd") || lower.startsWith("fc") || "::1".equals(lower);
    }

    public String sanitizeText(String text) {
        String cleaned = cleanField(text);
        if ("-".equals(cleaned) || !ConfigLoader.isMaskLocalAddressesEnabled()) {
            return cleaned;
        }
        Matcher ipMatcher = IPV4_PATTERN.matcher(cleaned);
        StringBuffer ipBuf = new StringBuffer();
        while (ipMatcher.find()) {
            String candidate = ipMatcher.group();
            String replacement = isLocalAddress(candidate) ? tokenForIp(candidate) : candidate;
            ipMatcher.appendReplacement(ipBuf, Matcher.quoteReplacement(replacement));
        }
        ipMatcher.appendTail(ipBuf);

        Matcher ip6Matcher = IPV6_LOCAL_PATTERN.matcher(ipBuf.toString());
        StringBuffer ip6Buf = new StringBuffer();
        while (ip6Matcher.find()) {
            String candidate = ip6Matcher.group();
            String replacement = isLocalAddress(candidate) ? tokenForIp(candidate) : candidate;
            ip6Matcher.appendReplacement(ip6Buf, Matcher.quoteReplacement(replacement));
        }
        ip6Matcher.appendTail(ip6Buf);

        Matcher macMatcher = MAC_PATTERN.matcher(ip6Buf.toString());
        StringBuffer macBuf = new StringBuffer();
        while (macMatcher.find()) {
            String replacement = tokenForMac(macMatcher.group());
            macMatcher.appendReplacement(macBuf, Matcher.quoteReplacement(replacement));
        }
        macMatcher.appendTail(macBuf);
        return macBuf.toString();
    }

    /** Translates HOST_N / MAC_N tokens in an AI response back to real local addresses. */
    public String unmaskText(String text) {
        if (text == null || text.isEmpty() || tokenToOriginal.isEmpty()) return text;
        Matcher m = TOKEN_PATTERN.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String orig = tokenToOriginal.get(m.group());
            m.appendReplacement(sb, Matcher.quoteReplacement(orig != null ? orig : m.group()));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
