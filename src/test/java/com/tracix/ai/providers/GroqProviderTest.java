package com.tracix.ai.providers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;

import java.lang.reflect.Method;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for GroqProvider's JSON escaping and response parsing utilities.
 * Uses reflection to access private static methods.
 */
class GroqProviderTest {

    private String escapeJsonString(String raw) throws Exception {
        Method m = GroqProvider.class.getDeclaredMethod("escapeJsonString", String.class);
        m.setAccessible(true);
        return (String) m.invoke(null, raw);
    }

    private String extractContentFromResponse(String json) throws Exception {
        Method m = GroqProvider.class.getDeclaredMethod("extractContentFromResponse", String.class);
        m.setAccessible(true);
        return (String) m.invoke(null, json);
    }

    // --- JSON Escaping Tests ---

    @Test
    @DisplayName("Escape: null returns empty string")
    void testEscapeNull() throws Exception {
        assertEquals("", escapeJsonString(null));
    }

    @Test
    @DisplayName("Escape: plain text passes through")
    void testEscapePlain() throws Exception {
        assertEquals("hello world", escapeJsonString("hello world"));
    }

    @Test
    @DisplayName("Escape: quotes are escaped")
    void testEscapeQuotes() throws Exception {
        assertEquals("say \\\"hello\\\"", escapeJsonString("say \"hello\""));
    }

    @Test
    @DisplayName("Escape: backslashes are escaped")
    void testEscapeBackslash() throws Exception {
        assertEquals("C:\\\\Users\\\\test", escapeJsonString("C:\\Users\\test"));
    }

    @Test
    @DisplayName("Escape: newlines and tabs are escaped")
    void testEscapeControlChars() throws Exception {
        assertEquals("line1\\nline2\\ttab", escapeJsonString("line1\nline2\ttab"));
    }

    @Test
    @DisplayName("Escape: carriage return is escaped")
    void testEscapeCr() throws Exception {
        assertEquals("a\\rb", escapeJsonString("a\rb"));
    }

    // --- Response Parsing Tests ---

    @Test
    @DisplayName("Parse: simple content extraction")
    void testParseSimple() throws Exception {
        String json = "{\"choices\":[{\"message\":{\"content\":\"Hello World\"}}]}";
        assertEquals("Hello World", extractContentFromResponse(json));
    }

    @Test
    @DisplayName("Parse: content with escaped quotes")
    void testParseEscapedQuotes() throws Exception {
        String json = "{\"choices\":[{\"message\":{\"content\":\"He said \\\"hello\\\"\"}}]}";
        assertEquals("He said \"hello\"", extractContentFromResponse(json));
    }

    @Test
    @DisplayName("Parse: content with escaped newlines")
    void testParseNewlines() throws Exception {
        String json = "{\"choices\":[{\"message\":{\"content\":\"line1\\nline2\"}}]}";
        assertEquals("line1\nline2", extractContentFromResponse(json));
    }

    @Test
    @DisplayName("Parse: content with backslashes")
    void testParseBackslashes() throws Exception {
        String json = "{\"choices\":[{\"message\":{\"content\":\"C:\\\\Users\\\\test\"}}]}";
        assertEquals("C:\\Users\\test", extractContentFromResponse(json));
    }

    @Test
    @DisplayName("Parse: null input returns null")
    void testParseNull() throws Exception {
        assertNull(extractContentFromResponse(null));
    }

    @Test
    @DisplayName("Parse: no content key returns null")
    void testParseNoContent() throws Exception {
        assertNull(extractContentFromResponse("{\"error\":\"bad request\"}"));
    }

    @Test
    @DisplayName("Parse: content with whitespace around colon")
    void testParseWhitespace() throws Exception {
        String json = "{\"content\": \"spaced value\"}";
        assertEquals("spaced value", extractContentFromResponse(json));
    }

    @Test
    @DisplayName("Parse: content with unicode escape")
    void testParseUnicode() throws Exception {
        String json = "{\"content\":\"hello\\u0021\"}";
        assertEquals("hello!", extractContentFromResponse(json));
    }

    @Test
    @DisplayName("Error bodies are collapsed to one line and truncated before logging")
    void abbreviateTruncatesLongErrorBodies() {
        assertEquals("", GroqProvider.abbreviate(null, 10));
        assertEquals("a b c", GroqProvider.abbreviate("a\n  b\tc", 10));
        String shortened = GroqProvider.abbreviate("x".repeat(500), 300);
        assertEquals(301, shortened.length());
        assertTrue(shortened.endsWith("…"));
    }
}
