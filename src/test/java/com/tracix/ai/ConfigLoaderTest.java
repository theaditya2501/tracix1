package com.tracix.ai;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.DisplayName;

import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

class ConfigLoaderTest {

    @Test
    @DisplayName("Default model is valid and active")
    void testDefaultModel() {
        String model = ConfigLoader.getGroqModel();
        assertNotNull(model);
        assertFalse(model.contains(" -"), "Model name should not contain ' -' (space before hyphen)");
        assertEquals("openai/gpt-oss-20b", model);
    }

    @Test
    @DisplayName("getGroqKeys returns non-null (may be empty)")
    void testGroqKeysNotNull() {
        assertNotNull(ConfigLoader.getGroqKeys());
    }

    @Test
    @DisplayName("API keys are excluded from persisted settings")
    void testSecretsAreNotPersisted() {
        Properties input = new Properties();
        input.setProperty("groq.api.keys", "test-secret");
        input.setProperty("groq.model", "test-model");

        Properties sanitized = ConfigLoader.sanitizeForPersistence(input);

        assertNull(sanitized.getProperty("groq.api.keys"));
        assertEquals("test-model", sanitized.getProperty("groq.model"));
    }

    @Test
    @DisplayName("External AI setting is readable")
    void testExternalAiSettingIsReadable() {
        assertDoesNotThrow(ConfigLoader::isExternalAiEnabled);
    }

    @Test
    @DisplayName("reload() does not throw")
    void testReload() {
        assertDoesNotThrow(ConfigLoader::reload);
    }

    @Test
    @DisplayName("getDefaultInterface returns non-null")
    void testDefaultInterface() {
        assertNotNull(ConfigLoader.getDefaultInterface());
    }

    @Test
    @DisplayName("getExportFolder returns non-null")
    void testExportFolder() {
        assertNotNull(ConfigLoader.getExportFolder());
    }
}
