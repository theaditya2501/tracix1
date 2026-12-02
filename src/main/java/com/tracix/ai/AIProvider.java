package com.tracix.ai;

public interface AIProvider {
    String generateText(String prompt);
    String getName();
}