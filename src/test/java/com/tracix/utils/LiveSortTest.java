package com.tracix.utils;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class LiveSortTest {

    @Test
    void sortsDescendingAndAscending() {
        List<long[]> items = new ArrayList<>(List.of(new long[]{3}, new long[]{9}, new long[]{1}));
        LiveSort.sortDescending(items, a -> a[0]);
        assertEquals(List.of(9L, 3L, 1L), items.stream().map(a -> a[0]).toList());
        LiveSort.sortAscending(items, a -> a[0]);
        assertEquals(List.of(1L, 3L, 9L), items.stream().map(a -> a[0]).toList());
        assertEquals(List.of(9L, 3L), LiveSort.topDescending(items, a -> a[0], 2).stream().map(a -> a[0]).toList());
    }

    @Test
    void survivesKeysChangingDuringTheSort() throws Exception {
        List<AtomicLong> counters = new ArrayList<>();
        for (int i = 0; i < 5_000; i++) counters.add(new AtomicLong(i));
        AtomicBoolean running = new AtomicBoolean(true);
        Thread mutator = new Thread(() -> {
            java.util.Random random = new java.util.Random(1);
            while (running.get()) counters.get(random.nextInt(counters.size())).addAndGet(random.nextInt(1_000_000));
        });
        mutator.start();
        try {
            for (int round = 0; round < 200; round++) {
                List<AtomicLong> copy = new ArrayList<>(counters);
                assertDoesNotThrow(() -> LiveSort.sortDescending(copy, AtomicLong::get));
                assertEquals(counters.size(), copy.size());
            }
        } finally {
            running.set(false);
            mutator.join();
        }
    }
}
