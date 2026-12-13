package com.tracix.utils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.function.ToLongFunction;

/**
 * Sorting for objects whose counters are updated by the packet thread while
 * the UI or a background task sorts them.
 *
 * <p>Sorting with a comparator that reads live counters is unsafe: if a value
 * changes mid-sort, TimSort can throw "Comparison method violates its general
 * contract!". These helpers read each key once, sort on that snapshot, and
 * write the elements back in order.</p>
 */
public final class LiveSort {
    private LiveSort() {}

    public static <T> void sortDescending(List<T> list, ToLongFunction<? super T> key) {
        sort(list, key, true);
    }

    public static <T> void sortAscending(List<T> list, ToLongFunction<? super T> key) {
        sort(list, key, false);
    }

    /** The {@code limit} items with the highest key, highest first. */
    public static <T> List<T> topDescending(Collection<T> items, ToLongFunction<? super T> key, int limit) {
        List<T> sorted = new ArrayList<>(items);
        sortDescending(sorted, key);
        return sorted.size() > limit ? new ArrayList<>(sorted.subList(0, limit)) : sorted;
    }

    private static <T> void sort(List<T> list, ToLongFunction<? super T> key, boolean descending) {
        int n = list.size();
        if (n < 2) return;
        @SuppressWarnings("unchecked")
        Keyed<T>[] keyed = new Keyed[n];
        for (int i = 0; i < n; i++) {
            T item = list.get(i);
            keyed[i] = new Keyed<>(item, key.applyAsLong(item));
        }
        java.util.Arrays.sort(keyed, descending
                ? (a, b) -> Long.compare(b.key, a.key)
                : (a, b) -> Long.compare(a.key, b.key));
        for (int i = 0; i < n; i++) {
            list.set(i, keyed[i].item);
        }
    }

    private record Keyed<T>(T item, long key) {}
}
