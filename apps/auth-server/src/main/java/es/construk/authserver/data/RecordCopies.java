package es.construk.authserver.data;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Defensive copies for immutable API records that may receive mutable collection inputs. */
public final class RecordCopies {
  private RecordCopies() {}

  /** Returns an unmodifiable shallow copy, preserving null collections and null elements. */
  public static <T> List<T> immutableList(List<? extends T> source) {
    return source == null ? null : Collections.unmodifiableList(new ArrayList<>(source));
  }

  /** Returns an unmodifiable shallow copy, preserving a null map and any null entries. */
  public static <K, V> Map<K, V> immutableMap(Map<? extends K, ? extends V> source) {
    return source == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(source));
  }
}
