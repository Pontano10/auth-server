package es.construk.auth.rs;

import java.util.*;

/** Immutable collection snapshots using only Java 8 APIs. */
final class Compat {
  private Compat() {}

  @SafeVarargs
  static <T> List<T> list(T... values) {
    return listCopy(Arrays.asList(values));
  }

  @SafeVarargs
  static <T> Set<T> set(T... values) {
    return setCopy(Arrays.asList(values));
  }

  static <T> List<T> listCopy(Collection<? extends T> values) {
    List<T> out = new ArrayList<T>();
    for (T value : values) out.add(Objects.requireNonNull(value));
    return Collections.unmodifiableList(out);
  }

  static <T> Set<T> setCopy(Collection<? extends T> values) {
    return Collections.unmodifiableSet(new LinkedHashSet<T>(listCopy(values)));
  }

  static <K, V> Map<K, V> mapCopy(Map<? extends K, ? extends V> values) {
    Map<K, V> out = new LinkedHashMap<K, V>();
    values.forEach(
        (key, value) -> out.put(Objects.requireNonNull(key), Objects.requireNonNull(value)));
    return Collections.unmodifiableMap(out);
  }

  @SuppressWarnings("unchecked")
  static <K, V> Map<K, V> map(Object... values) {
    Map<K, V> out = new LinkedHashMap<K, V>();
    for (int i = 0; i < values.length; i += 2) out.put((K) values[i], (V) values[i + 1]);
    return mapCopy(out);
  }

  static String encode(String value) {
    try {
      return java.net.URLEncoder.encode(value, "UTF-8");
    } catch (java.io.UnsupportedEncodingException impossible) {
      throw new AssertionError(impossible);
    }
  }

  static String hex(byte[] values) {
    char[] chars = "0123456789abcdef".toCharArray();
    StringBuilder out = new StringBuilder(values.length * 2);
    for (byte value : values) out.append(chars[(value & 255) >>> 4]).append(chars[value & 15]);
    return out.toString();
  }
}
