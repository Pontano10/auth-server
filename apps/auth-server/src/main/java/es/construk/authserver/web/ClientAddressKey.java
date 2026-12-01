package es.construk.authserver.web;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * Address used in the keys of per-address limits (rate limits, password buckets, start budgets).
 *
 * <p>An IPv4 client usually has one address, but an IPv6 client controls a whole /64 (SLAAC and
 * privacy extensions rotate the low 64 bits): counting each IPv6 address apart would let one client
 * skip every per-address limit by changing address. IPv6 is therefore counted by its /64; an
 * IPv4-mapped IPv6 address ({@code ::ffff:a.b.c.d}) counts as its IPv4 address.
 *
 * <p>Only for limits: audit and sign-in records keep the full address. Never resolves DNS: a value
 * that is not an IP literal is returned unchanged.
 */
public final class ClientAddressKey {

  private static final Pattern IP_LITERAL = Pattern.compile("[0-9A-Fa-f:.]{2,45}");

  private ClientAddressKey() {}

  /** The limit key of a client address: IPv4 as is, IPv6 as {@code a:b:c:d::/64}. */
  public static String of(String remoteAddress) {
    if (remoteAddress == null) return "";
    String address = remoteAddress.strip();
    if (address.startsWith("[") && address.endsWith("]"))
      address = address.substring(1, address.length() - 1);
    int zone = address.indexOf('%');
    if (zone >= 0) address = address.substring(0, zone);
    if (address.indexOf(':') < 0 || !IP_LITERAL.matcher(address).matches()) return remoteAddress;
    InetAddress parsed;
    try {
      // A literal that only contains hex digits, ':' and '.' is parsed without any DNS lookup.
      parsed = InetAddress.getByName(address);
    } catch (UnknownHostException | SecurityException ex) {
      return remoteAddress;
    }
    if (parsed instanceof Inet4Address v4) return v4.getHostAddress();
    if (!(parsed instanceof Inet6Address)) return remoteAddress;
    return prefix64(parsed.getAddress());
  }

  /** The first four groups of an IPv6 address in lowercase hexadecimal, as {@code a:b:c:d::/64}. */
  static String prefix64(byte[] address) {
    var out = new StringBuilder(24);
    for (int group = 0; group < 4; group++) {
      if (group > 0) out.append(':');
      int value = ((address[group * 2] & 0xff) << 8) | (address[group * 2 + 1] & 0xff);
      out.append(Integer.toHexString(value));
    }
    return out.append("::/64").toString();
  }
}
