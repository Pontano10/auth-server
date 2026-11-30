package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ClientAddressKeyTest {

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
        // IPv4 as is.
        "192.0.2.10|192.0.2.10",
        // IPv6 by its /64, whatever the notation of the interface identifier.
        "2001:db8:1:2:3:4:5:6|2001:db8:1:2::/64",
        "2001:db8:1:2::1|2001:db8:1:2::/64",
        "2001:DB8:0001:0002:ffff:ffff:ffff:ffff|2001:db8:1:2::/64",
        "2001:db8::1|2001:db8:0:0::/64",
        "[2001:db8:1:2::9]|2001:db8:1:2::/64",
        "fe80::1%eth0|fe80:0:0:0::/64",
        "::1|0:0:0:0::/64",
        // An IPv4-mapped IPv6 address is its IPv4 address.
        "::ffff:192.0.2.10|192.0.2.10",
        // Not an IP literal: unchanged, never resolved.
        "localhost|localhost",
        "ab:cd|ab:cd",
        "unknown|unknown",
      })
  void ipv6CountsByItsSlash64(String address, String key) {
    assertEquals(key, ClientAddressKey.of(address));
  }

  @org.junit.jupiter.api.Test
  void thePasswordBucketOfOneIpv6Slash64IsShared() {
    var keys = new SharedStateKeyHasher("test-only-pepper-with-at-least-32-characters");
    String bucket = LoginLockCheckFilter.passwordBucket(keys, "Ana", "2001:db8:1:2::a", "app");
    assertEquals(
        bucket, LoginLockCheckFilter.passwordBucket(keys, "ana", "2001:db8:1:2:ffff::b", "app"));
    org.junit.jupiter.api.Assertions.assertNotEquals(
        bucket, LoginLockCheckFilter.passwordBucket(keys, "ana", "2001:db8:1:3::a", "app"));
  }

  @org.junit.jupiter.api.Test
  void nullIsEmpty() {
    assertEquals("", ClientAddressKey.of(null));
  }
}
