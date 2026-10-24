package es.construk.authserver.config;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class FactorRecoveryPropertiesTest {
  @Test
  void safeDefaultsAndBounds() {
    var p = new FactorRecoveryProperties();
    assertTrue(p.isEnabled());
    assertEquals(10, p.getCodeCount());
    assertEquals(365, p.getCodeLifetimeDays());
    p.validate();
    p.setCodeCount(5);
    p.setCodeLifetimeDays(1);
    p.validate();
    p.setCodeCount(20);
    p.validate();
  }

  @Test
  void unsafeLimitsFailStartup() {
    var p = new FactorRecoveryProperties();
    for (int count : new int[] {0, 4, 21}) {
      p.setCodeCount(count);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
    p.setCodeCount(10);
    for (int days : new int[] {0, 366}) {
      p.setCodeLifetimeDays(days);
      assertThrows(IllegalArgumentException.class, p::validate);
    }
  }
}
