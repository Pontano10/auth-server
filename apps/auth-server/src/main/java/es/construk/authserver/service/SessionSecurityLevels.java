package es.construk.authserver.service;

import java.util.ArrayList;
import java.util.List;

/**
 * Nivel orientativo de una sesión. Los umbrales siguen los niveles de garantía de NIST SP 800-63B
 * en los que se basa ASVS (AAL1: 30 días; AAL2: 24 h y 30 min de inactividad; AAL3: 12 h y 15 min).
 * Es una estimación, no una certificación.
 */
public final class SessionSecurityLevels {
  static final int L3_MAX = 12 * 3600;
  static final int L3_IDLE = 15 * 60;
  static final int L2_MAX = 24 * 3600;
  static final int L2_IDLE = 30 * 60;
  static final int L1_MAX = 30 * 24 * 3600;
  static final int APP_L1_MAX = 90 * 24 * 3600;

  private SessionSecurityLevels() {}

  public static int rank(int maxSeconds, int idleSeconds) {
    if (maxSeconds <= L3_MAX && idleSeconds <= L3_IDLE) return 3;
    if (maxSeconds <= L2_MAX && idleSeconds <= L2_IDLE) return 2;
    if (maxSeconds <= L1_MAX) return 1;
    return 0;
  }

  /**
   * Nivel de la sesión de una aplicación (token de refresco): los mismos umbrales, pero una app
   * móvil con refresco rotado puede llegar a 90 días y seguir en L1.
   */
  public static int appRank(int maxSeconds, int idleSeconds) {
    if (maxSeconds <= L1_MAX) return rank(maxSeconds, idleSeconds);
    return maxSeconds <= APP_L1_MAX ? 1 : 0;
  }

  public static String name(int rank) {
    return "L" + rank;
  }

  /** Cambios concretos para llegar al siguiente nivel; vacío si ya es L3. */
  public static List<String> improvements(int maxSeconds, int idleSeconds) {
    int next = rank(maxSeconds, idleSeconds) + 1;
    List<String> changes = new ArrayList<>();
    if (next > 3) return changes;
    int targetMax = next == 3 ? L3_MAX : next == 2 ? L2_MAX : L1_MAX;
    int targetIdle = next == 3 ? L3_IDLE : next == 2 ? L2_IDLE : Integer.MAX_VALUE;
    if (maxSeconds > targetMax)
      changes.add(
          "Reduce la duración máxima de la sesión de "
              + duration(maxSeconds)
              + " a "
              + duration(targetMax)
              + " o menos.");
    if (idleSeconds > targetIdle)
      changes.add(
          "Reduce la inactividad permitida de "
              + duration(idleSeconds)
              + " a "
              + duration(targetIdle)
              + " o menos.");
    return changes;
  }

  public static String duration(int seconds) {
    if (seconds % 86400 == 0) return seconds / 86400 + (seconds == 86400 ? " día" : " días");
    if (seconds % 3600 == 0) return seconds / 3600 + " h";
    if (seconds % 60 == 0) return seconds / 60 + " min";
    return seconds + " s";
  }
}
