package es.construk.authserver.service;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

/** The receiver example of docs/EVENTOS_DE_USUARIO.md, kept verbatim, against the real signer. */
class UserEventSignatureExampleTest {
  // --- copied from the guide ---
  static boolean valid(String header, String body, String secret, long nowSeconds) throws Exception {
    long t = -1;
    var firmas = new java.util.ArrayList<String>();
    for (String part : header.split(",")) {
      String[] kv = part.trim().split("=", 2);
      if (kv.length != 2) return false;
      if (kv[0].equals("t")) t = Long.parseLong(kv[1]);
      else if (kv[0].equals("v1")) firmas.add(kv[1]);
    }
    if (t < 0 || Math.abs(nowSeconds - t) > 300) return false; // ventana de 5 min
    var mac = javax.crypto.Mac.getInstance("HmacSHA256");
    mac.init(new javax.crypto.spec.SecretKeySpec(
        secret.getBytes(java.nio.charset.StandardCharsets.UTF_8), "HmacSHA256"));
    byte[] esperada = mac.doFinal((t + "." + body).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    for (String v1 : firmas) {
      byte[] recibida;
      try {
        recibida = java.util.HexFormat.of().parseHex(v1);
      } catch (IllegalArgumentException e) {
        continue;
      }
      if (java.security.MessageDigest.isEqual(esperada, recibida)) return true; // tiempo constante
    }
    return false;
  }
  // --- end of the copy ---

  @Test
  void theGuideExampleAcceptsWhatTheServerSignsAndNothingElse() throws Exception {
    String body = "{\"id\":\"e1\",\"type\":\"user.blocked\",\"sub\":\"u\"}";
    long t = 1_800_000_000L;
    String header =
        "t=" + t + ",v1=" + UserEventWebhookService.sign("nuevo", t, body)
            + ",v1=" + UserEventWebhookService.sign("anterior", t, body);
    assertTrue(valid(header, body, "nuevo", t + 10));
    assertTrue(valid(header, body, "anterior", t), "either secret during a rotation");
    assertFalse(valid(header, body, "otro", t));
    assertFalse(valid(header, body + " ", "nuevo", t), "the body as received, byte for byte");
    assertFalse(valid(header, body, "nuevo", t + 301), "outside the window");
    assertFalse(valid("t=" + t + ",v1=zz", body, "nuevo", t));
    assertFalse(valid("garbage", body, "nuevo", t));
  }
}
