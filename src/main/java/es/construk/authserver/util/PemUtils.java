package es.construk.authserver.util;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.*;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public final class PemUtils {
  private PemUtils() {}

  private static String boundary(String kind, String type) {
    return "-----" + kind + " " + type + "-----";
  }

  public static RSAPrivateKey readRsaPrivateKey(String pem) throws Exception {
    String clean =
        pem.replace(boundary("BEGIN", "PRIVATE KEY"), "")
            .replace(boundary("END", "PRIVATE KEY"), "")
            .replaceAll("\\s", "");
    byte[] pkcs8 = Base64.getDecoder().decode(clean);
    KeyFactory kf = KeyFactory.getInstance("RSA");
    return (RSAPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
  }

  public static RSAPublicKey readRsaPublicKey(String pem) throws Exception {
    String clean =
        pem.replace(boundary("BEGIN", "PUBLIC KEY"), "")
            .replace(boundary("END", "PUBLIC KEY"), "")
            .replaceAll("\\s", "");
    byte[] x509 = Base64.getDecoder().decode(clean);
    KeyFactory kf = KeyFactory.getInstance("RSA");
    return (RSAPublicKey) kf.generatePublic(new X509EncodedKeySpec(x509));
  }

  public static ECPrivateKey readEcPrivateKey(String pem) throws Exception {
    if (pem == null) {
      throw new IllegalArgumentException("PEM nulo");
    }

    if (pem.contains("BEGIN PRIVATE KEY")) { // PKCS#8
      byte[] pkcs8 =
          decodePem(pem, boundary("BEGIN", "PRIVATE KEY"), boundary("END", "PRIVATE KEY"));
      KeyFactory kf = KeyFactory.getInstance("EC");
      return (ECPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }

    if (pem.contains("BEGIN EC PRIVATE KEY")) { // SEC1
      byte[] sec1 =
          decodePem(pem, boundary("BEGIN", "EC PRIVATE KEY"), boundary("END", "EC PRIVATE KEY"));
      Sec1 ec = parseSec1(sec1); // private scalar + curve OID
      String curveName = oidToCurveName(ec.curveOid);
      if (curveName == null) {
        throw new InvalidKeySpecException("Curva EC no soportada: OID=" + ec.curveOid);
      }
      AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
      params.init(new ECGenParameterSpec(curveName));
      ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);

      KeyFactory kf = KeyFactory.getInstance("EC");
      ECPrivateKeySpec privSpec = new ECPrivateKeySpec(new BigInteger(1, ec.privateKey), ecSpec);
      return (ECPrivateKey) kf.generatePrivate(privSpec);
    }

    throw new IllegalArgumentException("Formato PEM no reconocido para clave EC privada");
  }

  public static ECPublicKey readEcPublicKey(String pem) throws Exception {
    String clean =
        pem.replace(boundary("BEGIN", "PUBLIC KEY"), "")
            .replace(boundary("END", "PUBLIC KEY"), "")
            .replaceAll("\\s", "");
    byte[] x509 = Base64.getDecoder().decode(clean);
    KeyFactory kf = KeyFactory.getInstance("EC");
    return (ECPublicKey) kf.generatePublic(new X509EncodedKeySpec(x509));
  }

  /* ------------------------- helpers ------------------------- */
  public static String b64url(byte[] in) {
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(in);
  }

  public static byte[] leftPad(byte[] src, int len) {
    if (src.length == len) return src;
    byte[] out = new byte[len];
    // si sobra 1 byte de signo, recorta
    if (src.length > len) {
      System.arraycopy(src, src.length - len, out, 0, len);
      return out;
    }
    System.arraycopy(src, 0, out, len - src.length, src.length);
    return out;
  }

  public static int ecCoordinateLengthBytes(ECParameterSpec spec) {
    int fieldSize = ((ECFieldFp) spec.getCurve().getField()).getP().bitLength();
    return (fieldSize + 7) / 8;
  }

  private static byte[] decodePem(String pem, String begin, String end) {
    int start = pem.indexOf(begin);
    int stop = pem.indexOf(end);
    if (start < 0 || stop < 0)
      throw new IllegalArgumentException("Delimitadores PEM no encontrados");
    String base64 = pem.substring(start + begin.length(), stop).replaceAll("\\s+", "");
    return Base64.getDecoder().decode(base64.getBytes(StandardCharsets.US_ASCII));
  }

  private static String oidToCurveName(String oid) {
    // Mapea OIDs a nombres estándar que entiende ECGenParameterSpec
    // (puedes ampliar este mapa si usas otras curvas)
    Map<String, String> map = new HashMap<>();
    map.put("1.2.840.10045.3.1.7", "secp256r1"); // P-256 / prime256v1
    map.put("1.3.132.0.34", "secp384r1"); // P-384
    map.put("1.3.132.0.35", "secp521r1"); // P-521
    return map.get(oid);
  }

  private static class Sec1 {
    private final byte[] privateKey;
    private final String curveOid;

    public Sec1(byte[] privateKey, String curveOid) {
      this.privateKey = privateKey;
      this.curveOid = curveOid;
    }
  }

  /**
   * Parser DER mínimo para ECPrivateKey (SEC1) ECPrivateKey ::= SEQUENCE { version INTEGER (1),
   * privateKey OCTET STRING, parameters [0] ECParameters OPTIONAL, -- aquí viene normalmente el OID
   * de la curva publicKey [1] BIT STRING OPTIONAL }
   */
  private static Sec1 parseSec1(byte[] der) {
    int[] p = {0};
    expect(der, p, 0x30); // SEQUENCE
    int seqLen = readLen(der, p);
    int seqEnd = p[0] + seqLen;

    // version
    expect(der, p, 0x02); // INTEGER
    skipValue(der, p);

    // privateKey
    expect(der, p, 0x04); // OCTET STRING
    int pkLen = readLen(der, p);
    byte[] priv = slice(der, p[0], pkLen);
    p[0] += pkLen;

    String curveOid = null;

    // parámetros [0] EXPLICIT (tag 0xA0)
    if (p[0] < seqEnd && (der[p[0]] & 0xFF) == 0xA0) {
      p[0]++; // tag
      int pLen = readLen(der, p);
      int pEnd = p[0] + pLen;

      // dentro debería venir un OID (0x06)
      expect(der, p, 0x06);
      int oidLen = readLen(der, p);
      byte[] oidBytes = slice(der, p[0], oidLen);
      p[0] += oidLen;
      curveOid = decodeOid(oidBytes);

      // avanza por si hay basura opcional
      p[0] = pEnd;
    }

    // [1] publicKey BIT STRING (opcional) — lo ignoramos
    return new Sec1(priv, curveOid);
  }

  private static void expect(byte[] der, int[] p, int tag) {
    int b = der[p[0]++] & 0xFF;
    if (b != tag)
      throw new IllegalArgumentException(
          String.format("DER: se esperaba 0x%02X pero llegó 0x%02X", tag, b));
  }

  private static int readLen(byte[] der, int[] p) {
    int b = der[p[0]++] & 0xFF;
    if (b < 0x80) return b;
    int n = b & 0x7F;
    if (n == 0 || n > 4) throw new IllegalArgumentException("Longitud DER inválida");
    int len = 0;
    for (int i = 0; i < n; i++) {
      len = (len << 8) | (der[p[0]++] & 0xFF);
    }
    return len;
  }

  private static void skipValue(byte[] der, int[] p) {
    int len = readLen(der, p);
    p[0] += len;
  }

  private static byte[] slice(byte[] a, int off, int len) {
    byte[] out = new byte[len];
    System.arraycopy(a, off, out, 0, len);
    return out;
  }

  // Decodifica OBJECT IDENTIFIER desde bytes DER
  private static String decodeOid(byte[] oid) {
    if (oid.length == 0) {
      throw new IllegalArgumentException("OID vacío");
    }
    StringBuilder sb = new StringBuilder();
    int first = oid[0] & 0xFF;
    int x = first / 40;
    int y = first % 40;
    sb.append(x).append('.').append(y);
    long value = 0;
    for (int i = 1; i < oid.length; i++) {
      int b = oid[i] & 0xFF;
      value = (value << 7) | (b & 0x7F);
      if ((b & 0x80) == 0) {
        sb.append('.').append(value);
        value = 0;
      }
    }
    return sb.toString();
  }
}
