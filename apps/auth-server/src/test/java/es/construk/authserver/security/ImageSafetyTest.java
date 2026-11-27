package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/** ASVS 5.2.6 (pixel flood) and 14.2.8 (metadata of uploaded files). */
class ImageSafetyTest {
  static final byte[] GPS = "GPSLatitude 37.38 Sevilla".getBytes(StandardCharsets.US_ASCII);

  static boolean contains(byte[] data, byte[] part) {
    outer:
    for (int i = 0; i + part.length <= data.length; i++) {
      for (int j = 0; j < part.length; j++) if (data[i + j] != part[j]) continue outer;
      return true;
    }
    return false;
  }

  static byte[] concat(byte[]... parts) {
    var out = new ByteArrayOutputStream();
    for (byte[] p : parts) out.writeBytes(p);
    return out.toByteArray();
  }

  static void assertUnsafe(String type, byte[] data) {
    assertThrows(ImageSafety.UnsafeImageException.class, () -> ImageSafety.sanitize(type, data));
  }

  @Test
  void cleanPicturesComeBackUnchanged() {
    byte[] png = TestImages.png(3, 2);
    byte[] jpeg = TestImages.jpeg(3, 2);
    byte[] webp = TestImages.webp();
    assertArrayEquals(png, ImageSafety.sanitize("png", png));
    assertArrayEquals(jpeg, ImageSafety.sanitize("jpeg", jpeg));
    assertArrayEquals(webp, ImageSafety.sanitize("webp", webp));
    assertUnsafe("gif", png);
  }

  @Test
  void jpegLosesExifAndCommentsButKeepsTheImage() {
    byte[] jpeg = TestImages.jpeg(3, 2);
    byte[] exif = segment(0xE1, concat("Exif\0\0".getBytes(StandardCharsets.US_ASCII), GPS));
    byte[] comment = segment(0xFE, GPS);
    byte[] tagged = concat(Arrays.copyOf(jpeg, 2), exif, comment, Arrays.copyOfRange(jpeg, 2, jpeg.length));
    byte[] clean = ImageSafety.sanitize("jpeg", tagged);
    assertFalse(contains(clean, GPS));
    assertArrayEquals(jpeg, clean);
  }

  @Test
  void pngLosesTextChunks() {
    byte[] png = TestImages.png(3, 2);
    byte[] text = chunkBe("tEXt", GPS);
    byte[] tagged = concat(Arrays.copyOf(png, 33), text, Arrays.copyOfRange(png, 33, png.length));
    byte[] clean = ImageSafety.sanitize("png", tagged);
    assertFalse(contains(clean, GPS));
    assertArrayEquals(png, clean);
  }

  @Test
  void webpLosesExifAndXmpAndItsFlags() {
    byte[] vp8x = new byte[10];
    vp8x[0] = 0x0C; // EXIF + XMP present
    // canvas 1×1 (stored minus one): zeros
    byte[] image = Arrays.copyOfRange(TestImages.webp(), 12, TestImages.webp().length);
    byte[] body = concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("VP8X", vp8x), image,
        chunkLe("EXIF", GPS), chunkLe("XMP ", GPS));
    byte[] clean = ImageSafety.sanitize("webp", riff(body));
    assertFalse(contains(clean, GPS));
    assertEquals(0, clean[20] & 0x0C, "flags cleared");
    assertEquals(clean.length - 8, ByteBuffer.wrap(clean, 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt());
  }

  @Test
  void pixelFloodsAreRefusedInEveryFormat() {
    assertUnsafe("png", TestImages.png(ImageSafety.MAX_SIDE + 1, 1));
    assertUnsafe("jpeg", TestImages.jpeg(1, ImageSafety.MAX_SIDE + 1));
    byte[] vp8x = new byte[10];
    vp8x[4] = (byte) 0xFF; vp8x[5] = (byte) 0xFF; vp8x[6] = 0x00; // width 65536
    assertUnsafe("webp", riff(concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("VP8X", vp8x))));
    byte[] lossless = TestImages.webp().clone();
    lossless[21] = (byte) 0xFF; lossless[22] = (byte) 0xFF; // width 16384
    assertUnsafe("webp", lossless);
    // Lossy VP8: frame tag, start code, 14-bit width and height.
    byte[] vp8 = {0, 0, 0, (byte) 0x9d, 0x01, 0x2a, (byte) 0xFF, 0x3F, 0x01, 0x00};
    assertUnsafe("webp", riff(concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("VP8 ", vp8))));
    vp8[6] = 0x10; vp8[7] = 0x00;
    assertEquals(30, ImageSafety.sanitize("webp", riff(concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("VP8 ", vp8)))).length);
  }

  @Test
  void brokenStructuresAreRefused() {
    byte[] png = TestImages.png(3, 2);
    byte[] jpeg = TestImages.jpeg(3, 2);
    assertUnsafe("png", Arrays.copyOf(png, 20));
    assertUnsafe("png", Arrays.copyOf(png, 40));
    byte[] noHeader = png.clone();
    noHeader[12] = 'X';
    assertUnsafe("png", noHeader);
    assertUnsafe("jpeg", new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xD9});
    assertUnsafe("jpeg", new byte[] {1, 2, 3, 4});
    assertUnsafe("jpeg", Arrays.copyOf(jpeg, 30));
    // Image data before any frame header.
    assertUnsafe("jpeg", concat(Arrays.copyOf(jpeg, 2), segment(0xDA, new byte[4]), new byte[4]));
    // A stray byte where a marker should be.
    assertUnsafe("jpeg", concat(Arrays.copyOf(jpeg, 2), new byte[] {0x00, 0x01, 0x02, 0x03}));
    assertTrue(ImageSafety.sanitize("jpeg", concat(Arrays.copyOf(jpeg, 2), new byte[] {(byte) 0xFF},
        Arrays.copyOfRange(jpeg, 2, jpeg.length))).length > 0, "fill bytes are skipped");
    assertUnsafe("webp", Arrays.copyOf(TestImages.webp(), 20));
    assertUnsafe("webp", riff(concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("ICCP", new byte[20]))));
  }

  @Test
  void edgeCasesOfEachFormat() {
    byte[] png = TestImages.png(3, 2);
    // Zero width or height, height over the limit, and a chunk longer than the file.
    for (int[] wh : new int[][] {{0, 2}, {3, 0}, {3, ImageSafety.MAX_SIDE + 1}}) {
      byte[] bad = png.clone();
      ByteBuffer.wrap(bad, 16, 8).putInt(wh[0]).putInt(wh[1]);
      assertUnsafe("png", bad);
    }
    byte[] huge = png.clone();
    ByteBuffer.wrap(huge, 8, 4).putInt(Integer.MAX_VALUE);
    assertUnsafe("png", huge);

    byte[] jpeg = TestImages.jpeg(3, 2);
    byte[] head = Arrays.copyOf(jpeg, 2);
    byte[] rest = Arrays.copyOfRange(jpeg, 2, jpeg.length);
    // Huffman table (C4), JPG (C8) and arithmetic table (CC) are not frame headers; ICC (E2) and
    // Adobe (EE) stay; APP3 goes.
    byte[] kept = concat(segment(0xC4, new byte[8]), segment(0xC8, new byte[8]),
        segment(0xCC, new byte[8]), segment(0xE2, GPS), segment(0xEE, new byte[4]));
    byte[] tagged = concat(head, kept, segment(0xE3, GPS), rest);
    byte[] clean = ImageSafety.sanitize("jpeg", tagged);
    assertArrayEquals(concat(head, kept, rest), clean);
    assertUnsafe("jpeg", concat(head, new byte[] {(byte) 0xFF, (byte) 0xE0, 0, 1}, rest));

    // VP8 and VP8L after VP8X are checked as well; odd chunk lengths are padded.
    byte[] vp8x = new byte[10];
    byte[] lossless = Arrays.copyOfRange(TestImages.webp(), 12, TestImages.webp().length);
    byte[] hugeFrame = {0, 0, 0, (byte) 0x9d, 0x01, 0x2a, (byte) 0xFF, 0x3F, (byte) 0xFF, 0x3F};
    assertUnsafe("webp", riff(concat("WEBP".getBytes(StandardCharsets.US_ASCII),
        chunkLe("VP8X", vp8x), chunkLe("VP8 ", hugeFrame))));
    byte[] vp8 = {0, 0, 0, (byte) 0x9d, 0x01, 0x2a, 0x10, 0x00, 0x10, 0x00};
    byte[] body = concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("VP8X", vp8x),
        chunkLe("VP8 ", vp8), lossless, chunkLe("ALPH", new byte[3]));
    byte[] webp = ImageSafety.sanitize("webp", riff(body));
    assertEquals(riff(body).length, webp.length);
    byte[] tooLong = riff(concat("WEBP".getBytes(StandardCharsets.US_ASCII), chunkLe("VP8X", vp8x)));
    ByteBuffer.wrap(tooLong, 16, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(Integer.MAX_VALUE);
    assertUnsafe("webp", tooLong);
  }

  @Test
  void jpegDropsMetadataBetweenScansAndDataAfterTheEnd() {
    byte[] jpeg = TestImages.jpeg(3, 2);
    assertEquals(0xD9, jpeg[jpeg.length - 1] & 0xFF, "test image ends with EOI");
    byte[] body = Arrays.copyOf(jpeg, jpeg.length - 2);
    byte[] eoi = {(byte) 0xFF, (byte) 0xD9};
    // A second "scan" with a table and a comment between scans, then data appended after EOI.
    byte[] table = segment(0xC4, new byte[8]);
    byte[] scan = concat(segment(0xDA, new byte[4]), new byte[] {1, (byte) 0xFF, 0x00, (byte) 0xFF, (byte) 0xD3, 2});
    byte[] tagged = concat(body, segment(0xFE, GPS), table, segment(0xE1, GPS), scan, eoi, GPS);
    byte[] clean = ImageSafety.sanitize("jpeg", tagged);
    assertFalse(contains(clean, GPS));
    assertArrayEquals(concat(body, table, scan, eoi), clean);
    // Without an end marker the data is kept as it came; a broken segment is refused.
    assertArrayEquals(body, ImageSafety.sanitize("jpeg", body));
    assertUnsafe("jpeg", concat(body, new byte[] {(byte) 0xFF, (byte) 0xE1, 0, 1}));
    assertUnsafe("jpeg", concat(body, new byte[] {(byte) 0xFF, (byte) 0xE1, 0}));
  }

  static byte[] segment(int marker, byte[] payload) {
    int length = payload.length + 2;
    return concat(new byte[] {(byte) 0xFF, (byte) marker, (byte) (length >> 8), (byte) length}, payload);
  }

  static byte[] chunkBe(String kind, byte[] payload) {
    return ByteBuffer.allocate(12 + payload.length).putInt(payload.length)
        .put(kind.getBytes(StandardCharsets.US_ASCII)).put(payload).putInt(0).array();
  }

  static byte[] chunkLe(String kind, byte[] payload) {
    int pad = payload.length & 1;
    return ByteBuffer.allocate(8 + payload.length + pad).order(ByteOrder.LITTLE_ENDIAN)
        .put(kind.getBytes(StandardCharsets.US_ASCII)).putInt(payload.length).put(payload).array();
  }

  static byte[] riff(byte[] body) {
    return ByteBuffer.allocate(8 + body.length).order(ByteOrder.LITTLE_ENDIAN)
        .put("RIFF".getBytes(StandardCharsets.US_ASCII)).putInt(body.length).put(body).array();
  }
}
