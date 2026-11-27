package es.construk.authserver.security;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Set;

/**
 * Uploaded pictures (profile photo, application logo) without decoding their pixels.
 *
 * <ul>
 *   <li>ASVS 5.2.6: the declared width and height are read from the headers and a picture larger
 *       than {@link #MAX_SIDE} pixels per side is refused (pixel flood: a few KB that would take
 *       gigabytes to show).
 *   <li>ASVS 14.2.8: metadata that may carry personal data (EXIF with GPS position and camera,
 *       XMP, IPTC, comments, text chunks) is removed before storing.
 * </ul>
 *
 * Only PNG, JPEG and WebP reach this class (callers check the signature first). A structure that
 * cannot be walked is refused rather than stored as it came.
 */
public final class ImageSafety {
  public static final int MAX_SIDE = 4096;

  /** PNG chunks that only hold text or metadata. */
  private static final Set<String> PNG_METADATA = Set.of("tEXt", "zTXt", "iTXt", "eXIf", "tIME");

  private ImageSafety() {}

  /** Thrown when a picture is too large or cannot be read safely. */
  public static final class UnsafeImageException extends RuntimeException {
    public UnsafeImageException(String message) {
      super(message);
    }
  }

  /**
   * Checks the size and returns the picture without metadata.
   *
   * @param type {@code png}, {@code jpeg} or {@code webp}
   */
  public static byte[] sanitize(String type, byte[] data) {
    try {
      return switch (type) {
        case "png" -> png(data);
        case "jpeg" -> jpeg(data);
        case "webp" -> webp(data);
        default -> throw new UnsafeImageException("type");
      };
    } catch (IndexOutOfBoundsException | java.nio.BufferUnderflowException ex) {
      throw new UnsafeImageException("structure");
    }
  }

  private static void checkSize(long width, long height) {
    if (width <= 0 || height <= 0 || width > MAX_SIDE || height > MAX_SIDE)
      throw new UnsafeImageException("dimensions");
  }

  private static byte[] png(byte[] d) {
    if (d.length < 33) throw new UnsafeImageException("structure");
    ByteArrayOutputStream out = new ByteArrayOutputStream(d.length);
    out.write(d, 0, 8);
    int pos = 8;
    boolean header = false;
    boolean end = false;
    while (!end) {
      long length = u32be(d, pos);
      if (length > d.length) throw new UnsafeImageException("structure");
      String kind = new String(d, pos + 4, 4, java.nio.charset.StandardCharsets.US_ASCII);
      int total = 12 + (int) length;
      if (pos + total > d.length) throw new UnsafeImageException("structure");
      if (!header) {
        if (!"IHDR".equals(kind)) throw new UnsafeImageException("structure");
        checkSize(u32be(d, pos + 8), u32be(d, pos + 12));
        header = true;
      }
      if (!PNG_METADATA.contains(kind)) out.write(d, pos, total);
      end = "IEND".equals(kind);
      pos += total;
    }
    return out.toByteArray();
  }

  private static byte[] jpeg(byte[] d) {
    if (d.length < 4 || (d[0] & 0xFF) != 0xFF || (d[1] & 0xFF) != 0xD8)
      throw new UnsafeImageException("structure");
    ByteArrayOutputStream out = new ByteArrayOutputStream(d.length);
    out.write(d, 0, 2);
    int pos = 2;
    boolean sized = false;
    while (true) {
      if ((d[pos] & 0xFF) != 0xFF) throw new UnsafeImageException("structure");
      int marker = d[pos + 1] & 0xFF;
      if (marker == 0xFF) { // fill byte
        pos++;
        continue;
      }
      if (marker == 0xD9) throw new UnsafeImageException("structure"); // end before image data
      int length = ((d[pos + 2] & 0xFF) << 8) | (d[pos + 3] & 0xFF);
      if (length < 2 || pos + 2 + length > d.length) throw new UnsafeImageException("structure");
      boolean frame =
          marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
      if (frame) {
        checkSize(
            ((d[pos + 7] & 0xFF) << 8) | (d[pos + 8] & 0xFF),
            ((d[pos + 5] & 0xFF) << 8) | (d[pos + 6] & 0xFF));
        sized = true;
      }
      // APP1 (EXIF/XMP), APP13 (IPTC) and other APPn, and comments go; JFIF (APP0), ICC colour
      // profile (APP2) and Adobe colour transform (APP14) stay because they change the colours.
      boolean metadata =
          marker == 0xFE
              || (marker >= 0xE1 && marker <= 0xEF && marker != 0xE2 && marker != 0xEE);
      if (!metadata) out.write(d, pos, 2 + length);
      pos += 2 + length;
      if (marker == 0xDA) { // start of scan: entropy-coded data follows
        if (!sized) throw new UnsafeImageException("structure");
        scans(d, pos, out);
        return out.toByteArray();
      }
    }
  }

  /**
   * After the first scan: copies entropy-coded data, keeps the tables and further scans of a
   * progressive picture, drops APPn and comments between scans and anything after the end marker
   * (data appended to the file). Without an end marker the rest is kept as it came.
   */
  private static void scans(byte[] d, int pos, ByteArrayOutputStream out) {
    int i = pos;
    while (i + 1 < d.length) {
      if ((d[i] & 0xFF) != 0xFF) {
        i++;
        continue;
      }
      int marker = d[i + 1] & 0xFF;
      if (marker == 0x00 || marker == 0xFF || (marker >= 0xD0 && marker <= 0xD7)) {
        i += marker == 0xFF ? 1 : 2; // stuffed byte, fill byte or restart marker: still data
        continue;
      }
      out.write(d, pos, i - pos);
      if (marker == 0xD9) {
        out.write(d, i, 2);
        return;
      }
      if (i + 4 > d.length) throw new UnsafeImageException("structure");
      int length = ((d[i + 2] & 0xFF) << 8) | (d[i + 3] & 0xFF);
      if (length < 2 || i + 2 + length > d.length) throw new UnsafeImageException("structure");
      boolean metadata =
          marker == 0xFE
              || (marker >= 0xE1 && marker <= 0xEF && marker != 0xE2 && marker != 0xEE);
      if (!metadata) out.write(d, i, 2 + length);
      i += 2 + length;
      pos = i;
    }
    out.write(d, pos, d.length - pos);
  }

  private static byte[] webp(byte[] d) {
    if (d.length < 30) throw new UnsafeImageException("structure");
    ByteArrayOutputStream body = new ByteArrayOutputStream(d.length);
    body.write(d, 8, 4); // "WEBP"
    int pos = 12;
    int end = (int) Math.min(d.length, 8 + u32le(d, 4));
    boolean sized = false;
    int extendedAt = -1;
    while (pos + 8 <= end) {
      String kind = new String(d, pos, 4, java.nio.charset.StandardCharsets.US_ASCII);
      long length = u32le(d, pos + 4);
      int total = 8 + (int) length + (int) (length & 1);
      if (length > d.length || pos + 8 + length > end) throw new UnsafeImageException("structure");
      switch (kind) {
        case "VP8X" -> {
          checkSize(1 + u24le(d, pos + 12), 1 + u24le(d, pos + 15));
          sized = true;
          extendedAt = body.size();
        }
        // The bitstream sizes are checked too: a small canvas must not hide a huge frame.
        case "VP8 " -> {
          checkSize(u16le(d, pos + 14) & 0x3FFF, u16le(d, pos + 16) & 0x3FFF);
          sized = true;
        }
        case "VP8L" -> {
          long bits = u32le(d, pos + 9);
          checkSize((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1);
          sized = true;
        }
        default -> {}
      }
      if (!"EXIF".equals(kind) && !"XMP ".equals(kind))
        body.write(d, pos, Math.min(total, end - pos));
      pos += total;
    }
    if (!sized) throw new UnsafeImageException("structure");
    byte[] chunks = body.toByteArray();
    if (extendedAt >= 0) chunks[extendedAt + 8] &= (byte) ~0x0C; // no EXIF, no XMP flags
    ByteBuffer out = ByteBuffer.allocate(8 + chunks.length).order(ByteOrder.LITTLE_ENDIAN);
    out.put(Arrays.copyOf(d, 4)).putInt(chunks.length).put(chunks);
    return out.array();
  }

  private static long u32be(byte[] d, int i) {
    return ((long) (d[i] & 0xFF) << 24) | ((d[i + 1] & 0xFF) << 16) | ((d[i + 2] & 0xFF) << 8)
        | (d[i + 3] & 0xFF);
  }

  private static long u32le(byte[] d, int i) {
    return ((long) (d[i + 3] & 0xFF) << 24) | ((d[i + 2] & 0xFF) << 16) | ((d[i + 1] & 0xFF) << 8)
        | (d[i] & 0xFF);
  }

  private static long u24le(byte[] d, int i) {
    return ((d[i + 2] & 0xFF) << 16) | ((d[i + 1] & 0xFF) << 8) | (d[i] & 0xFF);
  }

  private static int u16le(byte[] d, int i) {
    return ((d[i + 1] & 0xFF) << 8) | (d[i] & 0xFF);
  }
}
