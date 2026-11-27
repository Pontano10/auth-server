package es.construk.authserver.security;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import javax.imageio.ImageIO;

/** Small, well-formed pictures for tests (written by the JDK, so free of metadata). */
public final class TestImages {
  private TestImages() {}

  public static byte[] png(int width, int height) {
    return write("png", width, height);
  }

  public static byte[] jpeg(int width, int height) {
    return write("jpg", width, height);
  }

  /** The headers of a 2×2 JPEG (frame and scan) with one byte of image data, under 50 bytes. */
  public static byte[] tinyJpeg() {
    return new byte[] {
      (byte) 0xFF, (byte) 0xD8,
      (byte) 0xFF, (byte) 0xC0, 0, 11, 8, 0, 2, 0, 2, 1, 1, 0x11, 0,
      (byte) 0xFF, (byte) 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0,
      0x00,
      (byte) 0xFF, (byte) 0xD9
    };
  }

  /** A 1×1 lossless WebP. */
  public static byte[] webp() {
    return new byte[] {
      'R', 'I', 'F', 'F', 0x1a, 0, 0, 0, 'W', 'E', 'B', 'P', 'V', 'P', '8', 'L', 0x0d, 0, 0, 0,
      0x2f, 0, 0, 0, 0x10, 0x07, 0x10, 0x11, 0x11, (byte) 0x88, (byte) 0x88, (byte) 0xfe, 0x07, 0
    };
  }

  private static byte[] write(String format, int width, int height) {
    try {
      var out = new ByteArrayOutputStream();
      ImageIO.write(new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB), format, out);
      return out.toByteArray();
    } catch (IOException ex) {
      throw new UncheckedIOException(ex);
    }
  }
}
