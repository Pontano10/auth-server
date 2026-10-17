package es.construk.authserver.tool;

import java.nio.CharBuffer;
import java.util.Arrays;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

/** Interactive password hashing helper; credentials never enter command-line arguments. */
public final class ArgonTool {
  private ArgonTool() {}

  public static void main(String[] args) {
    var console = System.console();
    if (args.length != 0 || console == null) {
      System.err.println("Ejecuta ArgonTool desde una consola interactiva, sin argumentos.");
      System.exit(1);
      return;
    }
    char[] password = console.readPassword("Contraseña: ");
    if (password == null) return;
    try {
      var encoder = new Argon2PasswordEncoder(16, 32, 1, 65536, 3);
      console.printf("%s%n", encoder.encode(CharBuffer.wrap(password)));
    } finally {
      Arrays.fill(password, '\0');
    }
  }
}
