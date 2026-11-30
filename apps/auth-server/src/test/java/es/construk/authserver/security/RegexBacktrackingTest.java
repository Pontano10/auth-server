package es.construk.authserver.security;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * ASVS 1.3.12: every regular expression written in the server sources runs against long hostile
 * inputs within a small time budget and without exhausting the stack. A catastrophic pattern
 * (nested or overlapping quantifiers) fails the build with its file and expression.
 */
class RegexBacktrackingTest {
  private static final Path SOURCES = Path.of("src/main/java");
  /** First argument of the calls that take a regular expression, as one or more joined literals. */
  private static final Pattern CALL =
      Pattern.compile(
          "(?:Pattern\\.compile|\\.matches|\\.replaceAll|\\.replaceFirst|\\.split)\\(\\s*"
              + "(\"(?:[^\"\\\\]|\\\\.)*\"(?:\\s*\\+\\s*\"(?:[^\"\\\\]|\\\\.)*\")*)");
  private static final Pattern CONSTANT =
      Pattern.compile("String\\s+REGEX\\s*=\\s*(\"(?:[^\"\\\\]|\\\\.)*\")");
  private static final Pattern LITERAL = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");
  /**
   * Above every length the callers accept before matching (512 for scopes and routes, 253 for
   * domains, 255 for e-mail). Longer text must be refused by length first: Java memoises the
   * classic exponential cases, but repeated groups recurse once per repetition.
   */
  private static final int LENGTH = 2_048;
  /**
   * Generous for a slow CI runner: a quadratic scan of 2 KB takes milliseconds, an exponential
   * one never finishes.
   */
  private static final long BUDGET_NANOS = 1_000_000_000L;

  @Test
  void noRegularExpressionBacktracksCatastrophically() throws IOException {
    Map<String, String> regexes = collect();
    assertTrue(regexes.size() > 20, "too few expressions found: " + regexes.size());
    List<String> slow = new ArrayList<>();
    List<String> inputs = hostileInputs();
    for (var entry : regexes.entrySet()) {
      Pattern pattern;
      try {
        pattern = Pattern.compile(entry.getKey());
      } catch (RuntimeException notARegex) {
        continue; // a format string or similar matched the call shape
      }
      for (String input : inputs) {
        if (!withinBudget(pattern, input))
          slow.add(entry.getValue() + " " + entry.getKey() + " on " + input.substring(0, 12) + "…");
      }
    }
    assertTrue(slow.isEmpty(), "Expressions that backtrack on long inputs: " + slow);
  }

  @Test
  void theCheckCatchesAKnownCatastrophicPattern() {
    // A back-reference defeats Java's memoisation: exponential on a near miss.
    assertFalse(withinBudget(Pattern.compile("^((a+)\\2?)+$"), "a".repeat(LENGTH) + "!"));
  }

  private static boolean withinBudget(Pattern pattern, String input) {
    var deadline = new Deadline(input, System.nanoTime() + BUDGET_NANOS);
    try {
      Matcher m = pattern.matcher(deadline);
      m.matches();
      m.reset();
      m.find();
      return true;
    } catch (Deadline.Exceeded e) {
      return false;
    } catch (StackOverflowError e) {
      return false;
    }
  }

  /** Long runs of the characters that the expressions accept, broken at the end. */
  private static List<String> hostileInputs() {
    List<String> units =
        List.of("a", "0", "a.", "a-", "a ", "a_", "a:", "a/", "a@", "aa.", "a-a.", "+", "#", "%2");
    List<String> inputs = new ArrayList<>();
    for (String unit : units) {
      String run = unit.repeat(LENGTH / unit.length());
      inputs.add(run + "!");
      inputs.add(run + "\u0000");
      inputs.add("a@" + run + "!");
    }
    return inputs;
  }

  private static Map<String, String> collect() throws IOException {
    Map<String, String> found = new LinkedHashMap<>();
    try (Stream<Path> files = Files.walk(SOURCES)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
        String source = Files.readString(file);
        for (Pattern shape : List.of(CALL, CONSTANT)) {
          Matcher call = shape.matcher(source);
          while (call.find()) {
            StringBuilder regex = new StringBuilder();
            Matcher literal = LITERAL.matcher(call.group(1));
            while (literal.find()) regex.append(unescape(literal.group(1)));
            found.putIfAbsent(regex.toString(), SOURCES.relativize(file).toString());
          }
        }
      }
    }
    return found;
  }

  private static String unescape(String javaLiteral) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < javaLiteral.length(); i++) {
      char c = javaLiteral.charAt(i);
      if (c != '\\' || i + 1 == javaLiteral.length()) {
        out.append(c);
        continue;
      }
      char next = javaLiteral.charAt(++i);
      switch (next) {
        case 'n' -> out.append('\n');
        case 't' -> out.append('\t');
        case 'r' -> out.append('\r');
        case 'u' -> {
          out.append((char) Integer.parseInt(javaLiteral.substring(i + 1, i + 5), 16));
          i += 4;
        }
        default -> out.append(next);
      }
    }
    return out.toString();
  }

  /** Text that stops the matcher once the time budget is spent (clock read every 1024 chars). */
  private static final class Deadline implements CharSequence {
    static final class Exceeded extends RuntimeException {
      Exceeded() {
        super(null, null, false, false);
      }
    }

    private final String text;
    private final long until;
    private int reads;

    Deadline(String text, long until) {
      this.text = text;
      this.until = until;
    }

    @Override
    public char charAt(int index) {
      if ((++reads & 1023) == 0 && System.nanoTime() > until) throw new Exceeded();
      return text.charAt(index);
    }

    @Override
    public int length() {
      return text.length();
    }

    @Override
    public CharSequence subSequence(int start, int end) {
      return new Deadline(text.substring(start, end), until);
    }

    @Override
    public String toString() {
      return text;
    }
  }
}
