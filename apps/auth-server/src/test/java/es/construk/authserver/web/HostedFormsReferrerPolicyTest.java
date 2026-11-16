package es.construk.authserver.web;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * With {@code Referrer-Policy: no-referrer} browsers send {@code Origin: null} on a POST (Fetch
 * standard, "serializing a request origin"), and the CORS filter rejects it with "Invalid CORS
 * request". A hosted page whose form posts back to the server must not use that policy.
 */
class HostedFormsReferrerPolicyTest {

  @Test
  void pagesWithPostFormsDoNotSendOriginNull() throws IOException, URISyntaxException {
    Path dir = Path.of(getClass().getClassLoader().getResource("static").toURI());
    List<Path> pages;
    try (Stream<Path> files = Files.list(dir)) {
      pages = files.filter(p -> p.toString().endsWith(".html")).toList();
    }
    int withForms = 0;
    for (Path page : pages) {
      String html = Files.readString(page, StandardCharsets.UTF_8);
      if (!html.contains("method=\"post\"")) continue;
      withForms++;
      assertFalse(
          html.contains("content=\"no-referrer\""),
          page.getFileName() + " posts a form but its referrer policy makes the browser send Origin: null");
    }
    assertTrue(withForms >= 2, "expected at least invitation.html and recover.html to post forms");
  }
}
