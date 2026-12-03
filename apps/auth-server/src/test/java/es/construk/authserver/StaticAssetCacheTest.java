package es.construk.authserver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;

/** The login pages' public files are revalidated or kept; pages and answers are never stored. */
class StaticAssetCacheTest extends SecurityFlowTestSupport {

  @Test
  void scriptsStylesAndBrandingAreRevalidatedWithContentEtags() throws Exception {
    for (String path :
        new String[] {
          "/assets/branding.js", "/assets/auth.css", "/assets/branding.json", "/construk.svg"
        }) {
      var response =
          mvc.perform(get(path))
              .andExpect(status().isOk())
              .andExpect(header().string("Cache-Control", "no-cache"))
              .andExpect(header().doesNotExist("Pragma"))
              .andExpect(header().doesNotExist("Last-Modified"))
              .andReturn()
              .getResponse();
      String etag = response.getHeader("ETag");
      assertThat(etag).as(path).isNotBlank();
      mvc.perform(get(path).header("If-None-Match", etag)).andExpect(status().isNotModified());
    }
  }

  @Test
  void fontsAreKeptForAYear() throws Exception {
    mvc.perform(get("/assets/fonts/ibm-plex-sans-latin-400-normal.woff2"))
        .andExpect(status().isOk())
        .andExpect(header().string("Cache-Control", "public, max-age=31536000, immutable"));
  }

  @Test
  void pagesAndAnswersAreNeverStored() throws Exception {
    mvc.perform(get("/login.html"))
        .andExpect(header().string("Cache-Control", "no-store"))
        .andExpect(header().string("Pragma", "no-cache"));
  }
}
