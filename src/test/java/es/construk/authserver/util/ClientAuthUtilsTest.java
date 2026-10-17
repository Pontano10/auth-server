package es.construk.authserver.util;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import es.construk.authserver.exception.OAuthClientAuthException;
import es.construk.authserver.jpa.entity.Client;
import es.construk.authserver.jpa.repository.ClientRepository;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

class ClientAuthUtilsTest {
  private final ClientRepository repo = mock(ClientRepository.class);
  private final PasswordEncoder encoder = mock(PasswordEncoder.class);

  @Test
  void malformedBasicReturnsInvalidClient() {
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient("Basic ???", null, null, repo, encoder));
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient("Bearer token", null, null, repo, encoder));
  }

  @Test
  void missingClientReturnsInvalidClient() {
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient(null, null, null, repo, encoder));
  }

  @Test
  void confidentialClientRequiresASecret() {
    Client client = new Client("client");
    client.setConfidential(true);
    client.setClientSecretHash("hash");
    when(repo.findById("client")).thenReturn(Optional.of(client));
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient(null, "client", null, repo, encoder));
  }

  @Test
  void formEncodedBasicCredentialsAreDecoded() {
    Client client = new Client("client+id");
    client.setConfidential(true);
    client.setClientSecretHash("hash");
    when(repo.findById("client+id")).thenReturn(Optional.of(client));
    when(encoder.matches("secret: +", "hash")).thenReturn(true);
    String basic =
        "Basic "
            + Base64.getEncoder()
                .encodeToString("client%2Bid:secret%3A+%2B".getBytes(StandardCharsets.UTF_8));
    assertSame(client, ClientAuthUtils.authenticateClient(basic, null, null, repo, encoder));
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient(basic, null, "secret", repo, encoder));
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient(basic, "different", null, repo, encoder));
  }

  @Test
  void publicClientCannotUseBasicAuthentication() {
    when(repo.findById("public")).thenReturn(Optional.of(new Client("public")));
    assertThrows(
        OAuthClientAuthException.class,
        () -> ClientAuthUtils.authenticateClient("Basic cHVibGljOg==", null, null, repo, encoder));
  }

  @Test
  void encodedStateCannotInjectExtraParameters() {
    var uri =
        OAuthUris.response(
            "https://client.test/cb?existing=a%2Fb", "code", "code", "a&admin=true #");
    assertEquals(
        "https://client.test/cb?existing=a%2Fb&code=code&state=a%26admin%3Dtrue%20%23",
        uri.toString());
  }

  @Test
  void storedDigestsCannotBeUsedAsCredentials() {
    String digest = TokenDigests.digest("a".repeat(86));
    assertFalse(TokenDigests.isCredential(digest));
  }
}
