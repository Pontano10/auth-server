package es.construk.authserver.service;

import es.construk.authserver.jpa.entity.OpSession;
import es.construk.authserver.jpa.repository.*;
import java.io.IOException;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import tools.jackson.databind.ObjectMapper;

@Service
@RequiredArgsConstructor
public class BackchannelLogoutService implements OutboxHandler {
  public static final String TYPE = "OIDC_BACKCHANNEL_LOGOUT";
  public static final String EVENT = "http://schemas.openid.net/event/backchannel-logout";

  public record Payload(String clientId, String uri, String subject, String sid) {}

  private final OpClientBindingRepository bindings;
  private final ClientRepository clients;
  private final OutboxStore outbox;
  private final ObjectMapper json;
  private final JwtService jwt;
  private final BackchannelHttpClient http;
  private final PairwiseSubjectService pairwiseSubjects;

  @Override
  public String eventType() {
    return TYPE;
  }

  /** Invoked with the user's and OP session's locks held, in the revocation transaction. */
  @Transactional(propagation = Propagation.MANDATORY)
  public void enqueue(OpSession session) {
    for (var binding : bindings.findBySession_IdAndRevokedAtIsNull(session.getId())) {
      var client = binding.getClient();
      if (client.getBackchannelLogoutUri() != null) {
        var payload =
            new Payload(
                client.getClientId(),
                client.getBackchannelLogoutUri(),
                pairwiseSubjects.subjectForExisting(client, session.getUser().getUserId()),
                binding.getId());
        outbox.enqueue(TYPE + ":" + binding.getId(), TYPE, json.writeValueAsString(payload));
      }
    }
  }

  @Override
  public OutboxStore.Result deliver(OutboxStore.Delivery delivery) {
    Payload payload = json.readValue(delivery.payload(), Payload.class);
    String logoutJti = logoutJti(delivery.eventKey());
    if (logoutJti == null) return OutboxStore.Result.dead("INVALID_EVENT_KEY");
    var client = clients.findById(payload.clientId()).orElse(null);
    if (client == null || !Objects.equals(payload.uri(), client.getBackchannelLogoutUri()))
      return OutboxStore.Result.dead("REGISTRATION_CHANGED");
    Instant now = Instant.now();
    String token =
        jwt.signLogoutToken(
            b ->
                b.issuer(jwt.getIssuer())
                    .subject(payload.subject())
                    .audience(payload.clientId())
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(120)))
                    // Retries reuse the same event id so an RP can deduplicate an accepted POST
                    // whose response was lost while still receiving a fresh, unexpired token.
                    .jwtID(logoutJti)
                    .claim("sid", payload.sid())
                    .claim("events", Map.of(EVENT, Map.of())));
    try {
      int code = http.post(payload.uri(), token);
      if (code == 200 || code == 204) return OutboxStore.Result.delivered();
      if (code == 408 || code == 429 || code >= 500 && code <= 599)
        return OutboxStore.Result.retry("HTTP_" + code);
      return OutboxStore.Result.dead("HTTP_" + code);
    } catch (IllegalArgumentException ex) {
      return OutboxStore.Result.dead("DESTINATION_BLOCKED");
    } catch (IOException ex) {
      return OutboxStore.Result.retry("NETWORK_FAILURE");
    }
  }

  private static String logoutJti(String eventKey) {
    String prefix = TYPE + ":";
    if (eventKey == null || !eventKey.startsWith(prefix)) return null;
    String id = eventKey.substring(prefix.length());
    if (!id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) return null;
    return id;
  }
}
