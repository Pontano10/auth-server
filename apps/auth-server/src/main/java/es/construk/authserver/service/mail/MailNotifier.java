package es.construk.authserver.service.mail;

import es.construk.authserver.service.OutboxStore;
import es.construk.sendmail.EmailClient;
import es.construk.sendmail.EmailRequest;
import es.construk.sendmail.EmailValidationException;
import es.construk.sendmail.body.AlternativeBody;
import es.construk.sendmail.body.HtmlBody;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

/** Single-recipient identity transport, without tracking or raw SMTP diagnostics. */
@Service
@RequiredArgsConstructor
public class MailNotifier {
  private final EmailClient client;

  @Transactional(propagation = Propagation.NEVER)
  public OutboxStore.Result send(String eventId, String to, String subject, String html) {
    return send(eventId, to, subject, html, null);
  }

  /** Sends HTML plus a plain-text alternative when {@code text} is present. */
  @Transactional(propagation = Propagation.NEVER)
  public OutboxStore.Result send(
      String eventId, String to, String subject, String html, String text) {
    try {
      var request =
          EmailRequest.builder()
              .to(to)
              .subject(subject)
              .body(text == null ? new HtmlBody(html) : new AlternativeBody(text, html))
              .header("X-Identity-Event", eventId)
              .build();
      var result = client.send(request);
      if (result == null) return OutboxStore.Result.retry("SMTP_NO_RESULT");
      if (result.isSuccess()) return OutboxStore.Result.delivered();
      int status = result.getStatusCode();
      return status >= 500 && status <= 599
          ? OutboxStore.Result.dead("SMTP_REJECTED")
          : OutboxStore.Result.retry("SMTP_UNAVAILABLE");
    } catch (EmailValidationException ex) {
      return OutboxStore.Result.dead("MAIL_INVALID");
    } catch (RuntimeException ex) {
      return OutboxStore.Result.retry("SMTP_UNAVAILABLE");
    }
  }
}
