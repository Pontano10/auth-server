package es.construk.authserver.service;

import java.util.concurrent.Semaphore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Bounds concurrent client-secret hash checks, which are deliberately expensive. */
@Component
public class ClientSecretVerificationGate {
  private final Semaphore permits;

  public ClientSecretVerificationGate(
      @Value("${auth.client-auth.max-concurrent-secret-verifications:4}") int maximumConcurrent) {
    if (maximumConcurrent < 1) {
      throw new IllegalArgumentException("Client secret verification concurrency must be positive");
    }
    this.permits = new Semaphore(maximumConcurrent);
  }

  boolean tryAcquire() {
    return permits.tryAcquire();
  }

  void release() {
    permits.release();
  }
}
