package es.construk.authserver.jpa.repository;

import es.construk.authserver.jpa.entity.AppWebhook;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AppWebhookRepository extends JpaRepository<AppWebhook, Long> {}
