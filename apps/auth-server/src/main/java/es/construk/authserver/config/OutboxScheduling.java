package es.construk.authserver.config;

import es.construk.authserver.ops.AuditForwardProperties;
import es.construk.authserver.ops.RetentionProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration
@EnableScheduling
@EnableConfigurationProperties({
  RetentionProperties.class,
  AuditForwardProperties.class,
  es.construk.authserver.ops.ErasureTrailProperties.class
})
public class OutboxScheduling {}
