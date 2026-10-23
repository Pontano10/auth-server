package es.construk.authserver.config;

import es.construk.authserver.security.SecretEnvelope;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.convert.support.GenericConversionService;
import org.springframework.session.config.SessionRepositoryCustomizer;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;

/** Secure, versioned serialization for OP {@code HttpSession} attributes stored by Spring Session. */
@Configuration
public class SharedSessionConfiguration {
  private static final int MAX_ATTRIBUTE_BYTES = 1_048_576;

  @Bean
  @ConditionalOnProperty(
      name = "app.shared-state.mode", havingValue = "jdbc", matchIfMissing = true)
  SessionRepositoryCustomizer<JdbcIndexedSessionRepository> noPlaintextPrincipalIndex() {
    return repository -> repository.setIndexResolver(session -> Map.of());
  }

  @Bean("springSessionConversionService")
  GenericConversionService springSessionConversionService(SecretEnvelope envelope) {
    var conversion = new GenericConversionService();
    var serializer = new SessionAttributeSerializer(envelope);
    conversion.addConverter(Object.class, byte[].class, (Converter<Object, byte[]>) serializer::serialize);
    conversion.addConverter(byte[].class, Object.class, (Converter<byte[], Object>) serializer::deserialize);
    return conversion;
  }

  private static final class SessionAttributeSerializer {
    private static final String ENVELOPE_CONTEXT = "auth-server:http-session-attribute:v1";
    private static final String VERSION_PREFIX = "auth-session-attribute:v1\n";
    private static final ObjectInputFilter FILTER =
        info -> {
          if (info.depth() > 32 || info.references() > 10_000 || info.streamBytes() > MAX_ATTRIBUTE_BYTES) {
            return ObjectInputFilter.Status.REJECTED;
          }
          Class<?> type = info.serialClass();
          if (type == null) return ObjectInputFilter.Status.UNDECIDED;
          if (type.isArray()) type = type.getComponentType();
          if (type.isPrimitive() || type == Object.class) return ObjectInputFilter.Status.ALLOWED;
          String name = type.getName();
          if (name.startsWith("java.lang.")
              || name.startsWith("java.util.")
              || name.startsWith("java.time.")
              || name.startsWith("java.math.")
              || name.startsWith("org.springframework.security.")
              || name.startsWith("org.springframework.web.")
              || name.startsWith("es.construk.authserver.")) {
            return ObjectInputFilter.Status.ALLOWED;
          }
          return ObjectInputFilter.Status.REJECTED;
        };

    private final SecretEnvelope envelope;

    private SessionAttributeSerializer(SecretEnvelope envelope) {
      this.envelope = envelope;
    }

    byte[] serialize(Object value) {
      if (!(value instanceof java.io.Serializable))
        throw new IllegalArgumentException("OP session attributes must be serializable");
      try {
        var bytes = new ByteArrayOutputStream();
        try (var output = new ObjectOutputStream(bytes)) {
          output.writeObject(value);
        }
        if (bytes.size() > MAX_ATTRIBUTE_BYTES)
          throw new IllegalArgumentException("OP session attribute exceeds the size limit");
        String plaintext = VERSION_PREFIX + Base64.getEncoder().encodeToString(bytes.toByteArray());
        return envelope.seal(plaintext, ENVELOPE_CONTEXT).getBytes(StandardCharsets.UTF_8);
      } catch (IOException ex) {
        throw new IllegalStateException("Could not serialize OP session attribute", ex);
      }
    }

    @SuppressFBWarnings(
        value = "OBJECT_DESERIALIZATION",
        justification =
            "The serialized bytes are accepted only after AES-GCM authentication with the server key; "
                + "version, byte size, depth, references, and deserialized classes are strictly bounded.")
    Object deserialize(byte[] encoded) {
      if (encoded == null || encoded.length > MAX_ATTRIBUTE_BYTES * 2)
        throw new IllegalStateException("Invalid OP session attribute size");
      String sealed = new String(encoded, StandardCharsets.UTF_8);
      String plaintext = envelope.open(sealed, ENVELOPE_CONTEXT);
      if (!plaintext.startsWith(VERSION_PREFIX))
        throw new IllegalStateException("Unsupported OP session serialization version");
      byte[] bytes;
      try {
        bytes = Base64.getDecoder().decode(plaintext.substring(VERSION_PREFIX.length()));
      } catch (IllegalArgumentException ex) {
        throw new IllegalStateException("Invalid OP session attribute encoding", ex);
      }
      if (bytes.length > MAX_ATTRIBUTE_BYTES)
        throw new IllegalStateException("Invalid OP session attribute size");
      try (var input = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
        input.setObjectInputFilter(FILTER);
        return input.readObject();
      } catch (IOException | ClassNotFoundException ex) {
        throw new IllegalStateException("Could not deserialize OP session attribute", ex);
      }
    }
  }

}
