package es.construk.authserver.service;

import es.construk.authserver.config.BackchannelProperties;
import jakarta.annotation.PostConstruct;
import java.net.*;
import java.util.*;
import org.apache.hc.core5.net.InetAddressUtils;
import org.springframework.stereotype.Service;

/** Pin connections to operator-approved addresses while preserving TLS hostname verification. */
@Service
public class BackchannelDestinationPolicy {
  public record Destination(URI uri, List<InetAddress> addresses) {
    public Destination {
      addresses = List.copyOf(addresses);
    }
  }

  private final BackchannelProperties properties;

  public BackchannelDestinationPolicy(BackchannelProperties properties) {
    this.properties = properties;
  }

  @PostConstruct
  void validateConfiguration() {
    properties
        .getDestinations()
        .forEach(
            (origin, addresses) -> {
              URI uri = parse(origin);
              if (!origin.equals(origin(uri))
                  || addresses == null
                  || addresses.isEmpty()
                  || addresses.size() > 8)
                throw new IllegalArgumentException("Invalid backchannel destination configuration");
              addresses.forEach(BackchannelDestinationPolicy::numericAddress);
            });
  }

  public void validate(String value) {
    URI uri = parse(value);
    if (!properties.getDestinations().containsKey(origin(uri)))
      throw new IllegalArgumentException("Backchannel origin is not permitted by the operator");
  }

  public Destination destination(String value) {
    validate(value);
    URI uri = parse(value);
    var addresses = properties.getDestinations().get(origin(uri));
    return new Destination(
        uri, addresses.stream().map(BackchannelDestinationPolicy::numericAddress).toList());
  }

  private static URI parse(String value) {
    try {
      if (value == null || value.length() > 512 || value.chars().anyMatch(c -> c <= 32 || c == 127))
        throw new IllegalArgumentException();
      URI uri = URI.create(value);
      if (!"https".equals(uri.getScheme())
          || uri.getHost() == null
          || uri.getRawUserInfo() != null
          || uri.getRawFragment() != null
          || uri.getPort() == 0
          || uri.getPort() > 65535) throw new IllegalArgumentException();
      return uri;
    } catch (IllegalArgumentException ex) {
      throw new IllegalArgumentException("Invalid HTTPS backchannel URI");
    }
  }

  private static String origin(URI uri) {
    return "https://"
        + uri.getHost().toLowerCase(Locale.ROOT)
        + (uri.getPort() == -1 || uri.getPort() == 443 ? "" : ":" + uri.getPort());
  }

  private static InetAddress numericAddress(String value) {
    if (value == null
        || (!InetAddressUtils.isIPv4(value) && !InetAddressUtils.isIPv6(value))
        || value.contains("%"))
      throw new IllegalArgumentException("Numeric destination address required");
    try {
      InetAddress address = InetAddress.getByName(value); // validated numeric literal, no DNS
      if (address.isAnyLocalAddress() || address.isMulticastAddress())
        throw new IllegalArgumentException("Unroutable destination address");
      return address;
    } catch (UnknownHostException ex) {
      throw new IllegalArgumentException("Invalid destination address");
    }
  }
}
