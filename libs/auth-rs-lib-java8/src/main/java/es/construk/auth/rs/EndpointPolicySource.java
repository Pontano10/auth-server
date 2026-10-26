package es.construk.auth.rs;

import java.util.List;

/**
 * Second step of the integration contract: the route policies of this audience. A failure or an
 * empty answer must yield rules that deny, never broader ones.
 */
@FunctionalInterface
public interface EndpointPolicySource {

  /** Current rules, most specific first. */
  List<SecurityRuleDto> currentRules();
}
