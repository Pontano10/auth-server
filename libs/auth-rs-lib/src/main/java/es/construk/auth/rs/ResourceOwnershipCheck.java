package es.construk.auth.rs;

/**
 * Third step of the integration contract, owned by the application: whether the verified caller
 * may act on a specific resource (for example, its own order). Route policies cannot express this,
 * so passing them never implies ownership.
 *
 * @param <R> resource type
 */
@FunctionalInterface
public interface ResourceOwnershipCheck<R> {

  boolean isAllowed(VerifiedBearer bearer, R resource);
}
