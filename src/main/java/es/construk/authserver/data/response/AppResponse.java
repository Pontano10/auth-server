package es.construk.authserver.data.response;

public record AppResponse(
    Long id, String code, String name, String description, String accessTokenFormat) {
  public AppResponse(Long id, String code, String name, String description) {
    this(id, code, name, description, null);
  }
}
