package es.construk.authserver.data.response;

/** {@code data} is the image in base64, ready for a {@code data:} URL. */
public record PhotoResponse(String contentType, String data) {}
