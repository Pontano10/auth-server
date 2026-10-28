package es.construk.authserver.data.request;

/** The image as base64: the portal's API proxy carries text only. */
public record PhotoRequest(String data) {}
