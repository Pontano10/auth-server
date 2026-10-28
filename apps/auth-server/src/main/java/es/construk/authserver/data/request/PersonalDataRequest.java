package es.construk.authserver.data.request;

/** Every field is optional; an empty value clears it. */
public record PersonalDataRequest(
    String displayName, String phone, String jobTitle, String locale, String timeZone) {}
