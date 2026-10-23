package es.construk.authserver.controller;

import es.construk.authserver.service.IntrospectionService;
import es.construk.authserver.service.RevokeService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequiredArgsConstructor
public class TokenMgmtController {
    private final RevokeService revokeService;
    private final IntrospectionService introspectionService;

    @PostMapping(
            value = "/revoke",
            consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<Void> revoke(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestParam("token") String token,
            @RequestParam(value = "token_type_hint", required = false) String tokenTypeHint,
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "client_secret", required = false) String clientSecret,
            @RequestParam(value = "client_assertion_type", required = false) String clientAssertionType,
            @RequestParam(value = "client_assertion", required = false) String clientAssertion
    ) {
        revokeService.revoke(
                authorization,
                token,
                tokenTypeHint,
                clientId,
                clientSecret,
                clientAssertionType,
                clientAssertion);
        // RFC7009: siempre 200 OK, incluso si el token no existe
        return ResponseEntity.ok().build();
    }

    @PostMapping(
            value = "/introspect",
            consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String,Object>> introspect(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestParam("token") String token,
            @RequestParam(value = "token_type_hint", required = false) String tokenTypeHint,
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "client_secret", required = false) String clientSecret,
            @RequestParam(value = "client_assertion_type", required = false) String clientAssertionType,
            @RequestParam(value = "client_assertion", required = false) String clientAssertion
    ) {
        return ResponseEntity.ok(
                introspectionService.introspect(
                        authorization,
                        token,
                        tokenTypeHint,
                        clientId,
                        clientSecret,
                        clientAssertionType,
                        clientAssertion));
    }
}
