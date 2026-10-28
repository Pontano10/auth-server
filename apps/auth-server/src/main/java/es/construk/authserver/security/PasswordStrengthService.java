package es.construk.authserver.security;

import es.construk.authserver.jpa.repository.GlobalSecurityPolicyRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@Service
public class PasswordStrengthService {
    private static final short GLOBAL_POLICY_ID = 1;
    private static final SecureRandom RNG = new SecureRandom();

    private final GlobalSecurityPolicyRepository globalRepo;
    private final BreachedPasswordChecker breached;

    public PasswordStrengthService(GlobalSecurityPolicyRepository globalRepo) {
        this(globalRepo, BreachedPasswordChecker.disabled());
    }

    @org.springframework.beans.factory.annotation.Autowired
    public PasswordStrengthService(
            GlobalSecurityPolicyRepository globalRepo, BreachedPasswordChecker breached) {
        this.globalRepo = globalRepo;
        this.breached = breached;
    }

    public PasswordStrengthPolicy currentPolicy() {
        var pol = globalRepo.findById(GLOBAL_POLICY_ID)
                .orElse(null);
        if (pol == null) {
            return new PasswordStrengthPolicy(12, 128, true, true, true, true, "!@#$%^&*()-_=+[]{};:,.?/\\\\|");
        }
        return new PasswordStrengthPolicy(
                pol.getPwdMinLength(),
                pol.getPwdMaxLength(),
                pol.isPwdRequireUpper(),
                pol.isPwdRequireLower(),
                pol.isPwdRequireDigit(),
                pol.isPwdRequireSymbol(),
                pol.getPwdAllowedSymbols()
        );
    }

    public void validateOrThrow(String rawPassword) {
        PasswordStrengthPolicy pol = currentPolicy();
        String pwd = rawPassword == null ? "" : rawPassword;

        if (pwd.length() < pol.minLength()) {
            throw badRequest("La contraseña debe tener al menos " + pol.minLength() + " caracteres.");
        }
        if (pwd.length() > pol.maxLength()) {
            throw badRequest("La contraseña no puede exceder " + pol.maxLength() + " caracteres.");
        }
        if (pol.requireUpper() && pwd.chars().noneMatch(Character::isUpperCase)) {
            throw badRequest("La contraseña debe incluir al menos una mayúscula.");
        }
        if (pol.requireLower() && pwd.chars().noneMatch(Character::isLowerCase)) {
            throw badRequest("La contraseña debe incluir al menos una minúscula.");
        }
        if (pol.requireDigit() && pwd.chars().noneMatch(Character::isDigit)) {
            throw badRequest("La contraseña debe incluir al menos un número.");
        }
        if (pol.requireSymbol() && !containsAny(pwd, pol.allowedSymbols())) {
            throw badRequest("La contraseña debe incluir al menos un símbolo.");
        }
        if (breached.isBreached(pwd)) {
            throw badRequest("Esa contraseña aparece en filtraciones públicas. Elige otra.");
        }
    }

    public String generate() {
        PasswordStrengthPolicy pol = currentPolicy();

        List<Character> required = new ArrayList<>();
        if (pol.requireUpper()) required.add(randomChar("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        if (pol.requireLower()) required.add(randomChar("abcdefghijklmnopqrstuvwxyz"));
        if (pol.requireDigit()) required.add(randomChar("0123456789"));
        if (pol.requireSymbol()) required.add(randomChar(pol.allowedSymbols()));

        int targetLen = Math.max(pol.minLength(), 16);
        targetLen = Math.min(targetLen, pol.maxLength());
        targetLen = Math.max(targetLen, required.size());

        String all = buildAlphabet(pol);
        List<Character> chars = new ArrayList<>(targetLen);
        chars.addAll(required);
        while (chars.size() < targetLen) {
            chars.add(randomChar(all));
        }
        Collections.shuffle(chars, RNG);

        StringBuilder sb = new StringBuilder(chars.size());
        for (char c : chars) sb.append(c);
        return sb.toString();
    }

    private static String buildAlphabet(PasswordStrengthPolicy pol) {
        StringBuilder sb = new StringBuilder();
        if (!pol.requireUpper() && !pol.requireLower() && !pol.requireDigit() && !pol.requireSymbol()) {
            return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        }
        sb.append("abcdefghijklmnopqrstuvwxyz");
        sb.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        sb.append("0123456789");
        if (pol.allowedSymbols() != null && !pol.allowedSymbols().isEmpty()) {
            sb.append(pol.allowedSymbols());
        }
        return sb.toString();
    }

    private static boolean containsAny(String value, String chars) {
        if (chars == null || chars.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (chars.indexOf(value.charAt(i)) >= 0) return true;
        }
        return false;
    }

    private static char randomChar(String alphabet) {
        if (alphabet == null || alphabet.isEmpty()) return '!';
        int idx = RNG.nextInt(alphabet.length());
        return alphabet.charAt(idx);
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}

