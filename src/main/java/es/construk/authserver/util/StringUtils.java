package es.construk.authserver.util;

import org.mozilla.universalchardet.UniversalDetector;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class StringUtils {
    private static final String SPANISH_CC = "+34";
    private static final String DNI_CHARS = "TRWAGMYFPDXBNJZSQVHLCKE";
    private static final int MAX_ZERO_PAD_WIDTH = 4096;
    private static final Pattern EMAIL_RX = Pattern.compile("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");

    public static boolean isNullOrEmpty(String text) {
        return text == null || text.trim().isEmpty();
    }

    public static boolean isValidDni(String dni) {
        if (isNullOrEmpty(dni) || dni.trim().length() != 9) {
            return false;
        }
        dni = dni.toUpperCase(Locale.ROOT).trim();
        String num = dni.substring(0, 8);
        if (!num.chars().allMatch(Character::isDigit)) {
            return false;
        }
        char expected = DNI_CHARS.charAt(Integer.parseInt(num) % 23);
        return Character.toUpperCase(dni.charAt(8)) == expected;
    }

    public static boolean isValidEmail(String email) {
        return !isNullOrEmpty(email) && EMAIL_RX.matcher(email).matches();
    }

    public static boolean isNumeric(String text) {
        return !isNullOrEmpty(text) && text.chars().allMatch(Character::isDigit);
    }

    public static String normalizeFileName(String fileName) {
        return isNullOrEmpty(fileName)
                ? fileName
                : fileName.replaceAll("[\\\\/:*?\"<>|']", "");
    }

    public static String normalizeForSearch(String text) {
        String base = Objects.toString(text, "");
        return Normalizer.normalize(base, Normalizer.Form.NFD)
                .replaceAll("\\p{InCombiningDiacriticalMarks}+", "")
                .toLowerCase(Locale.ROOT);
    }

    public static boolean containsNormalizedText(String text, String search) {
        return isNullOrEmpty(search)
                || normalizeForSearch(Objects.toString(text, ""))
                .contains(normalizeForSearch(search));
    }

    public static String stripControlChars(String text) {
        return text == null ? null :
                text.replace("\r", "")
                        .replace("\n", "")
                        .replace("\t", "");
    }

    /**
     * Elimina las comillas simples y dobles de una cadena
     */
    public static String cleanQuotes(String text) {
        return isNullOrEmpty(text) ? text
                : text.replaceAll(" +", " ")
                .trim()
                .replace("'", "")
                .replace("\"", "");
    }

    public static String stripLeadingZeros(String text) {
        if (isNullOrEmpty(text)) return text;
        int i = 0;
        while (i < text.length() && text.charAt(i) == '0') i++;
        return text.substring(i);
    }

    /**
     * Obtén un texto formateado, dónde los valores entre llaves {0}, se interpretarán por la posición concreta del array y el resto de caracteres se incluirá sin interpretar
     *
     * @param formatExpression Texto con la expresión a formatear
     * @param data             Array que contiene los datos que se accederán mediante su índice
     * @return texto formateado con los valores sustituidos por los del array.
     */
    public static String formatPlaceholders(String formatExpression, Object... data) {
        return MessageFormat.format(formatExpression, data);
    }

    public static String truncate(String text, int maxLength) {
        return text == null || text.length() <= maxLength
                ? text
                : text.substring(0, maxLength) + "...";
    }


    public static String padLeftOrRight(String character, String cadena, int longitudRelleno, boolean rellenoBefore) {
        StringBuilder resultado = new StringBuilder();
        if (cadena != null) {
            if (cadena.length() > longitudRelleno) {
                resultado = new StringBuilder(cadena.substring(0, longitudRelleno));
            } else {
                StringBuilder relleno = new StringBuilder();
                for (int i = 0; i < longitudRelleno - cadena.length(); i++) {
                    relleno.append(character);
                }
                if (!rellenoBefore) {
                    resultado = new StringBuilder(cadena + relleno);
                } else {
                    resultado = new StringBuilder(relleno + cadena);
                }
            }
        } else {
            for (int i = 0; i < longitudRelleno; i++) {
                resultado.append(character);
            }
        }
        return resultado.toString();
    }

    public static String padLeft(String cadena, int longitudRelleno, String caracter) {
        String resultado;
        if (cadena.length() > longitudRelleno) {
            resultado = cadena.substring(0, longitudRelleno);
        } else {
            StringBuilder relleno = new StringBuilder();
            for (int i = 0; i < longitudRelleno - cadena.length(); i++) {
                relleno.append(caracter);
            }
            resultado = relleno + cadena;
        }
        return resultado;
    }

    public static String padRightWhiteSpaces(String cadena, int longitudRelleno) {
        StringBuilder resultado = new StringBuilder();
        if (cadena != null) {
            if (cadena.length() > longitudRelleno) {
                resultado = new StringBuilder(cadena.substring(0, longitudRelleno));
            } else {
                StringBuilder vacios = new StringBuilder();
                for (int i = 0; i < longitudRelleno - cadena.length(); i++) {
                    vacios.append(" ");
                }
                resultado = new StringBuilder(cadena + vacios);
            }
        } else {
            for (int i = 0; i < longitudRelleno; i++) {
                resultado.append(" ");
            }
        }
        return resultado.toString();
    }

    /**
     * Genera una cadena con padding de 0's
     *
     * @param str String que debe contener la cadena resultado
     * @param n   Longitud en caracteres de la cadena resultado
     */
    public static String padLeftZeros(String str, int n) {
        if (n < 0 || n > MAX_ZERO_PAD_WIDTH) {
            throw new IllegalArgumentException("Padding width must be between 0 and 4096");
        }
        String value = String.valueOf(str);
        return "0".repeat(Math.max(0, n - value.length())) + value;
    }

    public static List<Integer> toIntegerList(String csv) throws NumberFormatException {
        return isNullOrEmpty(csv) ? Collections.emptyList()
                : Arrays.stream(csv.split(","))
                .map(String::trim)
                .map(Integer::valueOf)
                .collect(Collectors.toList());
    }

    public static String normalizePhoneNumberEs(String phone) {
        if (isNullOrEmpty(phone)) return null;

        String cleaned = phone.replaceAll("[\\s\\-()]", "");
        if (cleaned.startsWith("00")) {
            cleaned = '+' + cleaned.substring(2);
        }

        if (!cleaned.startsWith(SPANISH_CC)) {
            cleaned = cleaned.replaceFirst("^\\+?", "")
                    .replaceFirst("^34", "");
            cleaned = SPANISH_CC + cleaned;
        }
        return cleaned;
    }

    public static String convertEncoding(String text, Charset from, Charset to) {
        return text == null ? null : new String(text.getBytes(from), to);
    }

    public static String iso8859_1ToUtf8(String text) {
        return convertEncoding(text, StandardCharsets.ISO_8859_1, StandardCharsets.UTF_8);
    }

    public static String utf8ToIso8859_1(String text) {
        return convertEncoding(text, StandardCharsets.UTF_8, StandardCharsets.ISO_8859_1);
    }

    public static String detectEncoding(File file) throws IOException {
        byte[] buf = new byte[4096];
        try (FileInputStream fis = new FileInputStream(file)) {
            UniversalDetector d = new UniversalDetector(null);
            int n;
            while ((n = fis.read(buf)) > 0 && !d.isDone()) d.handleData(buf, 0, n);
            d.dataEnd();
            return Optional.ofNullable(d.getDetectedCharset()).orElse("WINDOWS-1252");
        }
    }
}
