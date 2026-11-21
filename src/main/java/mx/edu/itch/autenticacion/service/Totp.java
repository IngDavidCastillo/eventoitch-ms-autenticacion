package mx.edu.itch.autenticacion.service;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Codigos de un solo uso por tiempo (TOTP, RFC 6238), los mismos que generan Google Authenticator,
 * Microsoft Authenticator o Authy. Contrato, seccion 8, "Verificacion en dos pasos".
 *
 * - El secreto son 20 bytes al azar; a la app se le pasa en base32 (letras A-Z y numeros 2-7).
 * - Cada 30 s (un "paso") hay un codigo nuevo de 6 digitos: HMAC-SHA1(secreto, numero de paso) recortado.
 * - Se acepta el paso anterior y el siguiente por si el reloj del celular esta un poco adelantado o atrasado.
 *
 * Sin librerias: solo javax.crypto. Se prueba con los ejemplos oficiales del RFC (TotpTest).
 */
public final class Totp {

    public static final int DIGITOS = 6;
    public static final long SEGUNDOS_POR_PASO = 30;
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private Totp() {
    }

    /** Secreto nuevo de 20 bytes (160 bits, lo que recomienda el RFC 4226 para HMAC-SHA1). */
    public static byte[] nuevoSecreto(SecureRandom azar) {
        byte[] secreto = new byte[20];
        azar.nextBytes(secreto);
        return secreto;
    }

    /** Numero de paso de 30 s para una fecha (segundos desde 1970). */
    public static long paso(long epochSegundos) {
        return Math.floorDiv(epochSegundos, SEGUNDOS_POR_PASO);
    }

    /** El codigo de 6 digitos de un paso (con ceros a la izquierda). */
    public static String codigo(byte[] secreto, long paso) {
        return codigo(secreto, paso, DIGITOS);
    }

    static String codigo(byte[] secreto, long paso, int digitos) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secreto, "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(paso).array());
            // "Dynamic truncation" del RFC 4226: el ultimo medio byte dice de donde tomar 4 bytes
            int inicio = hash[hash.length - 1] & 0x0f;
            int numero = ((hash[inicio] & 0x7f) << 24) | ((hash[inicio + 1] & 0xff) << 16)
                    | ((hash[inicio + 2] & 0xff) << 8) | (hash[inicio + 3] & 0xff);
            int modulo = (int) Math.pow(10, digitos);
            return String.format("%0" + digitos + "d", numero % modulo);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo calcular el codigo TOTP", e);
        }
    }

    /**
     * Revisa un codigo contra el paso actual, el anterior y el siguiente.
     *
     * @param ultimoPasoUsado el ultimo paso que ya se acepto (null si nunca): un codigo de ese paso o de uno
     *                        anterior se rechaza, asi nadie puede reusar un codigo que vio
     * @return el paso que coincidio, o -1 si no coincide ninguno
     */
    public static long verificar(byte[] secreto, String codigo, long pasoActual, Long ultimoPasoUsado) {
        if (codigo == null || !codigo.matches("\\d{" + DIGITOS + "}")) {
            return -1;
        }
        for (long p = pasoActual - 1; p <= pasoActual + 1; p++) {
            if (ultimoPasoUsado != null && p <= ultimoPasoUsado) {
                continue;
            }
            // Comparacion en tiempo constante (no se puede adivinar el codigo midiendo cuanto tarda)
            if (MessageDigest.isEqual(codigo(secreto, p).getBytes(), codigo.getBytes())) {
                return p;
            }
        }
        return -1;
    }

    /** Bytes a base32 sin "=" al final (como lo leen las apps de autenticacion). */
    public static String base32(byte[] datos) {
        StringBuilder texto = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte b : datos) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                texto.append(BASE32.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            texto.append(BASE32.charAt((buffer << (5 - bits)) & 31));
        }
        return texto.toString();
    }

    /** Base32 a bytes (ignora espacios, guiones y "=", acepta minusculas). */
    public static byte[] desdeBase32(String texto) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : texto.toUpperCase(Locale.ROOT).toCharArray()) {
            if (c == '=' || c == ' ' || c == '-') {
                continue;
            }
            int valor = BASE32.indexOf(c);
            if (valor < 0) {
                throw new IllegalArgumentException("Caracter invalido en base32: " + c);
            }
            buffer = (buffer << 5) | valor;
            bits += 5;
            if (bits >= 8) {
                bytes.write((buffer >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return bytes.toByteArray();
    }
}
