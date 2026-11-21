package mx.edu.itch.autenticacion.service;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Cifra el secreto de la verificacion en dos pasos antes de guardarlo (contrato, seccion 8).
 * Si alguien copia la base de datos, sin DOS_PASOS_LLAVE no puede generar los codigos de nadie.
 *
 * AES-GCM con una llave de 256 bits sacada de DOS_PASOS_LLAVE (SHA-256). Se guarda en base64:
 * 12 bytes al azar (IV) + el texto cifrado con su etiqueta de integridad (si alguien lo altera, no descifra).
 */
@Component
public class CifradoSecreto {

    private static final int IV = 12;
    private static final int ETIQUETA_BITS = 128;

    private final SecretKey llave;
    private final SecureRandom azar = new SecureRandom();

    public CifradoSecreto(@Value("${dos-pasos.llave:}") String llaveTexto) {
        try {
            byte[] bytes = MessageDigest.getInstance("SHA-256").digest(llaveTexto.getBytes(StandardCharsets.UTF_8));
            this.llave = new SecretKeySpec(bytes, "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo preparar la llave de cifrado", e);
        }
    }

    public String cifrar(byte[] secreto) {
        try {
            byte[] iv = new byte[IV];
            azar.nextBytes(iv);
            Cipher cifrador = Cipher.getInstance("AES/GCM/NoPadding");
            cifrador.init(Cipher.ENCRYPT_MODE, llave, new GCMParameterSpec(ETIQUETA_BITS, iv));
            byte[] cifrado = cifrador.doFinal(secreto);
            return Base64.getEncoder().encodeToString(ByteBuffer.allocate(IV + cifrado.length).put(iv).put(cifrado).array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("No se pudo cifrar el secreto", e);
        }
    }

    public byte[] descifrar(String guardado) {
        try {
            byte[] todo = Base64.getDecoder().decode(guardado);
            Cipher cifrador = Cipher.getInstance("AES/GCM/NoPadding");
            cifrador.init(Cipher.DECRYPT_MODE, llave, new GCMParameterSpec(ETIQUETA_BITS, todo, 0, IV));
            return cifrador.doFinal(todo, IV, todo.length - IV);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            // Otra DOS_PASOS_LLAVE o el dato se altero
            throw new IllegalStateException("No se pudo descifrar el secreto de la verificacion en dos pasos", e);
        }
    }
}
