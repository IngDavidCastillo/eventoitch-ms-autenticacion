package mx.edu.itch.autenticacion.service;

import java.security.SecureRandom;

import org.springframework.stereotype.Component;

/**
 * Genera contrasenas temporales al azar (cuando un ADMINISTRADOR crea una cuenta sin escribir contrasena).
 * 12 caracteres, con mayusculas, minusculas y numeros, sin los que se confunden al leerlos (0/O, 1/l/I).
 * Siempre cumple PoliticaPassword: tiene letras y numeros y no es de las comunes.
 */
@Component
public class GeneradorPassword {

    private static final String MAYUSCULAS = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final String MINUSCULAS = "abcdefghijkmnpqrstuvwxyz";
    private static final String NUMEROS = "23456789";
    private static final String TODOS = MAYUSCULAS + MINUSCULAS + NUMEROS;
    private static final int LARGO = 12;

    private final SecureRandom azar = new SecureRandom();

    public String generar() {
        char[] c = new char[LARGO];
        // Al menos una de cada tipo, el resto de cualquiera
        c[0] = uno(MAYUSCULAS);
        c[1] = uno(MINUSCULAS);
        c[2] = uno(NUMEROS);
        for (int i = 3; i < LARGO; i++) {
            c[i] = uno(TODOS);
        }
        // Revolver para que el tipo no dependa de la posicion
        for (int i = LARGO - 1; i > 0; i--) {
            int j = azar.nextInt(i + 1);
            char t = c[i];
            c[i] = c[j];
            c[j] = t;
        }
        return new String(c);
    }

    private char uno(String de) {
        return de.charAt(azar.nextInt(de.length()));
    }
}
