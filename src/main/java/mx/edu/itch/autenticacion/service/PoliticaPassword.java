package mx.edu.itch.autenticacion.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.springframework.stereotype.Component;

import mx.edu.itch.autenticacion.exception.ValidacionException;

/**
 * Reglas de una contrasena nueva (contrato, seccion 8, "Contrasenas"). Se aplica al registrarse, cuando un
 * administrador crea una cuenta, al cambiarla y al restablecerla. Las contrasenas que ya existen no se tocan.
 *
 * - De 8 a 72 caracteres (ya lo revisa @Size en los DTO; aqui se repite por si llega de otro lado).
 * - Al menos una letra y un numero.
 * - Que no sea de las mas usadas (12345678, password, qwerty...).
 * - Que no contenga el username (numero de control, RFC o email).
 * - Que no sea un solo caracter repetido (aaaaaaaa1).
 * Si falla, 400 VALIDACION con un mensaje claro y la lista en "detalles".
 */
@Component
public class PoliticaPassword {

    /** Las mas usadas (en minusculas). Se compara sin importar mayusculas. */
    static final Set<String> COMUNES = Set.of(
            "12345678", "123456789", "1234567890", "87654321", "11111111", "00000000", "password", "password1",
            "password123", "contrasena", "contrasena1", "contrasena123", "qwerty123", "qwertyui", "abc12345",
            "abcd1234", "1q2w3e4r", "1qaz2wsx", "admin123", "administrador", "iloveyou", "welcome1", "letmein1",
            "eventoitch", "eventoitch1", "eventoitch123", "itchilpancingo", "chilpancingo", "chilpancingo1",
            "tecnm2026", "tecnologico", "estudiante", "estudiante1", "mexico123", "guerrero1");

    /**
     * @param password la contrasena nueva
     * @param username numero de control, RFC o email de la cuenta (puede ser null si aun no se sabe)
     */
    public void validar(String password, String username) {
        List<String> problemas = new ArrayList<>();
        String p = password == null ? "" : password;
        String minusculas = p.toLowerCase(Locale.ROOT);

        if (p.length() < 8 || p.length() > 72) {
            problemas.add("password: debe tener de 8 a 72 caracteres");
        }
        if (p.chars().noneMatch(Character::isLetter) || p.chars().noneMatch(Character::isDigit)) {
            problemas.add("password: debe tener al menos una letra y un numero");
        }
        if (COMUNES.contains(minusculas)) {
            problemas.add("password: es de las contrasenas mas usadas, elige otra");
        }
        if (username != null && username.length() >= 4) {
            String usuario = username.toLowerCase(Locale.ROOT);
            String sinDominio = usuario.contains("@") ? usuario.substring(0, usuario.indexOf('@')) : usuario;
            if (minusculas.contains(usuario) || (sinDominio.length() >= 4 && minusculas.contains(sinDominio))) {
                problemas.add("password: no puede contener tu usuario (numero de control, RFC o correo)");
            }
        }
        if (!p.isEmpty() && p.chars().distinct().count() <= 2) {
            problemas.add("password: no puede ser un mismo caracter repetido");
        }

        if (!problemas.isEmpty()) {
            throw new ValidacionException("La contrasena es muy debil: " + problemas.get(0).substring("password: ".length()),
                    problemas);
        }
    }
}
