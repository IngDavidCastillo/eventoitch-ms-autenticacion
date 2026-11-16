package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

/** Las contrasenas temporales siempre cumplen PoliticaPassword y no se repiten. */
class GeneradorPasswordTest {

    final GeneradorPassword generador = new GeneradorPassword();
    final PoliticaPassword politica = new PoliticaPassword();

    @Test
    void siempreCumplenLasReglasYNoSeRepiten() {
        Set<String> vistas = new HashSet<>();
        for (int i = 0; i < 500; i++) {
            String p = generador.generar();
            assertThat(p).hasSize(12).matches(".*[A-Z].*").matches(".*[a-z].*").matches(".*[0-9].*")
                    .doesNotContain("0", "O", "1", "l", "I");
            assertThatCode(() -> politica.validar(p, "20520123")).doesNotThrowAnyException();
            vistas.add(p);
        }
        assertThat(vistas).hasSize(500);
    }
}
