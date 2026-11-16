package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

import mx.edu.itch.autenticacion.exception.ValidacionException;

/** Reglas de una contrasena nueva (contrato, seccion 8). */
class PoliticaPasswordTest {

    final PoliticaPassword politica = new PoliticaPassword();

    @Test
    void contrasenaBuenaPasa() {
        politica.validar("MiClave2026", "20520123");
        politica.validar("KMPT4821", "B8263723"); // la temporal que propone el admin
    }

    @Test
    void sinNumeroNoPasa() {
        assertThatThrownBy(() -> politica.validar("SoloLetrasAqui", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("una letra y un numero");
    }

    @Test
    void sinLetraNoPasa() {
        assertThatThrownBy(() -> politica.validar("20262026", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("una letra y un numero");
    }

    @Test
    void lasMasUsadasNoPasan() {
        assertThatThrownBy(() -> politica.validar("Password123", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("mas usadas");
        assertThatThrownBy(() -> politica.validar("EventoITCH123", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("mas usadas");
    }

    @Test
    void noPuedeContenerElUsuario() {
        assertThatThrownBy(() -> politica.validar("ana20520123", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("tu usuario");
        // Con email: tampoco la parte antes de la @
        assertThatThrownBy(() -> politica.validar("Juanescu2201x", "juanescu2201@gmail.com"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("tu usuario");
    }

    @Test
    void unMismoCaracterRepetidoNoPasa() {
        assertThatThrownBy(() -> politica.validar("aaaaaaa1", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("repetido");
    }

    @Test
    void cortaNoPasa() {
        assertThatThrownBy(() -> politica.validar("Ab1", "20520123"))
                .isInstanceOf(ValidacionException.class).hasMessageContaining("8 a 72");
    }
}
