package mx.edu.itch.autenticacion.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

/** El secreto del 2FA se guarda cifrado (AES-GCM con DOS_PASOS_LLAVE). */
class CifradoSecretoTest {

    static final String LLAVE = "pRueba-Kx7mQ2pR9taB-llave-de-pruebas-larga";

    @Test
    void cifraYDescifraIgual() {
        CifradoSecreto cifrado = new CifradoSecreto(LLAVE);
        byte[] secreto = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

        String guardado = cifrado.cifrar(secreto);

        assertThat(guardado).doesNotContain("1234567890");
        assertThat(cifrado.descifrar(guardado)).isEqualTo(secreto);
    }

    @Test
    void elMismoSecretoSeGuardaDistintoCadaVez() {
        CifradoSecreto cifrado = new CifradoSecreto(LLAVE);
        byte[] secreto = new byte[20];

        assertThat(cifrado.cifrar(secreto)).isNotEqualTo(cifrado.cifrar(secreto)); // IV al azar
    }

    @Test
    void conOtraLlaveNoSePuedeDescifrar() {
        String guardado = new CifradoSecreto(LLAVE).cifrar(new byte[20]);

        assertThatThrownBy(() -> new CifradoSecreto("otra-llave-distinta-Kx7mQ2pR9taB-1234").descifrar(guardado))
                .isInstanceOf(IllegalStateException.class);
    }
}
