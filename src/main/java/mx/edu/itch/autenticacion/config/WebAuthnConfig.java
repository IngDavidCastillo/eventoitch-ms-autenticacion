package mx.edu.itch.autenticacion.config;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.PublicKeyCredentialParameters;
import com.yubico.webauthn.data.RelyingPartyIdentity;

import mx.edu.itch.autenticacion.service.RepositorioLlavesWebAuthn;

/**
 * Llaves de acceso (passkeys / WebAuthn), contrato seccion 8.
 * WEBAUTHN_RP_ID es el dominio del front donde quedan amarradas las llaves (localhost en la compu,
 * eventoitch-front.vercel.app en la nube) y WEBAUTHN_ORIGENES las direcciones completas desde donde se usan.
 * Una llave creada en un dominio no sirve en otro.
 */
@Configuration
public class WebAuthnConfig {

    @Bean
    public RelyingParty relyingParty(RepositorioLlavesWebAuthn repositorio,
            @Value("${webauthn.rp-id:localhost}") String rpId,
            @Value("${webauthn.origenes:http://localhost:5173}") String origenes,
            @Value("${webauthn.nombre:EventoITCH}") String nombre) {
        Set<String> permitidos = Arrays.stream(origenes.split(","))
                .map(String::trim)
                .filter(o -> !o.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder().id(rpId.trim()).name(nombre).build())
                .credentialRepository(repositorio)
                .origins(permitidos)
                // Los algoritmos que usan los celulares y las compus (sin los post-cuanticos, que Java aun no trae)
                .preferredPubkeyParams(List.of(PublicKeyCredentialParameters.ES256, PublicKeyCredentialParameters.EdDSA,
                        PublicKeyCredentialParameters.RS256))
                .build();
    }
}
