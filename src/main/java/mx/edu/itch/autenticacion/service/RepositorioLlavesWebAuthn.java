package mx.edu.itch.autenticacion.service;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.stereotype.Component;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.exception.Base64UrlException;

import lombok.RequiredArgsConstructor;
import mx.edu.itch.autenticacion.entity.Credencial;
import mx.edu.itch.autenticacion.entity.LlaveAcceso;
import mx.edu.itch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.autenticacion.repository.LlaveAccesoRepository;

/**
 * Le dice a la libreria de Yubico que llaves tiene cada cuenta (interfaz CredentialRepository).
 * El "user handle" que se le da al navegador es el usuarioId en 8 bytes: no es un dato personal.
 */
@Component
@RequiredArgsConstructor
public class RepositorioLlavesWebAuthn implements CredentialRepository {

    private final LlaveAccesoRepository llaveRepository;
    private final CredencialRepository credencialRepository;

    public static ByteArray userHandle(Long usuarioId) {
        return new ByteArray(ByteBuffer.allocate(Long.BYTES).putLong(usuarioId).array());
    }

    public static Optional<Long> usuarioIdDe(ByteArray userHandle) {
        if (userHandle == null || userHandle.size() != Long.BYTES) {
            return Optional.empty();
        }
        return Optional.of(ByteBuffer.wrap(userHandle.getBytes()).getLong());
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return credencialRepository.findByUsernameIgnoreCase(username)
                .map(c -> llaveRepository.findByUsuarioIdOrderByFechaCreacionDesc(c.getUsuarioId()).stream()
                        .map(l -> PublicKeyCredentialDescriptor.builder().id(desdeBase64(l.getCredencialId())).build())
                        .collect(Collectors.toSet()))
                .orElse(Set.of());
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return credencialRepository.findByUsernameIgnoreCase(username).map(c -> userHandle(c.getUsuarioId()));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return usuarioIdDe(userHandle).flatMap(credencialRepository::findByUsuarioId).map(Credencial::getUsername);
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return llaveRepository.findByCredencialId(credentialId.getBase64Url())
                .filter(l -> userHandle(l.getUsuarioId()).equals(userHandle))
                .map(RepositorioLlavesWebAuthn::registrada);
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return llaveRepository.findByCredencialId(credentialId.getBase64Url())
                .map(l -> Set.of(registrada(l)))
                .orElse(Set.of());
    }

    private static RegisteredCredential registrada(LlaveAcceso l) {
        return RegisteredCredential.builder()
                .credentialId(desdeBase64(l.getCredencialId()))
                .userHandle(userHandle(l.getUsuarioId()))
                .publicKeyCose(desdeBase64(l.getLlavePublica()))
                .signatureCount(l.getContador())
                .build();
    }

    static ByteArray desdeBase64(String base64url) {
        try {
            return ByteArray.fromBase64Url(base64url);
        } catch (Base64UrlException e) {
            throw new IllegalStateException("Llave de acceso guardada con formato invalido", e);
        }
    }
}
