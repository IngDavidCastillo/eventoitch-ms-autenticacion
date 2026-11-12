package mx.edu.itch.autenticacion.mapper;

import org.springframework.stereotype.Component;

import mx.edu.itch.autenticacion.dto.RegistroRequestDTO;
import mx.edu.itch.autenticacion.dto.UsuarioRemotoRequestDTO;
import mx.edu.itch.autenticacion.entity.Rol;

/**
 * Convierte el registro en el perfil que se manda a ms-usuarios y calcula el username.
 */
@Component
public class RegistroMapper {

    public UsuarioRemotoRequestDTO toUsuarioRemoto(RegistroRequestDTO dto) {
        UsuarioRemotoRequestDTO perfil = new UsuarioRemotoRequestDTO();
        perfil.setNombre(dto.getNombre());
        perfil.setApellidos(dto.getApellidos());
        perfil.setNumeroControl(dto.getNumeroControl());
        perfil.setRfc(dto.getRfc());
        perfil.setEmail(dto.getEmail());
        perfil.setTelefono(dto.getTelefono());
        perfil.setFotografiaUrl(dto.getFotografiaUrl());
        perfil.setTipoUsuario(dto.getTipoUsuario().name());
        return perfil;
    }

    /**
     * ESTUDIANTE: numero de control. DOCENTE, ADMINISTRADOR y ORGANIZADOR: RFC en mayusculas.
     * INVITADO: email en minusculas. Devuelve null si falta el dato (ms-usuarios lo reporta como 400).
     */
    public String calcularUsername(RegistroRequestDTO dto) {
        Rol tipo = dto.getTipoUsuario();
        String valor = switch (tipo) {
            case ESTUDIANTE -> dto.getNumeroControl();
            case DOCENTE, ADMINISTRADOR, ORGANIZADOR -> dto.getRfc() == null ? null : dto.getRfc().toUpperCase();
            case INVITADO -> dto.getEmail() == null ? null : dto.getEmail().toLowerCase();
        };
        if (valor == null || valor.isBlank()) {
            return null;
        }
        return valor.trim();
    }
}
