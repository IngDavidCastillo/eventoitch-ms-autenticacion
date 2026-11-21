package mx.edu.itch.autenticacion.dto;

import java.util.List;

/** Los 10 codigos de respaldo: solo se muestran esta vez (en la base van con BCrypt). */
public record CodigosRespaldoDTO(List<String> codigosRespaldo) {
}
