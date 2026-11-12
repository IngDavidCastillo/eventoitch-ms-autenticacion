package mx.edu.itch.autenticacion.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import mx.edu.itch.autenticacion.config.UsuarioAutenticado;
import mx.edu.itch.autenticacion.dto.AuthResponseDTO;
import mx.edu.itch.autenticacion.dto.LoginRequestDTO;
import mx.edu.itch.autenticacion.dto.PasswordRequestDTO;
import mx.edu.itch.autenticacion.dto.RegistroRequestDTO;
import mx.edu.itch.autenticacion.dto.ValidarResponseDTO;
import mx.edu.itch.autenticacion.service.AuthService;

/**
 * Endpoints de /api/v1/auth (contrato, seccion 8).
 * Quien puede usar cada uno se define en SecurityConfig.
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    /** Publico: solo ESTUDIANTE o INVITADO. */
    @PostMapping("/registro")
    public ResponseEntity<AuthResponseDTO> registro(@Valid @RequestBody RegistroRequestDTO dto) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.registrarPublico(dto));
    }

    /** ADMINISTRADOR: cualquier rol. */
    @PostMapping("/admin/registro")
    public ResponseEntity<AuthResponseDTO> registroPorAdministrador(@Valid @RequestBody RegistroRequestDTO dto) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.registrarPorAdministrador(dto));
    }

    /** Publico. */
    @PostMapping("/login")
    public AuthResponseDTO login(@Valid @RequestBody LoginRequestDTO dto) {
        return authService.login(dto);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        authService.logout(solicitante);
        return ResponseEntity.noContent().build();
    }

    /** Lo usan el frontend y otros servicios para saber si el token sigue vigente. */
    @GetMapping("/validar")
    public ValidarResponseDTO validar(@AuthenticationPrincipal UsuarioAutenticado solicitante) {
        return authService.validar(solicitante);
    }

    @PutMapping("/password")
    public ResponseEntity<Void> cambiarPassword(@AuthenticationPrincipal UsuarioAutenticado solicitante,
            @Valid @RequestBody PasswordRequestDTO dto) {
        authService.cambiarPassword(solicitante, dto);
        return ResponseEntity.noContent().build();
    }
}
