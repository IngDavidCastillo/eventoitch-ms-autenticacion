package mx.edu.itch.autenticacion.exception;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import jakarta.servlet.http.HttpServletRequest;
import mx.edu.itch.autenticacion.dto.ErrorResponseDTO;

/**
 * Convierte cualquier excepcion en la respuesta de error del contrato (seccion 4).
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(RecursoNoEncontradoException.class)
    public ResponseEntity<ErrorResponseDTO> noEncontrado(RecursoNoEncontradoException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.NOT_FOUND, "NO_ENCONTRADO", ex.getMessage(), req, null);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ErrorResponseDTO> rutaNoExiste(NoResourceFoundException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.NOT_FOUND, "NO_ENCONTRADO", "La ruta no existe", req, null);
    }

    @ExceptionHandler(ConflictoException.class)
    public ResponseEntity<ErrorResponseDTO> conflicto(ConflictoException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.CONFLICT, "CONFLICTO", ex.getMessage(), req, null);
    }

    /** Respaldo: si dos registros con el mismo username llegan al mismo tiempo, la base rechaza el segundo. */
    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ErrorResponseDTO> duplicadoEnBase(DataIntegrityViolationException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.CONFLICT, "CONFLICTO", "Ya existe una cuenta con ese username", req, null);
    }

    @ExceptionHandler(ValidacionException.class)
    public ResponseEntity<ErrorResponseDTO> reglaDeNegocio(ValidacionException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.BAD_REQUEST, "VALIDACION", ex.getMessage(), req, ex.getDetalles());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponseDTO> camposInvalidos(MethodArgumentNotValidException ex, HttpServletRequest req) {
        List<String> detalles = ex.getBindingResult().getFieldErrors().stream()
                .map(error -> error.getField() + ": " + error.getDefaultMessage())
                .toList();
        return respuesta(HttpStatus.BAD_REQUEST, "VALIDACION", "Hay datos faltantes o con formato incorrecto", req, detalles);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorResponseDTO> jsonInvalido(HttpMessageNotReadableException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.BAD_REQUEST, "VALIDACION", "El cuerpo de la peticion no es valido", req, null);
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<ErrorResponseDTO> metodoNoPermitido(HttpRequestMethodNotSupportedException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.METHOD_NOT_ALLOWED, "VALIDACION",
                "El metodo " + ex.getMethod() + " no esta permitido en esta ruta", req, null);
    }

    @ExceptionHandler(NoAutenticadoException.class)
    public ResponseEntity<ErrorResponseDTO> noAutenticado(NoAutenticadoException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.UNAUTHORIZED, "NO_AUTENTICADO", ex.getMessage(), req, null);
    }

    /** 403 EMAIL_NO_VERIFICADO: el front lleva a la pantalla para escribir el codigo del correo. */
    @ExceptionHandler(EmailNoVerificadoException.class)
    public ResponseEntity<ErrorResponseDTO> emailNoVerificado(EmailNoVerificadoException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.FORBIDDEN, "EMAIL_NO_VERIFICADO", ex.getMessage(), req, null);
    }

    @ExceptionHandler({ SinPermisoException.class, AccessDeniedException.class })
    public ResponseEntity<ErrorResponseDTO> sinPermiso(RuntimeException ex, HttpServletRequest req) {
        String mensaje = ex instanceof SinPermisoException ? ex.getMessage() : "No tienes permiso para esta accion";
        return respuesta(HttpStatus.FORBIDDEN, "SIN_PERMISO", mensaje, req, null);
    }

    @ExceptionHandler(CuentaBloqueadaException.class)
    public ResponseEntity<ErrorResponseDTO> cuentaBloqueada(CuentaBloqueadaException ex, HttpServletRequest req) {
        return respuesta(HttpStatus.TOO_MANY_REQUESTS, "CUENTA_BLOQUEADA", ex.getMessage(), req, null);
    }

    @ExceptionHandler(ServicioNoDisponibleException.class)
    public ResponseEntity<ErrorResponseDTO> servicioCaido(ServicioNoDisponibleException ex, HttpServletRequest req) {
        log.warn("{}: {}", ex.getMessage(), ex.getCause() != null ? ex.getCause().getMessage() : "");
        return respuesta(HttpStatus.SERVICE_UNAVAILABLE, "SERVICIO_NO_DISPONIBLE", ex.getMessage(), req, null);
    }

    /** Cualquier otro error: se registra en el log, pero al cliente nunca se le manda el stack trace. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponseDTO> errorInterno(Exception ex, HttpServletRequest req) {
        log.error("Error no controlado en {}", req.getRequestURI(), ex);
        return respuesta(HttpStatus.INTERNAL_SERVER_ERROR, "ERROR_INTERNO", "Ocurrio un error interno", req, null);
    }

    private ResponseEntity<ErrorResponseDTO> respuesta(HttpStatus status, String error, String mensaje,
            HttpServletRequest req, List<String> detalles) {
        ErrorResponseDTO cuerpo = new ErrorResponseDTO(status.value(), error, mensaje, req.getRequestURI(), detalles);
        return ResponseEntity.status(status).body(cuerpo);
    }
}
