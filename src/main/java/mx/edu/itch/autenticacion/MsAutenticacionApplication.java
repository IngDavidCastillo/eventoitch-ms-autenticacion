package mx.edu.itch.autenticacion;

import java.util.TimeZone;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class MsAutenticacionApplication {

	public static void main(String[] args) {
		// Todas las fechas y horas en hora local de Mexico (contrato, seccion 2)
		TimeZone.setDefault(TimeZone.getTimeZone("America/Mexico_City"));
		SpringApplication.run(MsAutenticacionApplication.class, args);
	}

}
