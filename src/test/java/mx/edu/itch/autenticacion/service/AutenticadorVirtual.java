package mx.edu.itch.autenticacion.service;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import com.upokecenter.cbor.CBORObject;

/**
 * Un "celular" de mentira para las pruebas: crea una llave EC P-256 y firma como lo haria un autenticador real
 * (WebAuthn nivel 2, atestacion "none"). Asi se prueba la libreria de Yubico de punta a punta sin navegador.
 */
class AutenticadorVirtual {

    private final KeyPair llaves;
    private final byte[] credencialId = new byte[16];
    private final String rpId;
    private final String origen;
    private int contador;
    private byte[] userHandle;

    AutenticadorVirtual(String rpId, String origen) throws Exception {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("EC");
        generador.initialize(new ECGenParameterSpec("secp256r1"));
        this.llaves = generador.generateKeyPair();
        new java.security.SecureRandom().nextBytes(credencialId);
        this.rpId = rpId;
        this.origen = origen;
    }

    String credencialIdBase64() {
        return b64(credencialId);
    }

    /** Responde a navigator.credentials.create(opciones). */
    @SuppressWarnings("unchecked")
    Map<String, Object> crear(Map<String, Object> publicKey) throws Exception {
        userHandle = Base64.getUrlDecoder().decode((String) ((Map<String, Object>) publicKey.get("user")).get("id"));
        byte[] clientData = clientData("webauthn.create", (String) publicKey.get("challenge"));

        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0x45); // UP + UV + AT (datos de la llave incluidos)
        authData.write(ByteBuffer.allocate(4).putInt(contador).array());
        authData.write(new byte[16]); // AAGUID
        authData.write(ByteBuffer.allocate(2).putShort((short) credencialId.length).array());
        authData.write(credencialId);
        authData.write(llavePublicaCose());

        CBORObject atestacion = CBORObject.NewMap()
                .Add("fmt", "none")
                .Add("attStmt", CBORObject.NewMap())
                .Add("authData", authData.toByteArray());

        Map<String, Object> respuesta = new LinkedHashMap<>();
        respuesta.put("clientDataJSON", b64(clientData));
        respuesta.put("attestationObject", b64(atestacion.EncodeToBytes()));
        return credencial(respuesta);
    }

    /** Responde a navigator.credentials.get(opciones), firmando con esta llave. */
    Map<String, Object> firmar(Map<String, Object> publicKey) throws Exception {
        return firmar(publicKey, llaves);
    }

    /** Igual, pero firmando con otra llave (para probar una firma falsa). */
    Map<String, Object> firmar(Map<String, Object> publicKey, KeyPair otra) throws Exception {
        contador++;
        byte[] clientData = clientData("webauthn.get", (String) publicKey.get("challenge"));
        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0x05); // UP + UV
        authData.write(ByteBuffer.allocate(4).putInt(contador).array());

        Signature firma = Signature.getInstance("SHA256withECDSA");
        firma.initSign(otra.getPrivate());
        firma.update(authData.toByteArray());
        firma.update(sha256(clientData));

        Map<String, Object> respuesta = new LinkedHashMap<>();
        respuesta.put("clientDataJSON", b64(clientData));
        respuesta.put("authenticatorData", b64(authData.toByteArray()));
        respuesta.put("signature", b64(firma.sign()));
        respuesta.put("userHandle", b64(userHandle));
        return credencial(respuesta);
    }

    static KeyPair otraLlave() throws Exception {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("EC");
        generador.initialize(new ECGenParameterSpec("secp256r1"));
        return generador.generateKeyPair();
    }

    private Map<String, Object> credencial(Map<String, Object> respuesta) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("id", b64(credencialId));
        c.put("rawId", b64(credencialId));
        c.put("type", "public-key");
        c.put("response", respuesta);
        c.put("clientExtensionResults", Map.of());
        return c;
    }

    private byte[] clientData(String tipo, String reto) {
        return ("{\"type\":\"" + tipo + "\",\"challenge\":\"" + reto + "\",\"origin\":\"" + origen
                + "\",\"crossOrigin\":false}").getBytes(StandardCharsets.UTF_8);
    }

    private byte[] llavePublicaCose() {
        ECPublicKey publica = (ECPublicKey) llaves.getPublic();
        return CBORObject.NewMap()
                .Add(1, 2) // kty: EC2
                .Add(3, -7) // alg: ES256
                .Add(-1, 1) // crv: P-256
                .Add(-2, coordenada(publica.getW().getAffineX()))
                .Add(-3, coordenada(publica.getW().getAffineY()))
                .EncodeToBytes();
    }

    private static byte[] coordenada(BigInteger valor) {
        byte[] bytes = valor.toByteArray();
        byte[] fija = new byte[32];
        int desde = Math.max(0, bytes.length - 32);
        int largo = Math.min(32, bytes.length);
        System.arraycopy(bytes, desde, fija, 32 - largo, largo);
        return fija;
    }

    private static byte[] sha256(byte[] datos) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(datos);
    }

    private static String b64(byte[] datos) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(datos);
    }
}
