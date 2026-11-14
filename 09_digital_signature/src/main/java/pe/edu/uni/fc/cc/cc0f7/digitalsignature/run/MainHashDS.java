package pe.edu.uni.fc.cc.cc0f7.digitalsignature.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.digitalsignature.services.DigitalSignatureService;
import pe.edu.uni.fc.cc.cc0f7.hashing.services.HashService;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase de ejecución de una firma y verificación
 */
public class MainHashDS {
    public static void main(String[] args){
        System.out.println("Main Hash Digital Signature !!!");
        if (Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        String originalMessage = "Mensaje original a ser firmado mediante hash y el algoritmo RSA";
        System.out.println("Mensaje original: " + originalMessage);
        // servicios
        AlgorithmParameterSpec algorithmParameterSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(algorithmParameterSpec);
        HashService hashService = new HashService(SHA_256_ALGORITHM);
        DigitalSignatureService digitalSignatureService = new DigitalSignatureService();
        // Generar llaves RSA
        KeyPair rsaKeyPair = keyPairGeneratorService.generateKeyPair();
        if (rsaKeyPair.getPrivate() == null || rsaKeyPair.getPublic() == null) {
            System.err.println("Error al generar el par de llaves RSA.");
            return;
        }
        // calcular el hash
        BigInteger originalHash = hashService.hash(originalMessage);
        if (originalHash == null){
            System.err.println("Error al generar el hash del mensaje");
            return;
        }
        // firmar el hash
        BigInteger signature = digitalSignatureService.signHash(originalHash, (RSAPrivateKey) rsaKeyPair.getPrivate());
        if (signature == null){
            System.err.println("Error al generar la firma del hash.");
            return;
        }
        // Simulación en el receptor
        String receiveMessage = originalMessage;
        BigInteger originalMessageHash = hashService.hash(receiveMessage);
        BigInteger receivedSignature = signature;
        RSAPublicKey rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic(); // solo se tiene acceso a la llave pública
        boolean verified = digitalSignatureService.verifyHash(originalMessageHash, receivedSignature, (RSAPublicKey) rsaPublicKey);
        System.out.println("Verificación del dato enviado: " + verified);
    }
}
