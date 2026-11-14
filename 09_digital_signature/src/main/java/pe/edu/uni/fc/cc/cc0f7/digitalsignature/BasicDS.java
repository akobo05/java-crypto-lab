package pe.edu.uni.fc.cc.cc0f7.digitalsignature;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_KEY_SIZE_2048;

/**
 * Clase de diseno para generar y verificar una firma digital basica
 */
public class BasicDS {
    public static void main(String[] args){
        // Provider FIPS
        if (Security.getProvider("BC_FIPS_PROVIDER") == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        String originalMessage = "Basic Digital Signature !!!";
        // Generación de llaves RSA
        AlgorithmParameterSpec algorithmParameterSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(algorithmParameterSpec);
        KeyPair keyPair = keyPairGeneratorService.generateKeyPair();
        // llaves RSA
        PrivateKey privateKey = keyPair.getPrivate();
        PublicKey publicKey = keyPair.getPublic();
        // llaves especializadas RSA
        RSAPrivateKey rsaPrivateKey = (RSAPrivateKey) privateKey;
        RSAPublicKey rsaPublicKey = (RSAPublicKey) publicKey;
        // Extracción de parámetros de las llaves
        BigInteger d = rsaPrivateKey.getPrivateExponent();
        BigInteger n = rsaPrivateKey.getModulus();
        // convertir el mensaje a entero
        BigInteger originalNumericMessage = new BigInteger(1, originalMessage.getBytes());
        // signing
        BigInteger signature = originalNumericMessage.modPow(d, n);
        // resultados
        String sb =
                "Mensaje: " + originalMessage + '\n' +
                        "Mensaje numérico: " + originalNumericMessage + '\n' +
                        "Firma: " + signature + '\n' +
                        "Exponente privado: " + d + '\n' +
                        "Módulo: " + n;
        System.out.println(sb);
        // Extracción de parámetros de la llave pública
        BigInteger e = rsaPublicKey.getPublicExponent();
        // verificación
        BigInteger recovered = signature.modPow(e, n);
        boolean verified = recovered.equals(originalNumericMessage);
        String vb =
                "Mensaje numérico recuperado: " + recovered + '\n' +
                        "Firma validada: " + verified;
        System.out.println(vb);
    }
}
