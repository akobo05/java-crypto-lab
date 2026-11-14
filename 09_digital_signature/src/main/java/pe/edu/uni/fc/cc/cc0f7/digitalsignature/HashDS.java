package pe.edu.uni.fc.cc.cc0f7.digitalsignature;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.hashing.services.HashService;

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
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.SHA_256_ALGORITHM;

/**
 * Clase de diseno que obtiene un firma digital con hash
 */
public class HashDS {
    public static void main(String[] args){
        // Provider FIPS
        if (Security.getProvider("BC_FIPS_PROVIDER") == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        String originalMessage = "Hash Digital Signature !!!";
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
        // Hash del mensaje
        HashService hashService = new HashService(SHA_256_ALGORITHM);
        BigInteger hashNumericOriginalMessage = hashService.hash(originalMessage);
        // firmar el hash
        BigInteger signature = hashNumericOriginalMessage.modPow(d,n);
        String sb =
                "Mensaje: " + originalMessage + '\n' +
                        "Hash numérico del mensaje original: " + hashNumericOriginalMessage + '\n' +
                        "Firma: " + signature + '\n' +
                        "Exponente privado: " + d + '\n' +
                        "Módulo: " + n;
        System.out.println(sb);
        // Extraccíon de parámetros de la llave pública
        BigInteger e = rsaPublicKey.getPublicExponent();
        // verificación
        BigInteger recoveredHash = signature.modPow(e, n);
        boolean verified = recoveredHash.equals(hashNumericOriginalMessage);
        String vb =
                "Mensaje numérico recuperado: " + recoveredHash + '\n' +
                        "Firma validada: " + verified;
        System.out.println(vb);

    }
}
