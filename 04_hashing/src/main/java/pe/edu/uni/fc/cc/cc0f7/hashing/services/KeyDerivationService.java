package pe.edu.uni.fc.cc.cc0f7.hashing.services;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PBKDF2_WITH_HMAC_SHA256_ALGORITHM;

/**
 * Clase
 */
public class KeyDerivationService {
    private final String algorithm;

    public KeyDerivationService() {
        //this.algorithm = PBKDF2_WITH_HMAC_SHA256_ALGORITHM;
        this(PBKDF2_WITH_HMAC_SHA256_ALGORITHM);
    }

    public KeyDerivationService(String algorithm) {
        this.algorithm = algorithm;
    }

    /**
     *
     * @param password
     * @param salt salt es utilizado para prevenir ataques de Rainbow table
     * @param iterations iterations número de iteraciones aplicadas al hmac(firma digital que solo el usuario puede verificarlo)
     * @param keyLengthBits longitud deseada del hash resultante en bits
     * @return array de bites (llave derivada)
     */
    public byte[] deriveKey(char[] password, byte[] salt, int iterations, int keyLengthBits) {
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, iterations, keyLengthBits);
        SecretKeyFactory skf;
        try {
            skf = SecretKeyFactory.getInstance(algorithm);
            return skf.generateSecret(keySpec).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
    }
}
