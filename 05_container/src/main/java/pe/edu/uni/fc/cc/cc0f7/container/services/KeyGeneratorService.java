package pe.edu.uni.fc.cc.cc0f7.container.services;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;

/**
 * Clase para la generación de llaves criptográficas
 */
public class KeyGeneratorService {
    private final String provider;

    public KeyGeneratorService(String provider) {
        this.provider = provider;
    }

    public KeyGeneratorService() {
        //this.provider = BC_FIPS_PROVIDER;
        this(BC_FIPS_PROVIDER);
    }

    /**
     *  Genera una llave simétrica AES
     * @param keySize es el tamaño de la llave AES
     * @return la llave AES a través de la clase SecretKey
     */
    public SecretKey generateAESKey(int keySize) {
        SecretKey secretKey;
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(AES_ALGORITHM, provider);
            keyGenerator.init(keySize);
            secretKey = keyGenerator.generateKey();
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
        return secretKey;
    }
}
