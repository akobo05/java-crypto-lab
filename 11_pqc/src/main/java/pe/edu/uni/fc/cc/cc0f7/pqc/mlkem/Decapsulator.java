package pe.edu.uni.fc.cc.cc0f7.pqc.mlkem;

import org.bouncycastle.jcajce.spec.KEMExtractSpec;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;

import static javax.crypto.KeyGenerator.getInstance;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_ALGORITHM;

/**
 * Clase
 */
public class Decapsulator {
    private final String provider;
    private final String algorithm;
    public Decapsulator(String provider, String algorithm) {
        this.provider = provider;
        this.algorithm = algorithm;
    }
    public SecretKey decapsulate(PrivateKey privateKey, byte[] encapsulate) {
        try {
            KeyGenerator keyGenerator = getInstance(algorithm, provider);
            KEMExtractSpec kemExtractSpec = new KEMExtractSpec(privateKey, encapsulate, AES_ALGORITHM);
            keyGenerator.init(kemExtractSpec);
            return keyGenerator.generateKey();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
    }
}
