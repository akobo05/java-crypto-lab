package pe.edu.uni.fc.cc.cc0f7.pqc.mlkem;

import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_ALGORITHM;

/**
 * Clase
 */
public class Encapsulator {
    private final String provider;
    private final String algorithm;
    public record EncapsulationResult(SecretKey secretKey, byte[] encapsulation){}
    public Encapsulator(String provider, String algorithm) {
        this.provider = provider;
        this.algorithm = algorithm;
    }

    public EncapsulationResult encapsulate(PublicKey publicKey) {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(algorithm, provider);
            KEMGenerateSpec kemGenerateSpec = new KEMGenerateSpec(publicKey, AES_ALGORITHM);
            keyGenerator.init(kemGenerateSpec);
            SecretKeyWithEncapsulation secretKeyWithEncapsulation = (SecretKeyWithEncapsulation) keyGenerator.generateKey();
            return new EncapsulationResult(secretKeyWithEncapsulation, secretKeyWithEncapsulation.getEncapsulation());
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidAlgorithmParameterException e) {
            throw new RuntimeException(e);
        }
    }
}
