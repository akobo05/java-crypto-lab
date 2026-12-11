package pe.edu.uni.fc.cc.cc0f7.asymmetric.services;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;

import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchProviderException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase
 */
public class KeyPairGeneratorService {
    private final AlgorithmParameterSpec algorithmParameterSpec;
    private final String algorithm;
    private final String provider;
    private boolean instanced;

    public KeyPairGeneratorService(AlgorithmParameterSpec algorithmParameterSpec, String provider) {
        this.provider=provider;
        this.instanced = false;
        this.algorithmParameterSpec = algorithmParameterSpec;
        this.algorithm = inferAlgorithm(algorithmParameterSpec);
    }
    public KeyPairGeneratorService(AlgorithmParameterSpec algorithmParameterSpec) {
        this.provider = BC_FIPS_PROVIDER;
        this.instanced = false;
        this.algorithmParameterSpec = algorithmParameterSpec;
        this.algorithm = inferAlgorithm(algorithmParameterSpec);
    }

    private String inferAlgorithm(AlgorithmParameterSpec algorithmParameterSpec) {
        if (algorithmParameterSpec instanceof RSAKeyGenParameterSpec) {
            instanced = true;
            return RSA_ALGORITHM;
        } else if (algorithmParameterSpec instanceof ECGenParameterSpec) {
            instanced = true;
            return EC_ALGORITHM;
        } else if (algorithmParameterSpec instanceof MLDSAParameterSpec) {
            instanced = true;
            return ML_DSA_ALGORITHM;
        } else if (algorithmParameterSpec instanceof MLKEMParameterSpec) {
            instanced = true;
            return ML_KEM_ALGORITHM;
        } else {
            throw new IllegalArgumentException("No se pudo determinar el algoritmo!");
        }
    }

    public KeyPair generateKeyPair() {
        if(!instanced) {return null;}
        KeyPair keyPair;
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(algorithm, provider);
            keyPairGenerator.initialize(algorithmParameterSpec);
            keyPair = keyPairGenerator.generateKeyPair();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
        return keyPair;
    }
}
