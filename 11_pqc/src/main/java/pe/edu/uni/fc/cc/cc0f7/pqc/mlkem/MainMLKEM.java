package pe.edu.uni.fc.cc.cc0f7.pqc.mlkem;

import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.ML_KEM_ALGORITHM;

/**
 * Clase
 */
public class MainMLKEM {
    public static void main(String[] args) {
        System.out.println("Main ML-KEM !!!");
        // provider
        String BC_PROVIDER = BouncyCastleProvider.PROVIDER_NAME;
        if (Security.getProvider(BC_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        // key parameters
        AlgorithmParameterSpec algorithmParameterSpec = MLKEMParameterSpec.ml_kem_768;
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(algorithmParameterSpec, BC_PROVIDER);
        // ML-KEM key pair generation (Alice)
        KeyPair keyPair = keyPairGeneratorService.generateKeyPair();
        // encapsulate
        Encapsulator encapsulator = new Encapsulator(BC_PROVIDER, ML_KEM_ALGORITHM);
        Encapsulator.EncapsulationResult encapsulated = encapsulator.encapsulate(keyPair.getPublic());
        // Decapsulate
        Decapsulator decapsulator = new Decapsulator(BC_PROVIDER, ML_KEM_ALGORITHM);
        SecretKey secretKey = decapsulator.decapsulate(keyPair.getPrivate(), encapsulated.encapsulation());
        // verify
        if (encapsulated.secretKey().hashCode() == secretKey.hashCode()) {
            System.out.println("Llave secreta compartida exitosamente");
        } else {
            System.out.println("La llave secreta ha sido alterada");
        }
    }
}
