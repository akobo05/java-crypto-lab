package pe.edu.uni.fc.cc.cc0f7.pqc.mldsa;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.ML_DSA_ALGORITHM;


/**
 * Clase
 */
public class MainMLDSA {
    public static void main(String[] args) {
        System.out.println("Main PQC MLDSA !!!");
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        // data to sign
        String document = "Criptografía PQC";
        byte[] data = document.getBytes(StandardCharsets.UTF_8);
        // MLDSA parameters to create key pair
        AlgorithmParameterSpec mlDsaParameter = MLDSAParameterSpec.ml_dsa_44;
        // services
        KeyPairGeneratorService keyPairGeneratorService;
        Signer signer;
        Verifier verifier;
        // instances
        keyPairGeneratorService = new KeyPairGeneratorService(
                mlDsaParameter, BouncyCastleProvider.PROVIDER_NAME
        );
        signer = new Signer(BouncyCastleProvider.PROVIDER_NAME);
        verifier = new Verifier(BouncyCastleProvider.PROVIDER_NAME);
        // key pair generate
        KeyPair mlDsaKeyPair = keyPairGeneratorService.generateKeyPair();
        // signing
        byte[] mlDsaSignature = signer.sign(ML_DSA_ALGORITHM, data, mlDsaKeyPair.getPrivate());
        boolean mlDsaValidity = verifier.verify(ML_DSA_ALGORITHM, data, mlDsaSignature, mlDsaKeyPair.getPublic());
        System.out.println("[ML-DSA] Firma validada : " + mlDsaValidity);
        //
        Result resultMLDSA = benchmark(BouncyCastleProvider.PROVIDER_NAME, ML_DSA_ALGORITHM, mlDsaParameter, data);
        StringBuilder res = new StringBuilder();
        res.append("[ML-DSA]:\n");
        res.append("KeyGenTimeMs: ").append(resultMLDSA.KeyGenTimeMs).append("\n");
        res.append("privateKeySize: ").append(resultMLDSA.privateKeySize).append("\n");
        res.append("publicKeySize: ").append(resultMLDSA.publicKeySize).append("\n");
        System.out.println(res);
    }

    private record Result(
            double KeyGenTimeMs,
            int privateKeySize,
            int publicKeySize
    ){};

    private static Result benchmark(String provider, String algorithm, AlgorithmParameterSpec algorithmParameterSpec, byte[] data) {
        Result result;
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(algorithmParameterSpec, provider);
        Signer signer = new Signer(provider);
        Verifier verifier = new Verifier(provider);
        // generate key pair
        long t1 = System.nanoTime();
        KeyPair keyPair = keyPairGeneratorService.generateKeyPair();
        long t2 = System.nanoTime();
        double KeyGenTimeMs = (t2 - t1)/1e6;
        int privateKeySize = keyPair.getPrivate().getEncoded().length;
        int publicKeySize = keyPair.getPublic().getEncoded().length;
        result = new Result(KeyGenTimeMs, privateKeySize, publicKeySize);
        return result;
    }
}