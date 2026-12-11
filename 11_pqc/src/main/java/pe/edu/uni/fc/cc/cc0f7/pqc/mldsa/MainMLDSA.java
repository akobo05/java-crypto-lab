package pe.edu.uni.fc.cc.cc0f7.pqc.mldsa;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.ML_DSA_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_KEY_SIZE_3072;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_SIGN_ALGORITHM;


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
        printResult("ML-DSA", resultMLDSA);
        // RSA
        AlgorithmParameterSpec rsaParameterSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_3072,
                RSAKeyGenParameterSpec.F4
        );
        // RSA instances
        keyPairGeneratorService = new KeyPairGeneratorService(rsaParameterSpec, BouncyCastleProvider.PROVIDER_NAME);
        signer = new Signer(BouncyCastleProvider.PROVIDER_NAME);
        verifier = new Verifier(BouncyCastleProvider.PROVIDER_NAME);
        // RSA Key pair generation
        KeyPair rsaKeyPair = keyPairGeneratorService.generateKeyPair();
        // signing
        byte[] rsaSignature = signer.sign(RSA_SIGN_ALGORITHM, data, rsaKeyPair.getPrivate());
        boolean rsaValidity = verifier.verify(RSA_SIGN_ALGORITHM, data, rsaSignature, rsaKeyPair.getPublic());
        System.out.println("[RSA] Firma validada : " + rsaValidity);
        Result resultRSA = benchmark(BouncyCastleProvider.PROVIDER_NAME, RSA_SIGN_ALGORITHM, rsaParameterSpec, data);
        printResult("RSA-3072", resultRSA);
    }

    private record Result(
            double keyGenTimeMs,
            int privateKeySize,
            int publicKeySize,
            double signingTimeMs,
            int signatureSize,
            double verificationTimeMs
    ) {}

    private static void printResult(String name, Result r) {
        StringBuilder res = new StringBuilder();
        res.append("[").append(name).append("]:\n");
        res.append("KeyGenTimeMs: ").append(r.keyGenTimeMs()).append("\n");
        res.append("privateKeySize: ").append(r.privateKeySize()).append("\n");
        res.append("publicKeySize: ").append(r.publicKeySize()).append("\n");
        res.append("signingTimeMs: ").append(r.signingTimeMs()).append("\n");
        res.append("signatureSize: ").append(r.signatureSize()).append("\n");
        res.append("verificationTimeMs: ").append(r.verificationTimeMs());
        System.out.println(res);
    }

    private static Result benchmark(String provider, String algorithm, AlgorithmParameterSpec algorithmParameterSpec, byte[] data) {
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(algorithmParameterSpec, provider);
        Signer signer = new Signer(provider);
        Verifier verifier = new Verifier(provider);
        // generate key pair
        long t1 = System.nanoTime();
        KeyPair keyPair = keyPairGeneratorService.generateKeyPair();
        long t2 = System.nanoTime();
        double keyGenTimeMs = (t2 - t1) / 1e6;
        int privateKeySize = keyPair.getPrivate().getEncoded().length;
        int publicKeySize = keyPair.getPublic().getEncoded().length;
        //sign data
        long t3 = System.nanoTime();
        byte[] signature = signer.sign(algorithm, data, keyPair.getPrivate());
        long t4 = System.nanoTime();
        double signingTimeMs = (t4 - t3) / 1e6;
        int signatureSize = signature.length;
        // verify data
        long t5 = System.nanoTime();
        verifier.verify(algorithm, data, signature, keyPair.getPublic());
        long t6 = System.nanoTime();
        double verificationTimeMs = (t6 - t5) / 1e6;
        return new Result(keyGenTimeMs, privateKeySize, publicKeySize, signingTimeMs, signatureSize, verificationTimeMs);
    }
}