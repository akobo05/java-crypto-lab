package pe.edu.uni.fc.cc.cc0f7.pqc.mldsa;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;

public class Verifier {
    private final String provider;
    public Verifier(String provider) {this.provider = provider;}
    public boolean verify(String algorithm, byte[] data, byte[] signature, PublicKey publicKey) {
        boolean verified;
        try {
            Signature verifier = Signature.getInstance(algorithm, provider);
            verifier.initVerify(publicKey);
            verifier.update(data);
            verified = verifier.verify(signature);
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidKeyException | SignatureException e) {
            throw new RuntimeException(e);
        }
        return verified;
    }
}