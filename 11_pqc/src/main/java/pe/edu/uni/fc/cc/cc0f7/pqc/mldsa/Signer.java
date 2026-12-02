package pe.edu.uni.fc.cc.cc0f7.pqc.mldsa;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.SignatureException;

public class Signer {
    private final String provider;
    public Signer(String provider) {this.provider=provider;}
    public byte[] sign(String algorithm, byte[] data, PrivateKey privateKey) {
        byte[] signedData;
        try {
            Signature signer = Signature.getInstance(algorithm, provider);
            signer.initSign(privateKey);
            signer.update(data);
            signedData = signer.sign();
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidKeyException | SignatureException e) {
            throw new RuntimeException(e);
        }
        return signedData;
    }
}