package pe.edu.uni.fc.cc.cc0f7.asymmetric.services;

import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.EC_SIGN_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_SIGN_ALGORITHM;

/**
 * Clase
 */
public class AsymmetricSignerService {
    private final PublicKey publicKey;
    private final PrivateKey privateKey;
    private final String sign_algorithm;

    public AsymmetricSignerService(final KeyPair keyPair) {
        this.publicKey = keyPair.getPublic();
        this.privateKey = keyPair.getPrivate();
        if(publicKey instanceof RSAPublicKey) {
            this.sign_algorithm = RSA_SIGN_ALGORITHM;
        } else if (publicKey instanceof ECPublicKey) {
            this.sign_algorithm = EC_SIGN_ALGORITHM;
        } else {
            this.sign_algorithm = null;
        }
    }

    public byte[] sign(byte[] plainText) {
        if (sign_algorithm == null || privateKey == null) {return null;}
        byte[] signedData;
        try {
            Signature signature = Signature.getInstance(sign_algorithm);
            signature.initSign(privateKey);
            signature.update(plainText);
            signedData = signature.sign();
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException e) {
            throw new RuntimeException(e);
        }
        return signedData;
    }

    public boolean verify(byte[] signedData, byte[] plainText) {
        if (sign_algorithm == null || publicKey == null) {return false;}
        boolean verified;
        try {
            Signature signature = Signature.getInstance(sign_algorithm);
            signature.initVerify(publicKey);
            signature.update(plainText);
            verified = signature.verify(signedData);

        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException e) {
            throw new RuntimeException(e);
        }
        return verified;
    }

}
