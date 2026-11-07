package pe.edu.uni.fc.cc.cc0f7.asymmetric.services;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.EC_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_ALGORITHM;

/**
 * Clase
 */
public class AsymmetricCipherService {
    private final PublicKey publicKey;
    private final PrivateKey privateKey;
    private final String algorithm;

    public AsymmetricCipherService(final KeyPair keyPair){
        this.privateKey = keyPair.getPrivate();
        this.publicKey = keyPair.getPublic();
        if (publicKey instanceof RSAPublicKey) {
            this.algorithm = RSA_ALGORITHM;
        } else if (publicKey instanceof ECPublicKey) {
            this.algorithm = EC_ALGORITHM;
        } else {
            this.algorithm = null;
        }
    }

    public AsymmetricCipherService(final PublicKey publicKey){
        this.privateKey = null;
        this.publicKey = publicKey;
        if (publicKey instanceof RSAPublicKey) {
            this.algorithm = RSA_ALGORITHM;
        } else if (publicKey instanceof ECPublicKey) {
            this.algorithm = EC_ALGORITHM;
        } else {
            this.algorithm = null;
        }
    }

    public AsymmetricCipherService(final PrivateKey privateKey){
        this.privateKey = privateKey;
        this.publicKey = null;
        if (privateKey instanceof RSAPrivateKey){
            this.algorithm = RSA_ALGORITHM;
        } else if (privateKey instanceof ECPrivateKey){
            this.algorithm = EC_ALGORITHM;
        } else {
            this.algorithm = null;
        }
    }

    public byte[] encrypt(byte[] plainText) {
        if (this.algorithm == null || this.publicKey == null) {return null;}
        byte[] encryptedText;
        try {
            Cipher cipher = Cipher.getInstance(algorithm);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey);
            encryptedText = cipher.doFinal(plainText);
        } catch (NoSuchAlgorithmException | BadPaddingException | IllegalBlockSizeException | InvalidKeyException |
                 NoSuchPaddingException e) {
            throw new RuntimeException(e);
        }

        return encryptedText;
    }

    public byte[] decrypt(byte[] encryptedText) {
        if (this.algorithm == null || this.privateKey == null) {return null;}
        byte[] decryptedText;
        try {
            Cipher cipher = Cipher.getInstance(algorithm);
            cipher.init(Cipher.DECRYPT_MODE, privateKey);
            decryptedText = cipher.doFinal(encryptedText);
        } catch (NoSuchAlgorithmException | BadPaddingException | IllegalBlockSizeException | InvalidKeyException |
                 NoSuchPaddingException e) {
            throw new RuntimeException(e);
        }

        return decryptedText;
    }



}
