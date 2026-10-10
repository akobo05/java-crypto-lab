package pe.edu.uni.fc.cc.cc0f7.asymmetric;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

public class ECCSignerApp {
    public static void main(String[] args) {
        System.out.println("ECC Cipher App!!!");
        KeyPairGenerator keyPairGenerator=null;
        try {
            keyPairGenerator =  KeyPairGenerator.getInstance(EC_ALGORITHM);
            keyPairGenerator.initialize(new ECGenParameterSpec(EC_KEY_PARAMETER_SPEC));
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (InvalidAlgorithmParameterException e) {
            throw new RuntimeException(e);
        }
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();
        //firmar y verificar
        String message = "This is a message to be signed with EC algorithm";
        byte[] signedData = sing(message.getBytes(StandardCharsets.UTF_8),privateKey);
        boolean verified = verify(signedData,message.getBytes(StandardCharsets.UTF_8),publicKey);
        System.out.println("Firma verificada: " + verified);
        System.out.println("Done !!");
    }

    private static byte[] sing(byte[] plainText, PrivateKey privateKey){
        byte[] signedData = null;
        try {
            Signature signature = Signature.getInstance(EC_SIGN_ALGORITHM);
            signature.initSign(privateKey);
            signature.update(plainText);
            signedData=signature.sign();
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e) {
            throw new RuntimeException(e);
        }
        return signedData;
    }
    private static boolean verify(byte[] signedData, byte[] plainText, PublicKey publicKey){
        boolean verified;
        try {
            Signature signature = Signature.getInstance(EC_SIGN_ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(plainText);
            verified = signature.verify(signedData);
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e) {
            throw new RuntimeException(e);
        }
        return verified;
    }
}
