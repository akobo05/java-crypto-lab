package pe.edu.uni.fc.cc.cc0f7.asymmetric;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.InvalidKeyException;
import java.util.Base64;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_KEY_SIZE_2048;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.byteToHex;

public class RSACipherApp {
    public static void main(String[] args) {
        System.out.println("RSA Cipher App !!!");
        KeyPairGenerator keyPairGenerator = null;
        try {
            keyPairGenerator = keyPairGenerator.getInstance(RSA_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        keyPairGenerator.initialize(RSA_KEY_SIZE_2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        PublicKey publicKey = keyPair.getPublic();
        PrivateKey  privateKey = keyPair.getPrivate();
        // cifrar y descifrar
        String message = "this is a message to be ciphered with RSA algorithm";
        byte [] encryptedMessage = encrypt(message.getBytes(StandardCharsets.UTF_8),publicKey);
        System.out.println("Encrypted message in Hex: " + byteToHex(encryptedMessage));
        System.out.println("Encrypted message in Base64: " + Base64.getEncoder().encodeToString(encryptedMessage));
        byte [] decryptedMessage = decrypt(encryptedMessage,privateKey);
        System.out.println(new String(decryptedMessage, StandardCharsets.UTF_8));
        System.out.println("Done !!!!");
    }

    private static byte [] encrypt(byte[] plainText,PublicKey publicKey){
        byte[] encryptedTex;
        try {
            Cipher cipher = Cipher.getInstance(RSA_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE,publicKey);
            encryptedTex = cipher.doFinal(plainText);
        } catch (NoSuchAlgorithmException e){
            throw new RuntimeException(e);
        } catch (NoSuchPaddingException e) {
            throw new RuntimeException(e);
        } catch (InvalidKeyException e) {
            throw new RuntimeException(e);
        } catch (IllegalBlockSizeException e) {
            throw new RuntimeException(e);
        } catch (BadPaddingException e) {
            throw new RuntimeException(e);
        }
        return encryptedTex;
    }
    private static byte [] decrypt(byte [] encryptedText, PrivateKey privateKey) throws RuntimeException {
        byte[] decryptedText;
        try {
            Cipher cipher = Cipher.getInstance(RSA_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE,privateKey);
            decryptedText=cipher.doFinal(encryptedText);
        } catch (NoSuchAlgorithmException |NoSuchPaddingException |InvalidKeyException |IllegalBlockSizeException |BadPaddingException e) {
            throw new RuntimeException(e);
        }

        return decryptedText;
    }
}
