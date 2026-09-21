package pe.edu.uni.fc.cc.cc0f7.symmetric.services;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.TRANSFORMATION_AES_CBC;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_GCM_IV_LENGHT;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_CBC_IV_LENGHT;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.TAG_LENGHT;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.TRANSFORMATION_AES_GCM;

/**
 * Clase
 */
public class AESCBCCipherService {
    private final byte[] key;

    public AESCBCCipherService(byte[] key) {
        this.key = key;

    }

    public byte[] encrypt(byte[] plainText, byte[] initVector) {
        byte[] totalEncryptedText;
        try {
            // configuración del cifrador
            IvParameterSpec iv = new IvParameterSpec(initVector);
            SecretKeySpec secretKeySpec = new SecretKeySpec(key, AES_ALGORITHM);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION_AES_CBC);
            cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec,iv);
            // cifrado del dato
            byte[] encryptedText = cipher.doFinal(plainText); // encrypted || tag
            // salida: crear iv || encrypted || tag
            totalEncryptedText = new byte[initVector.length + encryptedText.length];
            System.arraycopy(initVector, 0, totalEncryptedText, 0, initVector.length);
            System.arraycopy(encryptedText, 0, totalEncryptedText, initVector.length, encryptedText.length);

        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (NoSuchPaddingException e) {
            throw new RuntimeException(e);
        } catch (InvalidAlgorithmParameterException e) {
            throw new RuntimeException(e);
        } catch (InvalidKeyException e) {
            throw new RuntimeException(e);
        } catch (IllegalBlockSizeException e) {
            throw new RuntimeException(e);
        } catch (BadPaddingException e) {
            throw new RuntimeException(e);
        }

        return totalEncryptedText;
    }

    public byte[] decrypt(byte[] totalEncryptedText) {
        byte [] decryptedText;
        byte [] iv = new byte[AES_CBC_IV_LENGHT];
        byte [] encryptedText = new byte[totalEncryptedText.length - AES_CBC_IV_LENGHT];
        System.arraycopy(totalEncryptedText, 0, iv, 0, AES_CBC_IV_LENGHT);
        System.arraycopy(totalEncryptedText, AES_CBC_IV_LENGHT, encryptedText, 0, encryptedText.length);
        // cifrador
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION_AES_CBC);
            SecretKeySpec secretKeySpec = new SecretKeySpec(key, AES_ALGORITHM);
            IvParameterSpec ivParameterSpec = new IvParameterSpec(iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, ivParameterSpec);
            decryptedText = cipher.doFinal(encryptedText);

        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (NoSuchPaddingException e) {
            throw new RuntimeException(e);
        } catch (InvalidAlgorithmParameterException e) {
            throw new RuntimeException(e);
        } catch (InvalidKeyException e) {
            throw new RuntimeException(e);
        } catch (IllegalBlockSizeException e) {
            throw new RuntimeException(e);
        } catch (BadPaddingException e) {
            throw new RuntimeException(e);
        }
        return decryptedText;
    }
}
