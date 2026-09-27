package pe.edu.uni.fc.cc.cc0f7.hashing;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PBKDF2_WITH_HMAC_SHA_256_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.byteToHex;

public class KeyDerivationApp {
    public static void main(String[] args) {
        System.out.println("Key Derivation App !!!");
        final String password ="123456";
        final String salt = "user@example.com";
        final int iterations = 32;
        PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray(),salt.getBytes(),iterations,512);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_WITH_HMAC_SHA_256_ALGORITHM);
            byte[] hash = skf.generateSecret(keySpec).getEncoded();
            System.out.println("El valor SHA-256 con salt y password es : "+ byteToHex(hash));
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
    }
}
