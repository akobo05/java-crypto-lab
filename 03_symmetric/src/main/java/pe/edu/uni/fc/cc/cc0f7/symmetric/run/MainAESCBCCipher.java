package pe.edu.uni.fc.cc.cc0f7.symmetric.run;

import pe.edu.uni.fc.cc.cc0f7.symmetric.services.AESCBCCipherService;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.generateIV;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.randomKey;

/**
 * Clase
 */
public class MainAESCBCCipher {
    public static void main(String[] args) {
        System.out.println("Main AES CBC Cipher !!!");
        byte[] key = randomKey(AES_BYTES_LENGHT_KEY_16);
        AESCBCCipherService cipher = new AESCBCCipherService(key);
        byte[] iv = generateIV(AES_CBC_IV_LENGHT);
        byte[] msg = "Mensaje AES CBC confidencial".getBytes(StandardCharsets.UTF_8);
        // cifrar y decifrar
        byte[] encrypted = cipher.encrypt(msg, iv);
        byte[] decrypted = cipher.decrypt(encrypted);
        // imprimiendo
        System.out.println(new String(msg, StandardCharsets.UTF_8));
        System.out.println(Base64.getEncoder().encodeToString(encrypted));
        System.out.println(new String(decrypted, StandardCharsets.UTF_8));
        System.out.println("done!");
    }
}
