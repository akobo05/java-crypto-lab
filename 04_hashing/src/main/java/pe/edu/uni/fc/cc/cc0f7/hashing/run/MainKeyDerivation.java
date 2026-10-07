package pe.edu.uni.fc.cc.cc0f7.hashing.run;

import pe.edu.uni.fc.cc.cc0f7.hashing.services.KeyDerivationService;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PBKDF2_KEY_SIZE_512;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.byteToHex;

/**
 * Clase
 */
public class MainKeyDerivation {
    public static void main(String[] args) {
        System.out.println("Main key Derivation!!!");
        KeyDerivationService keyDerivationService = new KeyDerivationService();
        char[] password = "123456".toCharArray();
        byte[] salt = "diegodv@example.com".getBytes(StandardCharsets.UTF_8);
        int iterations = 32;
        int keyLengthBits = PBKDF2_KEY_SIZE_512;

        byte[] derivedKey = keyDerivationService.deriveKey(password, salt, iterations, keyLengthBits);
        System.out.println("Llave derivada con PBKDF2 (Hex): " + byteToHex(derivedKey));
    }
}
