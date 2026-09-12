package pe.edu.uni.fc.cc.cc0f7.substitution;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pe.edu.uni.fc.cc.cc0f7.substitution.CaesarCipherApp.encrypt;
import static pe.edu.uni.fc.cc.cc0f7.substitution.CaesarCipherApp.decrypt;

/**
 * Clase de prueba para la funcionalidad incorporada en la clase CaesarCipherApp
 */
public class CaesarCipherAppTest {

    @Test
    public void testEncrypt() {
        String plainText = "abc";
        int key = 3;
        String encryptedText = "def";
        assertEquals(encryptedText, encrypt(plainText,key));
    }

    @Test
    public void testDecrypt() {
        String encryptedText = "def";
        int key = 3;
        String decryptedText = "abc";
        assertEquals(decryptedText, decrypt(encryptedText,key));
    }

}
