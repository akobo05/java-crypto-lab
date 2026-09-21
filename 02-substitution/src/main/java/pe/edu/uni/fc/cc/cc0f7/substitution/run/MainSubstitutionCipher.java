package pe.edu.uni.fc.cc.cc0f7.substitution.run;
import pe.edu.uni.fc.cc.cc0f7.substitution.services.SubstitutionCipher;

/**
 * Clase que utiliza la clase SubstitutionCipher
 */
public class MainSubstitutionCipher {
    public static void main(String[] args) {
        System.out.println("Main Substitution Cipher!!!");
        char[] key = {
                'q','w','e','r','t','y','u','i','o','p',
                'a','s','d','f','g','h','j','k','l',
                'z','x','c','v','b','n','m'
        };
        SubstitutionCipher cipher = new SubstitutionCipher(key);

        String original_message = "Texto a ser cifrado con el algoritmo de substitution!";
        String encrypted_message = cipher.encrypt(original_message);
        String decrypted_message = cipher.decrypt(encrypted_message);

        System.out.println("Mensaje original: " + original_message);
        System.out.println("Mensaje encrypted: " + encrypted_message);
        System.out.println("Mensaje decrypted: " + decrypted_message);
    }

}

