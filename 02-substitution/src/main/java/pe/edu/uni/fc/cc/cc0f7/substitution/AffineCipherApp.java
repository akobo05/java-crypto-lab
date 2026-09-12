package pe.edu.uni.fc.cc.cc0f7.substitution;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.ALPHABET_SIZE;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.gcd;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.modulo;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.modInverse;

/**
 * Clase de diseno que implementa el cifrado Affine
 */

public class AffineCipherApp {

    public static String encrypt(String plainText, int a, int b){
        String result = "";
        for (int i = 0; i< plainText.length(); i++){
            char c = plainText.charAt(i);
            //verificar si es letra
            if (Character.isLetter(c)){
                //verificar si es mayuscula o minuscula
                char base = Character.isUpperCase(c) ? 'A' : 'a';
                c = (char) (modulo((a * (c - base) + b) ,ALPHABET_SIZE) + base);
            }
            result += c;
        }
        return result;
    }

    public static String decrypt(String encryptedText,int inv_a, int b){

        String result = "";
        for(int i = 0; i < encryptedText.length(); i++){
            char c = encryptedText.charAt(i);
            if(Character.isLetter(c)){
                char base = Character.isUpperCase(c) ? 'A' : 'a';
                c = (char) (modulo((inv_a * (c - base - b)), ALPHABET_SIZE) + base);
            }
            result += c;
        }
        return result;
    }

    public static void main(String[] args) {
        System.out.println("Affine Cipher App");

        int a = 11;
        int b = 6;
        int res = gcd(a, ALPHABET_SIZE);
        System.out.println("GCD = " + res);
        int inv_a = modInverse(a, ALPHABET_SIZE);
        System.out.println("Inverse a = " + inv_a);

        String original = "Este es un texto plano.";
        String encrypted = encrypt(original, a, b);
        String decrypted = decrypt(encrypted, inv_a, b);
        System.out.println("Original : " + original);
        System.out.println("Encrypted : " + encrypted);
        System.out.println("Decrypted : " + decrypted);
    }
}
