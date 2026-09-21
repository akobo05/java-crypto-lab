package pe.edu.uni.fc.cc.cc0f7.substitution;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.VERSION;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.switchCase;

/**
 * Clase de diseño que implementa substitution cipher
 */
public class SubstitutionCipherApp {
    //mapa de caracteres
    static char[] charsMap = {
            'q','w','e','r','t','y','u','i','o','p',
            'a','s','d','f','g','h','j','k','l',
            'z','x','c','v','b','n','m'
    };

    public static int indexOfCharMap(char c){
        int index = -1;
        for (int i = 0; i < charsMap.length; i++){
            if (c == charsMap[i]){
                index = i;
                break;
            }
        }
        return index;
    }

    public static String encrypt(String plainText) {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < plainText.length(); i++) {
            char c = plainText.charAt(i);
            // verificar si es letra
            if(Character.isLetter(c)){
                // verificar si es mayuscula
                if(Character.isUpperCase(c)){
                    c =  switchCase(c); //convertimos minuscula
                    c = charsMap[c - 'a'];
                    c = switchCase(c);
                }else{
                    c = charsMap[c - 'a'];
                }
            }
            result.append(c);
        }
        return result.toString();
    }

    public static String decrypt(String cipherText) {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < cipherText.length(); i++) {
            char c = cipherText.charAt(i);
            if(Character.isLetter(c)){
                if (Character.isUpperCase(c)) {
                    c =  switchCase(c);
                    c = (char) ('a' + indexOfCharMap(c));
                    c = switchCase(c);
                } else {
                    c = (char) ('a' + indexOfCharMap(c));
                }
            }
            result.append(c);
        }
        return result.toString();
    }

    public static void main(String[] args) {
        System.out.println("Substitution cipher App" + VERSION);
        System.out.println(charsMap.length);
        String original_message = "Texto a ser cifrado con el algoritmo de substitution!";
        String encrypted_message = encrypt(original_message);
        String decrypted_message = decrypt(encrypted_message);

        System.out.println("Mensaje original: " + original_message);
        System.out.println("Mensaje encrypted: " + encrypted_message);
        System.out.println("Mensaje decrypted: " + decrypted_message);
    }
}
