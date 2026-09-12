package pe.edu.uni.fc.cc.cc0f7.substitution;

import static pe.edu.uni.fc.cc.cc0f7.common.Utils.switchCase;

public class SubstitutionCipherApp {
    // mapa de caracteres
    static char[] charsMap = {
            'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p',
            'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l',
            'z', 'x', 'c', 'v', 'b', 'n', 'm'
    };
    protected static int indexOfCharsMap(char c){
        int index = -1;
        for (int i =0; i<charsMap.length;i++){
            if (c == charsMap[i]){
                index = i;
                break;
            }
        }
        return  index;
    }
    public static void main(String [] args){
        System.out.println("Substitution Cipher App !!!");
        System.out.println(charsMap.length);

        String original = "Texto a ser cifrado por el algoritmo de substitucion";
        String encrypt_message = encrypt(original);
        String decrypt_message = decrypt(encrypt_message);
        System.out.println(encrypt_message);
        System.out.println(decrypt_message);

    }

    public static String encrypt(String plaintext){
        StringBuilder result = new StringBuilder();
        for (int i =0; i< plaintext.length();i++){
            char c = plaintext.charAt(i);
            if (Character.isLetter(c)){
                if (Character.isUpperCase(c)){
                    c = switchCase(c);
                    c= charsMap[c-'a'];
                    c=switchCase(c);
                    result.append(c);
                }else {
                    c=charsMap[c-'a'];
                    result.append(c);
                }
            }else {
                result.append(c);
            }
        }
        return result.toString();
    }

    public static String decrypt(String ciphertext){
        StringBuilder result = new StringBuilder();
        for (int i=0; i< ciphertext.length();i++){
            char c= ciphertext.charAt(i);
            if (Character.isLetter(c)){
                if (Character.isUpperCase(c)){
                    c=switchCase(c);
                    c= (char)('a' + indexOfCharsMap(c));
                    c = switchCase(c);
                    result.append(c);
                }else {
                    c= (char)('a' + indexOfCharsMap(c));
                    result.append(c);
                }
            }
            else {
                result.append(c);
            }
        }
        return result.toString();
    }
}



