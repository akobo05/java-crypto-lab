package pe.edu.uni.fc.cc.cc0f7.substitution.services;

import java.util.Arrays;

import static pe.edu.uni.fc.cc.cc0f7.common.Utils.switchCase;

/**
 * Clase que implementa la funcionalidad del cifrado Substitution
 */
public class SubstitutionCipher {
    private final char[] charsMap;
    private final int[] indexMap = new int[128];

    public SubstitutionCipher(char[] charsMap) {
        this.charsMap = charsMap;
        createIndexMap();
    }

    private void createIndexMap(){
        Arrays.fill(indexMap, -1);
        for (int i = 0; i < charsMap.length; i++){ //indice del charsMap
            char c = charsMap[i]; // se obtiene el caracter
            if (c < indexMap.length){
                indexMap[c] = i;
            } else {
                System.out.println("Caracter invalido: ");
            }
            indexMap[c] = i; //
        }
    }

    private int indexOfCharMap(char c){
        if (c > indexMap.length){return -1;}
        return indexMap[c];
    }

    public String encrypt(String plainText) {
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

    public String decrypt(String cipherText) {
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
}
