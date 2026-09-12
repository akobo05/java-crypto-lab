package pe.edu.uni.fc.cc.cc0f7.substitution;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.VERSION;

/**
 * Clase de diseño para implementar algoritmo de cifrado ceasar
 *
 * @author Aaron Davila Santos
 * @since 9/5/2026
 */
public class CeaserCipherApp {

    public static int modulo(int a, int n){
        int result = 0;
        if (n<=0){result =-1;}
        result = (a % n +n)%n;
        return result;
    }

    public static String encrypt(String plaintText,int key){
        String result ="";
        return result;
    }
    //public static String decrypt(){}
    public static void main(String[] args){
        System.out.println("Ceaser Cipher App : " + VERSION);
        String plainText="Hola mundo";
        int key =3;
        String cipherText = encrypt(plainText,key);
    }
}

