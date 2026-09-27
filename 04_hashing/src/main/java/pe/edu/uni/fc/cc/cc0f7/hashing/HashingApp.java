package pe.edu.uni.fc.cc.cc0f7.hashing;


import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.SHA_256_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.byteToHex;

public class HashingApp {
    public static void main(String[] args) {
        System.out.println("Hashing App !!!");
        try {
            MessageDigest md = MessageDigest.getInstance(SHA_256_ALGORITHM);
            try (InputStream in = HashingApp.class.getResourceAsStream(HashingApp.class.getSimpleName()+ ".class")){
                final byte[] bytes = new byte[1024];
                if (in == null){
                    throw new IllegalArgumentException("El input stream no puede ser nulo");
                }
                for (int length=in.read(bytes); length !=-1;length= in.read(bytes)){
                    md.update(bytes,0,length);
                }
                final byte[] hash = md.digest();
                System.out.println("SHA-256 HASH: " +byteToHex(hash));
            };
        } catch (NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException(e);
        }
        System.out.println("done !!");

    }
}
