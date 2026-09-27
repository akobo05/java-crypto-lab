package pe.edu.uni.fc.cc.cc0f7.hashing.services;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class HashService {
    private final String algorithm;
    public HashService(String algorithm){ this.algorithm=algorithm;}
    public byte[] hash(InputStream inputStream)  {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance(algorithm);
            byte[] bytes = new byte[1024];
            int bytesRead;
            while ((bytesRead=inputStream.read(bytes)) !=-1){
                md.update(bytes,0,bytesRead);
            }

        } catch (NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException(e);
        }
        return md.digest();
    }
}
