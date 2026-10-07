package pe.edu.uni.fc.cc.cc0f7.container;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.security.cert.CertificateException;
import java.util.Arrays;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_ALGORITHM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_ALIAS;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_CONTAINER_FILENAME;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_KEY_SIZE_256;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.CONTAINER_PASSWORD;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.KEY_USE_PASSWORD;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PKCS12_KEYSTORE_TYPE;

/**
 * Clase de diseño AESContainer APP
 */
public class AESContainerApp {
    public static void main(String[] args) {
        System.out.println("AES Container App !!!");
        System.out.println(Arrays.toString(Security.getProviders()));
        if (Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        System.out.println(Arrays.toString(Security.getProviders()));
        // verificar existencia
        Path path = Paths.get(AES_CONTAINER_FILENAME);
        if (Files.exists(path)){
            System.err.println("El contenedor AES " + AES_CONTAINER_FILENAME + " ya existe !!!");
            return;
        }
        // Generar la llave AES
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(AES_ALGORITHM, BC_FIPS_PROVIDER);
            keyGenerator.init(AES_KEY_SIZE_256);
            SecretKey secretKet = keyGenerator.generateKey();
            // crear contenedor
            KeyStore keyStore = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE);
            keyStore.load(null, CONTAINER_PASSWORD.toCharArray());
            KeyStore.SecretKeyEntry secretKeyEntry = new KeyStore.SecretKeyEntry(secretKet);
            KeyStore.PasswordProtection passwordProtection = new KeyStore.PasswordProtection(KEY_USE_PASSWORD.toCharArray());
            keyStore.setEntry(AES_ALIAS, secretKeyEntry, passwordProtection);
            // guardar en la unidad de almacenamiento
            FileOutputStream fileOutputStream = new FileOutputStream(AES_CONTAINER_FILENAME);
            keyStore.store(fileOutputStream, CONTAINER_PASSWORD.toCharArray());
        } catch (NoSuchAlgorithmException | IOException | CertificateException | KeyStoreException |
                 NoSuchProviderException e) {
            throw new RuntimeException(e);
        }

    }
}
