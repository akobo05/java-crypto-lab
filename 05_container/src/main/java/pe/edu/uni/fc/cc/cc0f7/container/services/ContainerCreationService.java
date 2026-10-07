package pe.edu.uni.fc.cc.cc0f7.container.services;

import javax.crypto.SecretKey;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PKCS12_KEYSTORE_TYPE;

/**
 * Clase que genera el contenedor PKCS#12
 */
public class ContainerCreationService {
    private final String provider;

    public ContainerCreationService() {
        this.provider = null;
    }

    public ContainerCreationService(String provider) {
        this.provider = provider;
    }

    private boolean fileExists(String filePath) {
        Path path = Paths.get(filePath);
        return Files.exists(path);
    }

    public boolean saveSymmetricKey(String filePath, String alias, String keyUsePassword, String containerPassword, SecretKey secretKey) {
        if (fileExists(filePath)) {
            System.err.println("El contenedor " + filePath + " ya existe !!!");
            return false;
        }
        try {
            KeyStore keyStore = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE);
            keyStore.load(null, containerPassword.toCharArray());
            KeyStore.SecretKeyEntry secretKeyEntry = new KeyStore.SecretKeyEntry(secretKey);
            KeyStore.PasswordProtection passwordProtection = new KeyStore.PasswordProtection(keyUsePassword.toCharArray());
            keyStore.setEntry(alias, secretKeyEntry, passwordProtection);

            try (FileOutputStream fileOutputStream = new FileOutputStream(filePath)){
                keyStore.store(fileOutputStream, containerPassword.toCharArray());
            }
            return true;
        } catch (KeyStoreException | NoSuchAlgorithmException | IOException | CertificateException e) {
            throw new RuntimeException(e);
        }
    }
}
