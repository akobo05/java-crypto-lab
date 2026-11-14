package pe.edu.uni.fc.cc.cc0f7.container.services;

import pe.edu.uni.fc.cc.cc0f7.pki.services.CertificateGeneratorService;

import javax.crypto.SecretKey;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.cert.Certificate;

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

    public boolean saveAsymmetricKeyPair(String filePath, String alias, String containerPassword, String keyUsePassword, KeyPair keyPair, String dn, int validityDays) {
        boolean ret = false;
        if (fileExists(filePath)) {
            System.err.println("El contenedor " + filePath + " ya existe !!!");
            return false;
        }
        X509Certificate cer =
                new CertificateGeneratorService(provider).generateRSASelfSignedCertificate(
                        keyPair, dn, validityDays);
        // container
        try {
            KeyStore ks = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE, provider);
            ks.load(null, containerPassword.toCharArray());
            Certificate[] chain = new Certificate[]{cer};
            KeyStore.PrivateKeyEntry entry = new KeyStore.PrivateKeyEntry(keyPair.getPrivate(), chain);
            KeyStore.PasswordProtection passwordProtection = new KeyStore.PasswordProtection(keyUsePassword.toCharArray());
            ks.setEntry(alias, entry, passwordProtection);
            try (FileOutputStream fos = new FileOutputStream(filePath)){
                ks.store(fos, containerPassword.toCharArray());
            }
            ret = true;
        } catch (KeyStoreException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        } catch (CertificateException e) {
            throw new RuntimeException(e);
        } catch (IOException e) {
            throw new RuntimeException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        return ret;
    }
}
