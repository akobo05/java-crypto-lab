package pe.edu.uni.fc.cc.cc0f7.container.services;

import javax.crypto.SecretKey;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.cert.Certificate;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PKCS12_KEYSTORE_TYPE;

/**
 * Clase que genera el contenedor PKCS#12
 */
public class ContainerCreationService {
    private final String provider;

    public ContainerCreationService() {
        this(BC_FIPS_PROVIDER);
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

    public boolean saveKeyMaterialIntoPKCS12Container(
            String filePath,
            String password,
            String alias,
            PrivateKey privateKey,
            X509Certificate[] certificateChain
    ){
        if (filePath == null || filePath.isEmpty() ||
                password == null || password.isEmpty() ||
                alias == null || alias.isEmpty()) {
            System.err.println("Las cadenas de texto deben ser cadenas validas!");
            return false;
        }
        if (fileExists(filePath)){
            System.err.println("El contenedor " + filePath + " ya existe !!!");
            return false;
        }
        if (privateKey == null || certificateChain == null) {
            System.err.println("El material criptografico es incorrecto!");
            return false;
        }
        try {
            KeyStore ks = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE, provider);
            ks.load(null, password.toCharArray());
            KeyStore.PrivateKeyEntry entry = new KeyStore.PrivateKeyEntry(privateKey, certificateChain);
            KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(password.toCharArray());
            ks.setEntry(alias, entry, protection);
            try(FileOutputStream fos = new FileOutputStream(filePath)){
                ks.store(fos, password.toCharArray());
            }
            return true;
        } catch (KeyStoreException | NoSuchProviderException | NoSuchAlgorithmException | IOException |
                 CertificateException e) {
            System.err.println("Error al intentar almacenar el contenedor: " + e);
            throw new RuntimeException(e);
        }

    }

    public record Credential(PrivateKey privateKey, X509Certificate certificate) {}

    public Credential loadCredentialFromContainer(String filePath, String password, String alias) {
        Credential credential;
        if (filePath == null || filePath.isEmpty() ||
                password == null || password.isEmpty() ||
                alias == null || alias.isEmpty()) {
            System.err.println("Las cadenas de texto deben ser cadenas validas!");
            return null;
        }
        if (!fileExists(filePath)){
            System.err.println("El contenedor " + filePath + " no existe!");
            return null;
        }
        try {
            KeyStore ks = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE, provider);
            try (FileInputStream fis = new FileInputStream(filePath)){
                ks.load(fis, password.toCharArray());
            }
            PrivateKey privateKey = (PrivateKey) ks.getKey(alias, password.toCharArray());
            X509Certificate certificate = (X509Certificate) ks.getCertificate(alias);
            credential = new Credential(privateKey, certificate);
        } catch (KeyStoreException | NoSuchProviderException | IOException | NoSuchAlgorithmException |
                 UnrecoverableKeyException | CertificateException e) {
            throw new RuntimeException(e);
        }
        return credential;
    }

    public boolean saveTrustStore(String filePath, String password, String alias, X509Certificate cer) {
        if(filePath == null || filePath.isEmpty() ||
                password == null || password.isEmpty() ||
                alias == null || alias.isEmpty() ||
                cer == null
        ){
         return false;
        }
        if(fileExists(filePath)){
            System.err.println("El contenedor " + filePath + " ya ha sido creado!");
            return false;
        }
        try {
            KeyStore trustStore = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE);
            trustStore.load(null, null);
            trustStore.setCertificateEntry(alias, cer);
            try (FileOutputStream fos = new FileOutputStream(filePath)){
                trustStore.store(fos, password.toCharArray());
            }
            return true;
        } catch (KeyStoreException | NoSuchAlgorithmException | IOException | CertificateException e) {
            throw new RuntimeException(e);
        }
    }
}
