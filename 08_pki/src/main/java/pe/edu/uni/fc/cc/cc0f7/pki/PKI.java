package pe.edu.uni.fc.cc.cc0f7.pki;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;

import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Date;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase de diseño PKI
 */
public class PKI {
    public static void main(String[] args) {
        System.out.println("PKI !!!");
        // provider
        if (Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // RSA key pair
        AlgorithmParameterSpec userRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair userRsaKeyPair = new KeyPairGeneratorService(userRsaSpec).generateKeyPair();
        // DN
        String user_dn = "CN=Diego Manuel Delgado Velarde, OU=Facultad de Ciencias, O=UNI, C=PE";
        X500Name subjectDN = new X500Name(user_dn);
        JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(subjectDN, userRsaKeyPair.getPublic());
        // signing CSR
        ContentSigner userSigner;
        try {
            userSigner = new JcaContentSignerBuilder(RSA_SIGN_ALGORITHM).setProvider(BC_FIPS_PROVIDER).build(userRsaKeyPair.getPrivate());
        } catch (OperatorCreationException e) {
            throw new RuntimeException(e);
        }
        PKCS10CertificationRequest csr = csrBuilder.build(userSigner);
        System.out.println("CSR generado: " + csr.getSubject().toString());

        // la CA recibe el CSR, lo valida, y emite el CD
        // Simular una CA (par de llaves y sus datos)
        AlgorithmParameterSpec caRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_4096,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair caRsaKeyPair = new KeyPairGeneratorService(caRsaSpec).generateKeyPair();
        String ca_dn = "CN=UNI Root, O=UNI, C=PE";
        X500Name issuerDN = new X500Name(ca_dn);
        // Clase de intercambio
        JcaPKCS10CertificationRequest jcaCsr =  new JcaPKCS10CertificationRequest(csr).setProvider(BC_FIPS_PROVIDER);
        PublicKey userPublicKey;
        try {
            userPublicKey = jcaCsr.getPublicKey();
        } catch (InvalidKeyException | NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        // datos para el CD
        long now = System.currentTimeMillis();
        int validityDays = 365;
        Date notBefore = new Date(now);
        Date notAfter = new Date(now + validityDays*24*60*60*1000L);
        BigInteger serialNumber = BigInteger.valueOf(now);
        // Building X509v3 structure
        X509v3CertificateBuilder cerBuilder = new JcaX509v3CertificateBuilder(
                issuerDN, serialNumber, notBefore, notAfter, csr.getSubject(), userPublicKey
        );
        // Signer
        ContentSigner caSigner;
        try {
            caSigner = new JcaContentSignerBuilder(RSA_SIGN_ALGORITHM).setProvider(BC_FIPS_PROVIDER).build(caRsaKeyPair.getPrivate());
        } catch (OperatorCreationException e) {
            throw new RuntimeException(e);
        }
        X509CertificateHolder cerHolder = cerBuilder.build(caSigner);
        // standar
        X509Certificate userCD;
        try {
            userCD = new JcaX509CertificateConverter().setProvider(BC_FIPS_PROVIDER).getCertificate(cerHolder);
        } catch (CertificateException e) {
            throw new RuntimeException(e);
        }
        System.out.println("Issuer: " + userCD.getIssuerX500Principal().toString());
        System.out.println("Subject: " + userCD.getSubjectX500Principal().toString());
        System.out.println("Signing algorithm: " + userCD.getSigAlgName());
        System.out.println("Public key: " + userCD.getPublicKey());
        System.out.println("NotBefore: " + userCD.getNotBefore());
        System.out.println("NotAfter: " + userCD.getNotAfter());
        System.out.println("SerialNumber: " + userCD.getSerialNumber());
        // save
        try (FileOutputStream fos = new FileOutputStream(USER_CD_FILENAME)) {
            fos.write(userCD.getEncoded());
        } catch (IOException | CertificateEncodingException e) {
            throw new RuntimeException(e);
        }
        System.out.println("Certificado almacenado en: " + USER_CD_FILENAME);
    }
}
