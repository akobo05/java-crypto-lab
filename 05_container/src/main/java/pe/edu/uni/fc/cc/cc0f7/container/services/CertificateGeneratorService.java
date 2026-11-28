package pe.edu.uni.fc.cc.cc0f7.container.services;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_SIGN_ALGORITHM;

/**
 * Clase de generación de  CDs
 */
public class CertificateGeneratorService {
    private final String provider;
    public CertificateGeneratorService() {
        this(BC_FIPS_PROVIDER);
    }
    public CertificateGeneratorService(String provider) {
        this.provider = provider;
    }
    public X509Certificate generateRSASelfSignedCertificate(KeyPair keyPair, String dn, int validityDays){
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now);
        Date notAfter = new Date(now + validityDays*24*60*60*1000L);
        BigInteger serialNumber = BigInteger.valueOf(now);
        X500Name issuerDN = new X500Name(dn);
        X509v3CertificateBuilder cerBuilder = new JcaX509v3CertificateBuilder(
                issuerDN, serialNumber, notBefore, notAfter, issuerDN, keyPair.getPublic()
        );
        try {
            ContentSigner contentSigner = new JcaContentSignerBuilder(RSA_SIGN_ALGORITHM).setProvider(provider).build(keyPair.getPrivate());
            X509CertificateHolder cerHolder = cerBuilder.build(contentSigner);
            return new JcaX509CertificateConverter().setProvider(provider).getCertificate(cerHolder);
        } catch (OperatorCreationException | CertificateException e) {
            throw new RuntimeException(e);
        }
    }
}
