package pe.edu.uni.fc.cc.cc0f7.pki.services;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import pe.edu.uni.fc.cc.cc0f7.container.services.ContainerCreationService;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_SIGN_ALGORITHM;

public class CsrSigningService {
    private final String provider;
    public CsrSigningService(){ this(BC_FIPS_PROVIDER);}
    public CsrSigningService(String provider){ this.provider=provider;}
    public X509Certificate signCsr(
            PKCS10CertificationRequest endUserCsr,
            int validityDays,
            ContainerCreationService.Credential caCredential){
        X509Certificate cer;
        JcaPKCS10CertificationRequest jcaCrs = new JcaPKCS10CertificationRequest(endUserCsr);
        try {
            PublicKey endUserPublicKey = jcaCrs.getPublicKey();
            X500Name issuerDn = X500Name.getInstance(
                    caCredential.certificate().getSubjectX500Principal().getEncoded());
            long now = System.currentTimeMillis();
            BigInteger serialNumber= BigInteger.valueOf(now);
            Date notBefore= new Date(now);
            Date notAfter= new Date(now+validityDays *24 * 60 * 60 * 1000L);
            X509v3CertificateBuilder cerBuilder = new JcaX509v3CertificateBuilder(
                    issuerDn, serialNumber,notBefore,notAfter,endUserCsr.getSubject(),  endUserPublicKey
            );
            ContentSigner cersigner = new JcaContentSignerBuilder(RSA_SIGN_ALGORITHM).setProvider(provider).build(caCredential.privateKey());
            X509CertificateHolder cerHolder = cerBuilder.build(cersigner);
            cer = new JcaX509CertificateConverter().setProvider(provider).getCertificate(cerHolder);

        } catch (InvalidKeyException | NoSuchAlgorithmException | OperatorCreationException | CertificateException e) {
            throw new RuntimeException(e);
        }

        return cer;
    }
}
