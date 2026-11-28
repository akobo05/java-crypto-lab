package pe.edu.uni.fc.cc.cc0f7.pki.services;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

import java.security.KeyPair;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_SIGN_ALGORITHM;

/**
 * Clase de generación de Csr
 */
public class CsrGeneratorService {
    private final String provider;
    public CsrGeneratorService() { this(BC_FIPS_PROVIDER);}
    public CsrGeneratorService(String provider) {this.provider=provider;}
    public PKCS10CertificationRequest createCsr(KeyPair userKeyPair, String userDN){
        PKCS10CertificationRequest csr;
        X500Name subjectDN = new X500Name(userDN);
        JcaPKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(
                subjectDN, userKeyPair.getPublic()
        );
        try {
            ContentSigner csrSigner = new JcaContentSignerBuilder(RSA_SIGN_ALGORITHM).setProvider(provider).build(userKeyPair.getPrivate());
            csr = csrBuilder.build(csrSigner);
        } catch (OperatorCreationException e) {
            throw new RuntimeException(e);
        }
        return csr;
    }

}
