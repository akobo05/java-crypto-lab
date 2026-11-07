package pe.edu.uni.fc.cc.cc0f7.pki.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.pki.services.CertificateGeneratorService;

import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase de ejecución de generación de CDs
 */
public class PkiApp {
    public static void main(String[] args) {
        System.out.println("PKI App !!!");
        if (Security.getProperty(BC_FIPS_PROVIDER) == null){
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // key pair
        AlgorithmParameterSpec caRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_4096,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair caRsaKeyPair = new KeyPairGeneratorService(caRsaSpec).generateKeyPair();
        String ca_dn = "CN=UNI ROOT, O=UNI, OU=OTI C=PE";
        int validityDays = 365 * 8;
        // Selfsigned ca root
        CertificateGeneratorService service = new CertificateGeneratorService(BC_FIPS_PROVIDER);
        X509Certificate caCD =service.generateRSASelfSignedCertificate(caRsaKeyPair, ca_dn, validityDays);
        // imprimir CD
        System.out.println("Issuer: " + caCD.getIssuerX500Principal().toString());
        System.out.println("Subject: " + caCD.getSubjectX500Principal().toString());
        System.out.println("Signing algorithm: " + caCD.getSigAlgName());
        System.out.println("Public key: " + caCD.getPublicKey());
        System.out.println("NotBefore: " + caCD.getNotBefore());
        System.out.println("NotAfter: " + caCD.getNotAfter());
        System.out.println("SerialNumber: " + caCD.getSerialNumber());
    }
}
