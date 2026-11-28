package pe.edu.uni.fc.cc.cc0f7.pki.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.container.services.CertificateGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.container.services.ContainerCreationService;
import pe.edu.uni.fc.cc.cc0f7.pki.services.CsrGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.pki.services.CsrSigningService;

import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase de ejecución de generación de CDs
 */
public class MainPki {
    public static void main(String[] args) {
        System.out.println("Main PKI !!!");
        if (Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // CA ROOT key pair
        AlgorithmParameterSpec caRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_4096,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair caRootRsaKeyPair = new KeyPairGeneratorService(caRsaSpec).generateKeyPair();
        String caRootDn = "CN=UNI ROOT, OU=OTI, O=UNI, C=PE";
        // SelfSigned ca root
        CertificateGeneratorService service = new CertificateGeneratorService();
        X509Certificate caRootCer = service.generateRSASelfSignedCertificate(
                caRootRsaKeyPair, caRootDn, CA_ROOT_VALIDITY_DAYS);
        // print CD
        String sb = caRootCer.getIssuerX500Principal().toString() + '\n' +
                caRootCer.getSubjectX500Principal().toString() + '\n' +
                caRootCer.getSerialNumber().toString() + '\n' +
                caRootCer.getNotBefore().toString() + '\n' +
                caRootCer.getNotAfter().toString() + '\n' +
                caRootCer.getPublicKey().toString();
        System.out.println(sb);
        // save CA
        ContainerCreationService containerCreationService = new ContainerCreationService();
        boolean success = containerCreationService.saveKeyMaterialIntoPKCS12Container(
                CA_ROOT_CONTAINER_FILENAME,
                PASSWORD,
                CA_ROOT_ALIAS,
                caRootRsaKeyPair.getPrivate(),
                new X509Certificate[] {caRootCer}
        );
        if (!success) {
            System.err.println("No se genero el contenedor de la CA!");
            return;
        }
        System.out.println("El contenedor de la ROOT CA fue creado satisfactoriamente en: " + CA_ROOT_CONTAINER_FILENAME);
        // end user
        AlgorithmParameterSpec endUserRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair endUserRsaKeyPair = new KeyPairGeneratorService(endUserRsaSpec).generateKeyPair();
        // create CSR
        CsrGeneratorService csrGeneratorService = new CsrGeneratorService();
        String endUserDN = "CN=Aaron Davila, OU=Facultad de Ciencias, O=UNI, C=PE";
        PKCS10CertificationRequest endUserCsr = csrGeneratorService.createCsr(
                endUserRsaKeyPair, endUserDN);
        // Load CA
        ContainerCreationService.Credential caRootCredential = containerCreationService.loadCredentialFromContainer(
                CA_ROOT_CONTAINER_FILENAME,
                PASSWORD,
                CA_ROOT_ALIAS
        );
        // sign
        CsrSigningService csrSigningService = new CsrSigningService();
        X509Certificate endUserCer = csrSigningService.signCsr(
                endUserCsr,
                END_USER_VALIDITY_DAYS,
                caRootCredential
        );
        // save
        success = containerCreationService.saveKeyMaterialIntoPKCS12Container(
                END_USER_CONTAINER_FILENAME,
                PASSWORD,
                END_USER_ALIAS,
                endUserRsaKeyPair.getPrivate(),
                new X509Certificate[] {endUserCer, caRootCredential.certificate()}
        );
        if(!success) {
            System.out.println("El error del usuario final no fue creado");
            return;
        }
        System.out.println("El contenedor del usuario final fue creado en: " + END_USER_CONTAINER_FILENAME);
    }
}
