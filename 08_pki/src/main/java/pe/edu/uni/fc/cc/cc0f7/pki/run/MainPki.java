package pe.edu.uni.fc.cc.cc0f7.pki.run;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.container.services.ContainerCreationService;
import pe.edu.uni.fc.cc.cc0f7.container.services.CertificateGeneratorService;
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
        System.out.println("Main PKI App !!!");
        if (Security.getProperty(BC_FIPS_PROVIDER) == null){
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // CA ROOT key pair
        AlgorithmParameterSpec caRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_4096,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair caRootRsaKeyPair = new KeyPairGeneratorService(caRsaSpec).generateKeyPair();
        String caRootDn = "CN=UNI ROOT, OU=OTI, O=UNI, C=PE";
        int validityDays = 365 * 8;
        // Selfsigned ca root
        CertificateGeneratorService service = new CertificateGeneratorService();
        X509Certificate caRootCer =service.generateRSASelfSignedCertificate(caRootRsaKeyPair, caRootDn, CA_ROOT_VALIDITY_DAYS);
        // imprimir CD
        System.out.println("Issuer: " + caRootCer.getIssuerX500Principal().toString());
        System.out.println("Subject: " + caRootCer.getSubjectX500Principal().toString());
        System.out.println("Signing algorithm: " + caRootCer.getSigAlgName());
        System.out.println("Public key: " + caRootCer.getPublicKey());
        System.out.println("NotBefore: " + caRootCer.getNotBefore());
        System.out.println("NotAfter: " + caRootCer.getNotAfter());
        System.out.println("SerialNumber: " + caRootCer.getSerialNumber());

        ContainerCreationService containerCreationService = new ContainerCreationService();
        boolean success = containerCreationService.saveKeyMaterialIntoPKCS12Container(
                CA_ROOT_CONTAINER_FILENAME,
                PASSWORD,
                CA_ROOT_ALIAS,
                caRootRsaKeyPair.getPrivate(),
                new X509Certificate[]{caRootCer}
        );
        if (!success){
            System.err.println("No se genero contenido");
        }
        System.out.println("El contenedor del ROOT CA fue creado satisfactoriamente");

        AlgorithmParameterSpec endUserRsaSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPair endUserRsaKeyPair = new KeyPairGeneratorService(endUserRsaSpec).generateKeyPair();
        //create CSR
        CsrGeneratorService crsGeneratorService = new CsrGeneratorService();
        String endUserDN = "CN=Aaron Davila, OU= Facultad de Ciencias, O=UNI, C=PE ";
        PKCS10CertificationRequest endUserCrs = crsGeneratorService.createCsr(endUserRsaKeyPair,endUserDN);
        //Load CA
        ContainerCreationService.Credential caRootCredential = containerCreationService.loadCredentialFromContainer(
                CA_ROOT_CONTAINER_FILENAME,
                PASSWORD,
                CA_ROOT_ALIAS
        );

        //sign
        CsrSigningService csrSigningService = new CsrSigningService();
        X509Certificate endUserCer = csrSigningService.signCsr(
                endUserCrs,
                END_USER_VALIDITY,
                caRootCredential
        );
        //save
        success = containerCreationService.saveKeyMaterialIntoPKCS12Container(
                END_USER_CONTAINER_FILENAME,
                PASSWORD,
                END_USER_ALIAS,
                endUserRsaKeyPair.getPrivate(),
                new X509Certificate[] {endUserCer,caRootCredential.certificate()}
        );
        if (!success){
            System.err.println("El contenedor del usuario final no fue creado");
            return;
        }
        System.out.println("El contenedor del usuario final, fue creado en: " + END_USER_CONTAINER_FILENAME);
    }


}
