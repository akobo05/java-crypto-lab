package pe.edu.uni.fc.cc.cc0f7.pki.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.container.services.CertificateGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.container.services.ContainerCreationService;

import java.security.KeyPair;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 *
 */
public class MainTrustStore {
    public static void main(String[] args) {
        System.out.println("Main Trust Store!");
        if(Security.getProvider(BouncyCastleFipsProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // Server TLS
        AlgorithmParameterSpec rsaKeyParameterSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(rsaKeyParameterSpec);
        KeyPair keyPair = keyPairGeneratorService.generateKeyPair();
        // Server certificate
        CertificateGeneratorService certificateGeneratorService = new CertificateGeneratorService();
        String dn = "CN=localhost, OU=FC, O=UNI, C=PE";
        X509Certificate certificate = certificateGeneratorService.generateRSASelfSignedCertificate(
                keyPair,
                dn,
                END_USER_VALIDITY_DAYS
        );
        // almacenamos en el contenedor
        ContainerCreationService containerCreationService = new ContainerCreationService();
        boolean success;
        success = containerCreationService.saveKeyMaterialIntoPKCS12Container(
                SERVER_TLS_FILENAME,
                PASSWORD,
                SERVER_TLS_ALIAS,
                keyPair.getPrivate(),
                new X509Certificate[]{certificate}
        );
        if (!success) {
            System.err.println("Error intentando almacenar el contenedor!");
            return;
        }
        System.out.println("Contenedor para el servidor TLS creado correctamente en: " + SERVER_TLS_FILENAME);
        // Client TLS
        success = containerCreationService.saveTrustStore(
                CLIENT_TLS_FILENAME,
                PASSWORD,
                CLIENT_TLS_ALIAS,
                certificate
        );
        if (!success) {
            System.err.println("El Truststore ya existe!");
            return;
        }
        System.out.println("Truststore creado existosamente en: " + CLIENT_TLS_FILENAME);
    }
}

