package pe.edu.uni.fc.cc.cc0f7.container.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.container.services.ContainerCreationService;
import pe.edu.uni.fc.cc.cc0f7.container.services.KeyGeneratorService;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase de ejecución para probar la clase KeyGeneratorService
 */
public class MainContainer {
    public static void main(String[] args) {
        System.out.println("Main Container !!!");
        // registrar el proveedor
        if (Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // instanciar servicios
        KeyGeneratorService keyGeneratorService = new KeyGeneratorService();
        ContainerCreationService  containerCreationService = new ContainerCreationService();
        // generar la llave secreta
        SecretKey aesKey = keyGeneratorService.generateAESKey(AES_KEY_SIZE_256);
        // verificar la llave
        if (aesKey == null) {
            System.err.println("No se pudo generar la llave AES key !!!");
            return;
        }
        boolean success = containerCreationService.saveSymmetricKey(
                AES_CONTAINER_FILENAME,
                AES_ALIAS,
                KEY_USE_PASSWORD,
                CONTAINER_PASSWORD,
                aesKey
        );
        if (success) {
            System.out.println("Contenedor simétrico PKCS#12 guardado correctamente en: " + AES_CONTAINER_FILENAME);
        } else {
            System.err.println("No se pudo guardar la llave AES key !!!");
        }

        // Container RSA
        // Services
        AlgorithmParameterSpec rsaKeyParameterSpec = new RSAKeyGenParameterSpec(
                RSA_KEY_SIZE_2048,
                RSAKeyGenParameterSpec.F4
        );
        KeyPairGeneratorService keyPairGeneratorService = new KeyPairGeneratorService(rsaKeyParameterSpec);
        KeyPair rsaKeyPair =  keyPairGeneratorService.generateKeyPair();
        if (rsaKeyPair == null){
            System.err.println("No se genero el par de llaves RSA!");
            return;
        }
        String dn = "CN=UNI CA ROOT, O=UNI, OU=OTI C=PE";
        int validityDays = 365 * 8;
        containerCreationService = new ContainerCreationService(BC_FIPS_PROVIDER);
        success = containerCreationService.saveAsymmetricKeyPair(
                RSA_CONTAINER_FILENAME,
                RSA_ALIAS,
                CONTAINER_PASSWORD,
                KEY_USE_PASSWORD,
                rsaKeyPair,
                dn,
                validityDays
        );
        if(success){
            System.out.println("Se guardo el par de llaves RSA en el contenedor PKCS#12" + RSA_CONTAINER_FILENAME);
        } else {
            System.err.println("No se guardo el par de llaves RSA");
        }

    }
}
