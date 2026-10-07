package pe.edu.uni.fc.cc.cc0f7.container.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.container.services.ContainerCreationService;
import pe.edu.uni.fc.cc.cc0f7.container.services.KeyGeneratorService;

import javax.crypto.SecretKey;
import java.security.Security;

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
    }
}
