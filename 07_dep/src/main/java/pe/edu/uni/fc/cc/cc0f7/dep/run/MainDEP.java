package pe.edu.uni.fc.cc.cc0f7.dep.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.dep.services.DEPReceiver;
import pe.edu.uni.fc.cc.cc0f7.dep.services.DEPSender;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_KEY_SIZE_2048;

/**
 * Clase de ejecución del protocolo DEP
 */
public class MainDEP {
    public static void main(String[] args) {
        System.out.println("Main DEP !!!");
        // Registramos el provider
        if(Security.getProvider(BC_FIPS_PROVIDER) == null){
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // par de llaves RSA del receptor
        AlgorithmParameterSpec algorithmParameterSpec = new RSAKeyGenParameterSpec(RSA_KEY_SIZE_2048, RSAKeyGenParameterSpec.F4);
        KeyPair receiverKeyPair = new KeyPairGeneratorService(algorithmParameterSpec).generateKeyPair();
        // el mensaje a ser compartido
        byte[] message = "Este es un mensaje confidencial enviado desde el sender hacia el receiver".getBytes(StandardCharsets.UTF_8);
        // sender
        DEPSender depSender = new DEPSender();
        depSender.prepareForShipping(message, receiverKeyPair.getPublic());
        // receiver
        DEPReceiver depReceiver = new DEPReceiver();
        byte[] recoveredMessage = depReceiver.processShippedPayload(
                depSender.getCipheredMessage(), depSender.getDigitalEnvelope(), receiverKeyPair.getPrivate()
        );
        // pintar los mensajes
        String m1 = new String(message, StandardCharsets.UTF_8);
        String m2 = new String(recoveredMessage, StandardCharsets.UTF_8);
        System.out.println("Mensaje secreto: " + m1);
        System.out.println("Mensaje recuperado: " + m2);
        System.out.println("Es el mismo mensaje? " + m2.equals(m1));
    }
}
