package pe.edu.uni.fc.cc.cc0f7.dep.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.dep.services.DEPReceiver;
import pe.edu.uni.fc.cc.cc0f7.dep.services.DEPSender;

import java.security.KeyPair;
import java.security.Security;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Base64;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.BC_FIPS_PROVIDER;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.RSA_KEY_SIZE_2048;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.byteToHex;

/**
 * Clase que utiliza las clases DEPSender y DEPReceiver
 */
public class MainDEP {
    public static void main(String[] args) {
        System.out.println("Main DEP !!!");
        // registrar el proveedor
        if (Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // el receptor genera su par de llaves RSA
        RSAKeyGenParameterSpec rsaKeyGenParameterSpec = new RSAKeyGenParameterSpec(RSA_KEY_SIZE_2048, RSAKeyGenParameterSpec.F4);
        KeyPair receiverKeyPair = new KeyPairGeneratorService(rsaKeyGenParameterSpec).generateKeyPair();
        DEPReceiver receiver = new DEPReceiver(receiverKeyPair);
        // el emisor cifra el mensaje y arma el sobre digital con la llave publica del receptor
        String message = "Mensaje confidencial enviado con sobre digital de Alice a Bob";
        DEPSender sender = new DEPSender();
        sender.prepareForShipping(message, receiver.getPublicKey());
        // el receptor abre el sobre y descifra el mensaje
        String recovered = receiver.openEnvelope(sender.getCipheredMessage(), sender.getDigitalEnvelope());
        // imprimiendo
        System.out.println("Texto original: " + message);
        System.out.println("Mensaje cifrado (Base64): " + Base64.getEncoder().encodeToString(sender.getCipheredMessage()));
        System.out.println("Sobre digital (Hex): " + byteToHex(sender.getDigitalEnvelope()));
        System.out.println("Texto recuperado: " + recovered);
        System.out.println("Correcto? " + (message.equals(recovered) ? "ok!" : "ko!"));
        System.out.println("done!");
    }
}
