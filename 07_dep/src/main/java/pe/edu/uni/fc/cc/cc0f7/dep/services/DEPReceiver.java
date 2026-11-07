package pe.edu.uni.fc.cc.cc0f7.dep.services;

import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.AsymmetricCipherService;
import pe.edu.uni.fc.cc.cc0f7.symmetric.services.AESGCMCipherService;

import java.security.PrivateKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AAD_AES_GCM;

/**
 * Clase de recepción en el protocolo DEP
 */
public class DEPReceiver {

    public byte[] processShippedPayload(byte[] cipheredMessage, byte[] digitalEnvelope,PrivateKey privateKey) {
        // abrir sobre digital
        AsymmetricCipherService asymmetricCipherService = new AsymmetricCipherService(privateKey);
        byte[] rawAesKey = asymmetricCipherService.decrypt(digitalEnvelope);
        // descifrar el mensaje con la llave AES recuperada
        AESGCMCipherService aesGCMCipherService = new AESGCMCipherService(rawAesKey);
        byte[] decryptedMessage = aesGCMCipherService.decrypt(cipheredMessage, AAD_AES_GCM.getBytes());
        System.out.println("Receiver: Mensaje descifrado recuperado!");
        return decryptedMessage;
    }
}
