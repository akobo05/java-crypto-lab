package pe.edu.uni.fc.cc.cc0f7.dep.services;

import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.AsymmetricCipherService;
import pe.edu.uni.fc.cc.cc0f7.symmetric.services.AESGCMCipherService;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AAD_AES_GCM;

/**
 * Clase receptora del protocolo de sobre digital (DEP)
 */
public class DEPReceiver {
    private final KeyPair keyPair;

    public DEPReceiver(KeyPair keyPair) {
        this.keyPair = keyPair;
    }

    public PublicKey getPublicKey() {return keyPair.getPublic(); }

    public String openEnvelope(byte[] cipheredMessage, byte[] digitalEnvelope) {
        // abrir el sobre digital: recuperar la llave AES con la llave privada
        AsymmetricCipherService rsaCipher = new AsymmetricCipherService(keyPair);
        byte[] aesKey = rsaCipher.decrypt(digitalEnvelope);
        // descifrar el mensaje con la llave AES recuperada
        AESGCMCipherService aesCipher = new AESGCMCipherService(aesKey);
        byte[] decryptedMessage = aesCipher.decrypt(cipheredMessage, AAD_AES_GCM.getBytes(StandardCharsets.UTF_8));
        return new String(decryptedMessage, StandardCharsets.UTF_8);
    }
}
