package pe.edu.uni.fc.cc.cc0f7.dep.services;

import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.AsymmetricCipherService;
import pe.edu.uni.fc.cc.cc0f7.container.services.KeyGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.symmetric.services.AESGCMCipherService;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AAD_AES_GCM;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_GCM_IV_LENGHT;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_KEY_SIZE_256;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.generateIV;

/**
 * Clase emisora del protocolo de sobre digital (DEP)
 */
public class DEPSender {
    private byte[] cipheredMessage;
    private byte[] digitalEnvelope;

    public byte[] getCipheredMessage() {return cipheredMessage; }
    public byte[] getDigitalEnvelope() {return digitalEnvelope; }

    public void prepareForShipping(String message, PublicKey publicKey){
        // generate AES key
        KeyGeneratorService keyGeneratorService = new KeyGeneratorService();
        SecretKey aesKey = keyGeneratorService.generateAESKey(AES_KEY_SIZE_256);
        // cifrar el mensaje con la llave AES: iv || encrypted || tag
        AESGCMCipherService aesCipher = new AESGCMCipherService(aesKey.getEncoded());
        byte[] iv = generateIV(AES_GCM_IV_LENGHT);
        cipheredMessage = aesCipher.encrypt(message.getBytes(StandardCharsets.UTF_8), iv, AAD_AES_GCM.getBytes(StandardCharsets.UTF_8));
        // sobre digital: cifrar la llave AES con la llave publica del receptor
        AsymmetricCipherService rsaCipher = new AsymmetricCipherService(publicKey);
        digitalEnvelope = rsaCipher.encrypt(aesKey.getEncoded());
    }

}
