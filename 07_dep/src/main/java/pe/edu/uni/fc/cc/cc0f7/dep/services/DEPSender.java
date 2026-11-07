package pe.edu.uni.fc.cc.cc0f7.dep.services;

import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.AsymmetricCipherService;
import pe.edu.uni.fc.cc.cc0f7.container.services.KeyGeneratorService;
import pe.edu.uni.fc.cc.cc0f7.symmetric.services.AESGCMCipherService;

import javax.crypto.SecretKey;
import java.security.PublicKey;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_GCM_IV_LENGHT;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AES_KEY_SIZE_256;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.AAD_AES_GCM;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.generateIV;

/**
 * Clase de emisión en el protocolo DEP
 */
public class DEPSender {
    private byte[] cipheredMessage;
    private byte[] digitalEnvelope;

    public byte[] getCipheredMessage() {return cipheredMessage; }
    public byte[] getDigitalEnvelope() {return digitalEnvelope; }

    public void prepareForShipping(byte[] message, PublicKey publicKey){
        // generar la llave asimétrica AES
        KeyGeneratorService keyGeneratorService = new KeyGeneratorService();
        SecretKey aesKey = keyGeneratorService.generateAESKey(AES_KEY_SIZE_256);
        // cifrar el mensaje con AES-GCM
        AESGCMCipherService aesgcmCipherService = new AESGCMCipherService(aesKey.getEncoded());
        // parámetro de cifrado AES-GCM
        byte[] iv = generateIV(AES_GCM_IV_LENGHT);
        byte[] aad = AAD_AES_GCM.getBytes();
        cipheredMessage = aesgcmCipherService.encrypt(message, iv, aad);
        // crear digital envelope
        AsymmetricCipherService asymmetricCipherService = new AsymmetricCipherService(publicKey);
        digitalEnvelope = asymmetricCipherService.encrypt(aesKey.getEncoded());
        System.out.println("Sender: Mensaje cifrado y sobre digital sellado");

    }

}
