package pe.edu.uni.fc.cc.cc0f7.asymmetric.run;

import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.AsymmetricCipherService;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.AsymmetricSignerService;
import pe.edu.uni.fc.cc.cc0f7.asymmetric.services.KeyPairGeneratorService;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Security;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;
import static pe.edu.uni.fc.cc.cc0f7.common.Utils.byteToHex;

/**
 * Clase
 */
public class MainAsymmetric {
    public static void main(String[] args){
        System.out.println("Main Asymmetric");
        // provider?
        if(Security.getProvider(BC_FIPS_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        // RSA key pair
        AlgorithmParameterSpec rsaKeyGenParameterSpec = new RSAKeyGenParameterSpec(RSA_KEY_SIZE_2048, RSAKeyGenParameterSpec.F4);
        KeyPair rsaKeyPair = new KeyPairGeneratorService(rsaKeyGenParameterSpec).generateKeyPair();
        // RSA cipher
        String rsa_message = "this is a message to be ciphered with RSA algorithm";
        AsymmetricCipherService cipherService = new AsymmetricCipherService(rsaKeyPair);
        byte[] encryptedText = cipherService.encrypt(rsa_message.getBytes(StandardCharsets.UTF_8));
        byte[] decryptedText = cipherService.decrypt(encryptedText);
        System.out.println(rsa_message);
        System.out.println(byteToHex(encryptedText));
        System.out.println(new String(decryptedText, StandardCharsets.UTF_8));
        System.out.println("done !!!");
        // EC key pair
        AlgorithmParameterSpec eccKeyGenParameterSpec = new ECGenParameterSpec(EC_KEY_PARAMETER_SPEC);
        KeyPair eccKeyPair = new KeyPairGeneratorService(eccKeyGenParameterSpec).generateKeyPair();
        // EC signer
        String ecc_message = "this is a message to be signed with EC algorithm";
        AsymmetricSignerService signerService = new AsymmetricSignerService(eccKeyPair);
        byte[] signedText = signerService.sign(ecc_message.getBytes(StandardCharsets.UTF_8));
        boolean isverified = signerService.verify(signedText, ecc_message.getBytes(StandardCharsets.UTF_8));
        System.out.println(ecc_message);
        System.out.println(byteToHex(signedText));
        System.out.println("Verificado? " + isverified);
    }
}
