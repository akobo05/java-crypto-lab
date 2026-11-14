package pe.edu.uni.fc.cc.cc0f7.digitalsignature.services;

import java.math.BigInteger;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

/**
 * Clase que implementa las operaciones matemáticas de firma y verificación
 */
public class DigitalSignatureService {
    public BigInteger signHash(BigInteger originalHash, RSAPrivateKey rsaPrivateKey) {
        if (rsaPrivateKey == null || originalHash == null) {return null;}
        BigInteger d = rsaPrivateKey.getPrivateExponent();
        BigInteger n = rsaPrivateKey.getModulus();
        return originalHash.modPow(d, n);
    }
    private BigInteger recoverHash(BigInteger signature, RSAPublicKey rsaPublicKey){
        if (signature == null || rsaPublicKey == null) {return null;}
        BigInteger e = rsaPublicKey.getPublicExponent();
        BigInteger n = rsaPublicKey.getModulus();
        return signature.modPow(e, n);
    }
    public boolean verifyHash(BigInteger originalHash, BigInteger signature, RSAPublicKey rsaPublicKey){
        BigInteger recoveredHash = recoverHash(signature, rsaPublicKey);
        return recoveredHash.equals(originalHash);
    }
}
