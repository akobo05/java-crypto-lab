package pe.edu.uni.fc.cc.cc0f7.common;

import java.nio.file.Paths;

/**
 * Clase que alberga las constantes de los sub proyectos del proyecto Padre
 */
public class Constants {
    public static final String VERSION = "1.0.0";
    public static final int ALPHABET_SIZE = 26;
    public static final int UPPER_TO_LOWER_CASE=32;
    //AES
    public static final String AES_ALGORITHM= "AES";
    public static final int AES_BYTES_LENGHT_KEY_16 = 16;
    public static final int AES_BYTES_LENGHT_KEY_24 = 24;
    public static final int AES_BYTES_LENGHT_KEY_32 = 32;
    //AES CBC
    public static final String TRANSFORMATION_AES_CBC= "AES/CBC/PKCS5Padding";
    public static final int AES_CBC_IV_LENGHT = 16;
    //AES GCM
    public static final String TRANSFORMATION_AES_GCM = "AES/GCM/NoPadding";
    public static final int AES_GCM_IV_LENGHT = 12;
    public static final String AAD_AES_GCM = "HEADER";
    public static final int TAG_LENGHT = 128;
    //HASHING
    public static final String SHA_256_ALGORITHM = "SHA-256";
    public static final String PBKDF2_WITH_HMAC_SHA_256_ALGORITHM="PBKDF2WithHmacSHA256";
    public static final String PBKDF2_WITH_HMAC_SHA256_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final int PBKDF2_KEY_SIZE_512 = 512;
    // PROVIDER
    public static final String BC_FIPS_PROVIDER = "BCFIPS";
    public static final String BC_PROVIDER = "BC";
    // FILENAME
    public static final String P12_EXTENSION = ".p12";
    public static final String CER_EXTENSION = ".cer";
    public static final String USER_HOME = System.getProperty("user.home");
    // CONTAINER PKCS#12
    public static final String PKCS12_KEYSTORE_TYPE = "PKCS12";
    public static final String CONTAINER_PASSWORD = "container-password";
    public static final String KEY_USE_PASSWORD = "key-use-password";
    public static final String PASSWORD = "password";
    public static final String CA_ROOT_CONTAINER_FILENAME = Paths.get(USER_HOME, "ca-root-container" + P12_EXTENSION).toString();
    public static final String END_USER_CONTAINER_FILENAME = Paths.get(USER_HOME, "end-user-container" + P12_EXTENSION).toString();
    public static final String CA_ROOT_ALIAS = "ca_root_alias";
    public static final String END_USER_ALIAS = "end_user_alias";
    public static final int CA_ROOT_VALIDITY_DAYS = 365*8;
    public static final int END_USER_VALIDITY_DAYS = 365;
    // AES
    public static final String AES_CONTAINER_FILENAME = Paths.get(USER_HOME, "aes-container" + P12_EXTENSION).toString();
    // CERTIFICATES FILENAME
    public static final String USER_CD_FILENAME = Paths.get(USER_HOME, "user-cd" + CER_EXTENSION).toString();
    public static final int AES_KEY_SIZE_256 = 256;
    public static final String AES_ALIAS = "aes_key";
    //RSA
    public static final String RSA_CONTAINER_FILENAME = Paths.get(USER_HOME, "rsa-container" + P12_EXTENSION).toString();
    public static final String RSA_ALIAS = "rsa_key";
    public static final int RSA_KEY_SIZE_2048 = 2048;
    public static final int RSA_KEY_SIZE_3072 = 3072;
    public static final int RSA_KEY_SIZE_4096 = 4096;
    public static final String RSA_ALGORITHM = "RSA";
    public static final String RSA_SIGN_ALGORITHM = "SHA256WithRSA";
    // ECC
    public static final String EC_ALGORITHM = "EC";
    public static final String EC_KEY_PARAMETER_SPEC = "secp256r1";
    public static final String EC_SIGN_ALGORITHM = "SHA256withECDSA";
    //TLS
    public static final String TLS_VERSION_1_3= "TLSv1.3";
    public static final int TLS_PORT=8443;
    public static final String SERVER_TLS_FILENAME=Paths.get(USER_HOME, "server-tls" + P12_EXTENSION).toString();
    public static final String CLIENT_TLS_FILENAME = Paths.get(USER_HOME, "truststore" + P12_EXTENSION).toString();
    public static final String SERVER_TLS_ALIAS = "server_tls_alias";
    public static final String CLIENT_TLS_ALIAS = "client_tls_alias";
    //MLDSA
    public static final String ML_DSA_ALGORITHM="MLDSA";
    // MLKEM
    public static final String ML_KEM_ALGORITHM = "ML-KEM";
}
