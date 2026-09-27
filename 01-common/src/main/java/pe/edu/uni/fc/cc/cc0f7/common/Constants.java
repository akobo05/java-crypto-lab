package pe.edu.uni.fc.cc.cc0f7.common;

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

}
