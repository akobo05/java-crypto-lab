package pe.edu.uni.fc.cc.cc0f7.tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.*;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.Scanner;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.*;

/**
 * Clase
 */
public class TlsClient {
    public static void main(String[] args) {
        System.out.println("TLS Client!!!");
        String host = "localhost";
        try {
            KeyStore trustStore = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE);
            trustStore.load(new FileInputStream(CLIENT_TLS_FILENAME), PASSWORD.toCharArray());
            //
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);
            //
            SSLContext sslContext = SSLContext.getInstance(TLS_VERSION_1_3);
            sslContext.init(null, tmf.getTrustManagers(), null);
            //
            SSLSocketFactory sslSocketFactory = sslContext.getSocketFactory();
            // Captura de datos
            Scanner scanner = new Scanner(System.in);
            System.out.println("[Cliente] Ingrese el dato a ser enviado al servidor TLS...");
            String messageToBeSent = scanner.nextLine();
            //
            try (SSLSocket socket = (SSLSocket) sslSocketFactory.createSocket(host, TLS_PORT);
                 PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                 BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {
                socket.setEnabledProtocols(new String[]{TLS_VERSION_1_3});
                socket.startHandshake();
                System.out.println("[Cliente] Handshake correcto!");
                System.out.println("[Cliente] suite: " + socket.getSession().getCipherSuite());
                System.out.println("[Cliente] Cifrando y enviando el mensaje: " + messageToBeSent);
                out.println(messageToBeSent);
                // esperando la respuesta
                String response = in.readLine();
                if (response == null || response.isBlank()) {
                    System.err.println("[Cliente] El Servidor no pudo procesar el dato enviado");
                } else {
                    System.out.println("[Cliente] Respuesta descifrada enviada por el Servidor: " + response);
                }
            }
        } catch (CertificateException | KeyStoreException | KeyManagementException | NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException(e);
        }
    }
}
