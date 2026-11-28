package pe.edu.uni.fc.cc.cc0f7.tls;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;

import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PASSWORD;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.PKCS12_KEYSTORE_TYPE;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.SERVER_TLS_FILENAME;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.TLS_PORT;
import static pe.edu.uni.fc.cc.cc0f7.common.Constants.TLS_VERSION_1_3;

/**
 * Clase
 */
public class TlsServer {
    public static void main(String[] args) {
        // UTF-8
        System.setOut(new PrintStream(System.out, true, StandardCharsets.UTF_8));
        System.out.println("TLS Server!!!");
        // configuración
        int puerto = TLS_PORT;
        String keyStorePath = SERVER_TLS_FILENAME;
        String keyStorePassword = PASSWORD;
        try {
            // cargar la credencial
            KeyStore keyStore = KeyStore.getInstance(PKCS12_KEYSTORE_TYPE);
            keyStore.load(new FileInputStream(keyStorePath), keyStorePassword.toCharArray());
            // capa de gestión de identidad
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, keyStorePassword.toCharArray());
            // capa de infraestructura
            SSLContext sslContext = SSLContext.getInstance(TLS_VERSION_1_3);
            sslContext.init(kmf.getKeyManagers(), null, null);
            // capa de abstracción de red
            SSLServerSocketFactory sslServerSocketFactory = sslContext.getServerSocketFactory();
            // capa de transporte
            SSLServerSocket sslServerSocket = (SSLServerSocket) sslServerSocketFactory.createServerSocket(puerto);
            // protocolo TLS
            sslServerSocket.setEnabledProtocols(new String[]{TLS_VERSION_1_3});
            System.out.println("[Server] Escuchar solicitudes de conexión segura TLS v1.3 en el puerto " + puerto);
            // bucle
            while (true) {
                // hilo principal
                SSLSocket sslSocket = (SSLSocket) sslServerSocket.accept();
                System.out.println("[Server] Nueva solicitud de conexión entrante");
                // delegar las conexiones
                new Thread(new ClientHandler(sslSocket)).start();

            }

        } catch (CertificateException | KeyStoreException | KeyManagementException | UnrecoverableKeyException | NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException(e);
        }
    }
}

class ClientHandler implements Runnable {

    private final SSLSocket socket;
    ClientHandler(SSLSocket socket) {
       this.socket = socket;
    }

    @Override
    public void run() {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
             PrintWriter out = new PrintWriter(socket.getOutputStream(), true)
        ) {
            // protocolo TLS entre pares
            SSLSession session = socket.getSession();
            System.out.println("[Server thread] Protocolo establecido: " + session.getProtocol());
            System.out.println("[Server thread] Suite de cifrado establecido: " + session.getCipherSuite());
            // confidencialidad, integridad
            String messageIn = in.readLine();
            if (messageIn == null || messageIn.isBlank()) {
                System.out.println("[Server thread] El mensaje recibido es inválido! no es procesado ..." );
            } else {
                System.out.println("[Server thread] Mensaje seguro recibido desde el cliente: " + messageIn);
                // Procesamiento
                String messageOut = messageIn.toUpperCase();
                System.out.println("[Servidor] messageIn: " +  messageIn);
                System.out.println("[Servidor] messageOut: " +  messageOut);
                System.out.println("[Server thread] Mensaje procesado exitosamente!");
                out.println(messageOut);
                System.out.println("[Server thread] Respuesta descifrada enviada al cliente satisfactoriamente ...");

            }
            System.out.println("[Server thread] Conexión con el cliente finalizada de forma segura");
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
