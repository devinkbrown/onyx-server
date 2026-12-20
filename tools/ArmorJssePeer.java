// SPDX-License-Identifier: AGPL-3.0-or-later
// Independent loopback-only TLS 1.3 peer for armor_flight_measure.py (JDK 25).
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

public final class ArmorJssePeer {
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("client")) {
            runClient(args);
            return;
        }
        if (args.length != 3) {
            throw new IllegalArgumentException("expected server certificate, PKCS#8 key and group");
        }
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        var key = KeyFactory.getInstance("Ed25519").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[1]))));
        try (InputStream in = Files.newInputStream(Path.of(args[0]))) {
            var cert = CertificateFactory.getInstance("X.509").generateCertificate(in);
            store.setKeyEntry("test", key, new char[0], new Certificate[]{cert});
        }
        var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(store, new char[0]);
        var ctx = SSLContext.getInstance("TLSv1.3", "SunJSSE");
        ctx.init(km.getKeyManagers(), null, null);
        var loopback = InetAddress.getByName("127.0.0.1");
        try (var listener = (SSLServerSocket) ctx.getServerSocketFactory()
                .createServerSocket(0, 8, loopback)) {
            var config = listener.getSSLParameters();
            config.setProtocols(new String[]{"TLSv1.3"});
            config.setNamedGroups(new String[]{args[2]});
            config.setCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"});
            config.setApplicationProtocols(new String[]{"irc"});
            listener.setSSLParameters(config);
            System.out.println("ACCEPT " + listener.getLocalPort());
            while (true) {
                try (var peer = (SSLSocket) listener.accept()) {
                    peer.setSoTimeout(5000);
                    peer.startHandshake();
                    System.out.println("FINISHED");
                } catch (SSLException e) {
                    // The matrix includes deliberate no-common-group cases.
                    System.out.println("REFUSED");
                }
            }
        }
    }

    private static void runClient(String[] args) throws Exception {
        if (args.length != 6) {
            throw new IllegalArgumentException("expected client, address, port, CA, groups and verified name");
        }
        var trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        try (InputStream in = Files.newInputStream(Path.of(args[3]))) {
            trust.setCertificateEntry("test-ca", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        var tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(trust);
        var ctx = SSLContext.getInstance("TLSv1.3", "SunJSSE");
        ctx.init(null, tm.getTrustManagers(), null);
        var factory = (SSLSocketFactory) ctx.getSocketFactory();
        var groups = args[4].split(":");
        var payload = "armor-p256-hybrid-echo\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        try (var socket = (SSLSocket) factory.createSocket(args[1], Integer.parseInt(args[2]))) {
            socket.setSoTimeout(8000);
            SSLParameters config = socket.getSSLParameters();
            config.setProtocols(new String[]{"TLSv1.3"});
            config.setNamedGroups(groups);
            config.setCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"});
            config.setApplicationProtocols(new String[]{"irc"});
            config.setEndpointIdentificationAlgorithm("HTTPS");
            config.setServerNames(List.of(new SNIHostName(args[5])));
            socket.setSSLParameters(config);
            socket.startHandshake();
            var session = socket.getSession();
            if (!"TLSv1.3".equals(session.getProtocol()) || !"irc".equals(socket.getApplicationProtocol()) ||
                    !"CN=localhost".equals(session.getPeerPrincipal().getName())) {
                throw new SSLException("verification, protocol or ALPN did not match");
            }
            OutputStream out = socket.getOutputStream();
            out.write(payload);
            out.flush();
            byte[] echo = socket.getInputStream().readNBytes(payload.length);
            if (!Arrays.equals(payload, echo)) {
                throw new SSLException("application echo did not match");
            }
            System.out.println("VERIFY_OK PEER=" + session.getPeerPrincipal().getName());
            System.out.println("PROTOCOL=" + session.getProtocol());
            System.out.println("ALPN=" + socket.getApplicationProtocol());
            System.out.println("ECHO_OK " + echo.length);
        }
    }
}
