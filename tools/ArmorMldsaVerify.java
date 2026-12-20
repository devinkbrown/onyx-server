// SPDX-License-Identifier: AGPL-3.0-or-later
// Independent JDK 25 Sun provider ML-DSA verifier for armor_mldsa_sign_interop.py.
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;

public final class ArmorMldsaVerify {
    private ArmorMldsaVerify() {}

    public static void main(String[] args) throws Exception {
        if (args.length != 4) {
            throw new IllegalArgumentException("expected scheme, certificate, message and signature");
        }
        String algorithm = switch (args[0]) {
            case "mldsa44" -> "ML-DSA-44";
            case "mldsa65" -> "ML-DSA-65";
            case "mldsa87" -> "ML-DSA-87";
            default -> throw new IllegalArgumentException("unknown ML-DSA scheme");
        };

        X509Certificate certificate;
        try (var input = Files.newInputStream(Path.of(args[1]))) {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509", "SUN")
                    .generateCertificate(input);
        }
        var key = java.security.KeyFactory.getInstance(algorithm, "SUN")
                .generatePublic(new X509EncodedKeySpec(certificate.getPublicKey().getEncoded()));
        var verifier = Signature.getInstance(algorithm, "SUN");
        verifier.initVerify(key);
        verifier.update(Files.readAllBytes(Path.of(args[2])));
        if (!verifier.verify(Files.readAllBytes(Path.of(args[3])))) {
            throw new SecurityException("ML-DSA signature verification failed");
        }
        System.out.println("VERIFIED");
    }
}
