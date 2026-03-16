import com.afreximbank.papss.CMSCryptoService;

import java.nio.file.Files;
import java.nio.file.Paths;

public class Main {

    public static void main(String[] args) throws Exception {

        CMSCryptoService cryptoService = new CMSCryptoService();
        String encryptedData = new String(Files.readAllBytes(Paths.get("src/resources/papssAckFileEncrypted.txt"))).trim();
        String pvtKey = new String(Files.readAllBytes(Paths.get("src/resources/AfreximPvtCert.p12"))).trim();
        String cert = new String(Files.readAllBytes(Paths.get("src/resources/AfreximPubCert.cer"))).trim();
        System.out.println("Encyrpted Data " + encryptedData);
        String Output = cryptoService.decrypt(encryptedData, pvtKey, cert);

        System.out.println("Hello world!" + Output);
    }
}
