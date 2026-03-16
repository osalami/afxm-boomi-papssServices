package com.afreximbank.papss;


import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.util.Selector;
import org.bouncycastle.util.Store;

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;

@Slf4j
public class CMSCryptoService {

    public String decrypt(String encryptedData, String givenPrivateKey, String givenCertificate) throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        if (encryptedData == null || encryptedData.isEmpty()) {
            log.error("No encrypted data provided");
            throw new IllegalArgumentException("No encrypted data provided");
        }

        if (givenPrivateKey == null) {
            log.error("No private key provided");
            throw new IllegalArgumentException("No private key provided");
        }

        if (givenCertificate == null) {
            log.error("No certificate provided");
            throw new IllegalArgumentException("No certificate provided");
        }

        X509Certificate certificate = loadCertificateFromString(givenCertificate);
        log.info("Certificate: " + certificate.getSubjectDN());

        PrivateKey privateKey = loadPrivateKeyFromString(givenPrivateKey);
        log.info("Private key algorithm: " + privateKey.getAlgorithm());

        byte[] rawBytes = Base64.getDecoder().decode(encryptedData);
        CMSSignedData signed = new CMSSignedData(rawBytes);
        byte[] unsigned = (byte[]) signed.getSignedContent().getContent();

        if (!CMSCryptoService.isValid_Signature(rawBytes)) {
            log.error("Signature verification failed");
            throw new SecurityException("Signature verification failed");
        }

        byte[] decrypted = CMSCryptoService.decryptData(certificate, privateKey, unsigned);
        String decryptedString = new String(decrypted);
        log.info("Decrypted data: " + decryptedString);
        return decryptedString;
    }

    public String encrypt(String plainData, String givenCertificate) throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        if (plainData == null || plainData.isEmpty()) {
            log.error("No plain data provided");
            throw new IllegalArgumentException("No plain data provided");
        }

        if (givenCertificate == null) {
            log.error("No certificate provided");
            throw new IllegalArgumentException("No certificate provided");
        }

        X509Certificate certificate = loadCertificateFromString(givenCertificate);
        log.info("Certificate: " + certificate.getSubjectDN());

        byte[] encrypted = CMSCryptoService.encryptData(certificate, plainData.getBytes(StandardCharsets.UTF_8));

        String encoded = Base64.getEncoder().encodeToString(encrypted);
        log.info("Encrypted encoded data: " + encoded);
        return encoded;
    }



    static byte[] decryptData(X509Certificate cert, PrivateKey key, byte[] encryptedData) throws Exception {
        CMSEnvelopedData enveloped = new CMSEnvelopedData(encryptedData);
        JceKeyTransRecipientId recipientId = new JceKeyTransRecipientId(cert);
        RecipientInformationStore recipients = enveloped.getRecipientInfos();
        RecipientInformation recipient = recipients.get(recipientId);

        if (recipient != null) {
            return recipient.getContent(new JceKeyTransEnvelopedRecipient(key));
        } else {
            throw new IllegalArgumentException("Could not find a matching recipient in the encrypted data.");
        }
    }


    static byte[] encryptData(X509Certificate cert, byte[] plainData) throws Exception {
        CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
        gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(cert));

        CMSProcessableByteArray data = new CMSProcessableByteArray(plainData);
        OutputEncryptor enc = new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES128_CBC)
                .setProvider("BC")
                .build();

        CMSEnvelopedData enveloped = gen.generate(data, enc);
        return enveloped.getEncoded();
    }

    static PrivateKey loadPrivateKey(String path) throws Exception {
        try (PEMParser pemParser = new PEMParser(new FileReader(path))) {
            Object obj = pemParser.readObject();
            if (obj instanceof org.bouncycastle.openssl.PEMKeyPair) {
                return new JcaPEMKeyConverter().getPrivateKey(
                        ((org.bouncycastle.openssl.PEMKeyPair) obj).getPrivateKeyInfo());
            } else if (obj instanceof org.bouncycastle.asn1.pkcs.PrivateKeyInfo) {
                return new JcaPEMKeyConverter().getPrivateKey((org.bouncycastle.asn1.pkcs.PrivateKeyInfo) obj);
            } else {
                throw new IllegalArgumentException("Unsupported key format in PEM file");
            }
        }
    }

    static PrivateKey loadPrivateKeyFromString(String keyContent) throws Exception {
        try (PEMParser pemParser = new PEMParser(new StringReader(keyContent))) {
            Object obj = pemParser.readObject();

            if (obj instanceof org.bouncycastle.openssl.PEMKeyPair) {
                return new JcaPEMKeyConverter().getPrivateKey(
                        ((org.bouncycastle.openssl.PEMKeyPair) obj).getPrivateKeyInfo());
            } else if (obj instanceof PrivateKeyInfo) {
                return new JcaPEMKeyConverter().getPrivateKey((PrivateKeyInfo) obj);
            } else {
                throw new IllegalArgumentException("Unsupported key format in PEM content");
            }
        }
    }

    static X509Certificate loadCertificate(String path) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509", "BC");
        try (FileInputStream fis = new FileInputStream(path)) {
            return (X509Certificate) factory.generateCertificate(fis);
        }
    }

    static X509Certificate loadCertificateFromString(String certContent) throws Exception {
        // Ensure BC provider is registered
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        CertificateFactory factory = CertificateFactory.getInstance("X.509", "BC");
        try (ByteArrayInputStream bis = new ByteArrayInputStream(certContent.getBytes(StandardCharsets.UTF_8))) {
            return (X509Certificate) factory.generateCertificate(bis);
        }
    }


    static byte[] signData(X509Certificate cert, PrivateKey key, byte[] encryptedData) throws Exception {
        JcaCertStore store = new JcaCertStore(Arrays.asList(new X509Certificate[] { cert }));
        CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
        gen.addSignerInfoGenerator((new JcaSimpleSignerInfoGeneratorBuilder()).setProvider("BC").build("SHA256withRSA", key, cert));
        gen.addCertificates((Store)store);
        CMSProcessableByteArray data = new CMSProcessableByteArray(encryptedData);
        CMSSignedData signed = gen.generate((CMSTypedData)data, true);
        return signed.getEncoded();
    }

    static boolean isValid_Signature(byte[] data) throws Exception {
        boolean resp = false;
        String BC_PROVIDER = "BC";
        CMSSignedData signedData = new CMSSignedData(data);
        Store store = signedData.getCertificates();
        SignerInformationStore signers = signedData.getSignerInfos();
        Collection c = signers.getSigners();
        Iterator<SignerInformation> it = c.iterator();
        while (it.hasNext()) {
            SignerInformation signer = it.next();
            Collection certCollection = store.getMatches((Selector)signer.getSID());
            Iterator<X509CertificateHolder> certIt = certCollection.iterator();
            X509CertificateHolder certHolder = certIt.next();
            X509Certificate certFromSignedData = (new JcaX509CertificateConverter()).setProvider(BC_PROVIDER).getCertificate(certHolder);
            if (signer.verify((new JcaSimpleSignerInfoVerifierBuilder()).setProvider(BC_PROVIDER).build(certFromSignedData))) {
                System.out.println("Signature verified");
                System.out.println(" cert " + certHolder.getSubject());
                resp = true;
                continue;
            }
            System.out.println("Signature verification failed");
            resp = false;
        }
        return resp;
    }
}