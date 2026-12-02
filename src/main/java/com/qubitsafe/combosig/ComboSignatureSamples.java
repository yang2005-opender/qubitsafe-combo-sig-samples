package com.qubitsafe.combosig;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class ComboSignatureSamples {

    public byte[] signMd4withRsa(byte[] payload) {
        try {
            KeyPair keyPair = createRsaKeyPair();
            Signature signature = Signature.getInstance("MD4withRSA");
            signature.initSign(keyPair.getPrivate());
            signature.update(payload);
            return signature.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signMd5withRsa(byte[] payload) {
        try {
            KeyPair keyPair = createRsaKeyPair();
            Signature signature = Signature.getInstance("MD5withRSA");
            signature.initSign(keyPair.getPrivate());
            signature.update(payload);
            return signature.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signSha1withRsaHyphen(byte[] payload) {
        try {
            KeyPair keyPair = createRsaKeyPair();
            Signature signature = Signature.getInstance("SHA-1withRSA");
            signature.initSign(keyPair.getPrivate());
            signature.update(payload);
            return signature.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signSha1withRsaPlain(byte[] payload) {
        try {
            KeyPair keyPair = createRsaKeyPair();
            Signature signature = Signature.getInstance("SHA1withRSA");
            signature.initSign(keyPair.getPrivate());
            signature.update(payload);
            return signature.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    private KeyPair createRsaKeyPair() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        return keyPairGenerator.generateKeyPair();
    }
}
