package de.rziegaus.pkcs11.coreapi.digest;

@FunctionalInterface
public interface Pkcs11DigestProvider
{
	byte[] digest(byte[] data, Pkcs11DigestAlgorithm digestAlgorithm);
}
