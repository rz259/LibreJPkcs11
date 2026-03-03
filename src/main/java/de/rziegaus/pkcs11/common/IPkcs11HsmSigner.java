package de.rziegaus.pkcs11.common;

public interface IPkcs11HsmSigner
{
	public byte[] sign(byte[] dataToSign) throws Exception;
}