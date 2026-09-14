package de.rziegaus.pkcs11.common;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;

public interface IPkcs11HsmSigner
{
	public byte[] sign(Pkcs11Session session, byte[] dataToSign) throws Exception;
}