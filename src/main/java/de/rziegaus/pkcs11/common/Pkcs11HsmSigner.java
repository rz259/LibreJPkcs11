package de.rziegaus.pkcs11.common;

import java.security.PrivateKey;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.coreapi.signature.IPkcs11SignatureService;
import de.rziegaus.pkcs11.key.Pkcs11Key;

public class Pkcs11HsmSigner implements IPkcs11HsmSigner
{
	private final PrivateKey privateKey; 
	private final IPkcs11SignatureService signatureService;

	public Pkcs11HsmSigner(PrivateKey privateKey, 
			IPkcs11SignatureService signatureService)
	{
		this.privateKey = privateKey;
		this.signatureService = signatureService;
	}

	
	@Override
	public byte[] sign(Pkcs11Session session, byte[] dataToSign) throws Exception
	{
		return signatureService.sign(session, dataToSign, (Pkcs11Key) privateKey);
	}
}	
	
