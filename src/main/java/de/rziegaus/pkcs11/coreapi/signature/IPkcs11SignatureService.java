package de.rziegaus.pkcs11.coreapi.signature;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.key.Pkcs11Key;

public interface IPkcs11SignatureService
{
	public void signInit(Pkcs11Session session, Pkcs11Key key);
	byte[] sign(Pkcs11Session session, byte[] data, Pkcs11Key key);
	byte[] signDigest(Pkcs11Session session, byte[] data, Pkcs11Key key);
	
	public void signUpdate(Pkcs11Session session, byte [] data);
	public byte [] signFinal(Pkcs11Session session);
	
	public void verifyInit(Pkcs11Session session, Pkcs11Key key);
	boolean verify(Pkcs11Session session, byte[] data, byte[] signature, Pkcs11Key key);
	boolean verifyDigest(Pkcs11Session session, byte[] data, byte[] signature, Pkcs11Key key);
	public void verifyUpdate(Pkcs11Session session, byte [] data);
	public boolean verifyFinal(Pkcs11Session session, byte [] signature);
}