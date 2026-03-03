package de.rziegaus.pkcs11.coreapi.signature;

import de.rziegaus.pkcs11.key.Pkcs11Key;

public interface IPkcs11SignatureService
{
	public void signInit(Pkcs11Key key);
	byte[] sign(byte[] data, Pkcs11Key key);
	byte[] signDigest(byte[] data, Pkcs11Key key);
	
	public void signUpdate(byte [] data);
	public byte [] signFinal();
	
	public void verifyInit(Pkcs11Key key);
	boolean verify(byte[] data, byte[] signature, Pkcs11Key key);
	boolean verifyDigest(byte[] data, byte[] signature, Pkcs11Key key);
	public void verifyUpdate(byte [] data);
	public boolean verifyFinal(byte [] signature);
}