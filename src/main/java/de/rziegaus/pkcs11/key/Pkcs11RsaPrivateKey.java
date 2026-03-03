package de.rziegaus.pkcs11.key;

import java.math.BigInteger;
import java.util.EnumSet;

public class Pkcs11RsaPrivateKey extends Pkcs11PrivateKey
{
	private static final long serialVersionUID = 1L;
	private final BigInteger privateExponent; 
  private final long keyLength;       	

	public Pkcs11RsaPrivateKey(long keyHandle, String label, byte [] keyId, long keyLength, BigInteger privateExponent, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle, Pkcs11Key.ALGORITHM_RSA, label, keyId, usages);
		this.keyLength = keyLength;
		this.privateExponent  = privateExponent;
	}

	public BigInteger getExponent()
	{
		return privateExponent;
	}


	public long getKeyLength()
	{
		return keyLength;
	}	

	@Override
	public String toString()
	{
		return "Pkcs11RsaPrivateKey [handle=" + getKeyHandle() + ", algorithm=" + getAlgorithm() + ", label = " + getLabel() + ", usages=" + getUsages() + "]";
	}
	
}
