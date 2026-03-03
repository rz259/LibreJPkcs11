package de.rziegaus.pkcs11.key;

import java.util.EnumSet;

public class Pkcs11SecretKey extends Pkcs11Key
{
	private final int keyLength; // bit size, e. g. 128/192/256

	public Pkcs11SecretKey(long handle, int keyLength, String algorithm, String label, byte [] keyId, EnumSet<Pkcs11KeyUsage> usages) 
	{
		super(handle, algorithm, label, keyId, usages); 
		this.keyLength = keyLength;
	}

	public int getKeyLength()
	{
		return keyLength;
	}

	public boolean canEncrypt()
	{
		return getUsages().contains(Pkcs11KeyUsage.ENCRYPT);
	}

	public boolean canDecrypt()
	{
		return getUsages().contains(Pkcs11KeyUsage.DECRYPT);
	}

	public boolean canWrap()
	{
		return getUsages().contains(Pkcs11KeyUsage.WRAP);
	}

	public boolean canUnwrap()
	{
		return getUsages().contains(Pkcs11KeyUsage.UNWRAP);
	}

	@Override
	public String toString()
	{
		return "Pkcs11SecretKey [handle=" + getKeyHandle() + ", Label=" + getLabel() + ", algorithm=" + getAlgorithm() + ", keyLength=" + keyLength + ", usages=" + getUsages() + "]";

	}
}
