package de.rziegaus.pkcs11.key;

import java.security.PrivateKey;
import java.util.EnumSet;

public abstract class Pkcs11PrivateKey extends Pkcs11Key implements PrivateKey
{
	private static final long serialVersionUID = 1L;

	public Pkcs11PrivateKey(long keyHandle, String algorithm, String label, byte [] keyId, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle, algorithm, label, keyId, usages);
	}

	@Override
	public String getFormat()
	{
		return null;
	}

	@Override
	public byte[] getEncoded()
	{
		return null;
	}

}
