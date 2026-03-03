package de.rziegaus.pkcs11.key;

import java.security.PublicKey;
import java.util.EnumSet;

public abstract class Pkcs11PublicKey extends Pkcs11Key implements PublicKey
{
	private static final long serialVersionUID = 1L;

	public Pkcs11PublicKey(long keyHandle, String algorithm, String label, byte [] keyId, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle, algorithm, label, keyId, usages);
	}


	@Override
	public String getFormat()
	{
		return "X.509";
	}

	@Override
	public byte[] getEncoded()
	{
		return null;
	}

	abstract public PublicKey toJavaPublicKey();
}
