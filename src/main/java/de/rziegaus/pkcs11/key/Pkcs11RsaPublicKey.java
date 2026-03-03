package de.rziegaus.pkcs11.key;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.EnumSet;

public class Pkcs11RsaPublicKey extends Pkcs11PublicKey
{
	private static final long serialVersionUID = 1L;
	private final BigInteger modulus;
	private final BigInteger publicExponent;

	public Pkcs11RsaPublicKey(long keyHandle, String label, byte [] keyId, BigInteger modulus, BigInteger publicExponent, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle, Pkcs11Key.ALGORITHM_RSA, label, keyId, usages);
		this.modulus = modulus;
		this.publicExponent = publicExponent;
	}

	public BigInteger getModulus()
	{
		return modulus;
	}

	public BigInteger getPublicExponent()
	{
		return publicExponent;
	}

	@Override
	public PublicKey toJavaPublicKey()
	{
		try
		{
			RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, publicExponent);
			KeyFactory kf = KeyFactory.getInstance("RSA");
			PublicKey javaKey = kf.generatePublic(spec);
			return javaKey;
		}
		catch (Exception e)
		{
			throw new RuntimeException("error on encoding PublicKey", e);
		}
	}
	
	@Override
	public byte[] getEncoded()
	{
		return toJavaPublicKey().getEncoded();
	}
	
	public String toString()
	{
		return "Pkcs11RsaPublicKey [handle=" + getKeyHandle() + ", algorithm=" + getAlgorithm() + ", label = " + getLabel() + ", usages=" + getUsages() + "]";
	}

	
}
