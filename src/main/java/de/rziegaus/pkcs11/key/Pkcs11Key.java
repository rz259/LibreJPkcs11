package de.rziegaus.pkcs11.key;

import java.util.EnumSet;
import java.util.Objects;

import de.rziegaus.pkcs11.coreapi.Pkcs11Object;

abstract public class Pkcs11Key extends Pkcs11Object
{
	public static final String ALGORITHM_RSA = "RSA";
	public static final String ALGORITHM_EC  = "EC";
	public static final String ALGORITHM_AES = "AES";
	
  private String     algorithm;
  private final EnumSet<Pkcs11KeyUsage> usages;
  private final String label;
  private final byte[] keyid;
  
	public Pkcs11Key(long keyHandle, String algorithm, String label, byte [] keyId, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle);
		this.algorithm = algorithm;
		this.label = label;
		this.keyid = keyId;
		this.usages = usages;
	}
	
	
	public final long getKeyHandle()
	{
		return getHandle();
	}
	
	public final String getAlgorithm()
	{
		return algorithm;
	}

	public final EnumSet<Pkcs11KeyUsage> getUsages()
	{
		return usages;
	}

	@Override
	public String toString()
	{
		return "Pkcs11Key [handle=" + getHandle() + ", algo=" + algorithm + ", usages=" + usages + "]";
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getHandle());
	}

	@Override
	public boolean equals(Object obj)
	{
		if (this == obj)
			return true;
		if (obj == null)
			return false;
		if (getClass() != obj.getClass())
			return false;
		Pkcs11Key other = (Pkcs11Key) obj;
		return getHandle()  == other.getHandle();
	}


	public String getLabel()
	{
		return label;
	}


	public byte[] getKeyId()
	{
		return keyid;
	}

}
