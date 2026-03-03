package de.rziegaus.pkcs11.key;

import java.util.EnumSet;

public class Pkcs11EcPrivateKey extends Pkcs11PrivateKey
{
	private static final long serialVersionUID = 1L;
	private final String curveName;

	public Pkcs11EcPrivateKey(long keyHandle, String curveName, String label, byte [] keyId, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle, Pkcs11Key.ALGORITHM_EC, label, keyId, usages);
		this.curveName = curveName;
	}

	public String getCurveName()
	{
		return curveName;
	}
	
	public String toString()
	{
		return "Pkcs11EcPrivateKey [handle=" + getKeyHandle() + ", algorithm=" + getAlgorithm() + ", label = " + getLabel() + ", curveName = " + getCurveName() + ", usages=" + getUsages() + "]";
	}
}
