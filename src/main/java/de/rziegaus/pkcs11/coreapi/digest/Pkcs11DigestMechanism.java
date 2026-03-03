package de.rziegaus.pkcs11.coreapi.digest;

public record Pkcs11DigestMechanism(int baseMechanism, Pkcs11DigestAlgorithm digest)
{
	public boolean hasDigest()
	{
		return digest != null;
	}
}