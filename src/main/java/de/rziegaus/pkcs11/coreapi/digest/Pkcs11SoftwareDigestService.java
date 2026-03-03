package de.rziegaus.pkcs11.coreapi.digest;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import de.rziegaus.pkcs11.common.Pkcs11Constants;

public class Pkcs11SoftwareDigestService implements IPkcs11DigestService
{
	private final MessageDigest digest;

	public Pkcs11SoftwareDigestService(long mechanism)
	{
		try
		{
			this.digest = MessageDigest.getInstance(mapMechanism(mechanism));
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new RuntimeException(e);
		}
	}

	@Override
	public void digestInit()
	{
		digest.reset();
	}

	@Override
	public byte[] digest(byte[] data)
	{
		digestInit();
		return digest.digest(data);
	}

	@Override
	public void digestUpdate(byte[] data)
	{
		digest.update(data);
	}

	@Override
	public byte[] digestFinal()
	{
		return digest.digest();
	}

	private String mapMechanism(long mech)
	{
		return switch ((int) mech)
		{
			case Pkcs11Constants.CKM_SHA_1 -> "SHA-1";
			case Pkcs11Constants.CKM_SHA224 -> "SHA-224";
			case Pkcs11Constants.CKM_SHA256 -> "SHA-256";
			case Pkcs11Constants.CKM_SHA384 -> "SHA-384";
			case Pkcs11Constants.CKM_SHA512 -> "SHA-512";
			default -> throw new IllegalArgumentException("Unsupported digest mech:" + mech);
		};
	}
}
