package de.rziegaus.pkcs11.coreapi.digest;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;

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
	public void digestInit(Pkcs11Session session)
	{
		digest.reset();
	}

	@Override
	public byte[] digest(Pkcs11Session session, byte[] data)
	{
		digestInit(session);
		return digest.digest(data);
	}

	@Override
	public void digestUpdate(Pkcs11Session session, byte[] data)
	{
		digest.update(data);
	}

	@Override
	public byte[] digestFinal(Pkcs11Session session)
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
