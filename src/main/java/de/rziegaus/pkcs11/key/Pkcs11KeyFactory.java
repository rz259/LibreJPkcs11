package de.rziegaus.pkcs11.key;

import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_ID;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_KEY_TYPE;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_LABEL;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_MODULUS;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_PUBLIC_EXPONENT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKK_EC;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKK_RSA;

import java.lang.foreign.Arena;
import java.math.BigInteger;
import java.util.EnumSet;

import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;

public class Pkcs11KeyFactory
{
	private final IPkcs11NativeApi nativeApi;

	public Pkcs11KeyFactory(IPkcs11NativeApi nativeApi)
	{
		this.nativeApi = nativeApi;
	}

	public Pkcs11PublicKey loadPublicKey(Pkcs11Session session, long keyHandle, EnumSet<Pkcs11KeyUsage> usages)
	{
		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();
			long keyType = Pkcs11AttributeFactory.getLong(nativeApi, arena, sessionId, keyHandle, CKA_KEY_TYPE);
      String label = Pkcs11AttributeFactory.getString(nativeApi, arena, sessionId, keyHandle, CKA_LABEL);
      byte [] keyId = Pkcs11AttributeFactory.getBytes(nativeApi, arena, sessionId, keyHandle, CKA_ID);
      
			if (keyType == CKK_RSA)
			{
				byte[] modulus = Pkcs11AttributeFactory.readAttribute(arena, nativeApi, sessionId, keyHandle, CKA_MODULUS)
				    .asBytes();
				byte[] exponent = Pkcs11AttributeFactory.readAttribute(arena, nativeApi, sessionId, keyHandle, CKA_PUBLIC_EXPONENT)
				    .asBytes();
				
				BigInteger publicExponent = new BigInteger(1, exponent);
				BigInteger mod = new BigInteger(1, modulus);
				return new Pkcs11RsaPublicKey(keyHandle, label, keyId, mod, publicExponent, usages);
			}
			else if (keyType == CKK_EC)
			{
				byte[] ecParams = Pkcs11AttributeFactory.getEcParams(nativeApi, arena, sessionId, keyHandle);
				byte[] ecPoint  = Pkcs11AttributeFactory.getEcPoint(nativeApi, arena, sessionId, keyHandle);
        String curveName = Pkcs11AttributeFactory.getEcCurveName(nativeApi, arena, sessionId, keyHandle);
				return new Pkcs11EcPublicKey(keyHandle, curveName, label, keyId, ecParams, ecPoint, usages);

			}
			else
			{
				throw new Pkcs11Exception("Unsupported key type: " + keyType);
			}
		}
	}
}
