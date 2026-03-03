package de.rziegaus.pkcs11.utils;

import java.math.BigInteger;
import java.security.*;
import java.security.spec.*;

import de.rziegaus.pkcs11.key.Pkcs11EcPublicKey;

/**
 * converts a Pkcs11EcPublicKey to a PublicKey 
 */
public class Pkcs11PublicKeyConverter
{

	public static PublicKey toJcaECKey(Pkcs11EcPublicKey pkcs11Key) throws Exception
	{
		String curveName = pkcs11Key.getCurveName();
		byte[] ecPointBytes = unwrapOctetString(pkcs11Key.getEcPoint());

		AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
		params.init(new ECGenParameterSpec(curveName));
		ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);

		// decode ECPoint (X9.62 uncompressed: 0x04 | X | Y)
		ECPoint point = decodeEcPoint(ecPointBytes, ecSpec.getCurve());
		ECPublicKeySpec pubSpec = new ECPublicKeySpec(point, ecSpec);
		KeyFactory kf = KeyFactory.getInstance("EC");
		return kf.generatePublic(pubSpec);
	}

	private static ECPoint decodeEcPoint(byte[] encoded, EllipticCurve curve)
	{
		if (encoded[0] != 0x04)
		{
			throw new IllegalArgumentException("Only uncompressed points supported");
		}
		int fieldSize = (curve.getField().getFieldSize() + 7) / 8;
		byte[] x = new byte[fieldSize];
		byte[] y = new byte[fieldSize];
		System.arraycopy(encoded, 1, x, 0, fieldSize);
		System.arraycopy(encoded, 1 + fieldSize, y, 0, fieldSize);
		return new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
	}

	private static byte[] unwrapOctetString(byte[] ecPointAttr)
	{
		if (ecPointAttr == null || ecPointAttr.length < 2)
		{
			throw new IllegalArgumentException("Invalid ECPoint attribute");
		}
		if (ecPointAttr[0] != 0x04)
		{
			throw new IllegalArgumentException("Expected OCTET STRING (tag 0x04), found: " + ecPointAttr[0]);
		}

		int length = ecPointAttr[1] & 0xFF;
		if (length != ecPointAttr.length - 2)
		{
			throw new IllegalArgumentException("Invalid OCTET STRING length");
		}

		byte[] inner = new byte[length];
		System.arraycopy(ecPointAttr, 2, inner, 0, length);
		return inner;
	}

}
