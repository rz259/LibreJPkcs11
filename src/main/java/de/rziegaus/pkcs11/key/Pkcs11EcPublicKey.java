package de.rziegaus.pkcs11.key;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.util.EnumSet;


public class Pkcs11EcPublicKey extends Pkcs11PublicKey
{
	private static final long serialVersionUID = 1L;
	private final byte[] ecParams; // ASN.1 OID
	private final byte[] ecPoint; // uncomppressed 
  private String curveName; 
  
	public Pkcs11EcPublicKey(long keyHandle, String curveName, String label, byte [] keyId, byte[] ecParams, byte[] ecPoint, EnumSet<Pkcs11KeyUsage> usages)
	{
		super(keyHandle, Pkcs11Key.ALGORITHM_EC, label, keyId, usages);
		setCurveName(curveName);
		this.ecParams = ecParams;
		this.ecPoint = ecPoint;
	}

	public byte[] getEcParams()
	{
		return ecParams;
	}

	public byte[] getEcPoint()
	{
		return ecPoint;
	}
	
	public void setCurveName(String curveName)
	{
		this.curveName = curveName;
	}
	
	public String getCurveName()
	{
		return curveName;
	}

	@Override
	public PublicKey toJavaPublicKey()
	{
		try
		{
			// decode ECPoint from uncompressed bytearray 
			ECParameterSpec ecSpec = getParamsFromCurveName(curveName);
			ECPoint w = decodePoint(ecSpec.getCurve(), ecPoint);

			// build ECPublicKeySpec 
			ECPublicKeySpec spec = new ECPublicKeySpec(w, ecSpec);

			// create Java PublicKey 
			KeyFactory kf = KeyFactory.getInstance("EC");
			PublicKey javaKey = kf.generatePublic(spec);
			return javaKey;
		}
		catch (Exception e)
		{
			throw new RuntimeException("Error on encoding EC-PublicKey", e);
		}
	}
	
  @Override
	public byte[] getEncoded()
	{
  	return toJavaPublicKey().getEncoded();
	}

	private ECPoint decodePoint(EllipticCurve curve, byte[] encoded)
	{
		int offset = 0;

		// validate if it is an ASN.1 OCTET STRING Tag (0x04)
		if (encoded[offset] != 0x04)
		{
			throw new IllegalArgumentException("only uncompressed EC points are supported");
		}
		offset++;

		int length = encoded[offset] & 0xFF;
		if (length + 2 == encoded.length)
		{
			// OCTET STRING eith length of 1 byte
			offset++;
		}
		else if (length + 3 == encoded.length)
		{
			// length is according to longer form (2 Bytes) -> increase offset by 2 
			offset += 2;
			length = encoded[offset - 1] & 0xFF; // verify length again 
		}
		int fieldSize = (curve.getField().getFieldSize() + 7) / 8;
		if (length != 1 + 2 * fieldSize)
		{
			throw new IllegalArgumentException(
			    "Invalid length: expected " + (1 + 2 * fieldSize) + " bytes, but got  " + length);
		}

		// extract RAW point
		byte[] rawPoint = new byte[length];
		System.arraycopy(encoded, offset, rawPoint, 0, length);

		// verify that first byte is 0x04 = uncompressed
		if (rawPoint[0] != 0x04)
		{
			throw new IllegalArgumentException("only uncompressed EC points are supported");
		}

		byte[] xBytes = new byte[fieldSize];
		byte[] yBytes = new byte[fieldSize];
		System.arraycopy(rawPoint, 1, xBytes, 0, fieldSize);
		System.arraycopy(rawPoint, 1 + fieldSize, yBytes, 0, fieldSize);

		BigInteger x = new BigInteger(1, xBytes);
		BigInteger y = new BigInteger(1, yBytes);
		return new ECPoint(x, y);
	}
	
	private ECParameterSpec getParamsFromCurveName(String curveName) throws Exception
	{
		AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
		params.init(new ECGenParameterSpec(curveName));
		return params.getParameterSpec(ECParameterSpec.class);
	}
	
	public String toString()
	{
		return "Pkcs11EcPublicKey [handle=" + getKeyHandle() + ", algorithm=" + getAlgorithm() + ", label = " + getLabel() + ", curveName = " + getCurveName() + ", usages=" + getUsages() + "]";
	}

	
}
