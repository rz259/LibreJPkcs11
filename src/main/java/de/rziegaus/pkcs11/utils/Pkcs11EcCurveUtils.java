package de.rziegaus.pkcs11.utils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class Pkcs11EcCurveUtils
{
	private static final Map<String, String> CURVE_NAME_TO_OID = new HashMap<>();

	static
	{
		registerCurve("1.2.840.10045.3.1.7", "prime256v1", "secp256r1", "P-256");
		registerCurve("1.3.132.0.34", "secp384r1", "P-384");
		registerCurve("1.3.132.0.35", "secp521r1", "P-521");
	}

	private static void registerCurve(String oid, String... aliases)
	{
		for (String alias : aliases)
		{
			CURVE_NAME_TO_OID.put(alias.toLowerCase(), oid);
		}
	}

	public static String resolveOid(String curveName)
	{
		return CURVE_NAME_TO_OID.get(curveName.toLowerCase());
	}
	
	public static byte [] resolveOidToDer(String curveName) 
	{
		String s = CURVE_NAME_TO_OID.get(curveName.toLowerCase());
		return Pkcs11Utils.oidToDer(s);
	}
	
	
	public static String oidToCurveName(byte[] ecParams)
	{
		if (ecParams == null || ecParams.length == 0)
		{
			throw new IllegalArgumentException("EC parameters are null or empty");
		}

		String oid = Pkcs11Utils.derOidToString(ecParams);

		for (Map.Entry<String, String> entry : CURVE_NAME_TO_OID.entrySet())
		{
			if (entry.getValue().equals(oid))
			{
				String alias = entry.getKey();
				if (alias.equalsIgnoreCase("prime256v1"))
					return "secp256r1";
				if (alias.equalsIgnoreCase("secp384r1"))
					return "secp384r1";
				if (alias.equalsIgnoreCase("secp521r1"))
					return "secp521r1";
				return alias;
			}
		}

		throw new IllegalArgumentException("Unknown EC curve OID: " + oid);
	}
	

	public static List<String> getAliasesForCurveName(String curveName)
	{
		String oid = resolveOid(curveName);
		List<String> result = getAliasesForOid(oid);
		return result;
	}
	
	public static List<String> getAliasesForOid(String oid)
	{
		List<String> list = new ArrayList<>();
		String alias;
		
		for (Map.Entry<String, String> entry : CURVE_NAME_TO_OID.entrySet())
		{
			if (entry.getValue().equals(oid))
			{
				alias = entry.getKey();
        list.add(alias);				
			}
		}
		return list;
	}
	
	private Pkcs11EcCurveUtils()
	{
		// prevent instantiation
	}
}
