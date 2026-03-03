package de.rziegaus.pkcs11.coreapi;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.HashMap;
import java.util.Map;

import de.rziegaus.pkcs11.common.Pkcs11Constants;

public class Pkcs11MechanismRegistry
{
	private static final Map<Long, String> MECHANISM_MAP = new HashMap<>();

	static
	{
		for (Field field : Pkcs11Constants.class.getFields())
		{
			if (Modifier.isStatic(field.getModifiers()) && Modifier.isFinal(field.getModifiers())
			    && field.getName().startsWith("CKM_"))
			{
				try
				{
					long value = ((Number) field.get(null)).longValue();
					MECHANISM_MAP.put(value, field.getName());
				}
				catch (IllegalAccessException ignored)
				{
				}
			}
		}
	}

	public static String getName(long mechanismId)
	{
		return MECHANISM_MAP.getOrDefault(mechanismId, "UNKNOWN_" + Long.toHexString(mechanismId));
	}
}
