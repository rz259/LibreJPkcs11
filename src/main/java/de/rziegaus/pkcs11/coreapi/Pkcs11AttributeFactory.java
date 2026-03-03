package de.rziegaus.pkcs11.coreapi;

import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_EC_PARAMS;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_EC_POINT;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.math.BigInteger;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Layouts;
import de.rziegaus.pkcs11.common.Pkcs11ReturnCode;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.utils.Pkcs11EcCurveUtils;

public final class Pkcs11AttributeFactory
{

	private static final boolean IS_WINDOWS = Pkcs11Layouts.IS_WINDOWS;

	private Pkcs11AttributeFactory()
	{
	}

	public static IPkcs11Attribute readAttribute(Arena arena, IPkcs11NativeApi nativeApi, long sessionId,
	    long objectHandle, long attrType)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.readAttribute(arena, nativeApi, sessionId, objectHandle, attrType);
		}
		else
		{
			return Pkcs11AttributeLinux.readAttribute(arena, nativeApi, sessionId, objectHandle, attrType);
		}
	}

	// methods to create a MemorySegment based on the given attributes
	
	public static MemorySegment toTemplate(Arena arena, IPkcs11Attribute... attributes)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.toTemplate(arena, attributes);
		}
		else
		{
			return Pkcs11AttributeLinux.toTemplate(arena, attributes);
		}
	}

	public static MemorySegment toTemplate(Arena arena, List<IPkcs11Attribute> attributes)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.toTemplate(arena, attributes);
		}
		else
		{
			return Pkcs11AttributeLinux.toTemplate(arena, attributes);
		}
	}

	// methods to construct an attribute based on the given parameters
	
	public static IPkcs11Attribute fromLong(long type, long value)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.fromLong(type, value);
		}
		else
		{
			return Pkcs11AttributeLinux.fromLong(type, value);
		}
	}

	public static IPkcs11Attribute fromBoolean(long type, boolean value)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.fromBoolean(type, value);
		}
		else
		{
			return Pkcs11AttributeLinux.fromBoolean(type, value);
		}
	}

	public static IPkcs11Attribute fromUtf8String(long type, String str)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.fromUtf8String(type, str);
		}
		else
		{
			return Pkcs11AttributeLinux.fromUtf8String(type, str);
		}
	}

	public static IPkcs11Attribute fromByteArray(long type, byte[] bytes)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.fromByteArray(type, bytes);
		}
		else
		{
			return Pkcs11AttributeLinux.fromByteArray(type, bytes);
		}
	}
	
	
	public static MemorySegment createAttribute(Arena arena, long attributeType, MemorySegment valueSegment, long length)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.createAttribute(arena, attributeType, valueSegment, length);
		}
		else
		{
			return Pkcs11AttributeLinux.createAttribute(arena, attributeType, valueSegment, length);
		}
	}	

	public static long getLength(MemorySegment segment)
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.getLength(segment);
		}
		else
		{
			return Pkcs11AttributeLinux.getLength(segment);
		}
	}

	// function to read attributes for a given object handle 

	
	public static String getString(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle, long attrType)
	{
		IPkcs11Attribute attr = readAttribute(arena, api, sessionId, objectHandle, attrType);
		return attr != null ? attr.asString() : null;
	}

	public static long getLong(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle, long attrType)
	{
		IPkcs11Attribute attr = readAttribute(arena, api, sessionId, objectHandle, attrType);
		if (attr == null)
		{
			throw new Pkcs11Exception("Required long attribute " + attrType + " not present");
		}
		return attr.asLong();
	}

	public static long getLong(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle, long attrType, long defaultValue)
	{
		IPkcs11Attribute attr = readAttribute(arena, api, sessionId, objectHandle, attrType);
		if (attr == null)
		{
      return defaultValue;
		}
		return attr.asLong();
	}
	
	
	public static byte[] getBytes(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle, long attrType)
	{
		IPkcs11Attribute attr = readAttribute(arena, api, sessionId, objectHandle, attrType);
		return attr != null ? attr.asBytes() : null;
	}

	public static boolean getBoolean(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle, long attrType)
	{
		try
		{
			IPkcs11Attribute attr = readAttribute(arena, api, sessionId, objectHandle, attrType);
			if (attr == null)
			{
				return false; // default is false, if attribute is missing
			}
			byte[] v = attr.asBytes();
			return v.length > 0 && v[0] != 0;
		}
		catch (Pkcs11Exception e)
		{
			Pkcs11ReturnCode rc = Pkcs11ReturnCode.lookup(e.getRc());
      if (rc == Pkcs11ReturnCode.CKR_ATTRIBUTE_TYPE_INVALID)
      {
      	return false;
      }
      else
      {
      	throw e;
      }
		}
	}

	public static BigInteger getBigInt(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle,
	    long attrType)
	{
		IPkcs11Attribute attr = readAttribute(arena, api, sessionId, objectHandle, attrType);
		if (attr == null)
		{
			return null; // default is null, if attribute is missing
		}
		return new BigInteger(1, attr.getValue()); // 1 = unsigned
	}
		
	public static String getEcCurveName(IPkcs11NativeApi api, Arena arena, long sessionId, long objectHandle)
	{
		byte[] ecParams = getBytes(api, arena, sessionId, objectHandle, CKA_EC_PARAMS);
		if (ecParams == null || ecParams.length == 0)
		{
			return null; // no EC-attribute found 
		}
		// CKA_EC_PARAMS is a DER-encoded OID 
		return Pkcs11EcCurveUtils.oidToCurveName(ecParams);
	}

	public static byte[] getEcParams(IPkcs11NativeApi nativeApi, Arena arena, long sessionId, long objectHandle)
	{
		return getBytes(nativeApi, arena, sessionId, objectHandle, CKA_EC_PARAMS);
	}

  // public point for EC 
	public static byte[] getEcPoint(IPkcs11NativeApi nativeApi, Arena arena, long sessionId, long objectHandle)
	{
		return getBytes(nativeApi, arena, sessionId, objectHandle, CKA_EC_POINT);
	}

	public static long getLayoutSize()
	{
		if (IS_WINDOWS)
		{
			return Pkcs11AttributeWindows.getLayoutSize();
		}
		else
		{
			return Pkcs11AttributeLinux.getLayoutSize();
		}
	}
	
	
}
