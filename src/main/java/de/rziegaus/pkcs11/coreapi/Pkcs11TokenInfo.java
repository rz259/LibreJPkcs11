package de.rziegaus.pkcs11.coreapi;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;

import de.rziegaus.pkcs11.common.Pkcs11Types;

public class Pkcs11TokenInfo
{
	public static final MemoryLayout CK_VERSION_LAYOUT = MemoryLayout.structLayout(
			JAVA_BYTE.withName("major"),
	    JAVA_BYTE.withName("minor"));

	
	public static final MemoryLayout CK_TOKEN_INFO_LAYOUT = MemoryLayout.structLayout(
	    MemoryLayout.sequenceLayout(32, JAVA_BYTE).withName("label"),
	    MemoryLayout.sequenceLayout(32, JAVA_BYTE).withName("manufacturerID"), 
	    MemoryLayout.sequenceLayout(16, JAVA_BYTE).withName("model"),
	    MemoryLayout.sequenceLayout(16, JAVA_BYTE).withName("serialNumber"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("flags"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("maxSessionCount"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("sessionCount"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("maxRwSessionCount"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("rwSessionCount"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("maxPinLength"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("minPinLength"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("totalPublicMemory"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("freePublicMemory"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("totalPrivateMemory"),
	    Pkcs11Types.JAVA_CK_ULONG.withName("freePrivateMemory"),
	    CK_VERSION_LAYOUT.withName("hardwareVersion"), 
	    CK_VERSION_LAYOUT.withName("firmwareVersion"),
	    MemoryLayout.sequenceLayout(16, JAVA_BYTE).withName("utcTime"));
	
	private String label;
	private String manufacturerId;
	private String model;
	private String serialNumber;
	private long   flags;
	private long   maxSessionCount;
	private long   sessionCount;
	private long   maxRwSessionCount;
	private long   rwSessionCount;
	private long   maxPinLength;
	private long   minPinLength;
	private long   totalPublicMemory;
	private long   freePublicMemory;
	private long   totalPrivateMemory;
	private long   freePrivateMemory;
  private String hardwareVersion;
  private String firmwareVersion;
  private byte [] utcTime;
  
  public Pkcs11TokenInfo(MemorySegment segment)
  {
		label = getStringFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "label", 32);
		manufacturerId = getStringFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "manufacturerID", 32);
		model = getStringFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "model", 16);
		serialNumber = getStringFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "serialNumber", 16);
		flags = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "flags");
		maxSessionCount = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "maxSessionCount");
		sessionCount = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "sessionCount");
		maxRwSessionCount = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "maxRwSessionCount");
		rwSessionCount = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "rwSessionCount");
		maxPinLength = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "maxPinLength");
		minPinLength = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "minPinLength");
		totalPublicMemory = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "totalPublicMemory");
		freePublicMemory = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "freePublicMemory");
		totalPrivateMemory = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "totalPrivateMemory");
		freePrivateMemory = getLongFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "freePrivateMemory");
		hardwareVersion = getVersionFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "hardwareVersion");
		firmwareVersion = getVersionFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "firmwareVersion");
		utcTime = getBytesFromSegment(CK_TOKEN_INFO_LAYOUT, segment, "utcTime", 16);
  }

	private String getStringFromSegment(MemoryLayout  layout, MemorySegment segment, String name, int length)
	{
		MemorySegment subSegment = segment.asSlice(
		    layout.byteOffset(MemoryLayout.PathElement.groupElement(name)),
		    length);
		byte[] bytes  = subSegment.toArray(JAVA_BYTE);
		String s  = new String(bytes);
		return s;
	}
	
	private long getLongFromSegment(MemoryLayout layout, MemorySegment segment, String name)
	{
		long offset = layout.byteOffset(MemoryLayout.PathElement.groupElement(name));
		long value = Pkcs11Types.getULong(segment, offset);
		return value;
	}
	
	private String getVersionFromSegment(MemoryLayout layout, MemorySegment segment, String name)
	{
		MemorySegment versionSeg = segment.asSlice(
		    layout.byteOffset(MemoryLayout.PathElement.groupElement(name)),
		    CK_VERSION_LAYOUT.byteSize());
		byte [] bytes = versionSeg.toArray(JAVA_BYTE);
		String version = new String(bytes[0] + "." + bytes[1]);
		return version;    
	}

	private byte [] getBytesFromSegment(MemoryLayout layout, MemorySegment segment, String name, int length)
	{
		MemorySegment subSegment = segment.asSlice(
		    layout.byteOffset(MemoryLayout.PathElement.groupElement(name)),
		    length);
		byte [] bytes = subSegment.toArray(JAVA_BYTE);
		return bytes;    
	}

	public static MemoryLayout getCkVersionLayout()
	{
		return CK_VERSION_LAYOUT;
	}

	public static MemoryLayout getCkTokenInfoLayout()
	{
		return CK_TOKEN_INFO_LAYOUT;
	}

	public String getLabel()
	{
		return label;
	}

	public String getManufacturerId()
	{
		return manufacturerId;
	}

	public String getModel()
	{
		return model;
	}

	public String getSerialNumber()
	{
		return serialNumber;
	}

	public long getFlags()
	{
		return flags;
	}

	public long getMaxSessionCount()
	{
		return maxSessionCount;
	}

	public long getSessionCount()
	{
		return sessionCount;
	}

	public long getMaxRwSessionCount()
	{
		return maxRwSessionCount;
	}

	public long getRwSessionCount()
	{
		return rwSessionCount;
	}

	public long getMaxPinLength()
	{
		return maxPinLength;
	}

	public long getMinPinLength()
	{
		return minPinLength;
	}

	public long getTotalPublicMemory()
	{
		return totalPublicMemory;
	}

	public long getFreePublicMemory()
	{
		return freePublicMemory;
	}

	public long getTotalPrivateMemory()
	{
		return totalPrivateMemory;
	}

	public long getFreePrivateMemory()
	{
		return freePrivateMemory;
	}

	public String getHardwareVersion()
	{
		return hardwareVersion;
	}

	public String getFirmwareVersion()
	{
		return firmwareVersion;
	}

	public byte[] getUtcTime()
	{
		return utcTime;
	}
	

}
