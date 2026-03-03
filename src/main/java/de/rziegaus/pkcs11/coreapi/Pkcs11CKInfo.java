package de.rziegaus.pkcs11.coreapi;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

public class Pkcs11CKInfo
{
	private MemorySegment segment;
	
	private static final long OFFSET_CRYPTOKI_VERSION_MAJOR = 0;
  private static final long OFFSET_CRYPTOKI_VERSION_MINOR = 1;
  private static final long OFFSET_MANUFACTURER_ID = 2;
  private static final long OFFSET_FLAGS = 36;
  private static final long OFFSET_LIBRARY_DESCRIPTION = 38;
  private static final long OFFSET_LIBRARY_VERSION_MAJOR = 70;
  private static final long OFFSET_LIBRARY_VERSION_MINOR = 71;	

	public static final MemoryLayout CK_VERSION_LAYOUT = MemoryLayout.structLayout(
	    ValueLayout.JAVA_BYTE.withName("major"), 
	    ValueLayout.JAVA_BYTE.withName("minor")
	);

	public  static final MemoryLayout CK_INFO_LAYOUT = MemoryLayout.structLayout(
	    CK_VERSION_LAYOUT.withName("cryptokiVersion"),
	    MemoryLayout.paddingLayout(2),     	    
	    MemoryLayout.sequenceLayout(32, ValueLayout.JAVA_BYTE).withName("manufacturerID"),
	    ValueLayout.JAVA_INT.withName("flags"),
	    MemoryLayout.sequenceLayout(32, ValueLayout.JAVA_BYTE).withName("libraryDescription"),
	    CK_VERSION_LAYOUT.withName("libraryVersion"));

	
	public Pkcs11CKInfo(MemorySegment segment)
	{
    this.segment = segment;
	}

	public byte getCryptokiMajorVersion()
	{
		return segment.getAtIndex(JAVA_BYTE, OFFSET_CRYPTOKI_VERSION_MAJOR);
	}

	public  byte getCryptokiMinorVersion()
	{
		return segment.getAtIndex(JAVA_BYTE, OFFSET_CRYPTOKI_VERSION_MINOR);
	}

	public String getManufacturerID()
	{
		byte[] bytes = new byte[32];
		MemorySegment dest = MemorySegment.ofArray(bytes);
		MemorySegment.copy(segment, OFFSET_MANUFACTURER_ID, dest, 0, 32);
		String value = new String(bytes, StandardCharsets.US_ASCII).trim();
		return value;
	}

	public long  getFlags()
	{
		long flags = segment.get(ValueLayout.JAVA_INT, OFFSET_FLAGS);	
		return flags;
	}

	public String getLibraryDescription()
	{
		byte[] bytes = new byte[32];
		MemorySegment dest = MemorySegment.ofArray(bytes);
		MemorySegment.copy(segment, OFFSET_LIBRARY_DESCRIPTION, dest, 0, 32);
		String value = new String(bytes, StandardCharsets.US_ASCII).trim();
		return value;
	}

	public byte getLibraryMajorVersion()
	{
		return segment.getAtIndex(JAVA_BYTE, OFFSET_LIBRARY_VERSION_MAJOR);
  }

	public byte getLibraryMinorVersion()
	{
		return segment.getAtIndex(JAVA_BYTE, OFFSET_LIBRARY_VERSION_MINOR);
	}

	
	
}