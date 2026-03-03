package de.rziegaus.pkcs11.coreapi;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

public class Pkcs11SlotInfo
{
	private static final MemoryLayout CK_VERSION_LAYOUT = MemoryLayout.structLayout(
			JAVA_BYTE.withName("major"),
	    JAVA_BYTE.withName("minor"));

	public static final MemoryLayout CK_SLOT_INFO_LAYOUT = MemoryLayout.structLayout(
	    MemoryLayout.sequenceLayout(64, JAVA_BYTE).withName("slotDescription"),
	    MemoryLayout.sequenceLayout(32, JAVA_BYTE).withName("manufacturerID"), 
	    ValueLayout.JAVA_LONG.withName("flags"),
	    CK_VERSION_LAYOUT.withName("hardwareVersion"), 
	    CK_VERSION_LAYOUT.withName("firmwareVersion"));
	
	private String manufacturerId; 
	private String slotDescription;
  private long   flags;  
  private String hardwareVersion;
  private String firmwareVersion;
	
	public Pkcs11SlotInfo(MemorySegment segment)
	{
		MemorySegment manufacturerIdSeg= segment.asSlice(
		    CK_SLOT_INFO_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("manufacturerID")),
		    32);
		byte[] bytes  = manufacturerIdSeg.toArray(JAVA_BYTE);
		manufacturerId = new String(bytes);
		
		
		MemorySegment slotDescSeg = segment.asSlice(
		    CK_SLOT_INFO_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("slotDescription")),
		    64);
		bytes  = slotDescSeg.toArray(JAVA_BYTE);
		slotDescription = new String(bytes);
		
		
		flags = segment.get(
		    JAVA_LONG,
		    CK_SLOT_INFO_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("flags")));
		
		MemorySegment hwVerSeg = segment.asSlice(
		    CK_SLOT_INFO_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("hardwareVersion")),
		    CK_VERSION_LAYOUT.byteSize()
		);
		bytes = hwVerSeg.toArray(JAVA_BYTE);
		
		hardwareVersion = String.format("%d.%d", bytes[0] & 0xFF, bytes[1] & 0xFF);

		MemorySegment fwVerSeg = segment.asSlice(
		    CK_SLOT_INFO_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("firmwareVersion")),
		    CK_VERSION_LAYOUT.byteSize()
		);
		bytes = fwVerSeg.toArray(JAVA_BYTE);
		firmwareVersion = String.format("%d.%d", bytes[0] & 0xFF, bytes[1] & 0xFF);		
	}
	
	
  public String getManufacturerId()
  {
  	return manufacturerId;
  }
  
  public String getSlotDescription()
  {
  	return slotDescription;
  }

  public String getHardwareVersion()
  {
  	return hardwareVersion;
  }
  
  public String getFirmwareVersion()
  {
  	return firmwareVersion;
  }
  
  public long  getFlags()
  {
  	return flags;
  }
  
  public boolean  isTokenPresent()
  {
  	boolean tokenPresent = (flags & 0x00000001) != 0;
  	return tokenPresent;
  }
}
