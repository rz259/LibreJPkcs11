package de.rziegaus.pkcs11.coreapi;

public class Pkcs11Slot
{
  private final long slotId;
  private final String description;
  private final String manufacturerId; 
  private final String hardwareVersion;
  private final String firmwareVersion;
  private final boolean tokenPresent;
  private final String serialNumber;
  
	public Pkcs11Slot(long slotId, String description, String manufacturerId, String hardwareVersion, String firmwareVersion,
	    boolean tokenPresent, String serialNumber)
	{
		super();
		this.slotId = slotId;
		this.manufacturerId = manufacturerId;
		this.description = description;
		this.hardwareVersion = hardwareVersion;
		this.firmwareVersion = firmwareVersion;
		this.tokenPresent = tokenPresent;
		this.serialNumber = serialNumber;
	}

	public Pkcs11Slot(long slotId) 
	{
    this(slotId, "", "", "", "", false, "");
  }
	
	
	public long getSlotId()
	{
		return slotId;
	}

	public String getDescription()
	{
		return description;
	}

	public String getManufacturerId()
	{
		return manufacturerId;
	}


	public String getHardwareVersion()
	{
		return hardwareVersion;
	}


	public String getFirmwareVersion()
	{
		return firmwareVersion;
	}


	public boolean isTokenPresent()
	{
		return tokenPresent;
	}
	
  public String getSerialNumber()
  {
  	return serialNumber;
  }

}
