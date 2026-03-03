package de.rziegaus.pkcs11.coreapi;

public class Pkcs11Info
{
	private final int    majorVersion;
	private final int    minorVersion;
	private final String manufacturerId;
	private final long   flags;
	private final String libraryDescription;
	private final int    libraryMajorVersion;
	private final int    libraryMinorVersion;
	
	
	public Pkcs11Info(int majorVersion, int minorVersion, String manufacturerId, long flags, String libraryDescription, int libraryMajorVersion, int libraryMinorVersion)
	{
		this.majorVersion = majorVersion;
		this.minorVersion = minorVersion;
		this.manufacturerId = manufacturerId;
		this.flags 			    = flags;
		this.libraryDescription = libraryDescription;
		this.libraryMajorVersion = libraryMajorVersion;
		this.libraryMinorVersion = libraryMajorVersion;
	}


	public int getMajorVersion()
	{
		return majorVersion;
	}


	public int getMinorVersion()
	{
		return minorVersion;
	}

	public String getVersionString()
	{
		String s = getMajorVersion() + "." + getMinorVersion();
		return s;
	}

	public String getManufacturerId()
	{
		return manufacturerId;
	}


	public long getFlags()
	{
		return flags;
	}


	public String getLibraryDescription()
	{
		return libraryDescription;
	}


	public int getLibraryMajorVersion()
	{
		return libraryMajorVersion;
	}


	public int getLibraryMinorVersion()
	{
		return libraryMinorVersion;
	}

	public String getLibraryVersionString()
	{
		String s = getLibraryMajorVersion() + "." + getLibraryMinorVersion();
		return s;
	}
	
}
