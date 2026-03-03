package de.rziegaus.pkcs11.coreapi;

public class Pkcs11MechanismInfo
{
  private final long minKeySize;
  private final long maxKeySize;
  private final long flags;

	public Pkcs11MechanismInfo(long minKeySize, long maxKeySize, long flags)
	{
    this.minKeySize = minKeySize;
    this.maxKeySize = maxKeySize;
    this.flags = flags;
	}

	public long getMinKeySize()
	{
		return minKeySize;
	}

	public long getMaxKeySize()
	{
		return maxKeySize;
	}

	public long getFlags()
	{
		return flags;
	}

}
