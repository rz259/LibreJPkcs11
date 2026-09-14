package de.rziegaus.pkcs11.coreapi;

import de.rziegaus.pkcs11.exception.Pkcs11Exception;

public abstract class Pkcs11Object
{
  private final long handle;
  
  public Pkcs11Object(long handle)
  {
		if (handle <= 0)
		{
			throw new Pkcs11Exception("handle must be > 0");
		}

  	this.handle = handle;
  }

  public long getHandle()
  {
  	return handle;
  }
  
}
