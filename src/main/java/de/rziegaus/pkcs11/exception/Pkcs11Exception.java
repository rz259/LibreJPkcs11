package de.rziegaus.pkcs11.exception;

/**
 * Pkcs11Exception 
 * thrown by every method in core api and native api 
 */
public class Pkcs11Exception extends RuntimeException
{
  private final long rc;
  
	private static final long serialVersionUID = 1L;

	public Pkcs11Exception(String message)
	{
		super(message);
		rc = -1;
	}

	public Pkcs11Exception(String message, long rc)
	{
		super(message + ", rc = " + rc);
		this.rc = rc;
	}

	public Pkcs11Exception(String message, Throwable cause)
	{
		super(message, cause);
		rc = -1;
	}
	
	public long getRc()
	{
		return rc;
	}
}
