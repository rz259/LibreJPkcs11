package de.rziegaus.pkcs11.exception;

public class Pkcs11DuplicateKeyException extends Pkcs11Exception
{
	private static final long serialVersionUID = 1L;

	public Pkcs11DuplicateKeyException(String message)
	{
		super(message);
	}

	public Pkcs11DuplicateKeyException(String message, Throwable cause)
	{
		super(message, cause);
	}

}
