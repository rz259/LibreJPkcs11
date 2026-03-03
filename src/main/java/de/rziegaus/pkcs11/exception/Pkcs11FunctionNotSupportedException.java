package de.rziegaus.pkcs11.exception;

public class Pkcs11FunctionNotSupportedException extends Pkcs11Exception
{
	private static final long serialVersionUID = 1L;

	public Pkcs11FunctionNotSupportedException(String message)
	{
		super(message);
	}

	public Pkcs11FunctionNotSupportedException(String message, long rc)
	{
		super(message, rc);
	}

	public Pkcs11FunctionNotSupportedException(String message, Throwable cause)
	{
		super(message, cause);
	}

}
