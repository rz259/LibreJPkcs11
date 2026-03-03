package de.rziegaus.pkcs11.exception;

public class Pkcs11OperationProhibitedException extends Pkcs11Exception
{
	private static final long serialVersionUID = 1L;

	public Pkcs11OperationProhibitedException(String message)
	{
		super(message);
	}

	public Pkcs11OperationProhibitedException(String message, Throwable cause)
	{
		super(message, cause);
	}
}
