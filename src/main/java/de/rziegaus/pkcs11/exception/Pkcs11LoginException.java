package de.rziegaus.pkcs11.exception;

public class Pkcs11LoginException extends Exception
{
	private static final long serialVersionUID = 1L;

	public Pkcs11LoginException(String message)
	{
		super(message);
	}
}
