package de.rziegaus.pkcs11.exception;

public class Pkcs11InvalidSignatureAlgorithmException extends Pkcs11Exception
{
	private static final long serialVersionUID = 1L;

	public Pkcs11InvalidSignatureAlgorithmException(String message)
	{
		super(message);
	}
}
