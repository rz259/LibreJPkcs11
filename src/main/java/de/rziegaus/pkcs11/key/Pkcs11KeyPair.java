package de.rziegaus.pkcs11.key;

public class Pkcs11KeyPair
{
  private final Pkcs11PrivateKey privateKey;
  private final Pkcs11PublicKey publicKey;
  
	public Pkcs11KeyPair(Pkcs11PrivateKey privateKey, Pkcs11PublicKey publicKey)
	{
		this.privateKey = privateKey;
		this.publicKey  = publicKey;
	}
	
	public Pkcs11PrivateKey getPrivate()
	{
		return privateKey;
	}

	public Pkcs11PublicKey getPublic()
	{
		return publicKey;
	}
}
