package de.rziegaus.pkcs11.coreapi.digest;

import java.util.Optional;

import de.rziegaus.pkcs11.common.Pkcs11Constants;

public enum Pkcs11DigestAlgorithm
{
  SHA1("SHA-1", Pkcs11Constants.CKM_SHA_1, "1.3.14.3.2.26"),
  SHA224("SHA-224", Pkcs11Constants.CKM_SHA224, "2.16.840.1.101.3.4.2.4"),
  SHA256("SHA-256", Pkcs11Constants.CKM_SHA256, "2.16.840.1.101.3.4.2.1"),
  SHA384("SHA-384", Pkcs11Constants.CKM_SHA384, "2.16.840.1.101.3.4.2.2"),
  SHA512("SHA-512", Pkcs11Constants.CKM_SHA512, "2.16.840.1.101.3.4.2.3");

  private final String jcaName;
  private final long pkcs11Mech;
  private final String oid;

	Pkcs11DigestAlgorithm(String jcaName, long pkcs11Mech, String oid)
	{
		this.jcaName = jcaName;
		this.pkcs11Mech = pkcs11Mech;
		this.oid = oid;
	}
  
	public String getJcaName()
	{
		return jcaName;
	}

	public long pkcs11Mech()
	{
		return pkcs11Mech;
	}
	
	public String getOid()
	{
		return oid;
	}

	public static Optional<Pkcs11DigestAlgorithm> fromPkcs11Mech(long mech)
	{
		for (Pkcs11DigestAlgorithm algo : values())
		{
			if (algo.pkcs11Mech == mech)
				return Optional.of(algo);
		}
		return Optional.empty();
	}
	
	public static Pkcs11DigestAlgorithm fromString(String algorithm)
	{
		for (Pkcs11DigestAlgorithm algo : values())
		{
			if (algo.jcaName.equals(algorithm))
				return algo;
		}
		return null;		
	}
}
