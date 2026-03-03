package de.rziegaus.pkcs11.coreapi.signature;

import java.util.Set;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.exception.Pkcs11InvalidSignatureAlgorithmException;

public class Pkcs11SignatureServiceFactory
{
  private static Set<Integer> allowedMechanisms = Set.of(
  		Pkcs11Constants.CKM_RSA_PKCS,
  		Pkcs11Constants.CKM_SHA224_RSA_PKCS,
  		Pkcs11Constants.CKM_SHA256_RSA_PKCS,
  		Pkcs11Constants.CKM_SHA384_RSA_PKCS,
  		Pkcs11Constants.CKM_SHA512_RSA_PKCS,
  		Pkcs11Constants.CKM_ECDSA,
  		Pkcs11Constants.CKM_ECDSA_SHA224,
  		Pkcs11Constants.CKM_ECDSA_SHA256,
  		Pkcs11Constants.CKM_ECDSA_SHA384,
  		Pkcs11Constants.CKM_ECDSA_SHA512
  		);
  
	public static IPkcs11SignatureService createSignatureService(
			Pkcs11Session session, 
			int mechanism,
	    IPkcs11NativeApi nativeApi) 
	{
		checkMechanism(mechanism);
		return new Pkcs11SignatureService(session, nativeApi, mechanism);
	}

	private static void checkMechanism(int mechanism)
	{
		if (allowedMechanisms.contains(mechanism) == false)
		{
			throw new Pkcs11InvalidSignatureAlgorithmException("Invalid signature mechanism " + mechanism);
		}
	}
}
