package de.rziegaus.pkcs11.coreapi.transport;

import de.rziegaus.pkcs11.common.Pkcs11Constants;

public final class Pkcs11RsaOaepParams
{
	public final long hashAlg; 
	public final long mgf; 
	public final byte[] label;  

	public Pkcs11RsaOaepParams(long hashAlg, long mgf, byte[] label)
	{
		this.hashAlg = hashAlg;
		this.mgf = mgf;
		this.label = label;
	}

	public static Pkcs11RsaOaepParams sha256Defaults()
	{
		return new Pkcs11RsaOaepParams((long) Pkcs11Constants.CKM_SHA256 , (long) Pkcs11Constants.CKG_MGF1_SHA256, null);
	}
}
