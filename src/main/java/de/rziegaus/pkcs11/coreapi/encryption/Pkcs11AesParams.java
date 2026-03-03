package de.rziegaus.pkcs11.coreapi.encryption;

public class Pkcs11AesParams
{
	public enum Mode
	{
		CBC, GCM, CTR, CCM
	}

	private final Mode mode;
	private byte[] iv;
	private byte[] aad; // optional (only for GCM/CCM)
	private int tagLength; // optional (only for GCM/CCM)

	private Pkcs11AesParams(Mode mode)
	{
		this.mode = mode;
	}

	public static Pkcs11AesParams cbc()
	{
		return new Pkcs11AesParams(Mode.CBC);
	}

	public static Pkcs11AesParams gcm()
	{
		return new Pkcs11AesParams(Mode.GCM);
	}

	public static Pkcs11AesParams ctr()
	{
		return new Pkcs11AesParams(Mode.CTR);
	}

	public static Pkcs11AesParams ccm()
	{
		return new Pkcs11AesParams(Mode.CCM);
	}

	public Pkcs11AesParams withIv(byte[] iv)
	{
		this.iv = iv;
		return this;
	}

	public Pkcs11AesParams withAad(byte[] aad)
	{
		this.aad = aad;
		return this;
	}

	public Pkcs11AesParams withTagLength(int tagLength)
	{
		this.tagLength = tagLength;
		return this;
	}

	public Mode getMode()
	{
		return mode;
	}

	public byte[] getIv()
	{
		return iv;
	}

	public byte[] getAad()
	{
		return aad;
	}

	public int getTagLength()
	{
		return tagLength;
	}
}
