package de.rziegaus.pkcs11.coreapi.encryption;

import java.util.Arrays;

public class Pkcs11CipherResult
{
	private final byte[] output; // PKCS#11 output: CBC=ciphertext, GCM=ciphertext||tag
	private final byte[] iv;
	private final Pkcs11AesParams.Mode mode;
	private final int tagBits;
	private final byte[] aad; // optional, only relevant for GCM/CCM 

	public Pkcs11CipherResult(byte[] output, byte[] iv, Pkcs11AesParams.Mode mode, int tagBits)
	{
		this(output, iv, mode, tagBits, null);
	}

	public Pkcs11CipherResult(byte[] output, byte[] iv, Pkcs11AesParams.Mode mode, int tagBits, byte[] aad)
	{
		this.output = output;
		this.iv = iv;
		this.mode = mode;
		this.tagBits = tagBits;
		this.aad = aad;
	}

	public byte[] getCiphertext()
	{
		if (mode != Pkcs11AesParams.Mode.GCM)
		{
			return output;
		}
		int tagLen = tagBits / 8;
		return Arrays.copyOf(output, output.length - tagLen);
	}

	public byte[] getIv()
	{
		return iv;
	}

	public byte[] getTag()
	{
		if (mode != Pkcs11AesParams.Mode.GCM)
		{
			return null;
		}
		int tagLen = tagBits / 8;
		return Arrays.copyOfRange(output, output.length - tagLen, output.length);
	}

	public byte[] getOutput()
	{
		return output;
	}

	public byte[] getAad()
	{
		return aad;
	}

	public Pkcs11AesParams.Mode getMode()
	{
		return mode;
	}

	public int getTagBits()
	{
		return tagBits;
	}
}
