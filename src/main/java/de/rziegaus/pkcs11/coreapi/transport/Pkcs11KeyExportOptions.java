package de.rziegaus.pkcs11.coreapi.transport;

import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;

public final class Pkcs11KeyExportOptions
{
	private final Pkcs11WrapAlgorithm algorithm;
	private final Long   wrappingKeyHandle; 
	private final String wrappingKeyLabel; 
	private final byte[] wrappingKeyId;    
	private final KeyClass   wrappingKeyClass;   

	// RSA-OAEP (only relevant, if algorithm == RSA_OAEP)
	private final Pkcs11RsaOaepParams rsaOaepParams;

	private Pkcs11KeyExportOptions(Builder b)
	{
		this.algorithm = b.algorithm;
		this.wrappingKeyHandle = b.wrappingKeyHandle;
		this.wrappingKeyLabel = b.wrappingKeyLabel;
		this.wrappingKeyId = b.wrappingKeyId;
		this.rsaOaepParams = b.rsaOaepParams;
		this.wrappingKeyClass = b.wrappingKeyClass;
	}

	public Pkcs11WrapAlgorithm getAlgorithm()
	{
		return algorithm;
	}

	public Long getWrappingKeyHandle()
	{
		return wrappingKeyHandle;
	}

	public String getWrappingKeyLabel()
	{
		return wrappingKeyLabel;
	}

	public byte[] getWrappingKeyId()
	{
		return wrappingKeyId;
	}

	public KeyClass getWrappingKeyClass()
	{
		return wrappingKeyClass;
	}

	public Pkcs11RsaOaepParams getRsaOaepParams()
	{
		return rsaOaepParams;
	}

	public static Builder builder(Pkcs11WrapAlgorithm algorithm)
	{
		return new Builder(algorithm);
	}

	public static final class Builder
	{
		private final Pkcs11WrapAlgorithm algorithm;
		private Long wrappingKeyHandle;
		private String wrappingKeyLabel;
		private byte[] wrappingKeyId;
		private KeyClass   wrappingKeyClass;   // CKO_SECRET_KEY / CKO_PRIVATE_KEY / CKO_PUBLIC_KEY
		private Pkcs11RsaOaepParams rsaOaepParams;

		private Builder(Pkcs11WrapAlgorithm algorithm)
		{
			this.algorithm = algorithm;
		}

		public Builder wrappingKeyHandle(long handle)
		{
			this.wrappingKeyHandle = handle;
			return this;
		}

		public Builder wrappingKeyLabel(String label)
		{
			this.wrappingKeyLabel = label;
			return this;
		}

		public Builder wrappingKeyId(byte[] id)
		{
			this.wrappingKeyId = id;
			return this;
		}
		
		public Builder wrappingKeyClass(KeyClass keyClass)
		{
			this.wrappingKeyClass = keyClass;
			return this;
		}
		

		public Builder rsaOaepParams(Pkcs11RsaOaepParams p)
		{
			this.rsaOaepParams = p;
			return this;
		}

		public Pkcs11KeyExportOptions build()
		{
			return new Pkcs11KeyExportOptions(this);
		}
	}
}
