package de.rziegaus.pkcs11.key.spec;

import java.util.ArrayList;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11RsaOaepParams;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11WrapAlgorithm;

public final class Pkcs11AesKeyImportSpec extends Pkcs11AesKeySpec
{
	private final Long wrappingKeyHandle; // optional
	private final Pkcs11WrapAlgorithm wrapAlgorithm; // optional
	private final Pkcs11RsaOaepParams rsaOaepParams; // optional

	private Pkcs11AesKeyImportSpec(Builder b)
	{
		super(b); 
		this.wrappingKeyHandle = b.wrappingKeyHandle;
		this.wrapAlgorithm = b.wrapAlgorithm;
		this.rsaOaepParams = b.rsaOaepParams;
	}

	public Long getWrappingKeyHandle()
	{
		return wrappingKeyHandle;
	}

	public Pkcs11WrapAlgorithm getWrapAlgorithm()
	{
		return wrapAlgorithm;
	}

	public Pkcs11RsaOaepParams getRsaOaepParams()
	{
		return rsaOaepParams;
	}

	/**
	 * creates attribute list for createObject or import
	 * removes CKA_VALUE_LEN, if present - import may not set CKA_VALUE_LEN
	 */
	@Override
	public List<IPkcs11Attribute> toAttributes()
	{
		List<IPkcs11Attribute> attrs = new ArrayList<>(super.toAttributes());

		// Remove CKA_VALUE_LEN for import (SoftHSM2 and PKCS#11 semantics)
		attrs.removeIf(a -> a.getType() == Pkcs11Constants.CKA_VALUE_LEN);
		return attrs;
	}

	// -------- Builder ----------
	public static class Builder extends Pkcs11AesKeySpec.Builder<Builder>
	{
		private Long wrappingKeyHandle;
		private Pkcs11WrapAlgorithm wrapAlgorithm;
		private Pkcs11RsaOaepParams rsaOaepParams;

		public Builder()
		{
			super();
		}

		public Builder(Pkcs11AesKeySpec template)
		{
			super(template);
		}

		public Builder wrappingKeyHandle(long handle)
		{
			this.wrappingKeyHandle = handle;
			return this;
		}

		public Builder wrapAlgorithm(Pkcs11WrapAlgorithm alg)
		{
			this.wrapAlgorithm = alg;
			return this;
		}

		public Builder rsaOaepParams(Pkcs11RsaOaepParams rsaOaepParams)
		{
			this.rsaOaepParams = rsaOaepParams;
			return this;
		}

		/* sets Destroyable/Modifiable according to lock-Flag */
		public Builder lock(boolean lock)
		{
			this.isModifiable = !lock;
			this.isDestroyable = !lock;
			return this;
		}

		@Override
		public Pkcs11AesKeyImportSpec build()
		{
			return new Pkcs11AesKeyImportSpec(this);
		}
	}
}
