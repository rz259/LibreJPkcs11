package de.rziegaus.pkcs11.key.spec;

import java.util.EnumSet;
import java.util.List;

import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.key.Pkcs11KeyUsage;

public abstract class Pkcs11AbstractPublicKeySpec<T extends Pkcs11AbstractPublicKeySpec<T>> extends Pkcs11AbstractKeySpec
{
	protected final boolean encrypt;
	protected final boolean wrap;
	protected final boolean verify;

	protected Pkcs11AbstractPublicKeySpec(Builder<?> builder)
	{
		super(builder.label, builder.keyId, builder.isModifiable, true);
		this.encrypt = builder.encrypt;
		this.wrap = builder.wrap;
		this.verify = builder.verify;
	}

	public abstract List<IPkcs11Attribute> toAttributes();

	public EnumSet<Pkcs11KeyUsage> getUsages()
	{
		EnumSet<Pkcs11KeyUsage> usages = EnumSet.noneOf(Pkcs11KeyUsage.class);
		if (encrypt)
			usages.add(Pkcs11KeyUsage.ENCRYPT);
		if (wrap)
			usages.add(Pkcs11KeyUsage.WRAP);
		return usages;
	}

	// ---------------- Builder ----------------
	public static class Builder<T extends Builder<T>>
	{
		private boolean encrypt = false;
		private boolean wrap = false;
		private boolean verify = false;
		private String label;
		private byte[] keyId;

		protected boolean isModifiable = false;
		protected boolean isDestroyable = false;

		@SuppressWarnings("unchecked")
		protected T self()
		{
			return (T) this;
		}

		public T encrypt(boolean encrypt)
		{
			this.encrypt = encrypt;
			return self();
		}

		public T wrap(boolean wrap)
		{
			this.wrap = wrap;
			return self();
		}

		public T verify(boolean verify)
		{
			this.verify = verify;
			return self();
		}

		public T label(String label)
		{
			this.label = label;
			return self();
		}

		public T keyId(byte[] keyId)
		{
			this.keyId = keyId;
			return self();
		}

		public T lock(boolean lock)
		{
			this.isModifiable = !lock;
			this.isDestroyable = !lock;
			return self();
		}
	}
}
