package de.rziegaus.pkcs11.key.spec;

import java.util.EnumSet;
import java.util.List;

import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.key.Pkcs11KeyUsage;

public abstract class Pkcs11AbstractPrivateKeySpec<T extends Pkcs11AbstractPrivateKeySpec<T>> extends Pkcs11AbstractKeySpec
{
	protected final boolean decrypt;
	protected final boolean unwrap;
	protected final boolean extractable;
	protected final boolean sign;

	protected Pkcs11AbstractPrivateKeySpec(Builder<?> builder)
	{
		super(builder.label, builder.keyId, builder.isModifiable, true);
		this.decrypt = builder.decrypt;
		this.unwrap = builder.unwrap;
		this.extractable = builder.extractable;
		this.sign = builder.sign;
	}

	public abstract List<IPkcs11Attribute> toAttributes();

	public EnumSet<Pkcs11KeyUsage> getUsages()
	{
		EnumSet<Pkcs11KeyUsage> usages = EnumSet.noneOf(Pkcs11KeyUsage.class);
		if (decrypt)
			usages.add(Pkcs11KeyUsage.DECRYPT);
		if (unwrap)
			usages.add(Pkcs11KeyUsage.UNWRAP);
		return usages;
	}

	// ---------------- Builder ----------------
	public static class Builder<T extends Builder<T>>
	{
		private boolean decrypt = false;
		private boolean unwrap = false;
		private boolean extractable = false;
		private boolean sign = false;
		private String label;
		private byte[] keyId;

		protected boolean isModifiable = false;
		protected boolean isDestroyable = false;

		@SuppressWarnings("unchecked")
		protected T self()
		{
			return (T) this;
		}

		public T decrypt(boolean decrypt)
		{
			this.decrypt = decrypt;
			return self();
		}

		public T unwrap(boolean unwrap)
		{
			this.unwrap = unwrap;
			return self();
		}

		public T extractable(boolean extractable)
		{
			this.extractable = extractable;
			return self();
		}

		public T sign(boolean sign)
		{
			this.sign = sign;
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
