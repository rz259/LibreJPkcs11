package de.rziegaus.pkcs11.key.spec;

import java.util.EnumSet;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;
import de.rziegaus.pkcs11.key.Pkcs11KeyUsage;

public class Pkcs11AesKeySpec extends Pkcs11AbstractKeySpec
{
	private final int keySize;
	private final boolean encrypt;
	private final boolean decrypt;
	private final boolean wrap;
	private final boolean unwrap;
	private final boolean extractable;

	// ================= Constructor =================
	protected Pkcs11AesKeySpec(Builder<?> builder)
	{
		super(builder.label, builder.keyId, builder.isModifiable, builder.isToken);
		this.keySize = builder.keySize;
		this.encrypt = builder.encrypt;
		this.decrypt = builder.decrypt;
		this.wrap = builder.wrap;
		this.unwrap = builder.unwrap;
		this.extractable = builder.extractable;
	}

	@Override
	public KeyType getKeyType()
	{
		return KeyType.AES;
	}

	@Override
	public List<IPkcs11Attribute> toAttributes()
	{
		List<IPkcs11Attribute> attrs = super.baseAttributes(KeyClass.SECRET_KEY, getKeyType());

		if (keySize > 0)
		{
			int keySizeInBytes = keySize / 8;
			attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_VALUE_LEN, keySizeInBytes));
		}

		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_SENSITIVE, false));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_EXTRACTABLE, extractable));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_PRIVATE, false));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_ENCRYPT, encrypt));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_DECRYPT, decrypt));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_DERIVE, false));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_WRAP, wrap));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_UNWRAP, unwrap));

		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_SIGN, false));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_VERIFY, false));

		return attrs;
	}

	public EnumSet<Pkcs11KeyUsage> getUsages()
	{
		EnumSet<Pkcs11KeyUsage> usages = EnumSet.noneOf(Pkcs11KeyUsage.class);
		if (encrypt)
			usages.add(Pkcs11KeyUsage.ENCRYPT);
		if (decrypt)
			usages.add(Pkcs11KeyUsage.DECRYPT);
		if (wrap)
			usages.add(Pkcs11KeyUsage.WRAP);
		if (unwrap)
			usages.add(Pkcs11KeyUsage.UNWRAP);
		return usages;
	}

	public int getKeySize()
	{
		return keySize;
	}

	public boolean isEncrypt()
	{
		return encrypt;
	}

	public boolean isDecrypt()
	{
		return decrypt;
	}

	public boolean isWrap()
	{
		return wrap;
	}

	public boolean isUnwrap()
	{
		return unwrap;
	}

	public boolean isExtractable()
	{
		return extractable;
	}

	// ================= Builder =================
	public static class Builder<T extends Builder<T>> extends Pkcs11AbstractKeySpec.Builder<T>
	{

		private int keySize = 0;
		private boolean encrypt = false;
		private boolean decrypt = false;
		private boolean wrap = false;
		private boolean unwrap = false;
		private boolean extractable = false;

		public Builder()
		{
		}

		public Builder(Pkcs11AesKeySpec template)
		{
			super(template);
			this.keySize = template.getKeySize();
			this.encrypt = template.isEncrypt();
			this.decrypt = template.isDecrypt();
			this.wrap = template.isWrap();
			this.unwrap = template.isUnwrap();
			this.extractable = template.isExtractable();
		}

		@SuppressWarnings("unchecked")
		protected T self()
		{
			return (T) this;
		}

		public T keySize(int keySize)
		{
			this.keySize = keySize;
			return self();
		}

		public T encrypt(boolean encrypt)
		{
			this.encrypt = encrypt;
			return self();
		}

		public T decrypt(boolean decrypt)
		{
			this.decrypt = decrypt;
			return self();
		}

		public T wrap(boolean wrap)
		{
			this.wrap = wrap;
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

		public T lock(boolean lock)
		{
			this.isModifiable = !lock;
			this.isDestroyable = !lock;
			return self();
		}

		@Override
		public Pkcs11AesKeySpec build()
		{
			return new Pkcs11AesKeySpec(this);
		}
	}
}
