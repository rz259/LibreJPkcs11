package de.rziegaus.pkcs11.key.spec;

import java.util.ArrayList;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;

public abstract class Pkcs11AbstractKeySpec
{
	protected final String label;
	protected final byte[] keyId;
	protected final boolean isDestroyable;
	protected final boolean isModifiable;
	protected final boolean isToken;

	protected Pkcs11AbstractKeySpec(String label, byte[] keyId)
	{
		this(label, keyId, false, true);
	}

	protected Pkcs11AbstractKeySpec(String label, byte[] keyId, boolean isModifiable, boolean isToken)
	{
		this.label = label;
		this.keyId = keyId;
		this.isDestroyable = true;
		this.isModifiable = isModifiable;
		this.isToken = isToken;
	}

	public String getLabel()
	{
		return label;
	}

	public byte[] getKeyId()
	{
		return keyId;
	}

	public boolean isDestroyable()
	{
		return isDestroyable;
	}

	public boolean isModifiable()
	{
		return isModifiable;
	}

	public boolean isToken()
	{
		return isToken;
	}

	protected List<IPkcs11Attribute> baseAttributes(KeyClass keyClass, KeyType keyType)
	{
		List<IPkcs11Attribute> attrs = new ArrayList<>();
		attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_CLASS, keyClass.getValue()));
		attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_KEY_TYPE, keyType.getValue()));
		attrs.add(Pkcs11AttributeFactory.fromUtf8String(Pkcs11Constants.CKA_LABEL, label));
		attrs.add(Pkcs11AttributeFactory.fromByteArray(Pkcs11Constants.CKA_ID, keyId));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_MODIFIABLE, isModifiable));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_DESTROYABLE, isDestroyable));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_TOKEN, isToken));
		return attrs;
	}

	public abstract List<IPkcs11Attribute> toAttributes();
	public abstract KeyType getKeyType();

	// ---------------- Builder with generics ----------------
	public static abstract class Builder<T extends Builder<T>>
	{
		protected String label;
		protected byte[] keyId;
		protected boolean isDestroyable = false;
		protected boolean isModifiable = false;
		protected boolean isToken = true;

		protected Builder()
		{
		}

		protected Builder(Pkcs11AbstractKeySpec template)
		{
			this.label = template.getLabel();
			this.keyId = template.getKeyId();
			this.isDestroyable = template.isDestroyable();
			this.isModifiable = template.isModifiable();
			this.isToken = template.isToken();
		}

		@SuppressWarnings("unchecked")
		protected T self()
		{
			return (T) this;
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

		public T token(boolean token)
		{
			this.isToken = token;
			return self();
		}

		public T modifiable(boolean modifiable)
		{
			this.isModifiable = modifiable;
			return self();
		}

		public T destroyable(boolean destroyable)
		{
			this.isDestroyable = destroyable;
			return self();
		}

		public T lock(boolean lock)
		{
			this.isModifiable = !lock;
			this.isDestroyable = !lock;
			return self();
		}

		public abstract Pkcs11AbstractKeySpec build();
	}
}
