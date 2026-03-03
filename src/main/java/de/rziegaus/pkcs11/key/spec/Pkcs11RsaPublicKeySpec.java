package de.rziegaus.pkcs11.key.spec;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;

public class Pkcs11RsaPublicKeySpec extends Pkcs11AbstractPublicKeySpec<Pkcs11RsaPublicKeySpec>
{
	private final int keySize;
	private final byte [] exponent;

	protected Pkcs11RsaPublicKeySpec(Builder builder)
	{
		super(builder);
		this.keySize = builder.keySize;
		this.exponent = builder.exponent;
	}

	@Override
	public List<IPkcs11Attribute> toAttributes()
	{
		List<IPkcs11Attribute> attrs = baseAttributes(KeyClass.PUBLIC_KEY, getKeyType());
		attrs.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_MODULUS_BITS, keySize));
		attrs.add(Pkcs11AttributeFactory.fromByteArray(Pkcs11Constants.CKA_PUBLIC_EXPONENT, exponent));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_PRIVATE, false));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_ENCRYPT, encrypt));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_WRAP, wrap));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_VERIFY, verify));
		return attrs;
	}

	public static class Builder extends Pkcs11AbstractPublicKeySpec.Builder<Builder>
	{
		private int keySize = 2048;
		private byte [] exponent = new byte [] {0x01, 0x00, 0x01};

		@Override
		protected Builder self()
		{
			return this;
		}

		public Builder keySize(int keySize)
		{
			this.keySize = keySize;
			return this;
		}

		public Builder exponent(byte [] exponent)
		{
			this.exponent = exponent;
			return this;
		}
		
		
		public Pkcs11RsaPublicKeySpec build()
		{
			return new Pkcs11RsaPublicKeySpec(this);
		}
	}

	@Override
	public KeyType getKeyType()
	{
		return KeyType.RSA;
	}
}
