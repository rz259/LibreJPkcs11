package de.rziegaus.pkcs11.key.spec;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;

public class Pkcs11RsaPrivateKeySpec extends Pkcs11AbstractPrivateKeySpec<Pkcs11RsaPrivateKeySpec>
{
	private final int keySize;

	protected Pkcs11RsaPrivateKeySpec(Builder builder)
	{
		super(builder);
		this.keySize = builder.keySize;
	}

	public int getKeySize()
	{
		return keySize;
	}
	
	@Override
	public List<IPkcs11Attribute> toAttributes()
	{
		List<IPkcs11Attribute> attrs = baseAttributes(KeyClass.PRIVATE_KEY, getKeyType());
		
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_PRIVATE, true));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_SENSITIVE, true));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_EXTRACTABLE, extractable));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_DECRYPT, decrypt));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_UNWRAP, unwrap));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_SIGN, sign));
		return attrs;
	}

	public static class Builder extends Pkcs11AbstractPrivateKeySpec.Builder<Builder>
	{
		private int keySize = 2048;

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

		
		public Pkcs11RsaPrivateKeySpec build()
		{
			return new Pkcs11RsaPrivateKeySpec(this);
		}
	}

	@Override
	public KeyType getKeyType()
	{
		return KeyType.RSA;
	}
}
