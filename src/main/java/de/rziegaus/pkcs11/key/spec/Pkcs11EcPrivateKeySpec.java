package de.rziegaus.pkcs11.key.spec;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;

public class Pkcs11EcPrivateKeySpec extends Pkcs11AbstractPrivateKeySpec<Pkcs11EcPrivateKeySpec>
{
	protected Pkcs11EcPrivateKeySpec(Builder builder)
	{
		super(builder);
	}

	@Override
	public List<IPkcs11Attribute> toAttributes()
	{
		List<IPkcs11Attribute> attrs = baseAttributes(KeyClass.PRIVATE_KEY, getTypeKey());
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_PRIVATE, true));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_EXTRACTABLE, extractable));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_SENSITIVE, true));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_DECRYPT, decrypt));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_UNWRAP, unwrap));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_SIGN, sign));
		return attrs;
	}

	public KeyType getTypeKey()
	{
		return KeyType.EC;
	}
	
	public static class Builder extends Pkcs11AbstractPrivateKeySpec.Builder<Builder>
	{
		@Override
		protected Builder self()
		{
			return this;
		}

		public Pkcs11EcPrivateKeySpec build()
		{
			return new Pkcs11EcPrivateKeySpec(this);
		}
	}

	@Override
	public KeyType getKeyType()
	{
		return KeyType.EC;	
	}
}
