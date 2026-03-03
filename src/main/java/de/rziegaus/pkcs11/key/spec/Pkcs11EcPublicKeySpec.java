package de.rziegaus.pkcs11.key.spec;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;
import de.rziegaus.pkcs11.utils.Pkcs11EcCurveUtils;

public class Pkcs11EcPublicKeySpec extends Pkcs11AbstractPublicKeySpec<Pkcs11EcPublicKeySpec>
{
	private final String curveName;

	protected Pkcs11EcPublicKeySpec(Builder builder)
	{
		super(builder);
		this.curveName = builder.curveName;
	}

	public String getCurveName()
	{
	  return curveName;	
	}
	
	
	@Override
	public List<IPkcs11Attribute> toAttributes()
	{
		List<IPkcs11Attribute> attrs = baseAttributes(KeyClass.PUBLIC_KEY, getKeyType());
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_ENCRYPT, encrypt));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_WRAP, wrap));
		attrs.add(Pkcs11AttributeFactory.fromBoolean(Pkcs11Constants.CKA_VERIFY, verify));
		if (curveName != null)
		{
			attrs.add(Pkcs11AttributeFactory.fromByteArray(Pkcs11Constants.CKA_EC_PARAMS, Pkcs11EcCurveUtils.resolveOidToDer(curveName)));
		}
		return attrs;
	}

	public static class Builder extends Pkcs11AbstractPublicKeySpec.Builder<Builder>
	{
		private String curveName;

		@Override
		protected Builder self()
		{
			return this;
		}

		public Builder curveName(String curveName)
		{
			this.curveName = curveName;
			return this;
		}

		public Pkcs11EcPublicKeySpec build()
		{
			return new Pkcs11EcPublicKeySpec(this);
		}
	}

	@Override
	public KeyType getKeyType()
	{
		return KeyType.EC;
	}
}
