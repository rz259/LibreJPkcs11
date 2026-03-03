package de.rziegaus.pkcs11.key;

import java.util.ArrayList;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyType;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;

public final class Pkcs11KeyQuery
{
	private final List<IPkcs11Attribute> attributes = new ArrayList<>();

	public Pkcs11KeyQuery secretKeys()
	{
		return withKeyClass(KeyClass.SECRET_KEY);
	}

	public Pkcs11KeyQuery publicKeys()
	{
		return withKeyClass(KeyClass.PUBLIC_KEY);
	}

	public Pkcs11KeyQuery privateKeys()
	{
		return withKeyClass(KeyClass.PRIVATE_KEY);
	}

	// Label (UTF-8)
	public Pkcs11KeyQuery withLabel(String label)
	{
		attributes.add(Pkcs11AttributeFactory.fromUtf8String(Pkcs11Constants.CKA_LABEL, label));
		return this;
	}

	// CKA_ID (raw)
	public Pkcs11KeyQuery withId(byte[] id)
	{
		attributes.add(Pkcs11AttributeFactory.fromByteArray(Pkcs11Constants.CKA_ID, id));
		return this;
	}

	// key-type (e. g. . CKK_AES, CKK_RSA, CKK_EC)
	public Pkcs11KeyQuery withKeyType(KeyType keyType)
	{
		attributes.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_KEY_TYPE, keyType.getValue()));
		return this;
	}

	public Pkcs11KeyQuery withKeyClass(KeyClass keyClass)
	{
		attributes.add(Pkcs11AttributeFactory.fromLong(Pkcs11Constants.CKA_CLASS, keyClass.getValue()));
		return this;
	}
	
	public Pkcs11KeyQuery withBoolean(long attrType, boolean value)
	{
		attributes.add(Pkcs11AttributeFactory.fromBoolean(attrType, value));
		return this;
	}

	public Pkcs11KeyQuery withLong(long attrType, long value)
	{
		attributes.add(Pkcs11AttributeFactory.fromLong(attrType, value));
		return this;
	}

	public IPkcs11Attribute[] build()
	{
		return attributes.isEmpty() ? null : attributes.toArray(new IPkcs11Attribute[0]);
	}
}
