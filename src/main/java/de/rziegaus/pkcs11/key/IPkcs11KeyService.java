package de.rziegaus.pkcs11.key;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPublicKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPublicKeySpec;

public interface IPkcs11KeyService
{
	Pkcs11SecretKey generateAesKey(Pkcs11AesKeySpec keySpec);
	Pkcs11SecretKey importAesKey(byte [] keyValue, Pkcs11AesKeySpec keySpec);
	
	Pkcs11SecretKey findKeyByLabel(String label);
	
	boolean isAttributePresent(IPkcs11Attribute attributeToSearch);
	boolean isLabelPresent(String labelToSearch);	
	boolean isIdPresent(byte [] idToSearch);	
	
	Pkcs11KeyPair generateRsaKeyPair(Pkcs11RsaPublicKeySpec publicKeySpec, Pkcs11RsaPrivateKeySpec privateKeySpec);
	Pkcs11KeyPair generateEcKeyPair(Pkcs11EcPublicKeySpec publicKeySpec, Pkcs11EcPrivateKeySpec privateKeySpec);
	Pkcs11KeyPair findKeyPair(String label);
	
	public List<Pkcs11Key> listAllKeys();
	public List<Pkcs11Key> listKeys(Pkcs11KeyQuery query);
	
	
	long findKeyHandle(String label, byte[] id, KeyClass keyClass);
	void destroyKey(long objectHandle);
}