package de.rziegaus.pkcs11.key;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPublicKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPublicKeySpec;

public interface IPkcs11KeyService
{
	Pkcs11SecretKey generateAesKey(Pkcs11Session session, Pkcs11AesKeySpec keySpec);
	Pkcs11SecretKey importAesKey(Pkcs11Session session, byte [] keyValue, Pkcs11AesKeySpec keySpec);
	
	Pkcs11SecretKey findKeyByLabel(Pkcs11Session session, 	String label);
	
	boolean isAttributePresent(Pkcs11Session session, IPkcs11Attribute attributeToSearch);
	boolean isLabelPresent(Pkcs11Session session, String labelToSearch);	
	boolean isIdPresent(Pkcs11Session session, byte [] idToSearch);	
	
	Pkcs11KeyPair generateRsaKeyPair(Pkcs11Session session, Pkcs11RsaPublicKeySpec publicKeySpec, Pkcs11RsaPrivateKeySpec privateKeySpec);
	Pkcs11KeyPair generateEcKeyPair(Pkcs11Session session, Pkcs11EcPublicKeySpec publicKeySpec, Pkcs11EcPrivateKeySpec privateKeySpec);
	Pkcs11KeyPair findKeyPair(Pkcs11Session session, String label);
	
	public List<Pkcs11Key> listAllKeys(Pkcs11Session session);
	public List<Pkcs11Key> listKeys(Pkcs11Session session, Pkcs11KeyQuery query);
	
	
	long findKeyHandle(Pkcs11Session session, String label, byte[] id, KeyClass keyClass);
	void destroyKey(Pkcs11Session session, long objectHandle);
}