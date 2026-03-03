package de.rziegaus.pkcs11.coreapi;

import java.lang.invoke.MethodHandle;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.coreapi.digest.IPkcs11DigestService;
import de.rziegaus.pkcs11.coreapi.encryption.IPkcs11EncryptionService;
import de.rziegaus.pkcs11.coreapi.signature.IPkcs11SignatureService;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11DefaultKeyImportExportService;
import de.rziegaus.pkcs11.key.IPkcs11KeyService;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;

public interface IPkcs11CoreApi
{
	Pkcs11Info  getInfo();
	void initialize();
	void finalizeModule();
	MethodHandle getMethodHandle(String name);
	
	List<Pkcs11Slot> getSlotList();
	Pkcs11Slot getSlotInfo(long slotId);
	long openSession(long slotId, long flags);
	long openSession(long slotId, SessionFlag ... flags );
	
	void closeSession(long sessionId);
	void login(long sessionId, UserType userType, byte [] pin);
	void login(Pkcs11Session session, UserType userType, byte [] pin);
	void logout(Pkcs11Session session);
	
	long findKeyHandle(Pkcs11Session session, String label, byte[] id, KeyClass keyClass);
	List<Long> findObjectHandles(Pkcs11Session session, Pkcs11KeyQuery query);
	
	void destroyObject(Pkcs11Session session, long objectHandle);
	
	Pkcs11TokenInfo getTokenInfo(long slotId);
	
	IPkcs11Attribute readAttribute(Pkcs11Session session, long objectHandle, long attributeType);
  
  public List<Long> getMechanismList(long slotId);
  public Pkcs11MechanismInfo getMechanismInfo(long slotId, long type);
	public boolean isMechanismSupported(long slotId, long requestedMechanism);  
  
	public void seedRandom(Pkcs11Session session, byte [] seed); 
	public void generateRandomBytes(Pkcs11Session session, byte [] seed); 
	
	public IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism, boolean useHardwareHSM);
	public IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism);
	public IPkcs11KeyService createKeyService(Pkcs11Session session);
	public IPkcs11EncryptionService createEncryptionService(Pkcs11Session session);
	public IPkcs11SignatureService createSignatureService(Pkcs11Session session, int mechanism);
	public Pkcs11DefaultKeyImportExportService createDefaultKeyImportExportService(Pkcs11Session session);
	public IPkcs11TokenManager createTokenManager();
}

