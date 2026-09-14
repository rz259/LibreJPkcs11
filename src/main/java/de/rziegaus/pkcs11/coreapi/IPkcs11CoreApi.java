package de.rziegaus.pkcs11.coreapi;

import java.lang.invoke.MethodHandle;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.common.Pkcs11SessionInfo;
import de.rziegaus.pkcs11.coreapi.digest.IPkcs11DigestService;
import de.rziegaus.pkcs11.coreapi.encryption.IPkcs11EncryptionService;
import de.rziegaus.pkcs11.coreapi.signature.IPkcs11SignatureService;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11DefaultKeyImportExportService;
import de.rziegaus.pkcs11.key.IPkcs11KeyService;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;


/**
 * Core PKCS#11 API interface.
 *
 * <p>All methods in this interface may throw a {@link de.rziegaus.pkcs11.exception.Pkcs11Exception} if an underlying
 * PKCS#11 operation fails. This is a runtime exception and does not need to be explicitly
 * caught, but should be handled appropriately by the caller.</p>
 */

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
	void closeAllSessions(long slotId);
	void login(long sessionId, UserType userType, byte [] pin);
	void login(Pkcs11Session session, UserType userType, byte [] pin);
	void logout(Pkcs11Session session);
	
	long findKeyHandle(Pkcs11Session session, String label, byte[] id, KeyClass keyClass);
	List<Long> findObjectHandles(Pkcs11Session session, Pkcs11KeyQuery query);
	
	void destroyObject(Pkcs11Session session, long objectHandle);
	
	Pkcs11TokenInfo getTokenInfo(long slotId);
	
	@Deprecated
	IPkcs11Attribute readAttribute(Pkcs11Session session, long objectHandle, long attributeType);
	IPkcs11Attribute getAttributeValue(Pkcs11Session session, long objectHandle, long attributeType);
	void setAttributeValue(Pkcs11Session session, Pkcs11Key key, IPkcs11Attribute[] attributes);	
  
  public List<Long> getMechanismList(long slotId);
  public Pkcs11MechanismInfo getMechanismInfo(long slotId, long type);
	public boolean isMechanismSupported(long slotId, long requestedMechanism);  
  
	public void seedRandom(Pkcs11Session session, byte [] seed); 
	public void generateRandomBytes(Pkcs11Session session, byte [] seed); 
	
	public IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism, boolean useHardwareHSM);
	public IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism);
	public IPkcs11KeyService createKeyService();
	public IPkcs11EncryptionService createEncryptionService();
	public IPkcs11SignatureService createSignatureService(int mechanism);
	public Pkcs11DefaultKeyImportExportService createDefaultKeyImportExportService();
	public IPkcs11TokenManager createTokenManager();
	
	public long copyObject(Pkcs11Session session, long hObject, IPkcs11Attribute [] attributes);
	
	// NEW
	
	
	//============================================================
	//Session Management
	//============================================================
	byte[] getOperationState(Pkcs11Session session);
	
	void setOperationState(
	   Pkcs11Session session,
	   byte[] operationState,
	   Pkcs11Key encryptionKey,
	   Pkcs11Key authenticationKey);
	
	Pkcs11SessionInfo getSessionInfo(Pkcs11Session session);
	
	void sessionCancel(Pkcs11Session session, long flags);
	
	
	//============================================================
	//Object Management
	//============================================================
	long getObjectSize(Pkcs11Session session, Pkcs11Object object);
	
	
	//============================================================
	//Slot / Event Management
	//============================================================
	long waitForSlotEvent(boolean block);
	
	
	//============================================================
	//Digest / Encryption / Signature Combined Operations
	//============================================================
	void digestKey(Pkcs11Session session, Pkcs11Key key);
	byte[] digestEncryptUpdate(Pkcs11Session session, byte[] data);
	byte[] decryptDigestUpdate(Pkcs11Session session, byte[] encryptedData);
	byte[] signEncryptUpdate(Pkcs11Session session, byte[] data);
	byte[] decryptVerifyUpdate(Pkcs11Session session, byte[] encryptedData);
	
	
	//============================================================
	//Recover Operations
	//============================================================
	void signRecoverInit(Pkcs11Session session, Pkcs11Key key, int mechanism);
	byte[] signRecover(Pkcs11Session session, byte[] data);
	void verifyRecoverInit(Pkcs11Session session, Pkcs11Key key, int mechanism);
	byte[] verifyRecover(Pkcs11Session session, byte[] signature);
	
	
	//============================================================
	//Key Management
	//============================================================
	Pkcs11Key deriveKey(
	   Pkcs11Session session,
	   Pkcs11Key baseKey,
	   int mechanism,
	   IPkcs11Attribute[] template);
	
	
	//============================================================
	//Extended Login (PKCS#11 v3)
	//============================================================
  void loginUser(Pkcs11Session session, UserType userType, byte[] pin, byte[] username);
  

	//============================================================
	//Message Based API (PKCS#11 v3)
	//============================================================
	void messageEncryptInit(Pkcs11Session session, Pkcs11Key key, int mechanism);
	byte[] encryptMessage(Pkcs11Session session, byte[] message);
	byte[] encryptMessageBegin(Pkcs11Session session, byte[] messagePart);
	byte[] encryptMessageNext(Pkcs11Session session, byte[] messagePart);
	void messageDecryptInit(Pkcs11Session session, Pkcs11Key key, int mechanism);
	byte[] decryptMessage(Pkcs11Session session, byte[] encryptedMessage);
	byte[] decryptMessageBegin(Pkcs11Session session, byte[] encryptedPart);
	byte[] decryptMessageNext(Pkcs11Session session, byte[] encryptedPart);
	void messageSignInit(Pkcs11Session session, Pkcs11Key key, int mechanism);
	byte[] signMessage(Pkcs11Session session, byte[] message);
	byte[] signMessageBegin(Pkcs11Session session, byte[] messagePart);
	byte[] signMessageNext(Pkcs11Session session, byte[] messagePart);
	void messageVerifyInit(Pkcs11Session session, Pkcs11Key key, int mechanism);
	void verifyMessage(Pkcs11Session session, byte[] message, byte[] signature);
	void verifyMessageBegin(Pkcs11Session session, byte[] messagePart, byte[] signaturePart);
	void verifyMessageNext(Pkcs11Session session, byte[] messagePart, byte[] signaturePart);


}
