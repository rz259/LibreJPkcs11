package de.rziegaus.pkcs11.coreapi;

import java.lang.foreign.MemorySegment;

public interface IPkcs11NativeApi
{
	public void initialize();
	public void finalizeModule();
	public long openSession(long slotId, long flags);
	public void closeSession(long sessionId);
	public void login(long sessionId, long userType, byte [] pin); 
	public void logout(long sessionId);
	
	public void signInit(long sessionId, MemorySegment mechanism, long keyHandle);
	public void sign(long sessionId, MemorySegment data, MemorySegment signatureBuffer, MemorySegment signatureLength);
	public void signUpdate(long sessionId, MemorySegment data, long dataLength);
	public void signFinal(long sessionId, MemorySegment signature, MemorySegment signatureLength);
	
	public void verifyInit(long sessionId, MemorySegment mechanism, long keyHandle);
	public void verify(long sessionId, MemorySegment signedData, MemorySegment signatureBuffer);
	public void verifyUpdate(long sessionid, MemorySegment data, long dataLength);
	public void verifyFinal(long sessionId, MemorySegment signature, long signatureLength);
	
	public void  generateKeyPair(
			long sessionId, MemorySegment mechanism, 
			MemorySegment publicKeyTemplate, long publicKeyTemplateSize,
			MemorySegment privateKeyTemplate, long privateKeyTemplateSize,
			MemorySegment publicKey, MemorySegment privateKey);
	
	public void generateKey(long sessionId, MemorySegment mechanism, 
			MemorySegment template, 
			long templateSize,
			MemorySegment key);
	
	public void createObject(long sessionId, MemorySegment keyTemplate, long templateCount, MemorySegment objectHandle);
  public void destroyObject(long sessionId, long objectHandle);
  
  public void encryptInit(long sessionId, MemorySegment mechanism, long keyHandle);
  public void encrypt(long sessionId, MemorySegment plainText, long plainTextLength, MemorySegment encryptedData, MemorySegment encryptedDataLength);
  public void encryptUpdate(long sessionId, MemorySegment plainTextPart, long plainTextLength, MemorySegment encryptedData, MemorySegment encryptedDataLength);
  public void encryptFinal(long sessionId, MemorySegment encryptedData, MemorySegment encryptedDataLength);

  public void decryptInit(long sessionId, MemorySegment mechanism, long keyHandle);
  public void decrypt(long sessionId, MemorySegment encryptedText, long encryptedTextLength, MemorySegment plainText, MemorySegment plainTextLength);
  public void decryptUpdate(long sessionId, MemorySegment encryptedTextPart, long encryptedTextPartLength, MemorySegment decryptedData, MemorySegment decryptedDataLength);
  public void decryptFinal(long sessionId, MemorySegment plainText, MemorySegment plainTextLength);

  public void digestInit(long sessionId, MemorySegment mechanism);
  public void digest(long sessionId, MemorySegment message, long messageLength, MemorySegment messageDigest, MemorySegment messageDigestLength);
  public void digestUpdate(long sessionId, MemorySegment messagePart, long messagePartLength);
  public void digestFinal(long sessionId, MemorySegment messageDigest, MemorySegment messageDigestLength);
  
  public void wrapKey(long sessionId, MemorySegment mechanism, long wrappingKey, long key, MemorySegment wrappedKey, MemorySegment wrappedKeyLength);
  public void unwrapKey(long sessionId, MemorySegment mechanism, long unwrappingKey, MemorySegment wrappedKey, long wrappedKeyLength, MemorySegment template, long attributeCount, MemorySegment key);

  public void getMechanismList(long slotId, MemorySegment mechanismList, MemorySegment mechanismListLength);
  public void getMechanismInfo(long slotId, long mechanismType, MemorySegment mechanismInfo);
  public void getAttributeValue(long sessionId, long objectHandle, MemorySegment segment, long count);
  
  public void initToken(long slotId, MemorySegment pin, MemorySegment label);
  public void initPIN(long sessionId, MemorySegment pin);
  public void setPIN(long sessionId, MemorySegment oldPin, MemorySegment newPin);

  public void seedRandom (long sessionId, MemorySegment seedData);
  public void generateRandomBytes (long sessionId, MemorySegment randomBytes);

  
  public void findObjectsInit(long sessionId, MemorySegment templateArray, Object count);
  public void findObjects(long sessionId, MemorySegment objectHandles, int maxObjects, MemorySegment count);
  public void findObjectsFinal(long sessionId);  
  
  public void getInfo(MemorySegment info);
  public void getTokenInfo(long slotId, MemorySegment tokenInfo);
	public void getSlotInfo(long slotId,  MemorySegment tokenInfo);
	public void getSlotList(boolean tokenPresent, MemorySegment slotList, MemorySegment slotListLength);
	
  
}