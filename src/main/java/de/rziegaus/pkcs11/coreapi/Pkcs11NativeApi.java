package de.rziegaus.pkcs11.coreapi;

import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.*;

import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CLOSESESSION;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CLOSEALLSESSIONS;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_COPYOBJECT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_CREATE_OBJECT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DECRYPTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DESTROY_OBJECT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGEST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_DIGESTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_ENCRYPTUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FINALIZE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS_FINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS_INIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GENERATEKEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GENERATEKEYPAIR;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GENERATERANDOM;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETATTRIBUTEVALUE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETMECHANISMINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETMECHANISMLIST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETSLOTINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETSLOTLIST;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GETTOKENINFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_GET_INFO;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_INITIALIZE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_INITPIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_INITTOKEN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_LOGIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_LOGOUT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_OPENSESSION;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SEEDRANDOM;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SETPIN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGN;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_SIGNUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_UNWRAPKEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYFINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYINIT;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_VERIFYUPDATE;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_WRAPKEY;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.InvocationTargetException;

import de.rziegaus.pkcs11.common.Pkcs11Layouts;
import de.rziegaus.pkcs11.common.Pkcs11ReturnCode;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.exception.Pkcs11OperationProhibitedException;

class Pkcs11NativeApi implements IPkcs11NativeApi
{
	// private static Logger logger = LogManager.getLogger(Pkcs11NativeApi.class);
	
	private Pkcs11MethodRegistry methodRegistry;

	public Pkcs11NativeApi(Pkcs11MethodRegistry methodRegistry)
	{
		this.methodRegistry = methodRegistry;
	}

	@Override
	public void initialize()
	{
		String methodName = C_INITIALIZE;
		MemoryLayout CK_C_INITIALIZE_ARGS_LAYOUT = MemoryLayout.structLayout(
				ValueLayout.JAVA_LONG.withName("CreateMutex"),
		    ValueLayout.JAVA_LONG.withName("DestroyMutex"), 
		    ValueLayout.JAVA_LONG.withName("LockMutex"),
		    ValueLayout.JAVA_LONG.withName("UnlockMutex"), 
		    ValueLayout.JAVA_LONG.withName("flags"),
		    ValueLayout.JAVA_LONG.withName("reserved"));

		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment initArgs = arena.allocate(CK_C_INITIALIZE_ARGS_LAYOUT);
			initArgs.fill((byte) 0);
			long rv = (long) invoke(methodName, initArgs);
			checkReturnCode(methodName, rv);
    }
	}

	@Override
	public void finalizeModule()
	{
		String methodName = C_FINALIZE;
		
		long rv = (long) invoke(methodName, MemorySegment.NULL);
		checkReturnCode(methodName, rv);
	}
	
	
	@Override
	public long openSession(long slotId, long flags)
	{
		String methodName = C_OPENSESSION;

		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment phSession = arena.allocate(JAVA_LONG);
			long rv = (long) invoke(methodName,
					slotId, 
					flags, 
					MemorySegment.NULL, // no Application
			    MemorySegment.NULL, // no Notify
			    phSession);
					
			checkReturnCode(methodName, rv);
			long sessionHandle = phSession.get(JAVA_LONG, 0);
			return sessionHandle;
		}
	}

	@Override
	public void closeSession(long sessionId)
	{
		String methodName = C_CLOSESESSION;
		
		long rv = (long) invoke(methodName, sessionId);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void closeAllSessions(long slotId)
	{
		String methodName = C_CLOSEALLSESSIONS;
		
		long rv = (long) invoke(methodName, slotId);
		checkReturnCode(methodName, rv);
	}
	

	@Override
	public void login(long sessionId, long userType, byte [] pin) 
	{
		String methodName = C_LOGIN;
		
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment pinSegment = arena.allocate(pin.length);
			pinSegment.copyFrom(MemorySegment.ofArray(pin));

			long rv = (long) invoke(methodName, sessionId, userType, pinSegment, pin.length);
			checkReturnCode(methodName, rv);
		}
	}

	@Override
	public void logout(long sessionId)
	{
		String methodName = C_LOGOUT;
		
		long rv = (long) invoke(methodName, sessionId);
		checkReturnCode(methodName, rv);
	}
	

	@Override
	public void signInit(long sessionId, MemorySegment mechanism, long keyHandle)
	{
		String methodName = C_SIGNINIT;
		
		long rv = (long) invoke(methodName, sessionId, mechanism, keyHandle);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void sign(long sessionId, MemorySegment data, MemorySegment signatureBuffer, MemorySegment signatureLength)
	{
		String methodName = C_SIGN;
		
		long rv = (long) invoke(methodName, sessionId, data, data.byteSize(), signatureBuffer, signatureLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void signUpdate(long sessionId, MemorySegment data, long dataLength)
	{
		String methodName = C_SIGNUPDATE;
		
		long rv = (long) invoke(methodName, sessionId, data, data.byteSize());
		checkReturnCode(methodName, rv);
	}
	

	@Override
	public void signFinal(long sessionId, MemorySegment signature, MemorySegment signatureLength)
	{
		String methodName = C_SIGNFINAL;
		
		long rv = (long) invoke(methodName, sessionId, signature, signatureLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void  verifyInit(long sessionId, MemorySegment mechanism, long keyHandle)
	{
		String methodName = C_VERIFYINIT;
		
		long rv = (long) invoke(methodName, sessionId, mechanism, keyHandle);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void verify(long sessionId, MemorySegment signedData, MemorySegment signatureBuffer)
	{
		String methodName = C_VERIFY;
		
		long rv = (long) invoke(methodName, 
				sessionId, 
				signedData, 
				signedData.byteSize(), 
				signatureBuffer, 
				signatureBuffer.byteSize());
		checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyUpdate(long sessionId, MemorySegment data, long dataLength)
	{
		String methodName = C_VERIFYUPDATE;
		
		long rv = (long) invoke(methodName, sessionId, data, dataLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyFinal(long sessionId, MemorySegment signature, long signatureLength)
	{
		String methodName = C_VERIFYFINAL;
		
		long rv = (long) invoke(methodName, sessionId, signature, signatureLength);
		checkReturnCode(methodName, rv);
	}

	public void generateKeyPair(
			long sessionId, MemorySegment mechanism, 
			MemorySegment publicKeyTemplate, long publicKeyTemplateSize,
			MemorySegment privateKeyTemplate, long privateKeyTemplateSize,
			MemorySegment publicKey, MemorySegment privateKey)
			
	{
		String methodName = C_GENERATEKEYPAIR;
		
		Object pubSizeArg, privSizeArg;
		
    if (Pkcs11Layouts.IS_WINDOWS) 
    {
      pubSizeArg = Integer.valueOf((int) publicKeyTemplateSize);
      privSizeArg = Integer.valueOf((int) privateKeyTemplateSize);
    } 
    else 
    {
      pubSizeArg = Long.valueOf(publicKeyTemplateSize);
      privSizeArg = Long.valueOf(privateKeyTemplateSize);
    }    
		long rv = (long) invoke(methodName,
				sessionId, 
				mechanism, 
		    publicKeyTemplate, pubSizeArg, 
		    privateKeyTemplate, privSizeArg, 
		    publicKey, privateKey);
				
		checkReturnCode(methodName, rv);
	}

	@Override
	public void  generateKey(long sessionId, MemorySegment mechanism, MemorySegment template, long templateSize, MemorySegment key)
	{
		String methodName = C_GENERATEKEY;
		
		long rv = (long) invoke(methodName,
				sessionId, 
				mechanism, 
		    template,
		    templateSize, 
        key); 
				
		checkReturnCode(methodName, rv);
	}
	
	@Override
	public void createObject(long sessionId, MemorySegment keyTemplate, long templateCount, MemorySegment objectHandle)
	{
		String methodName = C_CREATE_OBJECT;
		long rv = (long) invoke(methodName, sessionId, keyTemplate, templateCount, objectHandle);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void destroyObject(long sessionId, long objectHandle)
	{
		String methodName = C_DESTROY_OBJECT;
		
		long rv = (long) invoke(methodName, sessionId, objectHandle);
		checkReturnCode(methodName, rv);
	}
	
	@Override
	public void encryptInit(long sessionId, MemorySegment mechanism, long keyHandle)
	{
		String methodName = C_ENCRYPTINIT;
		
		long rv = (long) invoke(methodName, sessionId, mechanism, keyHandle);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void encrypt(long sessionId, MemorySegment plainText, long plainTextLength, MemorySegment encryptedData,
	    MemorySegment encryptedDataLength)
	{
		String methodName = C_ENCRYPT;
		
		long rv = (long) invoke(methodName, sessionId, plainText, plainTextLength, encryptedData, encryptedDataLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void encryptUpdate(long sessionId, MemorySegment plainTextPart, long plainTextLength,
	    MemorySegment encryptedData, MemorySegment encryptedDataLength)
	{
		String methodName = C_ENCRYPTUPDATE;
		
		long rv = (long) invoke(methodName, sessionId, plainTextPart, plainTextLength, encryptedData, encryptedDataLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void encryptFinal(long sessionId, MemorySegment encryptedData, MemorySegment encryptedDataLength)
	{
		String methodName = C_ENCRYPTFINAL;
		
		long rv = (long) invoke(methodName, sessionId, encryptedData, encryptedDataLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptInit(long sessionId, MemorySegment mechanism, long keyHandle)
	{
		String methodName = C_DECRYPTINIT;
		
		long rv = (long) invoke(methodName, sessionId, mechanism, keyHandle);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void decrypt(long sessionId, MemorySegment encryptedText, long encryptedTextLength, MemorySegment plainText,
	    MemorySegment plainTextLength)
	{
		String methodName = C_DECRYPT;

		long rv = (long) invoke(methodName, sessionId, encryptedText, encryptedTextLength, plainText, plainTextLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptUpdate(long sessionId, MemorySegment encryptedTextPart, long encryptedTextPartLength,
	    MemorySegment decryptedData, MemorySegment decryptedDataLength)
	{
		String methodName = C_DECRYPTUPDATE;
		
		long rv = (long) invoke(methodName, sessionId, encryptedTextPart, encryptedTextPartLength, decryptedData, decryptedDataLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptFinal(long sessionId, MemorySegment plainText, MemorySegment plainTextLength)
	{
		String methodName = C_DECRYPTFINAL;
		
		long rv = (long) invoke(methodName, sessionId, plainText, plainTextLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void digestInit(long sessionId, MemorySegment mechanism)
	{
		String methodName = C_DIGESTINIT;
		
		long rv = (long) invoke(methodName, sessionId, mechanism);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void digest(long sessionId, MemorySegment message, long messageLength, MemorySegment messageDigest,
	    MemorySegment messageDigestLength)
	{
		String methodName = C_DIGEST;
		
		long rv = (long) invoke(methodName, sessionId, message, messageLength, messageDigest, messageDigestLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void digestUpdate(long sessionId, MemorySegment messagePart, long messagePartLength)
	{
		String methodName = C_DIGESTUPDATE;
		
		long rv = (long) invoke(methodName, sessionId, messagePart, messagePartLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void digestFinal(long sessionId, MemorySegment messageDigest, MemorySegment messageDigestLength)
	{
		String methodName = C_DIGESTFINAL;
		
		long rv = (long) invoke(methodName, sessionId, messageDigest, messageDigestLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getMechanismList(long slotId, MemorySegment mechanismList, MemorySegment mechanismListLength)
	{
		String methodName = C_GETMECHANISMLIST;
		
		long rv = (long) invoke(methodName, slotId, mechanismList, mechanismListLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getMechanismInfo(long slotId, long mechanismType, MemorySegment mechanismInfo)
	{
		String methodName = C_GETMECHANISMINFO;

		long rv = (long) invoke(methodName, slotId, mechanismType, mechanismInfo);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getAttributeValue(long sessionId, long objectHandle, MemorySegment segment, long count)
	{
		String methodName = C_GETATTRIBUTEVALUE;
		
		long rv = (long) invoke(methodName,
				sessionId,        
		    objectHandle,
		    segment,
		    count);
		checkReturnCode(methodName, rv);
	}

	
	@Override
	public void setAttributeValue(long sessionId, long objectHandle, MemorySegment template, long count)
	{
		String methodName = C_SETATTRIBUTEVALUE;
				
	    long rv = (long) invoke(methodName, 
	        sessionId,
	        objectHandle,
	        template,
	        count);
			checkReturnCode(methodName, rv);
	}	
	
	@Override
	public void wrapKey(long sessionId, MemorySegment mechanism, long wrappingKey, long key, MemorySegment wrappedKey,
	    MemorySegment wrappedKeyLength)
	{
		String methodName = C_WRAPKEY;
		
		long rv = (long) invoke(methodName,
				sessionId,        
		    mechanism,
		    wrappingKey,
		    key,
		    wrappedKey,
		    wrappedKeyLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void unwrapKey(long sessionId, MemorySegment mechanism, long unwrappingKey, MemorySegment wrappedKey,
	    long wrappedKeyLength, MemorySegment template, long attributeCount, MemorySegment key)
	{
		String methodName = C_UNWRAPKEY;
		
		long rv = (long) invoke(methodName,
				sessionId,        
		    mechanism,
		    unwrappingKey,
		    wrappedKey,
		    wrappedKeyLength,
		    template,
		    attributeCount,
		    key);
		checkReturnCode(methodName, rv);
	}


	@Override
	public void initToken(long slotId, MemorySegment pin, MemorySegment label)
	{
		String methodName = C_INITTOKEN;
		
		long rv = (long) invoke(methodName,
				slotId,        
		    pin,
		    pin.byteSize(),
		    label
		    );
		checkReturnCode(methodName, rv);
	}
	
	@Override
	public void initPIN(long sessionId, MemorySegment pin)
	{
		String methodName = C_INITPIN;

		long rv = (long) invoke(methodName, pin, pin.byteSize());
		checkReturnCode(methodName, rv);
	}
  
	@Override
  public void setPIN(long sessionId, MemorySegment oldPin, MemorySegment newPin)
  {
		String methodName = C_SETPIN;

		long rv = (long) invoke(methodName, sessionId, oldPin, oldPin.byteSize(), newPin, newPin.byteSize());
		checkReturnCode(methodName, rv);
  }

	
	@Override
	public void findObjectsInit(long sessionId, MemorySegment templateArray, Object count)
	{
		String methodName = C_FIND_OBJECTS_INIT;
		
		long rv = (long) invoke(methodName, sessionId, templateArray, count);
		checkReturnCode(methodName, rv);
  }
	

	@Override
  public void findObjects(long sessionId, MemorySegment objectHandles, int maxObjects, MemorySegment count)
	{
		String methodName = C_FIND_OBJECTS;
		
		long rv = (long) invoke(methodName, sessionId, objectHandles, maxObjects, count);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void findObjectsFinal(long sessionId)
	{
		String methodName = C_FIND_OBJECTS_FINAL;
		
		long rv = (long) invoke(methodName, sessionId);
		checkReturnCode(methodName, rv);
	}
	

	@Override
	public void seedRandom(long sessionId, MemorySegment seedData)
	{
		String methodName = C_SEEDRANDOM;
		
		long rv = (long) invoke(methodName, sessionId, seedData, seedData.byteSize());
		checkReturnCode(methodName, rv);
	}

	@Override
	public void generateRandomBytes(long sessionId, MemorySegment randomBytes)
	{
		String methodName = C_GENERATERANDOM;
		
		long rv = (long) invoke(methodName, sessionId, randomBytes, randomBytes.byteSize());
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getTokenInfo(long slotId, MemorySegment tokenInfo)
	{
		String methodName = C_GETTOKENINFO;
		
		long rv = (long) invoke(methodName, slotId, tokenInfo);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getSlotInfo(long slotId, MemorySegment slotInfo)
	{
		String methodName = C_GETSLOTINFO;
		
		long rv = (long) invoke(methodName, slotId, slotInfo);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getSlotList(boolean tokenPresent, MemorySegment slotList, MemorySegment slotListLength)
	{
		String methodName = C_GETSLOTLIST;
		byte present = tokenPresent ? (byte) 1 : (byte) 0;
		
		long rv = (long) invoke(methodName, present, slotList, slotListLength);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void getInfo(MemorySegment info)
	{
		String methodName =  C_GET_INFO;
		
		long rv = (long) invoke(methodName, info);
		checkReturnCode(methodName, rv);
	}

	@Override
	public void copyObject(long sessionId, long hObject, MemorySegment pTemplate, long ulCount, MemorySegment hpNewObject)
	{
		String methodName = C_COPYOBJECT;
		
		long rv = (long) invoke(methodName, sessionId, hObject, pTemplate, ulCount, hpNewObject);
		checkReturnCode(methodName, rv);
	}
	
	
	// NEW
	
	@Override
	public void digestKey(long sessionId, long hKey)
	{
	    String methodName = C_DIGESTKEY;
	    
	    long rv = (long) invoke(methodName, sessionId, hKey);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void deriveKey(long sessionId, MemorySegment mechanism, long hBaseKey, MemorySegment template, MemorySegment hDerivedKey)
	{
	    String methodName = C_DERIVEKEY;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hBaseKey, template, hDerivedKey);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void signRecoverInit(long sessionId, MemorySegment mechanism, long hKey)
	{
	    String methodName = C_SIGNRECOVERINIT;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hKey);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void signRecover(long sessionId, MemorySegment data, long dataLength, MemorySegment signature, MemorySegment signatureLength)
	{
	    String methodName = C_SIGNRECOVER;
	    
	    long rv = (long) invoke(methodName, sessionId, data, dataLength, signature, signatureLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyRecoverInit(long sessionId, MemorySegment mechanism, long hKey)
	{
	    String methodName = C_VERIFYRECOVERINIT;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hKey);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyRecover(long sessionId, MemorySegment signature, long signatureLength, MemorySegment data, MemorySegment dataLength)
	{
	    String methodName = C_VERIFYRECOVER;
	    
	    long rv = (long) invoke(methodName, sessionId, signature, signatureLength, data, dataLength);
	    checkReturnCode(methodName, rv);
	}
	

	@Override
	public void digestEncryptUpdate(long sessionId, MemorySegment part, long partLength, MemorySegment encryptedPart, MemorySegment encryptedPartLength)
	{
	    String methodName = C_DIGESTENCRYPTUPDATE;
	    
	    long rv = (long) invoke(methodName, sessionId, part, partLength, encryptedPart, encryptedPartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptDigestUpdate(long sessionId, MemorySegment encryptedPart, long encryptedPartLength, MemorySegment part, MemorySegment partLength)
	{
	    String methodName = C_DECRYPTDIGESTUPDATE;
	    
	    long rv = (long) invoke(methodName, sessionId, encryptedPart, encryptedPartLength, part, partLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void signEncryptUpdate(long sessionId, MemorySegment part, long partLength, MemorySegment encryptedPart, MemorySegment encryptedPartLength)
	{
	    String methodName = C_SIGNENCRYPTUPDATE;
	    
	    long rv = (long) invoke(methodName, sessionId, part, partLength, encryptedPart, encryptedPartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptVerifyUpdate(long sessionId, MemorySegment encryptedPart, long encryptedPartLength, MemorySegment part, MemorySegment partLength)
	{
	    String methodName = C_DECRYPTVERIFYUPDATE;
	    
	    long rv = (long) invoke(methodName, sessionId, encryptedPart, encryptedPartLength, part, partLength);
	    checkReturnCode(methodName, rv);
	}
	
	@Override
	public void messageEncryptInit(long sessionId, MemorySegment mechanism, long hKey, MemorySegment parameter)
	{
	    String methodName = C_MESSAGEENCRYPTINIT;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hKey, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void encryptMessage(long sessionId, MemorySegment message, long messageLength, MemorySegment encryptedMessage, MemorySegment encryptedMessageLength, long flags, MemorySegment lastEncryptedPart, MemorySegment lastEncryptedPartLength)
	{
	    String methodName = C_ENCRYPTMESSAGE;
	    
	    long rv = (long) invoke(methodName, sessionId, message, messageLength, encryptedMessage, encryptedMessageLength, flags, lastEncryptedPart, lastEncryptedPartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void encryptMessageBegin(long sessionId, MemorySegment message, long messageLength, MemorySegment parameter)
	{
	    String methodName = C_ENCRYPTMESSAGEBEGIN;
	    
	    long rv = (long) invoke(methodName, sessionId, message, messageLength, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void encryptMessageNext(long sessionId, MemorySegment part, long partLength, MemorySegment encryptedPart, long encryptedPartLength, MemorySegment parameter, MemorySegment lastEncryptedPart, MemorySegment lastEncryptedPartLength)
	{
	    String methodName = C_ENCRYPTMESSAGENEXT;
	    
	    long rv = (long) invoke(methodName, sessionId, part, partLength, encryptedPart, encryptedPartLength, parameter, lastEncryptedPart, lastEncryptedPartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void messageDecryptInit(long sessionId, MemorySegment mechanism, long hKey, MemorySegment parameter)
	{
	    String methodName = C_MESSAGEDECRYPTINIT;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hKey, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptMessage(long sessionId, MemorySegment encryptedMessage, long encryptedMessageLength, MemorySegment message, long messageLength, long flags, MemorySegment lastPart, MemorySegment lastPartLength)
	{
	    String methodName = C_DECRYPTMESSAGE;
	    
	    long rv = (long) invoke(methodName, sessionId, encryptedMessage, encryptedMessageLength, message, messageLength, flags, lastPart, lastPartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptMessageBegin(long sessionId, MemorySegment encryptedMessage, long encryptedMessageLength, MemorySegment parameter)
	{
	    String methodName = C_DECRYPTMESSAGEBEGIN;
	    
	    long rv = (long) invoke(methodName, sessionId, encryptedMessage, encryptedMessageLength, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void decryptMessageNext(long sessionId, MemorySegment encryptedPart, long encryptedPartLength, MemorySegment part, long partLength, MemorySegment parameter, MemorySegment lastPart, MemorySegment lastPartLength)
	{
	    String methodName = C_DECRYPTMESSAGENEXT;
	    
	    long rv = (long) invoke(methodName, sessionId, encryptedPart, encryptedPartLength, part, partLength, parameter, lastPart, lastPartLength);
	    checkReturnCode(methodName, rv);
	}
	
	@Override
	public void messageSignInit(long sessionId, MemorySegment mechanism, long hKey, MemorySegment parameter)
	{
	    String methodName = C_MESSAGESIGNINIT;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hKey, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void signMessage(long sessionId, MemorySegment message, long messageLength, MemorySegment signature, long signatureLength, MemorySegment parameter, MemorySegment lastSignaturePart, MemorySegment lastSignaturePartLength)
	{
	    String methodName = C_SIGNMESSAGE;
	    
	    long rv = (long) invoke(methodName, sessionId, message, messageLength, signature, signatureLength, parameter, lastSignaturePart, lastSignaturePartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void signMessageBegin(long sessionId, MemorySegment message, long messageLength, MemorySegment parameter)
	{
	    String methodName = C_SIGNMESSAGEBEGIN;
	    
	    long rv = (long) invoke(methodName, sessionId, message, messageLength, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void signMessageNext(long sessionId, MemorySegment part, long partLength, MemorySegment signaturePart, MemorySegment signaturePartLength, MemorySegment parameter, MemorySegment lastSignaturePart, MemorySegment lastSignaturePartLength)
	{
	    String methodName = C_SIGNMESSAGENEXT;
	    
	    long rv = (long) invoke(methodName, sessionId, part, partLength, signaturePart, signaturePartLength, parameter, lastSignaturePart, lastSignaturePartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void messageVerifyInit(long sessionId, MemorySegment mechanism, long hKey, MemorySegment parameter)
	{
	    String methodName = C_MESSAGEVERIFYINIT;
	    
	    long rv = (long) invoke(methodName, sessionId, mechanism, hKey, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyMessage(long sessionId, MemorySegment message, long messageLength, MemorySegment signature, long signatureLength, MemorySegment parameter, MemorySegment lastPart, MemorySegment lastPartLength)
	{
	    String methodName = C_VERIFYMESSAGE;
	    
	    long rv = (long) invoke(methodName, sessionId, message, messageLength, signature, signatureLength, parameter, lastPart, lastPartLength);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyMessageBegin(long sessionId, MemorySegment message, long messageLength, MemorySegment parameter)
	{
	    String methodName = C_VERIFYMESSAGEBEGIN;
	    
	    long rv = (long) invoke(methodName, sessionId, message, messageLength, parameter);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void verifyMessageNext(long sessionId, MemorySegment part, long partLength, MemorySegment signaturePart, MemorySegment signaturePartLength, MemorySegment parameter, MemorySegment lastSignaturePart, MemorySegment lastSignaturePartLength)
	{
	    String methodName = C_VERIFYMESSAGENEXT;
	    
	    long rv = (long) invoke(methodName, sessionId, part, partLength, signaturePart, signaturePartLength, parameter, lastSignaturePart, lastSignaturePartLength);
	    checkReturnCode(methodName, rv);
	}
	
	
	@Override
	public void getFunctionList(MemorySegment functionList)
	{
	    String methodName = C_GETFUNCTIONLIST;
	    
	    long rv = (long) invoke(methodName, functionList);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void getSessionInfo(long sessionId, MemorySegment sessionInfo)
	{
	    String methodName = C_GETSESSIONINFO;
	    
	    long rv = (long) invoke(methodName, sessionId, sessionInfo);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void getOperationState(long sessionId, MemorySegment operationState, MemorySegment operationStateLen)
	{
	    String methodName = C_GETOPERATIONSTATE;
	    
	    long rv = (long) invoke(methodName, sessionId, operationState, operationStateLen);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void setOperationState(long sessionId, MemorySegment operationState, long operationStateLen, long hEncryptionKey, long hAuthenticationKey)
	{
	    String methodName = C_SETOPERATIONSTATE;
	    
	    long rv = (long) invoke(methodName, sessionId, operationState, operationStateLen, hEncryptionKey, hAuthenticationKey);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void getFunctionStatus(long sessionId)
	{
	    String methodName = C_GETFUNCTIONSTATUS;
	    
	    long rv = (long) invoke(methodName, sessionId);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void cancelFunction(long sessionId)
	{
	    String methodName = C_CANCELFUNCTION;
	    
	    long rv = (long) invoke(methodName, sessionId);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void waitForSlotEvent(long flags, MemorySegment slotId, MemorySegment reserved)
	{
	    String methodName = C_WAITFORSLOTEVENT;
	    
	    long rv = (long) invoke(methodName, flags, slotId, reserved);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void loginUser(long sessionId, long userType, MemorySegment pin, long pinLength, MemorySegment reserved, long flags)
	{
	    String methodName = C_LOGINUSER;
	    
	    long rv = (long) invoke(methodName, sessionId, userType, pin, pinLength, reserved, flags);
	    checkReturnCode(methodName, rv);
	}


	@Override
	public void sessionCancel(long sessionId, long flags)
	{
	    String methodName = C_SESSIONCANCEL;
	    
	    long rv = (long) invoke(methodName, sessionId, flags);
	    checkReturnCode(methodName, rv);
	}

	@Override
	public void getObjectSize(long sessionId, long objectHandle, MemorySegment objectSize)
	{
	    String methodName = C_GETOBJECTSIZE;
	    
	    long rv = (long) invoke(methodName, sessionId, objectHandle, objectSize);
	    checkReturnCode(methodName, rv);
	}
	
	
	private boolean isIgnorableError(Pkcs11ReturnCode rc)
	{
		if (rc == Pkcs11ReturnCode.CKR_CRYPTOKI_ALREADY_INITIALIZED || 
				rc == Pkcs11ReturnCode.CKR_USER_ALREADY_LOGGED_IN || 
				rc == Pkcs11ReturnCode.CKR_ATTRIBUTE_TYPE_INVALID)
		{
			// logger.info("rv " + rc.getValue() + " encountered, rv will be ignored!");
			return true;
		}
		return false;
	}

	
	private void checkReturnCode(String methodName, long rv)
	{
		Pkcs11ReturnCode rc = Pkcs11ReturnCode.lookup(rv);
		if (rc == Pkcs11ReturnCode.CKR_ACTION_PROHIBITED)
		{
			throw new Pkcs11OperationProhibitedException("Operation is not allowed (rc : " + rc.name() + ")");
		}
		else if (rc == Pkcs11ReturnCode.CKR_FUNCTION_NOT_SUPPORTED)
		{
			throw new Pkcs11Exception("Function " + methodName + " not supported (rc : " + rc.name() + ")", rc.getValue());
		}
		else if (rc != Pkcs11ReturnCode.CKR_OK && isIgnorableError(rc) == false)
		{
			throw new Pkcs11Exception(methodName + " failed with " + rc.name(), rc.getValue());
		}
		
	}


	/**
	 * central method to call a method using the method name.
	 * 
	 * @param mh   MethodHandle for PKCS#11-function
	 * @param args parameters
	 * @return return value
	 * @throws Pkcs11Exception in case of an error or if an exception occurs
	 */
	public Object invoke(String methodName, Object... args) throws Pkcs11Exception
	{
		MethodHandle mh = methodRegistry.getMethodHandle(methodName);
		try
		{
			return mh.invokeWithArguments(args);
		}
		catch (Throwable t)
		{
			Throwable cause = unwrap(t);
			if (cause instanceof Pkcs11Exception)
			{
				throw (Pkcs11Exception) cause;
			}
			throw new Pkcs11Exception("Error calling PKCS#11 function: " + mh, cause);
		}
	}

	/**
	 * unwraps wrapped exceptions
	 */
	private static Throwable unwrap(Throwable t)
	{
		if (t instanceof InvocationTargetException)
		{
			return t.getCause() != null ? t.getCause() : t;
		}
		return t;
	}
	
}
