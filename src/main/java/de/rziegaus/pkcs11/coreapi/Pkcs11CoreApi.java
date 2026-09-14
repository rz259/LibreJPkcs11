package de.rziegaus.pkcs11.coreapi;

import static de.rziegaus.pkcs11.common.Pkcs11Types.JAVA_CK_ULONG;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.common.Pkcs11SessionInfo;
import de.rziegaus.pkcs11.common.Pkcs11Types;
import de.rziegaus.pkcs11.coreapi.digest.IPkcs11DigestService;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestServiceFactory;
import de.rziegaus.pkcs11.coreapi.encryption.IPkcs11EncryptionService;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11EncryptionService;
import de.rziegaus.pkcs11.coreapi.signature.IPkcs11SignatureService;
import de.rziegaus.pkcs11.coreapi.signature.Pkcs11SignatureServiceFactory;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11DefaultKeyImportExportService;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.key.IPkcs11KeyService;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;
import de.rziegaus.pkcs11.key.Pkcs11KeyService;
import de.rziegaus.pkcs11.utils.Pkcs11FFM_Helper;
import de.rziegaus.pkcs11.utils.Pkcs11Utils;

/**
 * Implementation class for the Core PKCS#11 API interface {@link de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi}. 
 *
 * <p>All methods in this class may throw a {@link de.rziegaus.pkcs11.exception.Pkcs11Exception} if an underlying
 * PKCS#11 operation fails. This is a runtime exception and does not need to be explicitly
 * caught, but should be handled appropriately by the caller.</p>
 */

public class Pkcs11CoreApi implements IPkcs11CoreApi 
{
	// private final static Logger logger = LogManager.getLogger(Pkcs11CoreApi.class);
	private final Pkcs11MethodRegistry methodRegistry;
	private final IPkcs11NativeApi        nativeApi;
	private final Linker linker;
	private final SymbolLookup lookup;

	
	private static final GroupLayout CK_MECHANISM_LAYOUT = MemoryLayout.structLayout(
	    JAVA_LONG.withName("mechanism"),                   // CK_MECHANISM_TYPE
	    ADDRESS.withName("pParameter"),                    // pointer to parameter, NULL if none
	    JAVA_LONG.withName("ulParameterLen")               // length of parameter
	);	

	public Pkcs11CoreApi(String modulePath)
	{
		Path libPath = Path.of(modulePath);
		linker = Linker.nativeLinker();
		lookup = SymbolLookup.libraryLookup(libPath, Arena.global());
		methodRegistry = new Pkcs11MethodRegistry(lookup, linker);
		nativeApi = new Pkcs11NativeApi(methodRegistry);
	}

	@Override
	public Pkcs11Info getInfo()
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment ckInfoSeg = arena.allocate(Pkcs11CKInfo.CK_INFO_LAYOUT);
			nativeApi.getInfo(ckInfoSeg);
			Pkcs11CKInfo ckInfo = new Pkcs11CKInfo(ckInfoSeg);
			Pkcs11Info info = new Pkcs11Info(
					ckInfo.getCryptokiMajorVersion(),
					ckInfo.getCryptokiMinorVersion(),
					ckInfo.getManufacturerID(),
					ckInfo.getFlags(),
					ckInfo.getLibraryDescription(),
					ckInfo.getLibraryMajorVersion(),
					ckInfo.getLibraryMajorVersion());
			return info;		
		}
	}

	@Override
	public void initialize()
	{
		nativeApi.initialize();
	}
	
	public void finalizeModule()
	{
		nativeApi.finalizeModule();
	}

	@Override
	public List<Pkcs11Slot> getSlotList()
	{
		List<Pkcs11Slot> list = new ArrayList<>();
    long[] slotIds;
    
		try (Arena arena = Arena.ofConfined())
		{
			// retrieve number of slots
			MemorySegment slotCount = arena.allocate(JAVA_CK_ULONG);
			nativeApi.getSlotList(true, MemorySegment.NULL, slotCount);
			long count = Pkcs11Types.getULong(slotCount, 0);
			
			// now get the list of slots
			MemorySegment pSlots = arena.allocate(MemoryLayout.sequenceLayout(count, JAVA_CK_ULONG));
			nativeApi.getSlotList(true, pSlots, slotCount);
			
     slotIds = new long[(int) count];
      for (int i = 0; i < count; i++) 
      {
        slotIds[i] = Pkcs11Types.getULong(pSlots, i * Pkcs11Types.sizeofCK_ULONG());
      }         
		}
		
    for (long slotId : slotIds)
		{
		  Pkcs11Slot slotInfo = getSlotInfo(slotId);
			if (slotInfo != null)
			{
			  list.add(slotInfo);
			}
		}
		
		return list;
	}

	
	@Override
	public Pkcs11Slot getSlotInfo(long slotId)
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment slotInfoSegment = arena.allocate(Pkcs11SlotInfo.CK_SLOT_INFO_LAYOUT);
			nativeApi.getSlotInfo(slotId, slotInfoSegment);
			Pkcs11SlotInfo slotInfo = new Pkcs11SlotInfo(slotInfoSegment);
			Pkcs11TokenInfo tokenInfo = getTokenInfo(slotId);
			Pkcs11Slot pkcs11Slot = new Pkcs11Slot(slotId, slotInfo.getManufacturerId(),
					slotInfo.getSlotDescription(), slotInfo.getHardwareVersion(), slotInfo.getFirmwareVersion(), 
					slotInfo.isTokenPresent(), tokenInfo.getSerialNumber().trim());
			return pkcs11Slot;
		}
	}
	
	@Override
	public Pkcs11TokenInfo getTokenInfo(long slotId)
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment tokenInfoSegment = arena.allocate(Pkcs11TokenInfo.CK_TOKEN_INFO_LAYOUT);
			nativeApi.getTokenInfo(slotId, tokenInfoSegment);
			Pkcs11TokenInfo tokenInfo = new Pkcs11TokenInfo(tokenInfoSegment);
			return tokenInfo;
		}
	}
	
	
	@Override
	public long openSession(long slotId, long flags)
	{
		return nativeApi.openSession(slotId,  flags);
	}
	
	@Override
	public long openSession(long slotId, SessionFlag... flags)
	{
		long nativeFlags = 0;
		for (SessionFlag f : flags) 
		{
		    nativeFlags |= f.getValue();
		}
		return nativeApi.openSession(slotId,  nativeFlags);
	}

	
	@Override
	public void closeSession(long sessionId)
	{
		nativeApi.closeSession(sessionId);
	}

	@Override
	public void closeAllSessions(long slotId)
	{
		nativeApi.closeAllSessions(slotId);
	}
	
	
	@Override
	public void login(long sessionId, UserType userType, byte[] pin)
	{
		nativeApi.login(sessionId, userType.getValue(), pin);
	}

	@Override
	public void login(Pkcs11Session session, UserType userType, byte[] pin)
	{
    login(session.getSessionId(), userType, pin); 		
	}
	
	
	@Override
	public void logout(Pkcs11Session session)
	{
		session.setAuthenticated(false);
		nativeApi.logout(session.getSessionId());
	}

	/**
	 * searches for a key handle using the given parameters label, keyId and keyClass
	 * a key handle is only found if all three conditions are met
	 * @param	session	current session (is checked if user is authenticated
	 * @param label    Label to search for
	 * @param keyId    KeyId to search for
	 * @param keyClass KeyClass to search for
	 * @return handle of found key, otherwise -1 if no key is found
	 */
	
	public long findKeyHandle(Pkcs11Session session, String label, byte[] keyId, KeyClass keyClass)
	{
		checkIfSessionAuthenticated(session);
		Pkcs11KeyQuery query = new Pkcs11KeyQuery();
		query
	   .withLabel(label)
	   .withId(keyId)
	   .withKeyClass(keyClass)
	  .build();
		
		IPkcs11KeyService keyService = createKeyService(); 
		List<Pkcs11Key> list = keyService.listKeys(session, query);
		return list.isEmpty() ? -1 : list.get(0).getKeyHandle();
	}		

	
	public Pkcs11MethodRegistry getMethodRegistry()
	{
		return methodRegistry;
	}
	
		@Override
	public MethodHandle getMethodHandle(String name)
	{
		MethodHandle handle = getMethodRegistry().getMethodHandle(name);
		if (handle == null)
		{
			throw new Pkcs11Exception("Method " + name + " not found");
		}
		return handle;
	}
	

	@Override
	public void destroyObject(Pkcs11Session session, long objectHandle)
	{
		nativeApi.destroyObject(session.getSessionId(), objectHandle);
	}

	@Override
	public Pkcs11MechanismInfo getMechanismInfo(long slotId, long type)
	{
		StructLayout MECHANISM_INFO_LAYOUT = MemoryLayout.structLayout(
				JAVA_LONG.withName("ulMinKeySize"),
		    JAVA_LONG.withName("ulMaxKeySize"), 
		    JAVA_LONG.withName("flags"));
		
		VarHandle MIN_KEY_SIZE_HANDLE = MECHANISM_INFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulMinKeySize"));
		VarHandle MAX_KEY_SIZE_HANDLE = MECHANISM_INFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulMaxKeySize"));
		VarHandle FLAGS_HANDLE = MECHANISM_INFO_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("flags"));
		
		try (Arena arena = Arena.ofConfined())
		{
  		MemorySegment mechanismInfo = arena.allocate(MECHANISM_INFO_LAYOUT.byteSize());
  		nativeApi.getMechanismInfo(slotId, type, mechanismInfo);
  		return new Pkcs11MechanismInfo(
  				(long) MIN_KEY_SIZE_HANDLE.get(mechanismInfo, 0L),
  				(long) MAX_KEY_SIZE_HANDLE.get(mechanismInfo, 0L),
  				(long) FLAGS_HANDLE.get(mechanismInfo, 0L));
		}
	}

	

	@Override
	public IPkcs11Attribute readAttribute(Pkcs11Session session, long objectHandle, long attributeType)
	{
		checkIfSessionAuthenticated(session);

		try (Arena arena = Arena.ofConfined())
		{
			// create template with empty value to calculate length
			IPkcs11Attribute attrTemplate = Pkcs11AttributeFactory.fromByteArray(attributeType, new byte[0]);
			MemorySegment template = attrTemplate.toMemorySegment(arena);

			nativeApi.getAttributeValue(session.getSessionId(), objectHandle, template, 1);
			long length = Pkcs11AttributeFactory.getLength(template);
			if (length <= 0)
				return Pkcs11AttributeFactory.fromByteArray(attributeType, new byte[0]);

			// allocate required memory
			MemorySegment valueSegment = arena.allocate(length);

			// create template for attribute
			MemorySegment attrWithBuffer = Pkcs11AttributeFactory.createAttribute(arena, attributeType, valueSegment,
			    length);

			// now call again getAttributeValue to get the attribute's value
			nativeApi.getAttributeValue(session.getSessionId(), objectHandle, attrWithBuffer, 1);

			// read byte array from valueSegment
			ByteBuffer buffer = valueSegment.asByteBuffer().order(ByteOrder.nativeOrder());
			byte[] bytes = new byte[buffer.remaining()];
			buffer.get(bytes);
			return Pkcs11AttributeFactory.fromByteArray(attributeType, bytes);
		}
	}

	@Override
	public IPkcs11Attribute getAttributeValue(Pkcs11Session session, long objectHandle, long attributeType)
	{
    return readAttribute(session, objectHandle, attributeType);		
	}
	
	@Override
	public void setAttributeValue(Pkcs11Session session, Pkcs11Key key, IPkcs11Attribute[] attributes)
	{
		try (Arena arena = Arena.ofConfined())
		{
		  MemorySegment template = Pkcs11AttributeFactory.toTemplate(arena, attributes);
		  nativeApi.setAttributeValue(session.getSessionId(), key.getHandle(), template, attributes.length);
		}
	}
	
	
	@Override
	public List<Long> getMechanismList(long slotId)
	{
		List<Long> mechanismList = new ArrayList<>();
		
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment mechanismCount = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
      nativeApi.getMechanismList(slotId, MemorySegment.NULL, mechanismCount);
			long count = Pkcs11Types.getULong(mechanismCount, 0);
			MemorySegment mechanisms = arena.allocate(MemoryLayout.sequenceLayout(count, JAVA_CK_ULONG));
			nativeApi.getMechanismList(slotId, mechanisms, mechanismCount);
			long mechanism = 0;
			for (int index = 0; index < count; index++)
			{
				long offset = index * Pkcs11Types.sizeofCK_ULONG();
				mechanism  = Pkcs11Types.getULong(mechanisms, offset);
				mechanismList.add(mechanism);
			}
      return mechanismList; 
		}
	}
	
	@Override
	public boolean isMechanismSupported(long slotId, long requestedMechanism)
	{
		List<Long> list = getMechanismList(slotId);
		for (Long mechanism : list)
		{
			if (mechanism.equals(requestedMechanism))
				return true;
		}
		return false;
	}
	

	@Override
	public IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism, boolean useHardwareHSM)
	{
		IPkcs11DigestService digestService = Pkcs11DigestServiceFactory.createDigestService(mechanism, false,
		    nativeApi);
		return digestService;
	}

	@Override
	public IPkcs11DigestService createDigestService(Pkcs11Session session, int mechanism)
	{
		IPkcs11DigestService digestService = Pkcs11DigestServiceFactory.createDigestService(session, mechanism, this, nativeApi);
		return digestService;
	}

	@Override
	public IPkcs11KeyService createKeyService()
	{
		IPkcs11KeyService keyService = new Pkcs11KeyService(this, nativeApi);
		return keyService;
	}

	@Override
	public Pkcs11DefaultKeyImportExportService createDefaultKeyImportExportService()
	{
		Pkcs11DefaultKeyImportExportService service = new Pkcs11DefaultKeyImportExportService(nativeApi);
		return service;
	}

	@Override
	public IPkcs11EncryptionService createEncryptionService()
	{
		IPkcs11EncryptionService service = new Pkcs11EncryptionService(nativeApi);
		return service;
	}

	@Override
	public IPkcs11SignatureService createSignatureService(int mechanism)
	{
		IPkcs11SignatureService service = Pkcs11SignatureServiceFactory.createSignatureService(mechanism, nativeApi);
		return service;
	}
	
	@Override
	public IPkcs11TokenManager createTokenManager()
	{
		IPkcs11TokenManager tokenManager = new Pkcs11TokenManager(nativeApi);
		return tokenManager;
	}
	

	@Override
	public void seedRandom(Pkcs11Session session, byte[] seed)
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment seedSegment = Pkcs11FFM_Helper.allocateArray(arena, seed);
      nativeApi.seedRandom(session.getSessionId(), seedSegment);		
      
		}
	}

	@Override
	public void generateRandomBytes(Pkcs11Session session, byte[] randomBytes)
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment randomBytesSegment = arena.allocate(randomBytes.length);
      nativeApi.generateRandomBytes(session.getSessionId(), randomBytesSegment);
	    randomBytesSegment.asByteBuffer().get(randomBytes);		    
		}
	}

	
  private void checkIfSessionAuthenticated(Pkcs11Session session)
  {
  	if (session.isAuthenticated() == false)
  	{
  		throw new IllegalStateException("User is not authenticated");
  	}
  }

	
	public List<Long> findObjectHandles(Pkcs11Session session, Pkcs11KeyQuery query)
	{
		Pkcs11Utils.checkIfSessionAuthenticated(session);

		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();

			// create template from query
			IPkcs11Attribute[] attrs = query.build();
			MemorySegment templateSeg = (attrs == null) ? MemorySegment.NULL
			    : Pkcs11AttributeFactory.toTemplate(arena, attrs);
			long templateCount = (attrs == null) ? 0L : attrs.length;

			Object templateCountObj = Integer.valueOf((int) templateCount); 			
			nativeApi.findObjectsInit(sessionId, templateSeg, templateCountObj);
			List<Long> result = new ArrayList<>();
			MemorySegment objHandles = arena.allocate(ValueLayout.JAVA_LONG.byteSize() * 16);
			MemorySegment objectCount = arena.allocate(ValueLayout.JAVA_LONG);

			try
			{
				while (true)
				{
					nativeApi.findObjects(sessionId, objHandles, 16, objectCount);
					long count = objectCount.get(ValueLayout.JAVA_LONG, 0);
					if (count == 0)
						break;

					for (int i = 0; i < count; i++)
					{
						long handle = objHandles.getAtIndex(ValueLayout.JAVA_LONG, i);
						result.add(handle);
					}
				}
			}
			finally
			{
				nativeApi.findObjectsFinal(sessionId);
			}
			return result;
		}
	}

	@Override
	public long copyObject(Pkcs11Session session, long hObject, IPkcs11Attribute[] attributes)
	{
		try(Arena arena = Arena.ofConfined())
		{
			MemorySegment objHandle = arena.allocate(ValueLayout.JAVA_LONG.byteSize());
		  nativeApi.copyObject(session.getSessionId(), hObject, Pkcs11AttributeFactory.toTemplate(arena, attributes), attributes.length, objHandle);
		  long handle = objHandle.getAtIndex(ValueLayout.JAVA_LONG, 0);
		  return handle;
		}
	}	



// NEW!!!
	
	
	


		@Override
		public byte[] getOperationState(Pkcs11Session session)
		{
			try (Arena arena = Arena.ofConfined())
			{
				// First, query the required length
				MemorySegment stateLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.getOperationState(session.getSessionId(), MemorySegment.NULL, stateLenSeg);
				long stateLen = Pkcs11Types.getULong(stateLenSeg, 0);

				// Allocate buffer for actual operation state
				MemorySegment stateSeg = arena.allocate(stateLen);
				nativeApi.getOperationState(session.getSessionId(), stateSeg, stateLenSeg);

				// Copy result into Java byte array
				byte[] result = new byte[(int) stateLen];
				stateSeg.asByteBuffer().get(result);
				return result;
			}
		}


		@Override
		public void setOperationState(Pkcs11Session session, byte[] operationState, Pkcs11Key encryptionKey,
		    Pkcs11Key authenticationKey)
		{
		    try (Arena arena = Arena.ofConfined())
		    {
		        // Allocate MemorySegment and copy operation state bytes
		        MemorySegment stateSeg = arena.allocate(operationState.length);
		        stateSeg.asByteBuffer().put(operationState);

		        // Call native API with session, buffer, and key handles
		        nativeApi.setOperationState(
		            session.getSessionId(),
		            stateSeg,
		            operationState.length,
		            encryptionKey.getKeyHandle(),
		            authenticationKey.getKeyHandle()
		        );
		    }
		}		
		
		@Override
		public Pkcs11SessionInfo getSessionInfo(Pkcs11Session session)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment infoSeg = arena.allocate(Pkcs11SessionInfo.LAYOUT.byteSize());
				nativeApi.getSessionInfo(session.getSessionId(), infoSeg);
				return new Pkcs11SessionInfo(infoSeg);
			}
		}

		@Override
		public void sessionCancel(Pkcs11Session session, long flags)
		{
			nativeApi.sessionCancel(session.getSessionId(), flags);
		}

		// ============================================================
		// Object Management
		// ============================================================
		@Override
		public long getObjectSize(Pkcs11Session session, Pkcs11Object object)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment sizeSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.getObjectSize(session.getSessionId(), object.getHandle(), sizeSeg);
				return Pkcs11Types.getULong(sizeSeg, 0);
			}
		}

		// ============================================================
		// Slot / Event Management
		// ============================================================
		@Override
		public long waitForSlotEvent(boolean block)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment slotSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.waitForSlotEvent(block ? 1 : 0, slotSeg, MemorySegment.NULL);
				long slotId = Pkcs11Types.getULong(slotSeg, 0);
				return slotId;
			}
		}

		// ============================================================
		// Digest / Encryption / Signature Combined Operations
		// ============================================================
		@Override
		public void digestKey(Pkcs11Session session, Pkcs11Key key)
		{
			nativeApi.digestKey(session.getSessionId(), key.getKeyHandle());
		}

		@Override
		public byte[] digestEncryptUpdate(Pkcs11Session session, byte[] data)
		{
		    try (Arena arena = Arena.ofConfined())
		    {
		        MemorySegment input = arena.allocate(data.length);
		        input.asByteBuffer().put(data);
		        MemorySegment outLen = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
		        nativeApi.digestEncryptUpdate(
		            session.getSessionId(),
		            input,
		            data.length,
		            MemorySegment.NULL,
		            outLen
		        );
		        long len = Pkcs11Types.getULong(outLen, 0);
		        MemorySegment output = arena.allocate(len);
		        nativeApi.digestEncryptUpdate(
		            session.getSessionId(),
		            input,
		            data.length,
		            output,
		            outLen
		        );
		        byte[] result = new byte[(int) len];
		        output.asByteBuffer().get(result);
		        return result;
		    }
		}		

		
		
		@Override
		public byte[] decryptDigestUpdate(Pkcs11Session session, byte[] encryptedData)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(encryptedData.length);
				input.asByteBuffer().put(encryptedData);

				// First, query required output length
				MemorySegment outLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.decryptDigestUpdate(session.getSessionId(), input, encryptedData.length, MemorySegment.NULL,
				    outLenSeg);
				long outLen = Pkcs11Types.getULong(outLenSeg, 0);

				// Allocate output buffer
				MemorySegment output = arena.allocate(outLen);
				nativeApi.decryptDigestUpdate(session.getSessionId(), input, encryptedData.length, output, outLenSeg);

				byte[] result = new byte[(int) outLen];
				output.asByteBuffer().get(result);
				return result;
			}
		}

		
		@Override
		public byte[] signEncryptUpdate(Pkcs11Session session, byte[] data)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(data.length);
				input.asByteBuffer().put(data);

				// First, query required output length
				MemorySegment outLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.signEncryptUpdate(session.getSessionId(), input, data.length, MemorySegment.NULL, outLenSeg);
				long outLen = Pkcs11Types.getULong(outLenSeg, 0);

				// Allocate output buffer
				MemorySegment output = arena.allocate(outLen);
				nativeApi.signEncryptUpdate(session.getSessionId(), input, data.length, output, outLenSeg);

				byte[] result = new byte[(int) outLen];
				output.asByteBuffer().get(result);
				return result;
			}
		}

		
		@Override
		public byte[] decryptVerifyUpdate(Pkcs11Session session, byte[] encryptedData)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(encryptedData.length);
				input.asByteBuffer().put(encryptedData);

				// Query required output length
				MemorySegment outLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.decryptVerifyUpdate(session.getSessionId(), input, encryptedData.length, MemorySegment.NULL,
				    outLenSeg);
				long outLen = Pkcs11Types.getULong(outLenSeg, 0);

				// Allocate output buffer
				MemorySegment output = arena.allocate(outLen);
				nativeApi.decryptVerifyUpdate(session.getSessionId(), input, encryptedData.length, output, outLenSeg);

				byte[] result = new byte[(int) outLen];
				output.asByteBuffer().get(result);
				return result;
			}
		}

		// ============================================================
		// Recover Operations
		// ============================================================
		
		@Override
		public void signRecoverInit(Pkcs11Session session, Pkcs11Key key, int mechanism)
		{
		    try (Arena arena = Arena.ofConfined())
		    {
		        // Allocate struct
		        MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());

		        // Set CK_MECHANISM.mechanism
		        Pkcs11Types.setULong(mechSeg, 0, mechanism);

		        // Set CK_MECHANISM.pParameter to NULL
		        mechSeg.asSlice(8, MemoryLayout.sequenceLayout(1, ValueLayout.JAVA_BYTE).byteSize())
		               .fill((byte) 0);

		        // Set CK_MECHANISM.ulParameterLen = 0
		        Pkcs11Types.setULong(mechSeg, 2, 0);

		        nativeApi.signRecoverInit(session.getSessionId(), mechSeg, key.getKeyHandle());
		    }
		}		
		
		@Override
		public void verifyRecoverInit(Pkcs11Session session, Pkcs11Key key, int mechanism)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());
				Pkcs11Types.setULong(mechSeg, 0, mechanism);
				mechSeg.asSlice(8, MemoryLayout.sequenceLayout(1, ValueLayout.JAVA_BYTE).byteSize()).fill((byte) 0);
				// Set ulParameterLen = 0
				Pkcs11Types.setULong(mechSeg, 2, 0);
				nativeApi.verifyRecoverInit(session.getSessionId(), mechSeg, key.getKeyHandle());
			}
		}
		
		@Override
		public byte[] signRecover(Pkcs11Session session, byte[] data)
		{
			try (Arena arena = Arena.ofConfined())
			{
				// Input buffer
				MemorySegment input = arena.allocate(data.length);
				input.asByteBuffer().put(data);

				// First, query required signature length
				MemorySegment sigLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.signRecover(session.getSessionId(), input, data.length, MemorySegment.NULL, sigLenSeg);

				long sigLen = Pkcs11Types.getULong(sigLenSeg, 0);

				// Allocate buffer for actual signature
				MemorySegment signature = arena.allocate(sigLen);
				nativeApi.signRecover(session.getSessionId(), input, data.length, signature, sigLenSeg);

				// Copy to Java byte array
				byte[] result = new byte[(int) sigLen];
				signature.asByteBuffer().get(result);
				return result;
			}
		}

		
		@Override
		public byte[] verifyRecover(Pkcs11Session session, byte[] signature)
		{
			try (Arena arena = Arena.ofConfined())
			{
				// Input buffer (signature)
				MemorySegment input = arena.allocate(signature.length);
				input.asByteBuffer().put(signature);

				// First, query required output length
				MemorySegment outLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.verifyRecover(session.getSessionId(), input, signature.length, MemorySegment.NULL, outLenSeg);

				long outLen = Pkcs11Types.getULong(outLenSeg, 0);

				// Allocate buffer for recovered data
				MemorySegment output = arena.allocate(outLen);
				nativeApi.verifyRecover(session.getSessionId(), input, signature.length, output, outLenSeg);

				// Copy to Java byte array
				byte[] result = new byte[(int) outLen];
				output.asByteBuffer().get(result);
				return result;
			}
		}		

		// ============================================================
		// Key Management
		// ============================================================
		
		@Override
		public Pkcs11Key deriveKey(Pkcs11Session session, Pkcs11Key baseKey, int mechanism, IPkcs11Attribute[] template)
		{
			try (Arena arena = Arena.ofConfined())
			{
				// Allocate mechanism memory and set fields directly
				MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());
				Pkcs11Types.setULong(mechSeg, 0, mechanism); // mechanism
				// pParameter and ulParameterLen will be handled as NULL / 0 for now
				MemorySegment templateSeg = Pkcs11AttributeFactory.toTemplate(arena, template);

				// Allocate memory for output key handle
				MemorySegment outKeySeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);

				// Call native deriveKey with NULL for pParameter and 0 for ulParameterLen
				nativeApi.deriveKey(session.getSessionId(), mechSeg, baseKey.getKeyHandle(), templateSeg, outKeySeg);

				long handle = Pkcs11Types.getULong(outKeySeg, 0);

				return new Pkcs11Key(handle, baseKey.getAlgorithm(), baseKey.getLabel(), baseKey.getKeyId(),
				    baseKey.getUsages())
				{
				};
			}
		}

		// ============================================================
		// Extended Login
		// ============================================================

		@Override
		public void loginUser(Pkcs11Session session, UserType userType, byte[] pin, byte[] username)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment pinSeg = arena.allocate(pin.length);
				pinSeg.asByteBuffer().put(pin);

				MemorySegment userSeg = arena.allocate(username.length);
				userSeg.asByteBuffer().put(username);

				// Call native API; reserved parameter is set to NULL, flags to 0
				nativeApi.loginUser(session.getSessionId(), userType.ordinal(), pinSeg, pin.length, userSeg, 0);
			}
		}
		

		// ============================================================
		// Message Based API
		// ============================================================
		
		@Override
		public void messageEncryptInit(Pkcs11Session session, Pkcs11Key key, int mechanism)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());
				Pkcs11Types.setULong(mechSeg, 0, mechanism);
				// Set pParameter to NULL and ulParameterLen to 0 (no parameters for now)
				Pkcs11Types.setULong(mechSeg, 2 * Pkcs11Types.JAVA_CK_ULONG.byteSize(), 0);
				nativeApi.messageEncryptInit(session.getSessionId(), mechSeg, key.getKeyHandle(), MemorySegment.NULL);
			}
		}

		@Override
		public byte[] encryptMessage(Pkcs11Session session, byte[] message)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(message.length);
				input.asByteBuffer().put(message);
				MemorySegment outLen = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				MemorySegment output = arena.allocate(message.length);
				nativeApi.encryptMessage(session.getSessionId(), input, message.length, output, outLen, 0, MemorySegment.NULL,
				    MemorySegment.NULL);
				byte[] result = new byte[(int) Pkcs11Types.getULong(outLen, 0)];
				output.asByteBuffer().get(result);
				return result;
			}
		}

		@Override
		public byte[] encryptMessageBegin(Pkcs11Session session, byte[] messagePart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(messagePart.length);
				input.asByteBuffer().put(messagePart);
				nativeApi.encryptMessageBegin(session.getSessionId(), input, messagePart.length, MemorySegment.NULL);
				return messagePart; // adjust depending on native
			}
		}

		@Override
		public byte[] encryptMessageNext(Pkcs11Session session, byte[] messagePart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(messagePart.length);
				input.asByteBuffer().put(messagePart);

				long partLength = messagePart.length;
				MemorySegment output = arena.allocate(partLength);
				nativeApi.encryptMessageNext(session.getSessionId(), input, partLength, 
				    output, partLength, // encryptedPartLength as long
				    MemorySegment.NULL, // parameter
				    MemorySegment.NULL, // lastEncryptedPart
				    MemorySegment.NULL // lastEncryptedPartLength
				);

				// read output
				byte[] result = new byte[(int) partLength]; // oder die tatsächliche Länge, falls bekannt
				output.asByteBuffer().get(result);
				return result;
			}
		}

		
		@Override
		public void messageDecryptInit(Pkcs11Session session, Pkcs11Key key, int mechanism)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());
				Pkcs11Types.setULong(mechSeg, 0, mechanism);
				// Set pParameter to NULL and ulParameterLen to 0 (no parameters for now)
				Pkcs11Types.setULong(mechSeg, 2 * Pkcs11Types.JAVA_CK_ULONG.byteSize(), 0);
				nativeApi.messageDecryptInit(session.getSessionId(), mechSeg, key.getKeyHandle(), MemorySegment.NULL);
			}
		}

		@Override
		public byte[] decryptMessage(Pkcs11Session session, byte[] encryptedMessage)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(encryptedMessage.length);
				input.asByteBuffer().put(encryptedMessage);
				MemorySegment outLen = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				MemorySegment output = arena.allocate(encryptedMessage.length);
				nativeApi.decryptMessage(session.getSessionId(), input, encryptedMessage.length, output,
				    encryptedMessage.length, 0, MemorySegment.NULL, outLen);
				byte[] result = new byte[(int) Pkcs11Types.getULong(outLen, 0)];
				output.asByteBuffer().get(result);
				return result;
			}
		}

		@Override
		public byte[] decryptMessageBegin(Pkcs11Session session, byte[] encryptedPart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(encryptedPart.length);
				input.asByteBuffer().put(encryptedPart);
				nativeApi.decryptMessageBegin(session.getSessionId(), input, encryptedPart.length, MemorySegment.NULL);
				return encryptedPart;
			}
		}

		@Override
		public byte[] decryptMessageNext(Pkcs11Session session, byte[] encryptedPart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(encryptedPart.length);
				input.asByteBuffer().put(encryptedPart);
				MemorySegment outLen = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				MemorySegment output = arena.allocate(encryptedPart.length);
				nativeApi.decryptMessageNext(session.getSessionId(), input, encryptedPart.length, output, encryptedPart.length,
				    MemorySegment.NULL, MemorySegment.NULL, outLen);
				byte[] result = new byte[(int) Pkcs11Types.getULong(outLen, 0)];
				output.asByteBuffer().get(result);
				return result;
			}
		}

		
		@Override
		public void messageSignInit(Pkcs11Session session, Pkcs11Key key, int mechanism)
		{
			try (Arena arena = Arena.ofConfined())
			{
				// Allocate memory for CK_MECHANISM
				MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());

				// Set the mechanism type
				Pkcs11Types.setULong(mechSeg, 0, mechanism);

				// Set pParameter to NULL and ulParameterLen to 0 (no parameters for now)
				Pkcs11Types.setULong(mechSeg, 2 * Pkcs11Types.JAVA_CK_ULONG.byteSize(), 0);

				nativeApi.messageSignInit(session.getSessionId(), mechSeg, key.getKeyHandle(), MemorySegment.NULL);
			}
		}

		@Override
		public byte[] signMessage(Pkcs11Session session, byte[] message)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(message.length);
				input.asByteBuffer().put(message);
				MemorySegment outLen = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				MemorySegment output = arena.allocate(message.length);
				nativeApi.signMessage(session.getSessionId(), input, message.length, output, message.length, MemorySegment.NULL,
				    MemorySegment.NULL, outLen);
				byte[] result = new byte[(int) Pkcs11Types.getULong(outLen, 0)];
				output.asByteBuffer().get(result);
				return result;
			}
		}
		

		@Override
		public byte[] signMessageBegin(Pkcs11Session session, byte[] messagePart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(messagePart.length);
				input.asByteBuffer().put(messagePart);
				nativeApi.signMessageBegin(session.getSessionId(), input, messagePart.length, MemorySegment.NULL);
				return messagePart;
			}
		}


		@Override
		public byte[] signMessageNext(Pkcs11Session session, byte[] messagePart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment input = arena.allocate(messagePart.length);
				input.asByteBuffer().put(messagePart);

				// First, query required signature length
				MemorySegment sigLenSeg = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				nativeApi.signMessageNext(session.getSessionId(), input, messagePart.length, MemorySegment.NULL, sigLenSeg,
				    MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL);

				long sigLen = Pkcs11Types.getULong(sigLenSeg, 0);

				// Allocate buffer for actual signature
				MemorySegment output = arena.allocate(sigLen);
				nativeApi.signMessageNext(session.getSessionId(), input, messagePart.length, output, sigLenSeg,
				    MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL);

				byte[] result = new byte[(int) sigLen];
				output.asByteBuffer().get(result);
				return result;
			}
		}
	
		@Override
		public void messageVerifyInit(Pkcs11Session session, Pkcs11Key key, int mechanism)
		{
			try (Arena arena = Arena.ofConfined())
			{
				// Allocate memory for CK_MECHANISM
				MemorySegment mechSeg = arena.allocate(CK_MECHANISM_LAYOUT.byteSize());

				// Set the mechanism type
				Pkcs11Types.setULong(mechSeg, 0, mechanism);

				// Set pParameter to NULL and ulParameterLen to 0 (no parameters for now)
				Pkcs11Types.setULong(mechSeg, 2 * Pkcs11Types.JAVA_CK_ULONG.byteSize(), 0);

				nativeApi.messageVerifyInit(session.getSessionId(), mechSeg, key.getKeyHandle(), MemorySegment.NULL);
			}
		}

		@Override
		public void verifyMessage(Pkcs11Session session, byte[] message, byte[] signature)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment msgSeg = arena.allocate(message.length);
				msgSeg.asByteBuffer().put(message);
				MemorySegment sigSeg = arena.allocate(signature.length);
				sigSeg.asByteBuffer().put(signature);
				// assuming native returns success/failure as return value
				nativeApi.verifyMessage(session.getSessionId(), msgSeg, message.length, sigSeg, signature.length,
				    MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL);
			}
		}

		@Override
		public void verifyMessageBegin(Pkcs11Session session, byte[] messagePart, byte[] signaturePart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment msgSeg = arena.allocate(messagePart.length);
				msgSeg.asByteBuffer().put(messagePart);

				// parameter: im Native-Interface optional, hier NULL
				MemorySegment parameter = MemorySegment.NULL;

				nativeApi.verifyMessageBegin(session.getSessionId(), msgSeg, (long) messagePart.length, parameter);

			}
		}

		@Override
		public void verifyMessageNext(Pkcs11Session session, byte[] messagePart, byte[] signaturePart)
		{
			try (Arena arena = Arena.ofConfined())
			{
				MemorySegment msgSeg = arena.allocate(messagePart.length);
				msgSeg.asByteBuffer().put(messagePart);

				MemorySegment sigSeg = arena.allocate(signaturePart.length);
				sigSeg.asByteBuffer().put(signaturePart);

				MemorySegment sigLen = arena.allocate(Pkcs11Types.JAVA_CK_ULONG);
				Pkcs11Types.setULong(sigLen, 0, signaturePart.length);

				nativeApi.verifyMessageNext(session.getSessionId(), msgSeg, (long) messagePart.length, sigSeg, sigLen,
				    MemorySegment.NULL, MemorySegment.NULL, MemorySegment.NULL);
			}
		}
		
	}	
