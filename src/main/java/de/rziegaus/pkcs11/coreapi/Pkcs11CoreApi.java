package de.rziegaus.pkcs11.coreapi;

import static de.rziegaus.pkcs11.common.Pkcs11Types.JAVA_CK_ULONG;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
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
import de.rziegaus.pkcs11.common.Pkcs11ReturnCode;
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

public class Pkcs11CoreApi implements IPkcs11CoreApi 
{
	// private final static Logger logger = LogManager.getLogger(Pkcs11CoreApi.class);
	private final Pkcs11MethodRegistry methodRegistry;
	private final IPkcs11NativeApi        nativeApi;
	private final Linker linker;
	private final SymbolLookup lookup;
	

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
			Pkcs11Slot pkcs11Slot = new Pkcs11Slot(slotId, slotInfo.getManufacturerId(),
					slotInfo.getSlotDescription(), slotInfo.getHardwareVersion(), slotInfo.getFirmwareVersion(), 
					slotInfo.isTokenPresent());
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



	// @Override
	public void logout(long sessionId)
	{
		// TODO Auto-generated method stub
		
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
		
		IPkcs11KeyService keyService = createKeyService(session); 
		List<Pkcs11Key> list = keyService.listKeys(query);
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

			try
			{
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
			catch (Pkcs11Exception e)
			{
				long rv = e.getRc();
				Pkcs11ReturnCode rc = Pkcs11ReturnCode.lookup(rv);
				if (rc != Pkcs11ReturnCode.CKR_OK)
				{
					throw new Pkcs11Exception("C_GetAttributeValue failed with " + rc.name());
				}
				else
				{
					throw e;
				}
			}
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
		IPkcs11DigestService digestService = Pkcs11DigestServiceFactory.createDigestService(session, mechanism, false,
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
	public IPkcs11KeyService createKeyService(Pkcs11Session session)
	{
		IPkcs11KeyService keyService = new Pkcs11KeyService(session, this, nativeApi);
		return keyService;
	}

	@Override
	public Pkcs11DefaultKeyImportExportService createDefaultKeyImportExportService(Pkcs11Session session)
	{
		Pkcs11DefaultKeyImportExportService service = new Pkcs11DefaultKeyImportExportService(session, nativeApi);
		return service;
	}

	@Override
	public IPkcs11EncryptionService createEncryptionService(Pkcs11Session session)
	{
		IPkcs11EncryptionService service = new Pkcs11EncryptionService(session, nativeApi);
		return service;
	}

	@Override
	public IPkcs11SignatureService createSignatureService(Pkcs11Session session, int mechanism)
	{
		IPkcs11SignatureService service = Pkcs11SignatureServiceFactory.createSignatureService(session, mechanism, nativeApi);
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









	
}
