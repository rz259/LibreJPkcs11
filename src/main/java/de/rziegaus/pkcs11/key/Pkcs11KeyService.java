package de.rziegaus.pkcs11.key;

import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_CLASS;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_DECRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_ENCRYPT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_ID;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_KEY_TYPE;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_LABEL;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_MODULUS_BITS;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_PUBLIC_EXPONENT;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_SIGN;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_UNWRAP;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_VALUE;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_VALUE_LEN;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_VERIFY;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKA_WRAP;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKK_AES;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKK_EC;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKK_RSA;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKM_EC_KEY_PAIR_GEN;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKM_RSA_PKCS_KEY_PAIR_GEN;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKO_PRIVATE_KEY;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKO_PUBLIC_KEY;
import static de.rziegaus.pkcs11.common.Pkcs11Constants.CKO_SECRET_KEY;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS_FINAL;
import static de.rziegaus.pkcs11.common.Pkcs11FunctionNames.C_FIND_OBJECTS_INIT;
import static de.rziegaus.pkcs11.common.Pkcs11Types.JAVA_CK_ULONG;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Layouts;
import de.rziegaus.pkcs11.common.Pkcs11ReturnCode;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.IPkcs11NativeApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11AttributeFactory;
import de.rziegaus.pkcs11.coreapi.Pkcs11Mechanism;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.exception.Pkcs11DuplicateKeyException;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeyImportSpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPublicKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPublicKeySpec;
import de.rziegaus.pkcs11.utils.Pkcs11Utils;


public class  Pkcs11KeyService implements IPkcs11KeyService
{
	private final Pkcs11Session session;
	private final IPkcs11CoreApi coreApi;
	private final IPkcs11NativeApi nativeApi;
	
	// private static Logger logger = LogManager.getLogger(Pkcs11KeyService.class);

	public Pkcs11KeyService(Pkcs11Session session, IPkcs11CoreApi coreApi, IPkcs11NativeApi nativeApi)
	{
		this.session = session;
		this.coreApi = coreApi;
		this.nativeApi = nativeApi;
	}


	@Override
	public Pkcs11SecretKey generateAesKey(Pkcs11AesKeySpec keySpec)
	{
		int keyLength = keySpec.getKeySize();
		byte[] keyId = keySpec.getKeyId();
		String label = keySpec.getLabel();

		long handle = coreApi.findKeyHandle(getSession(), label, keyId, KeyClass.SECRET_KEY);
		if (handle > 0)
		{
			throw new Pkcs11DuplicateKeyException("Key with label " + label + " already exists");
		}

		List<IPkcs11Attribute> attrList = keySpec.toAttributes();
		
		boolean isAesKeyGenerationSupported = coreApi.isMechanismSupported(getSession().getSlotId(), Pkcs11Constants.CKM_AES_KEY_GEN); 
		if (isAesKeyGenerationSupported == true)
		{
			try (Arena arena = Arena.ofConfined())
			{
				IPkcs11Attribute[] attributes = attrList.toArray(new IPkcs11Attribute[0]);
				long layoutSize = Pkcs11AttributeFactory.getLayoutSize();
				MemorySegment templateSeg = Arena.ofConfined().allocate(attributes.length * layoutSize);
				for (int i = 0; i < attributes.length; i++)
				{
					templateSeg.asSlice(i * layoutSize, layoutSize).copyFrom(attributes[i].toMemorySegment(arena));
				}

				// prepare mechanism
				Pkcs11Mechanism mechanism = Pkcs11Mechanism.createAesKeyGen(arena);

				// allocate memory for the key to be generated
				MemorySegment keySeg = arena.allocate(Pkcs11Layouts.CK_OBJECT_PTR.byteSize());

				// generate key
				nativeApi.generateKey(session.getSessionId(), mechanism.segment(), templateSeg, attributes.length, keySeg);

				long keyHandle = keySeg.get(ValueLayout.JAVA_LONG, 0);
				return new Pkcs11SecretKey(keyHandle, keyLength, Pkcs11Key.ALGORITHM_AES, label, keyId, keySpec.getUsages());
			}
		}
		else
		{
			int keySize = keySpec.getKeySize()/8;
			byte [] keyBytes = new byte[keySize];
			coreApi.generateRandomBytes(session, keyBytes);
			Pkcs11AesKeyImportSpec importKeySpec = new Pkcs11AesKeyImportSpec.Builder(keySpec).build();			
			Pkcs11SecretKey secretKey = importAesKey(keyId, importKeySpec);
			return secretKey;
		}
	}	


	@Override
	public Pkcs11SecretKey importAesKey(byte[] keyValue, Pkcs11AesKeySpec keySpec)
	{
		int keyLength = keyValue.length * 8;

		String label = keySpec.getLabel();
		byte[] keyId = keySpec.getKeyId();
		EnumSet<Pkcs11KeyUsage> usages = keySpec.getUsages();

		long handle = coreApi.findKeyHandle(getSession(), label, keyId, KeyClass.SECRET_KEY);
		if (handle > 0)
		{
			throw new Pkcs11DuplicateKeyException("Key with label " + label + " already exists");
		}

		try (Arena arena = Arena.ofConfined())
		{
			List<IPkcs11Attribute> attrs = keySpec.toAttributes();
			attrs.add(Pkcs11AttributeFactory.fromByteArray(Pkcs11Constants.CKA_VALUE, keyValue));

			IPkcs11Attribute[] attributes = attrs.toArray(new IPkcs11Attribute[0]);
			MemorySegment templateSeg = buildTemplateMemorySegment(attributes, arena);
			MemorySegment keySeg = arena.allocate(ValueLayout.JAVA_LONG, 1);

			nativeApi.createObject(session.getSessionId(), templateSeg, attributes.length, keySeg);

			long keyHandle = keySeg.get(ValueLayout.JAVA_LONG, 0);
			return new Pkcs11SecretKey(keyHandle, keyLength, Pkcs11Key.ALGORITHM_AES, label, keyId, usages);
		}
	}
	
	
	@Override
	public Pkcs11SecretKey findKeyByLabel(String label)
	{
		Pkcs11KeyQuery query = new Pkcs11KeyQuery();
		query
			.secretKeys()
			.withLabel(label)
			.build();
		
		List<Long> keys = coreApi.findObjectHandles(session, query);
		if (keys.isEmpty())
		{
			return null;
		}
		
		Pkcs11SecretKey secretKey = (Pkcs11SecretKey) loadKey(keys.get(0));
		return secretKey; 
	}
	
	private MemorySegment buildTemplateMemorySegment(IPkcs11Attribute[] attrs, Arena arena)
	{
		final long attrSize = Long.BYTES + Long.BYTES + Long.BYTES;
		MemorySegment segment = arena.allocate(attrs.length * attrSize);

		long offset = 0;
		for (IPkcs11Attribute attr : attrs)
		{
			// type
			segment.set(ValueLayout.JAVA_LONG, offset, attr.getType());
			offset += Long.BYTES;

			byte[] value = attr.getValue(); // bleibt byte[]
			MemorySegment valueSeg = arena.allocate(value.length);
			valueSeg.copyFrom(MemorySegment.ofArray(value));

			// value pointer
			segment.set(ValueLayout.ADDRESS, offset, valueSeg);
			offset += Long.BYTES;

			// value length
			segment.set(ValueLayout.JAVA_LONG, offset, valueSeg.byteSize());
			offset += Long.BYTES;
		}
		return segment;
	}
	
	@Override
	public Pkcs11KeyPair generateEcKeyPair(Pkcs11EcPublicKeySpec publicKeySpec, Pkcs11EcPrivateKeySpec privateKeySpec)
	{
		Pkcs11Utils.checkIfSessionAuthenticated(session);
		String  label = publicKeySpec.getLabel();
		byte [] keyId = publicKeySpec.getKeyId();
				
		long handle = coreApi.findKeyHandle(session, label, keyId, KeyClass.PUBLIC_KEY);
		if (handle > 0)
		{
			throw new Pkcs11DuplicateKeyException("Key with label " + label + " already exists");
		}
		
		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();

			List<IPkcs11Attribute> pubTemplate = publicKeySpec.toAttributes();
      List<IPkcs11Attribute> privTemplate = privateKeySpec.toAttributes();
			
			// allocate handles for public key and private key
			MemorySegment pubKey = arena.allocate(JAVA_CK_ULONG);
			MemorySegment privKey = arena.allocate(JAVA_CK_ULONG);
			Pkcs11Mechanism mechanism = Pkcs11Mechanism.create(CKM_EC_KEY_PAIR_GEN, MemorySegment.NULL, 0, arena);
			
			MemorySegment pubTemplateSeg = Pkcs11AttributeFactory.toTemplate(arena, pubTemplate);
			MemorySegment privTemplateSeg = Pkcs11AttributeFactory.toTemplate(arena, privTemplate);			
			
			nativeApi.generateKeyPair(
					sessionId, 
					mechanism.segment(), 
			    pubTemplateSeg, pubTemplate.size(), 
			    privTemplateSeg, privTemplate.size(), 
			    pubKey, 
			    privKey);

			long privateKeyHandle = privKey.get(JAVA_LONG, 0);  
			long publicKeyHandle = pubKey.get(JAVA_LONG, 0);
			
			Pkcs11KeyFactory keyFactory = new Pkcs11KeyFactory(nativeApi);
			Pkcs11PublicKey publicKey = keyFactory.loadPublicKey(session, publicKeyHandle, publicKeySpec.getUsages());
			Pkcs11EcPublicKey ecPublicKey = (Pkcs11EcPublicKey) publicKey;
			ecPublicKey.setCurveName(publicKeySpec.getCurveName());
			
			Pkcs11EcPrivateKey privateKey = new Pkcs11EcPrivateKey(privateKeyHandle, Pkcs11Key.ALGORITHM_EC, label, keyId, publicKeySpec.getUsages());
			
			Pkcs11KeyPair keyPair = new Pkcs11KeyPair(privateKey, ecPublicKey);
		  return keyPair;
		}
	}

	@Override
	public Pkcs11KeyPair generateRsaKeyPair(Pkcs11RsaPublicKeySpec publicKeySpec, Pkcs11RsaPrivateKeySpec privateKeySpec)
	{
		Pkcs11Utils.checkIfSessionAuthenticated(session);
		String  label = publicKeySpec.getLabel();
		byte [] keyId = publicKeySpec.getKeyId();
				
		long handle = coreApi.findKeyHandle(session, label, keyId, KeyClass.PUBLIC_KEY);
		if (handle > 0)
		{
			throw new Pkcs11DuplicateKeyException("Key with label " + label + " already exists");
		}
		
		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();

			List<IPkcs11Attribute> pubTemplate = publicKeySpec.toAttributes();
      List<IPkcs11Attribute> privTemplate = privateKeySpec.toAttributes();
			
			// allocate handles for public key and private key
			MemorySegment pubKey = arena.allocate(JAVA_LONG);
			MemorySegment privKey = arena.allocate(JAVA_LONG);
			long pubTemplateSize = pubTemplate.size();
			long privTemplateSize = privTemplate.size();
			
			Pkcs11Mechanism mechanism = Pkcs11Mechanism.create(CKM_RSA_PKCS_KEY_PAIR_GEN, MemorySegment.NULL, 0, arena);
			MemorySegment pubTemplateSeg = Pkcs11AttributeFactory.toTemplate(arena, pubTemplate);
			MemorySegment privTemplateSeg = Pkcs11AttributeFactory.toTemplate(arena, privTemplate);		
			
			
			nativeApi.generateKeyPair(
					sessionId, 
					mechanism.segment(), 
			    pubTemplateSeg, pubTemplateSize, 
			    privTemplateSeg, privTemplateSize, 
			    pubKey, 
			    privKey);

			long privateKeyHandle = privKey.get(JAVA_LONG, 0);  
			long publicKeyHandle = pubKey.get(JAVA_LONG, 0);
			
			Pkcs11KeyFactory keyFactory = new Pkcs11KeyFactory(nativeApi);
			Pkcs11PublicKey publicKey = keyFactory.loadPublicKey(session, publicKeyHandle, publicKeySpec.getUsages());
			Pkcs11RsaPublicKey rsaPublicKey = (Pkcs11RsaPublicKey) publicKey;
			
			Pkcs11RsaPrivateKey privateKey = new Pkcs11RsaPrivateKey(privateKeyHandle, label, keyId, privateKeySpec.getKeySize(), null, privateKeySpec.getUsages());
			
			Pkcs11KeyPair keyPair = new Pkcs11KeyPair(privateKey, rsaPublicKey);
		  return keyPair;
		}
	}
	
	
	@Override
	public boolean isAttributePresent(IPkcs11Attribute attributeToSearch)
	{
		Pkcs11Utils.checkIfSessionAuthenticated(getSession());

		String methodNameInit = C_FIND_OBJECTS_INIT;
		String methodNameFind = C_FIND_OBJECTS;
		String methodNameFinal = C_FIND_OBJECTS_FINAL;
		String method = " x";

		MethodHandle cFindObjectsInit  = getMethodHandle(methodNameInit);
		MethodHandle cFindObjects      = getMethodHandle(methodNameFind);
		MethodHandle cFindObjectsFinal = getMethodHandle(methodNameFinal);

		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();

			method = C_FIND_OBJECTS_INIT;
			MemorySegment template = attributeToSearch.toMemorySegment(arena);
			long rv = (long) cFindObjectsInit.invoke(sessionId, template, 1L);
			Pkcs11ReturnCode rc = Pkcs11ReturnCode.lookup(rv);
			if (rc != Pkcs11ReturnCode.CKR_OK)
			{
				throw new Pkcs11Exception(methodNameInit + " failed with " + rc.name());
			}

			MemorySegment objHandles = arena.allocate(JAVA_LONG.byteSize() * 1); // Nur 1 Handle abfragen
			MemorySegment pObjectCount = arena.allocate(JAVA_LONG);

			method = C_FIND_OBJECTS;
			rv = (long) cFindObjects.invoke(sessionId, objHandles, 1L, pObjectCount);
			rc = Pkcs11ReturnCode.lookup(rv);
			if (rc != Pkcs11ReturnCode.CKR_OK)
			{
				throw new Pkcs11Exception(methodNameFind + " failed with " + rc.name());
			}

			method = C_FIND_OBJECTS_FINAL;
			rv = (long) cFindObjectsFinal.invoke(sessionId);
			rc = Pkcs11ReturnCode.lookup(rv);
			if (rc != Pkcs11ReturnCode.CKR_OK)
			{
				throw new Pkcs11Exception(methodNameFinal + " failed with " + rc.name());
			}
			long count = pObjectCount.get(JAVA_LONG, 0);

			return count > 0;
		}
		catch (Throwable e)
		{
			throw new Pkcs11Exception("Error on calling " + method, e);
		}
	}
	
	@Override
	public boolean isLabelPresent(String labelToSearch)
	{
		Pkcs11Utils.checkIfSessionAuthenticated(getSession());

		IPkcs11Attribute labelAttr = Pkcs11AttributeFactory.fromUtf8String(CKA_LABEL, labelToSearch);
		return isAttributePresent(labelAttr);
	}

	@Override
	public boolean isIdPresent(byte[] idToSearch)
	{
		Pkcs11Utils.checkIfSessionAuthenticated(getSession());
		
		IPkcs11Attribute idAttr = Pkcs11AttributeFactory.fromByteArray(CKA_ID, idToSearch);
		return isAttributePresent(idAttr);
	}	

	
	@Override
	public List<Pkcs11Key> listAllKeys()
	{
		Pkcs11KeyQuery query = new Pkcs11KeyQuery();
		return listKeys(query);
	}
	
	@Override
	public List<Pkcs11Key> listKeys(Pkcs11KeyQuery query)
	{
		List<Long> handles = coreApi.findObjectHandles(getSession(), query);
		List<Pkcs11Key> keys = new ArrayList<>();

		for (long handle : handles)
		{
			Pkcs11Key key = loadKey(handle);
			if (key != null)
			{
			  keys.add(key);
			}
		}
		return keys;
	}
	
	@Override
	public Pkcs11KeyPair findKeyPair(String label)
	{
		Pkcs11KeyQuery queryPrivateKeys = new Pkcs11KeyQuery()
				.privateKeys()
				.withLabel(label);
		
		Pkcs11KeyQuery queryPublicKeys = new Pkcs11KeyQuery()
				.publicKeys()
				.withLabel(label);
		
		List<Pkcs11Key> privateKeys = listKeys(queryPrivateKeys);
		List<Pkcs11Key> publicKeys = listKeys(queryPublicKeys);
		
		if (privateKeys.size() == 0 || publicKeys.size() == 0)
		{
			return null;
		}
		
		for (Pkcs11Key privateKey : privateKeys)
		{
			for (Pkcs11Key publicKey : publicKeys)
			{
				if (Arrays.equals(privateKey.getKeyid(), publicKey.getKeyid()))
				{
					Pkcs11KeyPair keyPair = new Pkcs11KeyPair((Pkcs11PrivateKey) privateKey, (Pkcs11PublicKey) publicKey);
					return keyPair;
				}
			}
		}
		return null;
	}
	
	
	private Pkcs11Key loadKey(long handle)
	{
		if (handle == 0)
		{
			return null;
		}
		
		// load basic attributes 
		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();
			String label = Pkcs11AttributeFactory.getString(nativeApi, arena, sessionId, handle, CKA_LABEL);
			byte[] id = Pkcs11AttributeFactory.getBytes(nativeApi, arena, sessionId, handle, CKA_ID);
		  long keyType = Pkcs11AttributeFactory.getLong(nativeApi, arena, sessionId, handle, CKA_KEY_TYPE, -1);
		  long keyClass = Pkcs11AttributeFactory.getLong(nativeApi, arena, sessionId, handle, CKA_CLASS, -1);
		  
		  if (keyClass > Pkcs11Constants.CKO_OTP_KEY)
		  {
		  	keyClass = -1;
		  }

			EnumSet<Pkcs11KeyUsage> usages = loadKeyUsages(handle);

			if (keyClass == CKO_SECRET_KEY && keyType == CKK_AES)
			{
				int keyLengthBits = -1; // -1 = unknown

				long len = Pkcs11AttributeFactory.getLong(nativeApi, arena, sessionId, handle, CKA_VALUE_LEN);
				if (len == 0)
				{
					try
					{
						byte[] value = Pkcs11AttributeFactory.getBytes(nativeApi, arena, sessionId, handle, CKA_VALUE);
						if (value != null)
						{
							keyLengthBits = value.length * 8;
						}
					}
					catch (Pkcs11Exception ex)
					{
						// attribute can't be read -> remains -1
					}
				}
				else
				{
					keyLengthBits = (int) len * 8;
				}

				return new Pkcs11SecretKey(handle, keyLengthBits, Pkcs11Key.ALGORITHM_AES, label, id, usages);
			}
			else if (keyClass == CKO_PRIVATE_KEY && keyType == CKK_RSA)
			{
				// int modulusBits = (int) Pkcs11Attribute.getLong(nativeApi, arena, sessionId, handle, CKA_MODULUS_BITS);
				int modulusBits = 0;  // not available, at least not in SoftHSM2
				BigInteger publicExponent = Pkcs11AttributeFactory.getBigInt(nativeApi, arena, sessionId, handle, CKA_PUBLIC_EXPONENT);
				return new Pkcs11RsaPrivateKey(handle, label, id, modulusBits, publicExponent, usages);
			}
			else if (keyClass == CKO_PUBLIC_KEY && keyType == CKK_RSA)
			{
				int modulusBits = (int) Pkcs11AttributeFactory.getLong(nativeApi, arena, sessionId, handle, CKA_MODULUS_BITS);
				BigInteger publicExponent = Pkcs11AttributeFactory.getBigInt(nativeApi, arena, sessionId, handle, CKA_PUBLIC_EXPONENT);
				return new Pkcs11RsaPublicKey(handle, label, id, BigInteger.valueOf(modulusBits), publicExponent, usages);
			}
			else if (keyClass == CKO_PRIVATE_KEY && keyType == CKK_EC)
			{
				String curveName = Pkcs11AttributeFactory.getEcCurveName(nativeApi, arena, sessionId, handle);
				return new Pkcs11EcPrivateKey(handle, curveName, label, id, usages);
			}
			else if (keyClass == CKO_PUBLIC_KEY && keyType == CKK_EC)
			{
				String curveName = Pkcs11AttributeFactory.getEcCurveName(nativeApi, arena, sessionId, handle);
				byte [] ecParams = Pkcs11AttributeFactory.getEcParams(nativeApi, arena, sessionId, handle);
				byte [] ecPoint =  Pkcs11AttributeFactory.getEcPoint(nativeApi, arena, sessionId, handle);
				return new Pkcs11EcPublicKey(handle, curveName,  label, id, ecParams, ecPoint, usages);
			}
			else if (keyClass != -1 )
			{
  			throw new UnsupportedOperationException("Unsupported key type: class=" + keyClass + " type=" + keyType);
			}	
			return null;
		}
	}

	private EnumSet<Pkcs11KeyUsage> loadKeyUsages(long handle)
	{
		EnumSet<Pkcs11KeyUsage> usages = EnumSet.noneOf(Pkcs11KeyUsage.class);
		try (Arena arena = Arena.ofConfined())
		{
			long sessionId = session.getSessionId();

			if (Pkcs11AttributeFactory.getBoolean(nativeApi, arena, sessionId, handle, CKA_SIGN))
			{
				usages.add(Pkcs11KeyUsage.SIGN);
			}
			if (Pkcs11AttributeFactory.getBoolean(nativeApi, arena, sessionId, handle, CKA_VERIFY))
			{
				usages.add(Pkcs11KeyUsage.VERIFY);
			}
			if (Pkcs11AttributeFactory.getBoolean(nativeApi, arena, sessionId, handle, CKA_ENCRYPT))
			{
				usages.add(Pkcs11KeyUsage.ENCRYPT);
			}
			if (Pkcs11AttributeFactory.getBoolean(nativeApi, arena, sessionId, handle, CKA_DECRYPT))
			{
				usages.add(Pkcs11KeyUsage.DECRYPT);
			}
			if (Pkcs11AttributeFactory.getBoolean(nativeApi, arena, sessionId, handle, CKA_WRAP))
			{
				usages.add(Pkcs11KeyUsage.WRAP);
			}
			if (Pkcs11AttributeFactory.getBoolean(nativeApi, arena, sessionId, handle, CKA_UNWRAP))
			{
				usages.add(Pkcs11KeyUsage.UNWRAP);
			}
		}
		return usages;
	}


	@Override
	public long findKeyHandle(String label, byte[] id, KeyClass keyClass)
	{
		return coreApi.findKeyHandle(session, label, id, keyClass);
	}


	@Override
	public void  destroyKey(long keyHandle)
	{
		coreApi.destroyObject(session, keyHandle);
	}


	private MethodHandle getMethodHandle(String methodName)
	{
		return coreApi.getMethodHandle(methodName);
	}
	
	private Pkcs11Session getSession()
	{
		return session;
	}






	
}
