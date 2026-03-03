package de.rziegaus.pkcs11.clientapi;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import de.rziegaus.pkcs11.common.Pkcs11ConnectConfig;
import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11SignatureAlgorithm;
import de.rziegaus.pkcs11.coreapi.IPkcs11Attribute;
import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Info;
import de.rziegaus.pkcs11.coreapi.Pkcs11MechanismInfo;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.coreapi.Pkcs11Slot;
import de.rziegaus.pkcs11.coreapi.Pkcs11TokenInfo;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestAlgorithm;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestProvider;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs1DigestInfo;
import de.rziegaus.pkcs11.coreapi.encryption.IPkcs11EncryptionService;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11AesParams;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11CipherResult;
import de.rziegaus.pkcs11.coreapi.signature.IPkcs11SignatureService;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11DefaultKeyImportExportService;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.key.IPkcs11KeyService;
import de.rziegaus.pkcs11.key.Pkcs11EcPrivateKey;
import de.rziegaus.pkcs11.key.Pkcs11EcPublicKey;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.Pkcs11KeyPair;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;
import de.rziegaus.pkcs11.key.Pkcs11PrivateKey;
import de.rziegaus.pkcs11.key.Pkcs11PublicKey;
import de.rziegaus.pkcs11.key.Pkcs11RsaPrivateKey;
import de.rziegaus.pkcs11.key.Pkcs11RsaPublicKey;
import de.rziegaus.pkcs11.key.Pkcs11SecretKey;
import de.rziegaus.pkcs11.utils.Pkcs11Utils;

/**
 * 
 */
public class Pkcs11ClientApi implements IPkcs11ClientApi
{
	private final Pkcs11Session session;
	private final IPkcs11CoreApi coreApi;
  private final IPkcs11EncryptionService encryptionService;
  private final IPkcs11KeyService keyService;
	private static final Logger logger = LogManager.getLogger(Pkcs11ClientApi.class);
	private final AtomicBoolean apiShutdown = new AtomicBoolean(false);	

	private Map<Pkcs11DigestAlgorithm, Integer> rsaMap = Map.of(
			Pkcs11DigestAlgorithm.SHA224, Pkcs11Constants.CKM_SHA224_RSA_PKCS, 
			Pkcs11DigestAlgorithm.SHA256, Pkcs11Constants.CKM_SHA256_RSA_PKCS, 
			Pkcs11DigestAlgorithm.SHA384, Pkcs11Constants.CKM_SHA384_RSA_PKCS, 
			Pkcs11DigestAlgorithm.SHA512, Pkcs11Constants.CKM_SHA512_RSA_PKCS);

	private Map<Pkcs11DigestAlgorithm, Integer> ecDsaMap = Map.of(
			Pkcs11DigestAlgorithm.SHA224, Pkcs11Constants.CKM_ECDSA_SHA224, 
			Pkcs11DigestAlgorithm.SHA256, Pkcs11Constants.CKM_ECDSA_SHA256,
			Pkcs11DigestAlgorithm.SHA384, Pkcs11Constants.CKM_ECDSA_SHA384, 
			Pkcs11DigestAlgorithm.SHA512, Pkcs11Constants.CKM_ECDSA_SHA512);

	

	private Pkcs11ClientApi(Pkcs11Session session, IPkcs11CoreApi coreApi)
	{
		this.session = session;
		this.coreApi = coreApi;
		this.encryptionService = createEncryptionService(session);
		this.keyService = createKeyService(session);
	}

	/**
	 * static factory that connects to a device using the specified parameters and creates a session and logs into the session
	 * @param config contains the configuration to use
	 * @return returns instance of a Pkcs11ClientApi
	 */
	
	public static IPkcs11ClientApi connect(Pkcs11ConnectConfig config)
	{
		Pkcs11CoreApi coreApi = new Pkcs11CoreApi(config.modulePath());
		coreApi.initialize();
		long  slotId;
		
		if (config.slotId() == -1)
		{
      slotId = getFirstSlotId(coreApi);			
		}
		else
		{
			slotId = config.slotId();
		}
				
    EnumSet<SessionFlag> flags = EnumSet.of(SessionFlag.SERIAL_SESSION);
    if (config.readWrite()) 
    {
      flags.add(SessionFlag.RW_SESSION);
    }
    
    SessionFlag[] flagsArray = flags.toArray(new SessionFlag[0]);
    // logger.info("PIN-File: " + config.pinFile());
    byte [] pin = Pkcs11Utils.readPinFile(config.pinFile());
		Pkcs11Session session = Pkcs11Session.openAndLogin(
				coreApi,
				slotId, 
				config.userType(), 
				pin,
				flagsArray);
		Arrays.fill(pin, (byte) 0);
		
		return new Pkcs11ClientApi(session, coreApi);
	}

	
	@Override
	public Pkcs11CipherResult encryptAes(byte[] plaintext, Pkcs11SecretKey key, Pkcs11AesParams params, byte[] aad) 
	{
		if (aad != null)
		{
			params = switch (params.getMode())
			{
				case GCM -> params.withAad(aad);
				case CCM -> params.withAad(aad);
				default -> params;
			};
		}

		encryptionService.encryptInit(key, params);
		byte[] output = encryptionService.encrypt(plaintext);

		return new Pkcs11CipherResult(output, params.getIv(), params.getMode(), params.getTagLength(), aad);
	}

	@Override
	public Pkcs11CipherResult encryptAes(byte[] plaintext, Pkcs11SecretKey key, Pkcs11AesParams params) 
	{
		return encryptAes(plaintext, key, params, null);
	}


	@Override
	public byte[] decryptAes(Pkcs11CipherResult result, Pkcs11SecretKey key)
	{
    // create AesParams from CipherResult
    Pkcs11AesParams params;
    switch (result.getMode())
    {
        case GCM -> params = Pkcs11AesParams.gcm()
                .withIv(result.getIv())
                .withTagLength(result.getTagBits())
                .withAad(result.getAad());
        case CBC -> params = Pkcs11AesParams.cbc().withIv(result.getIv());
        case CTR -> params = Pkcs11AesParams.ctr().withIv(result.getIv());
        case CCM -> params = Pkcs11AesParams.ccm()
                .withIv(result.getIv())
                .withTagLength(result.getTagBits())
                .withAad(result.getAad());
        default -> throw new IllegalArgumentException("Unsupported mode: " + result.getMode());
    }

    encryptionService.decryptInit(key, params);
    return encryptionService.decrypt(result.getOutput());
	}
	
	
	@Override
	public Pkcs11Session getSession()
	{
		return session;
	}
	
	@Override
	public IPkcs11CoreApi getCoreApi()
	{
		return coreApi;
	}

	@Override
	public byte[] sign(byte[] preHashedData, Pkcs11PrivateKey key, Pkcs11SignatureAlgorithm algorithm)
	{
		int mechanism = mapAlgorithmToMechanism(algorithm);
		IPkcs11SignatureService service = coreApi.createSignatureService(session, mechanism);
		return service.signDigest(preHashedData, key);
	}

	@Override
	public byte[] sign(byte[] data, Pkcs11PrivateKey key, 
			Pkcs11SignatureAlgorithm algorithm,
			Pkcs11DigestAlgorithm digestAlgorithm)
	{
		int mechanism = mapAlgorithmToMechanism(algorithm, digestAlgorithm);
		if (mechanism != -1 && isMechanismSupported(mechanism))
		{
		  IPkcs11SignatureService service = coreApi.createSignatureService(session, mechanism);
		  
		  return service.signDigest(data, key);
		}
		else
		{
			return signWithDigest(data, key, algorithm, digestAlgorithm);
		}
	}

	@Override
	public byte[] signWithDigest(byte[] message, Pkcs11PrivateKey key, Pkcs11SignatureAlgorithm algorithm,
	    Pkcs11DigestAlgorithm digestAlgorithm)
	{
	  return signWithDigest(message, key, algorithm, digestAlgorithm, toHashFunction());		
	}

	@Override
	public byte[] signWithDigest(byte[] message, Pkcs11PrivateKey key, Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm,
	    Pkcs11DigestProvider digestProvider)
	{
		byte[] hash = digestProvider.digest(message, digestAlgorithm);

		if (key instanceof Pkcs11RsaPrivateKey)
		{
			byte[] digest = createDigestInfo(hash, digestAlgorithm.getJcaName());
			return sign(digest, key, Pkcs11SignatureAlgorithm.RSA);
		}
		else if (key instanceof Pkcs11EcPrivateKey)
		{
			return sign(hash, key, Pkcs11SignatureAlgorithm.EC);
		}
		else
		{
			throw new IllegalArgumentException("Unsupported key type: " + key.getClass());
		}
	}


  @Override
	public boolean verify(byte[] data, byte[] signature, Pkcs11PublicKey key, 
			Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm)
	{
		int mechanism = mapAlgorithmToMechanism(algorithm, digestAlgorithm);
		if (mechanism != -1 && isMechanismSupported(mechanism))
		{
		  IPkcs11SignatureService service = coreApi.createSignatureService(session, mechanism);
		  
		  return service.verifyDigest(data, signature, key);
		}
		else
		{
			return verifyWithDigest(data, signature, key, algorithm, digestAlgorithm);
		}
		
	}
	
	
	@Override
	public boolean verify(byte[] preHashedData, byte[] signature, Pkcs11PublicKey key, Pkcs11SignatureAlgorithm algorithm)
	{
		int mechanism = mapAlgorithmToMechanism(algorithm);
		IPkcs11SignatureService service = coreApi.createSignatureService(session, mechanism);
		return service.verifyDigest(preHashedData, signature, key);
	}

	@Override
	public boolean verifyWithDigest(byte[] message, byte[] signature, Pkcs11PublicKey key,
	    Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm)
	{
	  return verifyWithDigest(message, signature, key, algorithm, digestAlgorithm, toHashFunction());	}

	@Override
	public boolean verifyWithDigest(byte[] message, byte[] signature, Pkcs11PublicKey key,
	    Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm, Pkcs11DigestProvider digestProvider)
	{
		byte[] hash = digestProvider.digest(message, digestAlgorithm);

		if (key instanceof Pkcs11RsaPublicKey)
		{
			byte[] digest = createDigestInfo(hash, digestAlgorithm.getJcaName());
			return verify(digest, signature, key, Pkcs11SignatureAlgorithm.RSA);
		}
		else if (key instanceof Pkcs11EcPublicKey)
		{
			return verify(hash, signature, key, Pkcs11SignatureAlgorithm.EC);
		}
		else
		{
			throw new IllegalArgumentException("Unsupported key type: " + key.getClass());
		}
	}	
	
	@Override
	public byte [] calcDigest(byte [] message, String hashAlgorithm)
	{
  	MessageDigest md;
		try
		{
			md = MessageDigest.getInstance(hashAlgorithm);
	  	byte[] hash = md.digest(message);
	  	return hash;
		}
		catch (NoSuchAlgorithmException e)
		{
			e.printStackTrace();
			return null;
		}
	}  	

	@Override
	public List<Pkcs11Key> listAllKeys()
	{
		return keyService.listAllKeys();
	}
	
	@Override
	public List<Pkcs11Key> listKeys(Pkcs11KeyQuery query)
	{
		return keyService.listKeys(query);
	}
	
	@Override
	public Pkcs11KeyPair findKeyPair(String label)
	{
		return keyService.findKeyPair(label);
	}

	
	@Override
	public byte[] createDigestInfo(byte[] digest, String hashAlgorithm) 
	{
		byte[] digestInfo = Pkcs1DigestInfo.buildDigestInfo(hashAlgorithm, digest);
		return digestInfo;
	}
	
	@Override
	public void deleteKey(Pkcs11Key key)
	{
		if (key != null)
		{
      coreApi.destroyObject(session, key.getKeyHandle());
		}
	}
	
	@Override
	public void deleteKeyPair(Pkcs11KeyPair keyPair)
	{
		if (keyPair != null)
		{
			Pkcs11Key privateKey = keyPair.getPrivate();
			Pkcs11Key publicKey  = keyPair.getPublic();
			
      deleteKey(publicKey);
      deleteKey(privateKey);
		}
		else
		{
			logger.info("invalid keypair, keypair is null ");
		}
	}

	@Override
	public void deleteKeyPair(long handlePrivateKey, long handlePublicKey)
	{
		coreApi.destroyObject(session, handlePrivateKey);
		coreApi.destroyObject(session, handlePublicKey);
	}


	@Override
	public IPkcs11KeyService createKeyService(Pkcs11Session session)
	{
		return coreApi.createKeyService(session);
	}

	@Override
	public IPkcs11EncryptionService createEncryptionService(Pkcs11Session session)
	{
		return coreApi.createEncryptionService(session);
	}

	@Override
	public IPkcs11SignatureService createSignatureService(Pkcs11Session session, int mechanism)
	{
		return coreApi.createSignatureService(session, mechanism);
	}

	@Override
	public Pkcs11DefaultKeyImportExportService createDefaultKeyImportExportService(Pkcs11Session session)
	{
		return coreApi.createDefaultKeyImportExportService(session);
	}

	@Override
	public void logout(Pkcs11Session session)
	{
		coreApi.logout(session);
	}

	@Override
	public void closeSession(Pkcs11Session session)
	{
		coreApi.closeSession(session.getSessionId());
	}

	@Override
	public List<Pkcs11Slot> getSlotList()
	{
		return coreApi.getSlotList();
	}

	@Override
	public Pkcs11Slot getSlotInfo()
	{
		return coreApi.getSlotInfo(getSlotId());
	}

	@Override
	public List<Long> getMechanismList()
	{
		return coreApi.getMechanismList(getSlotId());
	}

	@Override
	public Pkcs11MechanismInfo getMechanismInfo(long mechanismType)
	{
		return coreApi.getMechanismInfo(getSlotId(), mechanismType);
	}

	@Override
	public boolean isMechanismSupported(long requestedMechanism)
	{
		return coreApi.isMechanismSupported(getSlotId(), requestedMechanism);
	}

	
	@Override
	public IPkcs11KeyService getKeyService()
	{
		return keyService;
	}

	private int mapAlgorithmToMechanism(Pkcs11SignatureAlgorithm algorithm)
	{
		switch (algorithm)
		{
			case RSA:
				return Pkcs11Constants.CKM_RSA_PKCS;
			case EC:
				return Pkcs11Constants.CKM_ECDSA;
			default:
				throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
		}
	}

	private int mapAlgorithmToMechanism(Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm) 
	{
		switch (algorithm)
		{
			case RSA:
				if (rsaMap.containsKey(digestAlgorithm))
					return rsaMap.get(digestAlgorithm);
				else
					return -1;
			case EC:
				if (ecDsaMap.containsKey(digestAlgorithm))
					return ecDsaMap.get(digestAlgorithm);
				else
					return -1;
	
			default:
				throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
		}
	}	

	private static long getFirstSlotId(IPkcs11CoreApi coreApi)
	{
		List<Pkcs11Slot> slotList = coreApi.getSlotList();
		if (slotList.size() > 0)
		{
			long  firstSlotId = slotList.get(0).getSlotId();
			return firstSlotId;
		}
		else
		{
			// logger.info("No slots found");
			// logger.info("Program terminated");
			return -1;
		}	
	}

  private Pkcs11DigestProvider toHashFunction()
	{
		return (data, digestAlgorithm) -> {
			try
			{
				MessageDigest md = MessageDigest.getInstance(digestAlgorithm.getJcaName());
				return md.digest(data);
			}
			catch (NoSuchAlgorithmException e)
			{
				throw new Pkcs11Exception("Unsupported digest algorithm: " + digestAlgorithm, e);
			}
		};
	}


	@Override
	public long getModulusBits(Pkcs11Key key)
	{
		IPkcs11Attribute attribute = coreApi.readAttribute(session, key.getKeyHandle(), Pkcs11Constants.CKA_MODULUS_BITS);
		return attribute.asLong();
	}



	@Override
	public byte[] getExponent(Pkcs11Key key)
	{
		IPkcs11Attribute attribute = coreApi.readAttribute(session, key.getKeyHandle(), Pkcs11Constants.CKA_PUBLIC_EXPONENT);
		return attribute.asBytes();
	}



	@Override
	public byte[] getEC_Params(Pkcs11Key key)
	{
		IPkcs11Attribute attribute = coreApi.readAttribute(session, key.getKeyHandle(), Pkcs11Constants.CKA_EC_PARAMS);
		return attribute.asBytes();
	}

	
	@Override
	public void finalizeModule()
	{
		coreApi.finalizeModule();
	}
	
  @Override
	public void shutdown() 
  {
  	if (!apiShutdown.compareAndSet(false, true))
  	{
  	  logger.info("API already shutdown");
  	  return;
  	}
  	
  	logger.info("Logging out");
    logout(session);

    logger.info("Closing session");
  	closeSession(session); 
  	
  	
  	logger.info("Closing connection to HSM");
  	finalizeModule();  

  	logger.info("PKCS#11: Shutdown-Hook terminated.");
  }
  
  private long getSlotId()
  {
  	return session.getSlotId();
  }

	@Override
	public Pkcs11TokenInfo getTokenInfo()
	{
		return coreApi.getTokenInfo(getSlotId());
	}

	@Override
	public Pkcs11Info getInfo()
	{
		return coreApi.getInfo();
	}
}


