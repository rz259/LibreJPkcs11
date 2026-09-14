package de.rziegaus.pkcs11;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import de.rziegaus.pkcs11.clientapi.IPkcs11ClientApi;
import de.rziegaus.pkcs11.clientapi.Pkcs11ClientFactory;
import de.rziegaus.pkcs11.common.Pkcs11ConnectConfig;
import de.rziegaus.pkcs11.common.Pkcs11ConnectConfigParser;
import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.KeyClass;
import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.common.Pkcs11SignatureAlgorithm;
import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.IPkcs11TokenManager;
import de.rziegaus.pkcs11.coreapi.Pkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Info;
import de.rziegaus.pkcs11.coreapi.Pkcs11MechanismRegistry;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.coreapi.Pkcs11Slot;
import de.rziegaus.pkcs11.coreapi.Pkcs11TokenInfo;
import de.rziegaus.pkcs11.coreapi.digest.IPkcs11DigestService;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestAlgorithm;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11AesParams;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11CipherResult;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11KeyExportOptions;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11KeyImportExportService;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11WrapAlgorithm;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.key.IPkcs11KeyService;
import de.rziegaus.pkcs11.key.Pkcs11EcPublicKey;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.Pkcs11KeyPair;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;
import de.rziegaus.pkcs11.key.Pkcs11PrivateKey;
import de.rziegaus.pkcs11.key.Pkcs11PublicKey;
import de.rziegaus.pkcs11.key.Pkcs11RsaPublicKey;
import de.rziegaus.pkcs11.key.Pkcs11SecretKey;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeyImportSpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPublicKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPublicKeySpec;
import de.rziegaus.pkcs11.utils.Pkcs11DerOutputStream;
import de.rziegaus.pkcs11.utils.Pkcs11PublicKeyConverter;
import de.rziegaus.pkcs11.utils.Pkcs11Utils;

public class LibrePkcs11Demo
{
	private static final Logger logger = LogManager.getLogger(LibrePkcs11Demo.class);

	private Pkcs11ConnectConfig configWindowsSoftHsm2 = new Pkcs11ConnectConfig("D:/SoftHSM2/lib/softhsm2-x64.dll",
			 "b26a4abbb0952c2e", true, UserType.USER, "D:/etc/librepki/softhsm2.pin");

	private Pkcs11ConnectConfig configWindowsNitroHsm2 = new Pkcs11ConnectConfig("C:/pkcs11/opensc-pkcs11.dll",
			"DENK0402213", true, UserType.USER, "D:/etc/librepki/hsm.pin");
	
	private Pkcs11ConnectConfig configLinuxSoftHsm2 = new Pkcs11ConnectConfig("/usr/lib/softhsm/libsofthsm2.so", 
			"e3b8f57eb82906a1", true, UserType.USER, "/etc/librepki/softhsm2.pin");
	
	private Pkcs11ConnectConfig configLinuxNitroHsm2 = new Pkcs11ConnectConfig(
			"/usr/local/lib/opensc-pkcs11.so", "DECC1208142", true, UserType.USER, "/etc/librepki/hsm.pin");
	
	private Pkcs11ConnectConfig config;
	
	private boolean useNitro = true;

	public static void main(String[] args) throws Throwable
	{
		LibrePkcs11Demo app = new LibrePkcs11Demo();
		app.run();
	}

	public LibrePkcs11Demo()
	{
		config = loadConfiguration();
		// alternatively you can load the configration from a file
		/*  
		if (useNitro == true)
		  config = loadConfiguration("nitrohsm2.config");
		else
		  config = loadConfiguration("softhsm2.config");
		*/	
	}

	private Pkcs11ConnectConfig loadConfiguration(String configFile)
	{
		return Pkcs11ConnectConfigParser.fromFile(configFile);
	}
	
	private Pkcs11ConnectConfig loadConfiguration()
	{
		Pkcs11ConnectConfig  config;
		
		if (Pkcs11Utils.isWindows())
		{
			if (useNitro == true)
			{
				config = configWindowsNitroHsm2;
			}
			else
			{
			  config = configWindowsSoftHsm2;
			}
		}
		else
		{
			if (useNitro == true)
			{
				config = configLinuxNitroHsm2;
			}
			else
			{
			  config = configLinuxSoftHsm2;
			}
		}
		return config;
	}

	public void showInfos(Pkcs11Session session, IPkcs11ClientApi clientApi)
	{
  	showCryptokiInfos(clientApi);
		showAvailableSlots(clientApi);
		showSlotInfos(session, clientApi);
		showTokenInfos(session, clientApi);
		showMechanismInfo(session, clientApi);
	}
	
	public void run()
	{
		IPkcs11ClientApi clientApi = null;
		Pkcs11ClientFactory factory = new Pkcs11ClientFactory();
		
		clientApi = factory.connect(config); 
		setGlobalExceptionHandler();
     
    try(Pkcs11Session session = clientApi.openSession(config))
    {
	    showInfos(session, clientApi);  
    	IPkcs11KeyService keyService = clientApi.createKeyService();
			testSignature(session, clientApi, keyService);
			listKeyPairsFromHsm(session, clientApi);
			Pkcs11KeyQuery keyQuery = new Pkcs11KeyQuery();
			keyQuery
			  .withLabel("AESKey1")
			  .withId(new byte[] {0x17, 0x17})
			  .withKeyClass(KeyClass.SECRET_KEY)
			  .build();
	
			Pkcs11KeyQuery keyQuery1 = new Pkcs11KeyQuery();
			keyQuery1
			  .withKeyClass(KeyClass.PUBLIC_KEY)
			  .build();
			
			Pkcs11AesKeySpec baseKeySpec = new Pkcs11AesKeySpec.Builder<>()
					.wrap(false)
					.unwrap(false)
					.encrypt(false)
					.decrypt(false)
					.extractable(false)
					.build();
	
			testEncryption(session, clientApi, keyService, baseKeySpec);
			testWrappingAndUnwrapping(session, clientApi, keyService, baseKeySpec);
    }
		catch(Pkcs11Exception e)
		{
			e.printStackTrace();
		}
    finally
    {
    }
	}

	private void showTokenInfos(Pkcs11Session session, IPkcs11ClientApi clientApi)
	{
		Pkcs11TokenInfo tokenInfo = clientApi.getTokenInfo(session.getSlotId());		
    logger.info("Tokenlabel : " + tokenInfo.getLabel());
    logger.info("Token hardware version : " + tokenInfo.getHardwareVersion());
    logger.info("Token firmware version : " + tokenInfo.getFirmwareVersion());
	}


	private void showAvailableSlots(IPkcs11ClientApi clientApi)
	{
		List<Pkcs11Slot> slotList = clientApi.getSlotList();
		
		logger.info("Slot list:");
		logger.info("---------_");
		for (Pkcs11Slot slot : slotList)
		{
			logger.info(slot.getSlotId() + ": " + slot.getManufacturerId());
		}
	}

	private void showSlotInfos(Pkcs11Session session, IPkcs11ClientApi clientApi)
	{
		Pkcs11Slot slotInfo = clientApi.getSlotInfo(session.getSlotId());
		logger.info("Current slot");
		logger.info("------------");
		logger.info("SlotInfo: " + slotInfo.getSlotId() + ": " + slotInfo.getManufacturerId());
	}
	
	
	private void showCryptokiInfos(IPkcs11ClientApi clientApi)
	{
		Pkcs11Info info = clientApi.getInfo();
    logger.info("Cryptoki info");
    logger.info("-------------");
    logger.info(info.getLibraryDescription());
    logger.info(info.getLibraryVersionString());
    logger.info(info.getManufacturerId());
	}


	private void testSignature(Pkcs11Session session, IPkcs11ClientApi clientApi, IPkcs11KeyService keyService)
	{
		Pkcs11KeyPair rsaKeyPair = null;
		Pkcs11KeyPair ecKeyPair = null;
		try
		{
			String label = "TestKey#2";
			byte[] id = new byte[] { 0x02 };
			byte [] exponent = new byte[] { 0x01, 0x00, 0x01 };

			Pkcs11RsaPrivateKeySpec rsaPrivateSpec = new Pkcs11RsaPrivateKeySpec.Builder()
			    .keySize(4096)
			    .sign(true)
			    .decrypt(false)
			    .unwrap(false)
			    .label(label)
			    .keyId(id)
					.lock(false)
			    .build();

			Pkcs11RsaPublicKeySpec rsaPublicSpec = new Pkcs11RsaPublicKeySpec.Builder()
			    .keySize(4096)
			    .exponent(exponent)
			    .verify(true)
			    .encrypt(false)
			    .wrap(false)
			    .label(label)
					.lock(false)
			    .keyId(id)
			    .build();

			logger.info("Starting generation of RSA keypair");
			rsaKeyPair = generateRsaKeyPair(session, keyService, rsaPublicSpec, rsaPrivateSpec);
			logger.info("Done with generation of RSA keypair");
			
			String label5 = "TestKey#10";
			byte[] id5 = { 0x10 };

			Pkcs11EcPrivateKeySpec ecPrivateSpec = new Pkcs11EcPrivateKeySpec.Builder()
          .label(label5)
          .keyId(id5)
          .extractable(false)
          .sign(true)          
          .decrypt(false)
					.lock(false)
          .build();

      Pkcs11EcPublicKeySpec ecPublicSpec = new Pkcs11EcPublicKeySpec.Builder()
          .label(label5)
          .keyId(id5)
          .verify(true)        
          .encrypt(false)
          .curveName("secp256r1") // curvename is only neccessary for public key
					.lock(false)
          .build();

			logger.info("Starting generation of EC keypair");
			ecKeyPair = generateEcKeyPair(session, keyService, ecPublicSpec, ecPrivateSpec);
			logger.info("Down with generation of EC keypair");

			try
			{
				byte[] message = "Hello, World".getBytes(StandardCharsets.UTF_8);
				signAndVerifyWithDigest(session, message, clientApi , rsaKeyPair, Pkcs11SignatureAlgorithm.RSA, Pkcs11DigestAlgorithm.SHA256);
				signAndVerifyWithDigest(session, message, clientApi, ecKeyPair, Pkcs11SignatureAlgorithm.EC, Pkcs11DigestAlgorithm.SHA256);
				
				logger.info("Now signing with HSM-generated digest (with fallback)");
				signAndVerify(session, message, clientApi , rsaKeyPair, Pkcs11SignatureAlgorithm.RSA, Pkcs11DigestAlgorithm.SHA256);
				signAndVerify(session, message, clientApi, ecKeyPair, Pkcs11SignatureAlgorithm.EC, Pkcs11DigestAlgorithm.SHA256);
			}
			catch (Pkcs11Exception e)
			{
				e.printStackTrace();
			}
		}
		finally
		{
			printAllKeys(session, clientApi);
			clientApi.deleteKeyPair(session, rsaKeyPair);
			clientApi.deleteKeyPair(session, ecKeyPair);
			printAllKeys(session, clientApi);
		}
	}

	private void printAllKeys(Pkcs11Session session, IPkcs11ClientApi clientApi)
	{
		List <Pkcs11Key> keyList = clientApi.listAllKeys(session);
		for (Pkcs11Key key : keyList)
		{
		  logger.info(key);
		}
	}

	private byte[] generateRawKey()
	{
	  KeyGenerator keyGen;
		try
		{
			keyGen = KeyGenerator.getInstance("AES");
	    keyGen.init(256); 

	    SecretKey secretKey = keyGen.generateKey();
	    byte[] rawKey = secretKey.getEncoded();
	    return rawKey;
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new Pkcs11Exception("Could not generate AES key : ", e);
		}
	}
	
	private void testEncryption(Pkcs11Session session, IPkcs11ClientApi clientApi, IPkcs11KeyService keyService, Pkcs11AesKeySpec baseKeySpec)
	{
		Pkcs11SecretKey secretKey1 = null, secretKey2 = null;
		Pkcs11SecretKey secretKey;
		
		try
		{
			Pkcs11AesKeySpec encryptionKeySpec1 = new Pkcs11AesKeySpec.Builder<>(baseKeySpec)
	        .keySize(256)
	        .label("AESKey1")
	        .keyId(new byte[] {0x11, 0x11})
	        .encrypt(true)      
	        .decrypt(true)      
	        .extractable(false)
	        .lock(false)
	        .build();			
			
			Pkcs11AesKeySpec importKeySpec = new Pkcs11AesKeySpec.Builder<>(baseKeySpec)
					.label("AESKey2")
					.keyId(new byte[] {0x22, 0x22})
					.encrypt(true)
					.decrypt(true)
					.extractable(false)
					.lock(false)
					.build();
			
			secretKey1 = createAesKey(session, keyService, encryptionKeySpec1);
			
			logger.info("Key-Handle AES-Key: " + secretKey1.getKeyHandle());
			secretKey2 = keyService.importAesKey(session, generateRawKey(), importKeySpec);
			logger.info("Key-Handle imported AES-Key: " + secretKey2.getKeyHandle());
			secretKey = secretKey2;
	
			logger.info("Testing AES-CBC");
	    testEncryptionWithCbc(session, clientApi, secretKey);
	    logger.info("Testing AES-GCM, no AAD");
	    testEncryptionWithGcmNoAad(session, clientApi, secretKey);
	    logger.info("Testing AES-GCM, with AAD");

	    byte[] aad = "User=42;Tx=12345".getBytes(StandardCharsets.UTF_8);
	    testEncryptionWithGcmWithAad(session, clientApi, secretKey, aad);
	    
	    clientApi.listAllKeys(session);
	    
		}
		finally
		{
		  clientApi.deleteKey(session, secretKey1);
		  clientApi.deleteKey(session, secretKey2);
		}
	}
	
	private void testWrappingAndUnwrapping(Pkcs11Session session, IPkcs11ClientApi clientApi, IPkcs11KeyService keyService, Pkcs11AesKeySpec baseKeySpec)
	{
		String wrappingKeyName = "WrappingKey1";
		String encryptionKeyName1 = "Encryptionkey1";
		String encryptionKeyName2 = "Encryptionkey2";
		Pkcs11SecretKey wrappingKey = null;
		Pkcs11SecretKey encryptionKey = null;
		Pkcs11SecretKey decryptionKey = null;

		try
		{
			Pkcs11AesKeySpec wrappingKeySpec = new Pkcs11AesKeySpec.Builder<>(baseKeySpec)
					.keySize(256)
					.label(wrappingKeyName)
					.keyId(new byte[] {0x22, 0x22})
					.wrap(true)
					.unwrap(true)
					.lock(false)
					.build();
			wrappingKey = createAesKey(session, keyService, wrappingKeySpec);

			Pkcs11AesKeySpec encryptionKeySpec = new Pkcs11AesKeySpec.Builder<>(baseKeySpec)
					.keySize(256)
					.label(encryptionKeyName1)
					.keyId(new byte[] {0x33, 0x33})
					.encrypt(true)
					.decrypt(true)
					.extractable(true)
					.lock(false)
					.build();
			encryptionKey = createAesKey(session, keyService, encryptionKeySpec);
					
			IPkcs11CoreApi coreApi = clientApi.getCoreApi();
			Pkcs11KeyImportExportService impExpService = coreApi.createDefaultKeyImportExportService();
			Pkcs11KeyExportOptions exportOptions = Pkcs11KeyExportOptions.builder(Pkcs11WrapAlgorithm.AES_KEY_WRAP_PAD)
			    .wrappingKeyHandle(wrappingKey.getKeyHandle()).build();
			byte[] keyBytes = impExpService.exportWrappedKey(session, encryptionKey, exportOptions);
			
			Pkcs11AesKeyImportSpec importSpec = new Pkcs11AesKeyImportSpec.Builder()
			    .encrypt(true)
			    .decrypt(true)
			    .unwrap(true)
			    .extractable(false)
			    .label(encryptionKeyName2)
			    .keyId(new byte[] {0x44, 0x44})
			    .wrappingKeyHandle(wrappingKey.getKeyHandle())
			    .wrapAlgorithm(Pkcs11WrapAlgorithm.AES_KEY_WRAP_PAD)
			    .build();

			long keyHandle = impExpService.importWrappedKey(session, keyBytes, importSpec);
			
			decryptionKey = new Pkcs11SecretKey(keyHandle, 256, "AES", encryptionKeyName2, new byte[]
			{ 0x44, 0x44 }, encryptionKey.getUsages());

			byte[] iv = new byte[16];
			new SecureRandom().nextBytes(iv);
			Pkcs11AesParams params = Pkcs11AesParams.cbc().withIv(iv);
			byte[] plainText = "Hello PKCS#11 Wrapping!".getBytes(StandardCharsets.UTF_8);
			Pkcs11CipherResult result = clientApi.encryptAes(session, plainText, encryptionKey, params);
			String plainTextString = new String(plainText, StandardCharsets.UTF_8);
			logger.info("Plaintext : " + plainTextString);
			logger.info("Ciphertext: " + HexFormat.of().formatHex(result.getOutput()));
			byte[] decrypted = clientApi.decryptAes(session, result, decryptionKey);
			String decryptedString = new String(decrypted, StandardCharsets.UTF_8);
			logger.info("Decrypted: " + decryptedString);
			if (plainTextString.equals(decryptedString))
			{
				logger.info("Encryption/decryption ok!");
			}
			else
			{
				logger.error("Encryption/decryption NOK!");
			}
		}
		finally
		{
			clientApi.deleteKey(session, wrappingKey);
			clientApi.deleteKey(session, encryptionKey);
			clientApi.deleteKey(session, decryptionKey);
		}
	}

	private Pkcs11SecretKey createAesKey(Pkcs11Session session, IPkcs11KeyService keyService, Pkcs11AesKeySpec keySpec)
	{
		Pkcs11SecretKey secretKey = keyService.generateAesKey(session, keySpec);
		return secretKey;
	}

	
	private void testEncryptionWithCbc(Pkcs11Session session, IPkcs11ClientApi clientApi, Pkcs11SecretKey secretKey)
	{
		byte[] iv = new byte[16];
		new SecureRandom().nextBytes(iv);
		Pkcs11AesParams params = Pkcs11AesParams.cbc().withIv(iv);
		byte[] plaintext = "Hello PKCS#11 AES CBC!".getBytes(StandardCharsets.UTF_8);
		Pkcs11CipherResult result = clientApi.encryptAes(session, plaintext, secretKey, params);
		logger.info("Ciphertext: " + HexFormat.of().formatHex(result.getOutput()));
		byte[] decrypted = clientApi.decryptAes(session, result, secretKey);
		logger.info("Decrypted: " + new String(decrypted, StandardCharsets.UTF_8));
	}

	private void testEncryptionWithGcmNoAad(Pkcs11Session session, IPkcs11ClientApi clientApi, Pkcs11SecretKey secretKey)
	{
		Pkcs11AesParams params;
		try
		{
			params = Pkcs11AesParams.gcm().withIv(SecureRandom.getInstanceStrong().generateSeed(12)) // 96-bit IV
			    .withTagLength(128);
			
			byte[] plaintext = "Hello PKCS#11 GCM without AAD".getBytes(StandardCharsets.UTF_8);
			Pkcs11CipherResult result = clientApi.encryptAes(session, plaintext, secretKey, params);
			byte[] decrypted = clientApi.decryptAes(session, result, secretKey);
			logger.info("Plaintext : " + new String(plaintext, StandardCharsets.UTF_8));
			logger.info("Decrypted : " + new String(decrypted, StandardCharsets.UTF_8));
			
		}
		catch (NoSuchAlgorithmException e)
		{
			e.printStackTrace();
		} 
	}
	
	private void testEncryptionWithGcmWithAad(Pkcs11Session session, IPkcs11ClientApi clientApi, Pkcs11SecretKey secretKey, byte [] aad)
	{
		Pkcs11AesParams params;
		try
		{
			params = Pkcs11AesParams.gcm().withIv(SecureRandom.getInstanceStrong().generateSeed(12)) // 96-bit IV
			    .withTagLength(128);
			
			byte[] plaintext = "Hello PKCS#11 GCM with AAD".getBytes(StandardCharsets.UTF_8);
			Pkcs11CipherResult result = clientApi.encryptAes(session, plaintext, secretKey, params, aad);
			byte[] decrypted = clientApi.decryptAes(session, result, secretKey);
			logger.info("Plaintext : " + new String(plaintext, StandardCharsets.UTF_8));
			logger.info("Decrypted : " + new String(decrypted, StandardCharsets.UTF_8));
			logger.info("AAD       : " + new String(result.getAad(), StandardCharsets.UTF_8));			
		}
		catch (NoSuchAlgorithmException e)
		{
			e.printStackTrace();
		} 
	}	
	

	private void showMechanismInfo(Pkcs11Session session, IPkcs11ClientApi clientApi)
	{
		List<Long> mechanismList = clientApi.getMechanismList(session);

		logger.info("Available mechanisms:" );
		logger.info("---------------------" );
		
		logger.info("No of mechanisms found : " + mechanismList.size());
		 for (long mechanism : mechanismList) { logger.info("mechanism " + mechanism +
		 ": " + Pkcs11MechanismRegistry.getName(mechanism)); }
		 
	}

	private void setGlobalExceptionHandler()
	{
		Thread.setDefaultUncaughtExceptionHandler((thread, throwable) ->
		{
			logger.error("Uncaught exception in thread " + thread.getName() + ": " + throwable);
			throwable.printStackTrace(System.err); 			
			System.exit(0);
		});
	}

	public  void doDigest(Pkcs11Session session, IPkcs11CoreApi coreApi)
	{
		int mechanism = Pkcs11Constants.CKM_SHA256;
		IPkcs11DigestService digestService = coreApi.createDigestService(session, mechanism, false);
		String message = "Hello World";
		byte[] digest;

		digest = digestService.digest(session, message.getBytes());
		logger.info(Pkcs11Utils.bytesToHex(digest));
	}

	public void doDigestPartial(Pkcs11Session session, IPkcs11CoreApi coreApi)
	{
		int mechanism = Pkcs11Constants.CKM_SHA256;
		IPkcs11DigestService digestService = coreApi.createDigestService(session, mechanism, false);
		String message = "Hello World";
		byte[] digest;

		digestService.digestInit(session);
		digestService.digestUpdate(session, message.getBytes());
		digest = digestService.digestFinal(session);
		logger.info(Pkcs11Utils.bytesToHex(digest));
	}


	private Pkcs11KeyPair generateRsaKeyPair(Pkcs11Session session, IPkcs11KeyService keyService, Pkcs11RsaPublicKeySpec publicKeySpec, Pkcs11RsaPrivateKeySpec privateKeySpec)
	{
		Pkcs11KeyPair keyPair = keyService.generateRsaKeyPair(session, publicKeySpec, privateKeySpec);
		return keyPair;
	}
	
	
	private Pkcs11KeyPair generateEcKeyPair(Pkcs11Session session, IPkcs11KeyService keyService, Pkcs11EcPublicKeySpec publicKeySpec, Pkcs11EcPrivateKeySpec privateKeySpec)
	{
		Pkcs11KeyPair keyPair = keyService.generateEcKeyPair(session, publicKeySpec, privateKeySpec);
		return keyPair;
	}
	

	private void signAndVerifyWithDigest(Pkcs11Session session, byte [] message, IPkcs11ClientApi clientApi, Pkcs11KeyPair keyPair, Pkcs11SignatureAlgorithm algorithm,
	    Pkcs11DigestAlgorithm digestAlgorithm)
	{
		Pkcs11PrivateKey signingKey = keyPair.getPrivate();
		Pkcs11PublicKey publicKey = keyPair.getPublic();

		byte[] signature = clientApi.signWithDigest(session, message, signingKey, algorithm, digestAlgorithm);
		boolean result = clientApi.verifyWithDigest(session, message, signature, publicKey, algorithm, digestAlgorithm);
		logger.info("result verify with HSM clientApi.verifyWithDigest: " + result);
		
		verifyWithJcaKey(message, publicKey, signature);
	}

	
	private void signAndVerify(Pkcs11Session session, byte [] message, IPkcs11ClientApi clientApi, Pkcs11KeyPair keyPair, Pkcs11SignatureAlgorithm algorithm,
	    Pkcs11DigestAlgorithm digestAlgorithm)
	{
		Pkcs11PrivateKey signingKey = keyPair.getPrivate();
		Pkcs11PublicKey publicKey = keyPair.getPublic();

		byte[] signature = clientApi.sign(session, message, signingKey, algorithm, digestAlgorithm);
		boolean result = clientApi.verify(session, message, signature, publicKey, algorithm, digestAlgorithm);
		logger.info("result verify with HSM clientApi.verify: " + result);
		verifyWithJcaKey(message, publicKey, signature);
	}

	private void verifyWithJcaKey(byte[] message, Pkcs11PublicKey publicKey, byte[] signature)
	{
		PublicKey verifcationKey;
		if (publicKey.getAlgorithm().equals("RSA"))
		{
			Pkcs11RsaPublicKey pubKey = (Pkcs11RsaPublicKey) publicKey;
			BigInteger modulus = pubKey.getModulus();
			BigInteger exponent = pubKey.getPublicExponent();

			RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, exponent);
			KeyFactory kf;
			try
			{
				kf = KeyFactory.getInstance("RSA");
				verifcationKey = kf.generatePublic(spec);
				boolean isValid = verifySignature(message, signature, verifcationKey, "SHA256withRSA");
				logger.info("RSA-signature with JCA_PublicKey valid : " + isValid);
			}
			catch (NoSuchAlgorithmException | InvalidKeySpecException e)
			{
				e.printStackTrace();
			}
		}
		else if (publicKey.getAlgorithm().equals("EC"))
		{
			Pkcs11EcPublicKey pubKey = (Pkcs11EcPublicKey) publicKey;
			try
			{
				verifcationKey = Pkcs11PublicKeyConverter.toJcaECKey(pubKey);
				byte [] encodedSignature = convertSignatureToDer(signature);
				boolean isValid = verifySignature(message, encodedSignature, verifcationKey, "SHA256withECDSA");
				logger.info("EC-Signatur with JCA_PublicKey valid : " + isValid);
			}
			catch (Exception e)
			{
				e.printStackTrace();
			}
		}
		else
		{
			throw new Pkcs11Exception("unsupported algorithm : " + publicKey.getAlgorithm());
		}
	}
	
	private boolean verifySignature(byte[] message, byte[] signatureBytes, PublicKey publicKey, String algorithm)
	{
		boolean isValid = false;

		Signature signature;
		try
		{
			signature = Signature.getInstance(algorithm);
			signature.initVerify(publicKey);
			signature.update(message);
			isValid = signature.verify(signatureBytes);
		}
		catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e)
		{
			e.printStackTrace();
		}
		return isValid;
	}

	public void setupToken()
	{
		IPkcs11CoreApi coreApi;
		
		coreApi = new Pkcs11CoreApi(config.modulePath());
		coreApi.initialize();
		long slotId = 0;
		byte [] oldSOPin = "3537363231383830".getBytes(StandardCharsets.UTF_8); 
		byte [] newSOPin = "1234123412341234".getBytes(StandardCharsets.UTF_8);
		byte [] oldUserPin = "648219".getBytes(StandardCharsets.UTF_8);
		byte [] newUserPin = "123456".getBytes(StandardCharsets.UTF_8);
		
		initializeToken(coreApi, slotId, oldSOPin, newSOPin, "My HSM", oldUserPin, newUserPin);
		changeUserPin(coreApi, slotId, oldUserPin, newUserPin);
	}

	public void changeUserPin(IPkcs11CoreApi coreApi, long slotId, byte [] oldUserPin, byte [] newUserPin)
	{
		IPkcs11TokenManager tokenManager = coreApi.createTokenManager();
		
		long sessionId = coreApi.openSession(slotId, SessionFlag.SERIAL_SESSION, SessionFlag.RW_SESSION);
		coreApi.login(sessionId, UserType.USER, oldUserPin);
		tokenManager.changePin(sessionId, oldUserPin, newUserPin);
		coreApi.closeSession(sessionId);
		logger.info("changeUserPin completed");
	}

	
	public void initializeToken(IPkcs11CoreApi coreApi, long slotId, byte []  oldSOPin, byte [] newSOPin, String label, 
			byte [] oldUserPin, byte [] newUserPin)
	{
		IPkcs11TokenManager tokenManager = coreApi.createTokenManager();
		
		tokenManager.initToken(slotId, oldSOPin, label);
		long sessionId = coreApi.openSession(slotId, SessionFlag.SERIAL_SESSION, SessionFlag.RW_SESSION);
		coreApi.login(sessionId, UserType.SO, oldSOPin);
		tokenManager.changePin(sessionId, oldSOPin, newSOPin);
		// tokenManager.initUserPin(sessionId, userPin);
		tokenManager.changePin(sessionId, oldUserPin, newUserPin);
		coreApi.closeSession(sessionId);
		logger.info("setupToken completed");
	}

	
	private byte[] convertSignatureToDer(byte[] concatSig) throws IOException
	{
		int len = concatSig.length / 2;
		BigInteger r = new BigInteger(1, Arrays.copyOfRange(concatSig, 0, len));
		BigInteger s = new BigInteger(1, Arrays.copyOfRange(concatSig, len, concatSig.length));

		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		Pkcs11DerOutputStream der = new Pkcs11DerOutputStream(baos);
		der.writeSequence(r, s);
		return baos.toByteArray();
	}

	
	private void listKeyPairsFromHsm(Pkcs11Session session, IPkcs11ClientApi clientApi)
	{
		List <Pkcs11Key> privateKeys = createKeyList(session, clientApi, KeyClass.PRIVATE_KEY);
		List <Pkcs11Key> publicKeys = createKeyList(session, clientApi, KeyClass.PUBLIC_KEY);
		
		for (Pkcs11Key privateKey : privateKeys)
		{
			Pkcs11Key publicKey = getCorrespondingPublicKey(publicKeys, privateKey);
			if (publicKey != null)
			{
				logger.info("found corresponding PublicKey!!!");
			}
		}
	}
	

	private Pkcs11Key getCorrespondingPublicKey(List<Pkcs11Key> publicKeys, Pkcs11Key privateKey)
	{
		for (Pkcs11Key publicKey : publicKeys)
		{
			if (publicKey.getKeyId() == privateKey.getKeyId() &&
					publicKey.getLabel().equals(privateKey.getLabel()))
			{
		    return publicKey;
			}
		}
		return null;
	}

	private List<Pkcs11Key> createKeyList(Pkcs11Session session, IPkcs11ClientApi clientApi, KeyClass keyClass)
	{
		Pkcs11KeyQuery query = new Pkcs11KeyQuery();
		query
	  .withKeyClass(keyClass)
	  .build();		
		
		List<Pkcs11Key> keyList = clientApi.listKeys(session, query);
		return keyList;
	}
	

}
