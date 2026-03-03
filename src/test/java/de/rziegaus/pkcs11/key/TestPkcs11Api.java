package de.rziegaus.pkcs11.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;

import de.rziegaus.pkcs11.clientapi.IPkcs11ClientApi;
import de.rziegaus.pkcs11.clientapi.Pkcs11ClientApi;
import de.rziegaus.pkcs11.common.Pkcs11ConnectConfig;
import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.common.Pkcs11SignatureAlgorithm;
import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.coreapi.digest.IPkcs11DigestService;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestAlgorithm;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11AesParams;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11CipherResult;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;
import de.rziegaus.pkcs11.key.spec.Pkcs11AesKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11EcPublicKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPrivateKeySpec;
import de.rziegaus.pkcs11.key.spec.Pkcs11RsaPublicKeySpec;
import de.rziegaus.pkcs11.utils.Pkcs11Utils;

class TestPkcs11Api
{
	public final static long SLOT_ID_LINUX_1 =   290970634; // Linux - Test-Slot
	public final static long SLOT_ID_LINUX_2 =   942212769; // Linux - Test-Slot
	
	public final static long SLOT_ID_WINDOWS = 815082542; // Windows - Test-Slot
	private static final Logger logger = LogManager.getLogger(TestPkcs11Api.class);
	

	private static Pkcs11ConnectConfig configWindows = new Pkcs11ConnectConfig("D:/SoftHSM2/lib/softhsm2-x64.dll",
	    SLOT_ID_WINDOWS, true, UserType.USER, "D:/etc/librepki/softhsm2.pin");
	private static Pkcs11ConnectConfig configLinuxSoftHsm2 = new Pkcs11ConnectConfig("/usr/lib/softhsm/libsofthsm2.so", 
			SLOT_ID_LINUX_2,
	    true, UserType.USER, "/etc/librepki/softhsm2.pin");
	
	private static Pkcs11ConnectConfig config;
	private static IPkcs11ClientApi clientApi;
	private static IPkcs11CoreApi coreApi;	
	private static IPkcs11KeyService keyService;
	private static Pkcs11SecretKey secretKey;
	private static byte [] plainText = "The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.UTF_8);
	
	private static Pkcs11AesKeySpec baseKeySpec = new Pkcs11AesKeySpec.Builder<>()
			.wrap(false)
			.unwrap(false)
			.encrypt(false)
			.decrypt(false)
	    .extractable(false)
	    .build();
	

	@BeforeAll
	public static void login()
	{
		if (Pkcs11Utils.isWindows())
		{
			config = configWindows;
		}
		else
		{
			config = configLinuxSoftHsm2;
		}

		clientApi = Pkcs11ClientApi.connect(config);
		coreApi = clientApi.getCoreApi();
		keyService = coreApi.createKeyService(clientApi.getSession());

		secretKey = createAESKey("AESKey1", new byte [] {0x01, 0x01});
	}
	
	@AfterAll
	public static void cleanup()
	
	{
		clientApi.deleteKey(secretKey);
	}

	 @BeforeEach
   void beforeEach(TestInfo testInfo) 
	 {
     logger.info("Running test: " + testInfo.getDisplayName());
   }	
	
	@Test
	void testCreateAeskey()
	{
		Pkcs11SecretKey secretKey1 = null;
		try
		{
			secretKey1 = createAESKey("AESKey3", new byte[] {0x33, 0x33});
			logger.info("Key-Handle AES-Key: " + secretKey1.getKeyHandle());
		}
		finally
		{
			if (secretKey1 != null)
			{
				clientApi.deleteKey(secretKey1);
			}
		}
	}

	
	@Test
	void testDigest()
	{
		int mechanism = Pkcs11Constants.CKM_SHA256;
		Pkcs11Session session = clientApi.getSession();
		IPkcs11CoreApi coreApi = clientApi.getCoreApi();
		
		IPkcs11DigestService digestService = coreApi.createDigestService(session, mechanism, false);
		String message = "Hello World";
		byte[] digest;

		digest = digestService.digest(message.getBytes());
		logger.info(Pkcs11Utils.bytesToHex(digest));
	  assertEquals("a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e", Pkcs11Utils.bytesToHex(digest).toLowerCase());
	}
	

	@Test
	public void testCreateEcKeyPair()
	{
		Pkcs11KeyPair keyPair = null;
		try
		{
			keyPair = generateEcKeyPair("ECKey#1", new byte [] {0x01, 0x01});
		}
		catch (Pkcs11Exception e)
		{
			
		}
		finally
		{
			if (keyPair != null)
			{
				clientApi.deleteKeyPair(keyPair);
			}
		}
	}

	@Test
	public void testCreateRSAKeyPair()
	{
		Pkcs11KeyPair keyPair = null;
		try
		{
			keyPair = generateRsaKeyPair("RSAKey#1", new byte [] {0x02, 0x02});
		}
		catch (Pkcs11Exception e)
		{
			
		}
		finally
		{
			if (keyPair != null)
			{
				clientApi.deleteKeyPair(keyPair);
			}
		}
	}

	@Test
	public void testSignAndVerifyEC()
	{
		byte [] signature;
	  byte [] message = plainText;
	  
	  String label = "ECKey#9999";
	  byte [] keyId = new byte [] {0x77, 0x77};
	  Pkcs11KeyPair keyPair = null;
	  boolean result = false;
	  Pkcs11SignatureAlgorithm algorithm = Pkcs11SignatureAlgorithm.EC;
	  Pkcs11DigestAlgorithm digestAlgorithm = Pkcs11DigestAlgorithm.SHA256;
	  
	  try
	  {
  	  keyPair = generateEcKeyPair(label, keyId);
  		signature = clientApi.signWithDigest(message, keyPair.getPrivate(), algorithm, digestAlgorithm);
		  result = clientApi.verifyWithDigest(message, signature, keyPair.getPublic(), algorithm, digestAlgorithm);
	  }
	  finally
	  {
	  	if (keyPair != null)
	  	{
	  	  clientApi.deleteKeyPair(keyPair);
	  	}
	  }
	  assertNotNull(keyPair);
	  assertEquals(true, result);
	}

	
	@Test
	public void testSignAndVerifyRSA()
	{
		byte [] signature;
	  byte [] message = plainText;
	  
	  String label = "RSAKey#9999";
	  byte [] keyId = new byte [] {0x77, 0x77};
	  Pkcs11KeyPair keyPair = null;
	  boolean result = false;
	  Pkcs11SignatureAlgorithm algorithm = Pkcs11SignatureAlgorithm.RSA;
	  Pkcs11DigestAlgorithm digestAlgorithm = Pkcs11DigestAlgorithm.SHA256;
	  
	  try
	  {
  	  keyPair = generateRsaKeyPair(label, keyId);
  		signature = clientApi.signWithDigest(message, keyPair.getPrivate(), algorithm, digestAlgorithm);
		  result = clientApi.verifyWithDigest(message, signature, keyPair.getPublic(), algorithm, digestAlgorithm);
	  }
	  finally
	  {
	  	if (keyPair != null)
	  	{
	  	  clientApi.deleteKeyPair(keyPair);
	  	}
	  }
	  assertNotNull(keyPair);
	  assertEquals(true, result);
	}
	
	
	private static Pkcs11SecretKey createAESKey(String label, byte [] keyId)
	{
		Pkcs11SecretKey secretKey1;

		Pkcs11AesKeySpec encryptionKeySpec1 = new Pkcs11AesKeySpec.Builder<>(baseKeySpec)
				.keySize(256)
				.label(label)
		    .keyId(keyId)
		    .encrypt(true)
		    .decrypt(true)
		    .extractable(false)
		    .build();

		secretKey1 = keyService.generateAesKey(encryptionKeySpec1);
		return secretKey1;
	}
	
	
	private Pkcs11KeyPair generateRsaKeyPair(String label, byte [] keyId)
	{
  	Pkcs11KeyPair rsaKeyPair = null;
	  byte [] exponent = new byte[] { 0x01, 0x00, 0x01 };

		Pkcs11RsaPrivateKeySpec rsaPrivateSpec = new Pkcs11RsaPrivateKeySpec.Builder()
		    .keySize(4096)
		    .sign(true)
		    .decrypt(false)
		    .unwrap(false)
		    .label(label)
		    .keyId(keyId)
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
		    .keyId(keyId)
		    .build();

		rsaKeyPair = keyService.generateRsaKeyPair(rsaPublicSpec, rsaPrivateSpec);
		return rsaKeyPair;

	}	
	
	private Pkcs11KeyPair generateEcKeyPair(String label, byte [] keyId)
	{
	  Pkcs11KeyPair ecKeyPair = null;
	  
		Pkcs11EcPrivateKeySpec ecPrivateSpec = new Pkcs11EcPrivateKeySpec.Builder()
        .label(label)
        .keyId(keyId)
        .extractable(false)
        .sign(true)          
        .decrypt(false)
				.lock(false)
        .build();

    Pkcs11EcPublicKeySpec ecPublicSpec = new Pkcs11EcPublicKeySpec.Builder()
        .label(label)
        .keyId(keyId)
        .verify(true)        
        .encrypt(false)
        .curveName("secp256r1") // curvename is only neccessary for public key
				.lock(false)
        .build();

		ecKeyPair = keyService.generateEcKeyPair(ecPublicSpec, ecPrivateSpec);
		return ecKeyPair;
	}


  @Test	
	public void testEncryptionWithCbc()
	{
		byte[] iv = new byte[16];
		new SecureRandom().nextBytes(iv);
		Pkcs11AesParams params = Pkcs11AesParams.cbc().withIv(iv);
		Pkcs11CipherResult result = clientApi.encryptAes(plainText, secretKey, params);
		byte[] decrypted = clientApi.decryptAes(result, secretKey);
		assertArrayEquals(plainText, decrypted);
	}

  @Test	
	public void testEncryptionWithGcmNoAad()
	{
		Pkcs11AesParams params;
		try
		{
			params = Pkcs11AesParams.gcm().withIv(SecureRandom.getInstanceStrong().generateSeed(12)) // 96-bit IV
			    .withTagLength(128);
			
			Pkcs11CipherResult result = clientApi.encryptAes(plainText, secretKey, params);
			byte[] decrypted = clientApi.decryptAes(result, secretKey);
			assertArrayEquals(plainText, decrypted);
		}
		catch (NoSuchAlgorithmException e)
		{
			e.printStackTrace();
		} 
	}
	
  @Test	
	public void testEncryptionWithGcmWithAad()
	{
		Pkcs11AesParams params;
		try
		{
			params = Pkcs11AesParams.gcm().withIv(SecureRandom.getInstanceStrong().generateSeed(12)) // 96-bit IV
			    .withTagLength(128);
	    byte[] aad = "User=42;Tx=12345".getBytes(StandardCharsets.UTF_8);

			Pkcs11CipherResult result = clientApi.encryptAes(plainText, secretKey, params, aad);
			byte[] decrypted = clientApi.decryptAes(result, secretKey);
			assertArrayEquals(plainText, decrypted);
		}
		catch (NoSuchAlgorithmException e)
		{
			e.printStackTrace();
		} 
	}	
	
  
  @Test
  public void testFindKey()
  {
  	Pkcs11SecretKey key = keyService.findKeyByLabel("AESKey1");
  	assertNotNull(key);
  }
  
  @Test
  public void testImportKey()
  {
  	byte [] rawKey;
  	String keyLabel = "AESKey6";
  	byte [] keyId = new byte[] {0x06, 0x06};
  	Pkcs11SecretKey secretKey2 = null;  	
  	
		Pkcs11AesKeySpec importKeySpec = new Pkcs11AesKeySpec.Builder<>(baseKeySpec)
				.label(keyLabel)
				.keyId(keyId)
				.encrypt(true)
				.decrypt(true)
				.extractable(false)
				.lock(false)
				.build();
		
		try
		{
			rawKey = generateRawKey();
			assertNotNull(rawKey);
			secretKey2 = keyService.importAesKey(rawKey, importKeySpec);
			assertNotNull(secretKey2);
			Pkcs11SecretKey key = keyService.findKeyByLabel(keyLabel);
			assertNotNull(key);
		}
		finally
		{
			if (secretKey2 != null)
			{
				clientApi.deleteKey(secretKey2);
			}
		}
		
		Pkcs11SecretKey key = keyService.findKeyByLabel(keyLabel);
		assertNull(key);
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
  
  
  /*
	private void testEncryption(IPkcs11ClientApi clientApi, IPkcs11KeyService keyService, Pkcs11AesKeySpec baseKeySpec)
	{
		IPkcs11CoreApi coreApi = clientApi.getCoreApi();
		Pkcs11SecretKey secretKey1 = null, secretKey2 = null;
		Pkcs11SecretKey secretKey;
		
		try
		{
			secretKey1 = createAESKey("AESKey1", new byte [] {0x01, 0x01});
			
			logger.info("Key-Handle AES-Key: " + secretKey1.getKeyHandle());
			// secretKey2 = keyService.importAesKey(generateRawKey(), "AESKey2", new byte [] {0x22, 0x22}, encryptionKeySpec.getUsages());
			
			// secretKey2 = keyService.importAesKey(generateRawKey(), importKeySpec);
			logger.info("Key-Handle imported AES-Key: " + secretKey2.getKeyHandle());
			secretKey = secretKey2;
	
	    
		}
		finally
		{
		  clientApi.deleteKey(secretKey1);
		  clientApi.deleteKey(secretKey2);
		}
	}
	*/
	
	
	

		
}
