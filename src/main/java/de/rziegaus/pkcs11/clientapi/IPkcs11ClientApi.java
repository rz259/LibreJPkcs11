package de.rziegaus.pkcs11.clientapi;

import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11ConnectConfig;
import de.rziegaus.pkcs11.common.Pkcs11SignatureAlgorithm;
import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11Info;
import de.rziegaus.pkcs11.coreapi.Pkcs11MechanismInfo;
import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.coreapi.Pkcs11Slot;
import de.rziegaus.pkcs11.coreapi.Pkcs11TokenInfo;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestAlgorithm;
import de.rziegaus.pkcs11.coreapi.digest.Pkcs11DigestProvider;
import de.rziegaus.pkcs11.coreapi.encryption.IPkcs11EncryptionService;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11AesParams;
import de.rziegaus.pkcs11.coreapi.encryption.Pkcs11CipherResult;
import de.rziegaus.pkcs11.coreapi.signature.IPkcs11SignatureService;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11DefaultKeyImportExportService;
import de.rziegaus.pkcs11.key.IPkcs11KeyService;
import de.rziegaus.pkcs11.key.Pkcs11Key;
import de.rziegaus.pkcs11.key.Pkcs11KeyPair;
import de.rziegaus.pkcs11.key.Pkcs11KeyQuery;
import de.rziegaus.pkcs11.key.Pkcs11PrivateKey;
import de.rziegaus.pkcs11.key.Pkcs11PublicKey;
import de.rziegaus.pkcs11.key.Pkcs11SecretKey;

public interface IPkcs11ClientApi
{
	
	
	public Pkcs11Session openSession(Pkcs11ConnectConfig config);
	/**
	 * @return returns an instance to the current IPkcs11CoreApi
	 */
	
	public IPkcs11CoreApi getCoreApi();
	
/**
	 * signs unhashed (raw) data, so the developer is responsible does not need to sign the data himself
	 * param data	a byte array representing the original data
	 * param key			      PrivateKey to sign the data
	 * param algorithm      describes the signature algorithm to use for signing
	 * param digestAlgorithm describes the digest algorithm to use for signing
	 * @return returns the signature as a byte array
	 */

	public byte[] sign(Pkcs11Session session, byte[] data, Pkcs11PrivateKey key, 
			Pkcs11SignatureAlgorithm algorithm,
			Pkcs11DigestAlgorithm digestAlgorithm);
	
	/**
	 * signs prehashed data, so the developer is responsible for hashing the original data and passing the hashed data into the method
	 * param preHashedData	a byte array representing a digest of the original data
	 * param key			      PrivateKey to sign the data
	 * param algorithm      describes the signature algorithm to use for signing
	 * @return returns the signature as a byte array
	 */
	
	public byte[] sign(Pkcs11Session session, byte[] preHashedData, Pkcs11PrivateKey key, Pkcs11SignatureAlgorithm algorithm);
	
	/**
	 * signs a message, so the developer must not hash the original - instead the method itself is reponsible for hashing
	 * param message        a byte array representing the message to sign 
	 * param key			      PrivateKey to sign the message
	 * param algorithm      describes the signature algorithm to use for signing
	 * digestAlgorithm      describes the digest algorithm to use for hashing
	 * @return returns the signature as a byte array
	 */
	
	public byte[] signWithDigest(Pkcs11Session session, byte[] message, Pkcs11PrivateKey key, Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm);
	
	/**
	 * signs a message, so the developer must not hash the original - instead the method itself is reponsible for hashing. The developer can pass in a DigestProvider to use for hashing
	 * param message        a byte array representing the message to sign 
	 * param key			      PrivateKey to sign the message
	 * param algorithm      describes the signature algorithm to use for signing
	 * digestAlgorithm      describes the digest algorithm to use for hashing
 	 * digestProvider       describes the digest provider to use for hashing

	 * @return returns the signature as a byte array
	 */
		
	public byte[] signWithDigest(Pkcs11Session session, byte[] message, Pkcs11PrivateKey key, Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm, Pkcs11DigestProvider digestProvider);

	/**
	 * verifies the signature of a unhashed (raw) byte array, so the developer must encure that it's not prehashed 
	 * param message        a byte array representing the prehashed data of the message to verify 
	 * param signature      a byte array representing the signature of the prehashed data
	 * param key			      PrivateKey to sign the prehashed data
	 * param algorithm      describes the signature algorithm to use for verifying 
	 * digestAlgorithm      describes the digest algorithm to use for verifying
	 * @return returns true/false if the signature could be verified successfully
	 */
	
	
	public boolean verify(Pkcs11Session session, byte[] data, byte[] signature, Pkcs11PublicKey key, Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm);
	
	/**
	 * verifies the signature of a prehashed byte array, so the developer is responsible for hashing the original data 
	 * param message        a byte array representing the prehashed data of the message to verify 
	 * param signature      a byte array representing the signature of the prehashed data
	 * param key			      PrivateKey to sign the prehashed data
	 * param algorithm      describes the signature algorithm to use for verifying 
	 * @return returns true/false if the signature could be verified successfully
	 */

	public boolean verify(Pkcs11Session session, byte[] preHashedData, byte[] signature, Pkcs11PublicKey key, Pkcs11SignatureAlgorithm algorithm);
	
	
	/**
	 * verifies the signature of a message  
	 * param message        a byte array representing the message to verify 
	 * param signature      a byte array representing the signature of the message 
	 * param key			      PrivateKey to sign the message
	 * param algorithm      describes the signature algorithm to use for verifying 
	 * digestAlgorithm      describes the digest algorithm to use for verifying
	 * @return returns true/false if the signature could be verified successfully
	 */
	
	public boolean verifyWithDigest(Pkcs11Session session, byte[] message, byte signature[], Pkcs11PublicKey key, Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm);
	
	/**
	 * verifies the signature of a message  
	 * param message        a byte array representing the message to verify 
	 * param signature      a byte array representing the signature of the message 
	 * param key			      PrivateKey to sign the message
	 * param algorithm      describes the signature algorithm to use for verifying 
	 * digestAlgorithm      describes the digest algorithm to use for verifying
 	 * digestProvider       describes the digest provider to use for hashing
	 * @return returns true/false if the signature could be verified successfully
	 */
	
	public boolean verifyWithDigest(Pkcs11Session session, byte[] message, byte signature[], Pkcs11PublicKey key, Pkcs11SignatureAlgorithm algorithm, Pkcs11DigestAlgorithm digestAlgorithm, Pkcs11DigestProvider digestProvider);
	
	
	/**
	 * calculates the raw digest bytes of a message using the given hash algorithm
	 * @param message         message of which to calculate the digest
	 * @param hashAlgorithm  hash algorithm to use
	 * @return digest of message or null if the hash algorithm is not available
	 */
	public byte[] calcDigest(byte[] message, String hashAlgorithm);
	
	
	/**
	 * creates an ASN.1-encoding for the given digest of a message using the given hash algorithm
	 * 
	 * @param digest          digest to use for the encoding
	 * @param hashAlgorithm   hash algorithm to use
	 * @return                digest (ASN.1-encoded) or null if algorithm is not available
	 */
	public byte[] createDigestInfo(Pkcs11Session session, byte[] digest, String hashAlgorithm);
	
	
	/**
	 * encrypts the given plaintext with the given key and given parameters
	 * @param plaintext			the message to encrypt
	 * @param key						key to encrypt
	 * @param params				contains the parameters to use for the encryption
	 * @return              Cipher result (including encrypted message, AES mode, etc.)
	 */
	public Pkcs11CipherResult encryptAes(Pkcs11Session session, byte[] plaintext, Pkcs11SecretKey key, Pkcs11AesParams params);
	
	/**
	 * encrypts the given plaintext with the given key and given parameters
	 * @param session       the session to use
	 * @param plaintext			the message to encrypt
	 * @param key						key to encrypt
	 * @param params				contains the parameters to use for the encryption
	 * @param aad           aaditional authentication data  to use for the encryption
	 * @return              Cipher result (including encrypted message, AES mode, etc.)
	 */
	public Pkcs11CipherResult encryptAes(Pkcs11Session session, byte[] plaintext, Pkcs11SecretKey key, Pkcs11AesParams params, byte[] aad);
	
	
	/**
	 * decrypts the message contained in Pkcs11CipherResult
	 * @param result        contains the message to decrypt and parameters to use  
	 * @param key           the key to use for the decryption
	 * @return              decrypted message
	 */
	public byte[] decryptAes(Pkcs11Session session, Pkcs11CipherResult result, Pkcs11SecretKey key); 
	
	/** creates a KeyService for the given session
	 * @return              Pkcs11KeyService
	 */
	public IPkcs11KeyService createKeyService();
	
	
	/**
	 * creates an EncryptionService for the given session
	 * @return              Pkcs11EncryptionService 
	 */
	public IPkcs11EncryptionService createEncryptionService();
	
	/**
	 * creates a SignatureService for the given session
	 * @param mechanism     describes the mechanism to use 
	 * @return              Pkcs11SignatureService
	 */
		public IPkcs11SignatureService createSignatureService(int mechanism);
	
	
	/**
	 * creates a DefaultKeyImportExportService for the given session
	 * @return              Pkcs11DefaultKeyImportExportService
	 */
	public Pkcs11DefaultKeyImportExportService createDefaultKeyImportExportService();
	
	/**
	 * lists all available keys for the token
	 * @return              list of Pkcs11Key
	 */
	public List<Pkcs11Key> listAllKeys(Pkcs11Session session);
	
	
	/**
	 * lists available keys for the token that correspond to the given query
	 * @param query         contains filter mechanism which keys should be searched
	 * @return              list of found keys
	 */
	public List<Pkcs11Key> listKeys(Pkcs11Session session, Pkcs11KeyQuery query);
	
	/**
	 * deletes the given key if key is not null
	 * @param key           key to delete
	 */
	public void deleteKey(Pkcs11Session session, Pkcs11Key key);
	
	/**
	 * deletes public and private key if keypair is not null
	 * @param keyPair       key pair to delete 
	 */
	public void deleteKeyPair(Pkcs11Session session, Pkcs11KeyPair keyPair);

	/**
	 * deletes public and private key 
	 * @param handlePrivateKey 			handle for private key 
	 * @param handlePublicKey 			handle for private key 
	 */
	
	public void deleteKeyPair(Pkcs11Session session, long handlePrivateKey, long handlePublicKey);

	
	/**
	 * logs off the user or SO from the give session 
	 * @param session
	 */
	void logout(Pkcs11Session session);
	
	/**
	 * terminates the given session
	 * @param session
	 */
	void closeSession(Pkcs11Session session);
	
	/**
	 * lists all available slots for the device
	 * @return            
	 */
	List<Pkcs11Slot> getSlotList();
	
	
	/**
	 * retrieves information on the current slot
	 * @return             slot info
	 */
	Pkcs11Slot getSlotInfo(long slotId);
	
	
	/**
	 * retrieves general information on the cryptoki 
	 * @return             CryptoKi information
	 */
	
	Pkcs11Info getInfo();

	
	
	/**
	 * retrieves information on the token in the current slot
	 * @return             token info
	 */
	Pkcs11TokenInfo getTokenInfo(long slotId);
	
	
  /**
   * retrieves information about the supported mechanisms
   * @return             list of all available mechanims
   */
  public List<Long> getMechanismList(Pkcs11Session session);
  
  /**
   * retrieves information about a given type
   * @param mechanismType   mechanism type to use
   * @return                information on the given mechanism type
   */
  public Pkcs11MechanismInfo getMechanismInfo(Pkcs11Session session, long mechanismType);
  
	/**
	 * checks if a given mechanism is supported
	 * @param requestedMechanism
	 * @return true if mechanism is supported, otherwise false
	 */
	public boolean isMechanismSupported(Pkcs11Session session, long requestedMechanism);  
  

	
	/**
	 * finds keypair with the given label
	 * @param label
	 * @return keypair, otherwise null
	 */
	public Pkcs11KeyPair findKeyPair(Pkcs11Session session, String label);
	
	/**
	 * gets the current KeyServcie 
	 * @return                IPkcs11KeyService
	 */
	public IPkcs11KeyService getKeyService();
	
	
	/**
	 * gets the keysize of the key given in parameter key
	 * @param key
	 * @return keysize
	 * 
	 */
	
	public long getModulusBits(Pkcs11Session session, Pkcs11Key key);
	
	/**
	 * gets the exponent of the key given in parameter key
	 * @param key
	 * @return exponent
	 * 
	 */
	
	public byte[] getExponent(Pkcs11Session session, Pkcs11Key key);
	
	/**
	 * gets the EC parameters of the key given in parameter key
	 * @param key
	 * @return EC parameters
	 * 
	 */
	
	public byte[] getEC_Params(Pkcs11Session session, Pkcs11Key key);
	
	
	/**
	 * calls C_finalize on API
	 */
	
	public void finalizeModule();
	
	
  /**
   * shuts down the api 
   * - logs out user 
   * - closes session
   * - closes connection to HSM
   */
	
  public void shutdown();

}