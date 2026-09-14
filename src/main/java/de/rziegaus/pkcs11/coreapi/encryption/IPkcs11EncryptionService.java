package de.rziegaus.pkcs11.coreapi.encryption;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;
import de.rziegaus.pkcs11.key.Pkcs11SecretKey;

public interface IPkcs11EncryptionService 
{
  public void    encryptInit(Pkcs11Session session, Pkcs11SecretKey key, Pkcs11AesParams params);
  public byte [] encrypt(Pkcs11Session session, byte [] plainText);
  public byte [] encryptUpdate(Pkcs11Session session, byte [] plainTextPart);
  public byte [] encryptFinal(Pkcs11Session session, byte [] encryptedData);

  public void    decryptInit(Pkcs11Session session, Pkcs11SecretKey key, Pkcs11AesParams params);
  public byte [] decrypt(Pkcs11Session session, byte [] encryptedText);
  public byte [] decryptUpdate(Pkcs11Session session, byte [] encryptedTextPart);
  public byte [] decryptFinal(Pkcs11Session session, byte [] plainText);
}
