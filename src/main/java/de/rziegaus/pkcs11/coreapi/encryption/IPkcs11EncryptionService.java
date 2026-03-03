package de.rziegaus.pkcs11.coreapi.encryption;

import de.rziegaus.pkcs11.key.Pkcs11SecretKey;

public interface IPkcs11EncryptionService 
{
  public void    encryptInit(Pkcs11SecretKey key, Pkcs11AesParams params);
  public byte [] encrypt(byte [] plainText);
  public byte [] encryptUpdate(byte [] plainTextPart);
  public byte [] encryptFinal(byte [] encryptedData);

  public void    decryptInit(Pkcs11SecretKey key, Pkcs11AesParams params);
  public byte [] decrypt(byte [] encryptedText);
  public byte [] decryptUpdate(byte [] encryptedTextPart);
  public byte [] decryptFinal(byte [] plainText);
}
