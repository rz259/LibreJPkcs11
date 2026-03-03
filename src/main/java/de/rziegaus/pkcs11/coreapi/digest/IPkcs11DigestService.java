package de.rziegaus.pkcs11.coreapi.digest;

public interface IPkcs11DigestService
{
  public void    digestInit();
  public byte [] digest(byte [] message);
  public void    digestUpdate(byte [] messagePart);
  public byte [] digestFinal();
}
