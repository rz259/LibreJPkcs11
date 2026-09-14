package de.rziegaus.pkcs11.coreapi.digest;

import de.rziegaus.pkcs11.coreapi.Pkcs11Session;

public interface IPkcs11DigestService
{
  public void    digestInit(Pkcs11Session session);
  public byte [] digest(Pkcs11Session session, byte [] message);
  public void    digestUpdate(Pkcs11Session session, byte [] messagePart);
  public byte [] digestFinal(Pkcs11Session session);
}
