package de.rziegaus.pkcs11.coreapi;

public interface IPkcs11TokenManager
{
	void initToken(long slotId, byte []  soPin, String label);
	void initUserPin(long  sessionId, byte[]  newPin);
	void changePin(long sessionId, byte [] oldPin, byte [] newPin);
}