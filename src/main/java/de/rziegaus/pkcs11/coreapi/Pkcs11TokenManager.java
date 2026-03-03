package de.rziegaus.pkcs11.coreapi;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

import de.rziegaus.pkcs11.utils.Pkcs11FFM_Helper;

public class Pkcs11TokenManager implements IPkcs11TokenManager
{
	private final IPkcs11NativeApi nativeApi;

	public Pkcs11TokenManager(IPkcs11NativeApi nativeApi)
	{
		this.nativeApi = nativeApi;
	}

	@Override
	public void initToken(long slotId, byte [] soPin, String label)
	{
		int length = 32;
		
		if (label.length() > 32)
		{
			label = label.substring(0, length);
		}
		
		String paddedLabel = String.format("%-" + length + "s", label);

		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment soPinSegment = Pkcs11FFM_Helper.allocateArray(arena, soPin);
			MemorySegment labelSegment = Pkcs11FFM_Helper.allocateUTF8String(arena, paddedLabel);
			nativeApi.initToken(slotId, soPinSegment, labelSegment);
		}
	}

	@Override
	public void initUserPin(long sessionId, byte [] newPin)
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment newPinSegment = Pkcs11FFM_Helper.allocateArray(arena, newPin);
			nativeApi.initPIN(sessionId, newPinSegment);
		}
	}

	@Override
	public void changePin(long sessionId, byte [] oldPin, byte [] newPin)
	{
		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment oldPinSegment = Pkcs11FFM_Helper.allocateArray(arena, oldPin);
			MemorySegment newPinSegment = Pkcs11FFM_Helper.allocateArray(arena, newPin);
			nativeApi.setPIN(sessionId, oldPinSegment, newPinSegment);
		}
	}
}
