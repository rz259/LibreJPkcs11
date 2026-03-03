package de.rziegaus.pkcs11.coreapi;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

public interface IPkcs11Attribute
{
	MemorySegment toMemorySegment(Arena arena);
	long getType();
	byte[] getValue();
	long asLong();
	int asInt();
	String asString();
	byte[] asBytes();
	String asHex();
	String asDecimalString();
}