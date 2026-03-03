package de.rziegaus.pkcs11.common;

import static java.lang.foreign.ValueLayout.*;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.ValueLayout;

import de.rziegaus.pkcs11.utils.Pkcs11Utils;

public final class Pkcs11Layouts
{
	private Pkcs11Layouts()
	{
	}

	// CK_ULONG means in PKCS#11 "unsigned long".
	// In Linux (LP64) -> 64 bit, in Windows (LLP64) -> 32 bit.
	public static final boolean IS_WINDOWS = Pkcs11Utils.isWindows();

	public static final ValueLayout.OfInt CK_ULONG32 = JAVA_INT.withName("CK_ULONG");
	public static final ValueLayout.OfLong CK_ULONG64 = JAVA_LONG.withName("CK_ULONG");
  public static final MemoryLayout CK_OBJECT_PTR = ValueLayout.ADDRESS;
	

	public static final MemoryLayout CK_ULONG = IS_WINDOWS ? CK_ULONG32 : CK_ULONG64;

	public static Object toCkUlongValue(long v)
	{
		// VarHandle expects int or long, depending on layout 
		return IS_WINDOWS ? Integer.valueOf((int) v) : Long.valueOf(v);
	}
}
