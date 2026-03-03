package de.rziegaus.pkcs11.common;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import de.rziegaus.pkcs11.utils.Pkcs11Utils;

public final class Pkcs11Types
{
	private static final boolean IS_WINDOWS = Pkcs11Utils.isWindows();


	private Pkcs11Types()
	{
	}

	/**
	 * CK_ULONG layout (platform dependent) Windows (LLP64): 32 bit Linux/macOS
	 * (LP64): 64 bit
	 */
	public static final ValueLayout JAVA_CK_ULONG = IS_WINDOWS ? ValueLayout.JAVA_INT : ValueLayout.JAVA_LONG;

	/**
	 * CK_BBOOL is always 1 byte
	 */
	public static final ValueLayout.OfByte JAVA_CK_BBOOL = ValueLayout.JAVA_BYTE;

	/**
	 * Read CK_ULONG as Java long (platform independent)
	 */
	public static long getULong(MemorySegment segment, long offset)
	{
		if (IS_WINDOWS)
		{
			int value = segment.get(ValueLayout.JAVA_INT, offset);
			return Integer.toUnsignedLong(value);
		}
		else
		{
			return segment.get(ValueLayout.JAVA_LONG, offset);
		}
	}

	/**
	 * Write CK_ULONG from Java long (platform independent)
	 */
	public static void setULong(MemorySegment segment, long offset, long value)
	{
		if (IS_WINDOWS)
		{
			segment.set(ValueLayout.JAVA_INT, offset, (int) value);
		}
		else
		{
			segment.set(ValueLayout.JAVA_LONG, offset, value);
		}
	}

	/**
	 * Size of CK_ULONG in bytes
	 */
	public static long sizeofCK_ULONG()
	{
		return IS_WINDOWS ? Integer.BYTES : Long.BYTES;
	}
}
