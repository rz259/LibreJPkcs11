package de.rziegaus.pkcs11.utils;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

public class Pkcs11FFM_Helper
{
	public static MemorySegment allocateArray(Arena arena, byte[] bytes)
	{
		MemorySegment segment = arena.allocate(bytes.length);
		segment.copyFrom(MemorySegment.ofArray(bytes));
		return segment;
	}

	public static MemorySegment allocateArray(Arena arena, int size)
	{
		MemorySegment segment = arena.allocate(size);
		return segment;
	}

	public static MemorySegment allocateUTF8String(Arena arena, String value)
	{
		byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
		MemorySegment segment = arena.allocate(bytes.length);
		segment.copyFrom(MemorySegment.ofArray(bytes));
		return segment;
	}

	public static byte[] memorySegmentToArray(MemorySegment seg, long len)
	{
		byte[] data = new byte[(int) len];
		MemorySegment slice = seg.asSlice(0, len);
		slice.asByteBuffer().get(data);
		return data;
	}

	public static String hexDump(MemorySegment segment)
	{
		StringBuilder sb = new StringBuilder();
		long size = segment.byteSize();

		for (long i = 0; i < size; i++)
		{
			byte b = segment.get(ValueLayout.JAVA_BYTE, i);
			sb.append(String.format("%02X ", b));

			if ((i + 1) % 16 == 0)
			{
				sb.append("\n");
			}
		}

		return sb.toString();
	}
}
