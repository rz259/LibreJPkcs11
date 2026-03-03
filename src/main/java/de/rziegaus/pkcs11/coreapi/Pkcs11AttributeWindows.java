package de.rziegaus.pkcs11.coreapi;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import de.rziegaus.pkcs11.common.Pkcs11Layouts;
import de.rziegaus.pkcs11.common.Pkcs11ReturnCode;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;

public final class Pkcs11AttributeWindows implements IPkcs11Attribute
{
	public static final StructLayout LAYOUT = MemoryLayout.structLayout(
			Pkcs11Layouts.CK_ULONG32.withName("type"),
		  MemoryLayout.sequenceLayout(4, JAVA_BYTE).withName("pad1"), 
	    ADDRESS.withName("pValue").withByteAlignment(8), 
	    Pkcs11Layouts.CK_ULONG32.withName("ulValueLen"),
		  MemoryLayout.sequenceLayout(4, JAVA_BYTE).withName("pad2") 
	    ).withByteAlignment(8);

	public static final VarHandle TYPE_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("type"));
	public static final VarHandle PVALUE_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("pValue"));
	public static final VarHandle LENGTH_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulValueLen"));
	private final int type;
	private final byte[] value;

	public Pkcs11AttributeWindows(long type, byte[] value)
	{
		this.type = (int) type;
		this.value = value;
	}

	public Pkcs11AttributeWindows(long type, long longValue)
	{
		this.type = (int) type;
		this.value = ByteBuffer.allocate(4).order(ByteOrder.nativeOrder()).putInt((int) longValue).array();
	}

	public Pkcs11AttributeWindows(long type, String strValue)
	{
		this.type = (int) type;
		this.value = strValue.getBytes(StandardCharsets.UTF_8);
	}

	public Pkcs11AttributeWindows(long type, boolean boolValue)
	{
		this.type = (int) type;
		this.value = new byte[]
		{ (byte) (boolValue ? 1 : 0) };
	}

	@Override
	public MemorySegment toMemorySegment(Arena arena)
	{
		MemorySegment segment = arena.allocate(LAYOUT);
		MemorySegment valueSegment = (value.length > 0) ? arena.allocate(JAVA_BYTE, value.length) : MemorySegment.NULL;
		if (value.length > 0)
		{
			valueSegment.copyFrom(MemorySegment.ofArray(value));
		}

		TYPE_HANDLE.set(segment, 0L, (int) type);
		PVALUE_HANDLE.set(segment, 0L, valueSegment);
		LENGTH_HANDLE.set(segment, 0L, (int) value.length);
		return segment;
	}

	@Override
	public int asInt()
	{
		if (value.length >= 4)
		{
			ByteBuffer buffer = ByteBuffer.wrap(value).order(ByteOrder.nativeOrder());
			return buffer.getInt();
		}
		else
		{
			throw new IllegalStateException("Cannot convert value of length " + value.length + " to int");
		}
	}

	@Override
	public long asLong()
	{
		return Integer.toUnsignedLong(asInt());
	}

	@Override
	public String asString()
	{
		return new String(value, StandardCharsets.UTF_8);
	}

	@Override
	public byte[] asBytes()
	{
		return value;
	}

	@Override
	public String asHex()
	{
		StringBuilder sb = new StringBuilder("0x");
		for (byte b : value)
		{
			sb.append(String.format("%02X", b));
		}
		return sb.toString();
	}

	@Override
	public String asDecimalString()
	{
		if (value.length == 0)
			return "0";
		long result = asLong();
		return Long.toUnsignedString(result);
	}

	@Override
	public long getType()
	{
		return type;
	}

	// --- factory-methods ---

	public static IPkcs11Attribute fromLong(long type, long valueLong)
	{
		return new Pkcs11AttributeWindows(type, valueLong);
	}

	public static IPkcs11Attribute fromBoolean(long type, boolean value)
	{
		return new Pkcs11AttributeWindows(type, value);
	}

	public static IPkcs11Attribute fromUtf8String(long type, String str)
	{
		return new Pkcs11AttributeWindows(type, str);
	}

	public static IPkcs11Attribute fromByteArray(long type, byte[] bytes)
	{
		return new Pkcs11AttributeWindows(type, bytes);
	}

	public static MemorySegment createAttribute(Arena arena, long attributeType, MemorySegment valueSegment, long length)
	{
		MemorySegment attrWithBuffer = arena.allocate(LAYOUT);
		TYPE_HANDLE.set(attrWithBuffer, 0L, attributeType);
		PVALUE_HANDLE.set(attrWithBuffer, 0L, valueSegment);
		LENGTH_HANDLE.set(attrWithBuffer, 0L, length);
		return attrWithBuffer;
	}
	
	
	public static IPkcs11Attribute readAttribute(Arena arena, IPkcs11NativeApi nativeApi, long sessionId,
	    long objectHandle, long attrType)
	{

		MemorySegment attrSegment = arena.allocate(LAYOUT);
		TYPE_HANDLE.set(attrSegment, 0L, (int) attrType);
		PVALUE_HANDLE.set(attrSegment, 0L, MemorySegment.NULL);
		LENGTH_HANDLE.set(attrSegment, 0L, 0);

		try
		{
  		nativeApi.getAttributeValue(sessionId, objectHandle, attrSegment, 1L);
  		int length = (int) LENGTH_HANDLE.get(attrSegment, 0L);
  		if (length <= 0)
  		{
  			return null;
  		}
  		MemorySegment valueSegment = arena.allocate(JAVA_BYTE, length);
  		PVALUE_HANDLE.set(attrSegment, 0L, valueSegment);
  		LENGTH_HANDLE.set(attrSegment, 0L, length);
  		nativeApi.getAttributeValue(sessionId, objectHandle, attrSegment, 1L);
  		byte[] value = valueSegment.asSlice(0, length).toArray(JAVA_BYTE);
  		return new Pkcs11AttributeWindows(attrType, value);
		}
		catch (Pkcs11Exception e)
		{
			long rv = e.getRc();
	    Pkcs11ReturnCode rc = Pkcs11ReturnCode.lookup(rv);
			if (rc != Pkcs11ReturnCode.CKR_OK)
			{ 
				throw new Pkcs11Exception("C_GetAttributeValue failed with " + rc.name());
			}
			else 
			{
				throw e;
			}
		}

	}

	public static MemorySegment toTemplate(Arena arena, IPkcs11Attribute... attributes)
	{
		long attributeSize = LAYOUT.byteSize();
		long totalSize = attributes.length * attributeSize;
		MemorySegment templateArray = arena.allocate(totalSize);
		for (int i = 0; i < attributes.length; i++)
		{
			MemorySegment segment = attributes[i].toMemorySegment(arena);
			templateArray.asSlice(i * attributeSize, attributeSize).copyFrom(segment);
		}
		return templateArray;
	}

	public static MemorySegment toTemplate(Arena arena, List<IPkcs11Attribute> attributes)
	{
		long attributeSize = LAYOUT.byteSize();
		long totalSize = attributes.size() * attributeSize;
		MemorySegment templateArray = arena.allocate(totalSize);
		
		for (int i = 0; i < attributes.size(); i++)
		{
			MemorySegment segment = attributes.get(i).toMemorySegment(arena);
			templateArray.asSlice(i * attributeSize, attributeSize).copyFrom(segment);
		}
		return templateArray;
	}

	
	@Override
	public byte[] getValue()
	{
		return value;
	}
	
	public static long getLength(MemorySegment attributeSegment) 
	{
    return (long) LENGTH_HANDLE.get(attributeSegment, 0L);
  }

	public static long getLayoutSize() 
	{
    return LAYOUT.byteSize();
	}
	
}
