package de.rziegaus.pkcs11.coreapi;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import de.rziegaus.pkcs11.common.Pkcs11Layouts;
import de.rziegaus.pkcs11.common.Pkcs11ReturnCode;
import de.rziegaus.pkcs11.exception.Pkcs11Exception;


public final class Pkcs11AttributeLinux implements IPkcs11Attribute
{
	public static final StructLayout LAYOUT = MemoryLayout.structLayout(JAVA_LONG.withName("type"),
	    ADDRESS.withName("pValue"), JAVA_LONG.withName("ulValueLen"));

	public static final VarHandle TYPE_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("type"));
	public static final VarHandle PVALUE_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("pValue"));
	public static final VarHandle LENGTH_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulValueLen"));
	private static Logger logger = LogManager.getLogger(Pkcs11AttributeLinux.class);
	private final long type;
	private final byte[] value;

	public Pkcs11AttributeLinux(long type, byte[] value)
	{
		this.type = type;
		this.value = value;
	}

	public Pkcs11AttributeLinux(long type, long longValue)
	{
		this.type = type;

		int ckUlongSize = (int) Pkcs11Layouts.CK_ULONG.byteSize();
		byte[] bytes = new byte[ckUlongSize];

		try (Arena arena = Arena.ofConfined())
		{
			MemorySegment seg = arena.allocate(ckUlongSize);
			if (Pkcs11Layouts.IS_WINDOWS)
			{
				seg.set(ValueLayout.JAVA_INT, 0, (int) longValue);
			}
			else
			{
				seg.set(ValueLayout.JAVA_LONG, 0, longValue);
			}
			MemorySegment byteArraySeg = MemorySegment.ofArray(bytes);
			byteArraySeg.copyFrom(seg);
		}
		this.value = bytes;
	}
	

	
	public Pkcs11AttributeLinux(long type, long longValue,  int x)
	{
		this.type = type;
		this.value = ByteBuffer.allocate(Long.BYTES).putLong(longValue).array();
	}
	
	public Pkcs11AttributeLinux(long type, String strValue) 
	{
    this.type = type;
    this.value = strValue.getBytes(StandardCharsets.UTF_8);
  }	

	public Pkcs11AttributeLinux(long type, boolean boolValue)
	{
		this.type = type;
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

		TYPE_HANDLE.set(segment, 0L, type);
		PVALUE_HANDLE.set(segment, 0L, valueSegment);
		
		if (Pkcs11Layouts.IS_WINDOWS) 
		{
	    LENGTH_HANDLE.set(segment, 0L, (int) value.length); // 4 Byte
	  } 
		else 
	  {
	    LENGTH_HANDLE.set(segment, 0L, (long) value.length); // 8 Byte
	  }		
		return segment;
	}

	public static Pkcs11AttributeLinux fromUtf8String(long type, String str)
	{
		return new Pkcs11AttributeLinux(type, str.getBytes(StandardCharsets.UTF_8));
	}

	public static Pkcs11AttributeLinux fromLong(long type, long valueLong)
	{
		ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES).order(ByteOrder.nativeOrder());
		buffer.putLong(valueLong).flip();
		byte[] bytes = new byte[Long.BYTES];
		buffer.get(bytes);
		return new Pkcs11AttributeLinux(type, bytes);
	}

	public static IPkcs11Attribute fromBoolean(long type, boolean  value)
	{
		return new Pkcs11AttributeLinux(type, value);
	}

	
	public static Pkcs11AttributeLinux fromByteArray(long type, byte[] bytes)
	{
		return new Pkcs11AttributeLinux(type, bytes);
	}

	
	public static MemorySegment createAttribute(Arena arena, long attributeType, MemorySegment valueSegment, long length)
	{
		MemorySegment attrWithBuffer = arena.allocate(LAYOUT.byteSize());
		TYPE_HANDLE.set(attrWithBuffer, 0L, attributeType);
		PVALUE_HANDLE.set(attrWithBuffer, 0L, valueSegment);
		LENGTH_HANDLE.set(attrWithBuffer, 0L, length);
		return attrWithBuffer;
	}
	
	
	public static MemorySegment toTemplate(Arena arena, IPkcs11Attribute... attributes)
	{
		long attributeSize = Pkcs11AttributeLinux.LAYOUT.byteSize();
		long totalSize = attributes.length * attributeSize;
		MemorySegment templateArray = arena.allocate(totalSize);

		for (int i = 0; i < attributes.length; i++)
		{
			MemorySegment attributeSegment = attributes[i].toMemorySegment(arena);
			templateArray.asSlice(i * Pkcs11AttributeLinux.LAYOUT.byteSize(), Pkcs11AttributeLinux.LAYOUT.byteSize())
			    .copyFrom(attributeSegment);
		}
		return templateArray;
	}

	public static MemorySegment toTemplate(Arena arena, List<IPkcs11Attribute> attributes)
	{
		long attributeSize = Pkcs11AttributeLinux.LAYOUT.byteSize();
		long totalSize = attributes.size() * attributeSize;

		MemorySegment templateArray = arena.allocate(totalSize);

		for (int i = 0; i < attributes.size(); i++)
		{
			MemorySegment attributeSegment = attributes.get(i).toMemorySegment(arena);
			MemorySegment slice = templateArray.asSlice(i * attributeSize, attributeSize);
			slice.copyFrom(attributeSegment);
		}

		return templateArray;
	}

	

	public static IPkcs11Attribute readAttribute(Arena arena, IPkcs11NativeApi nativeApi, long sessionId,
	    long objectHandle, long attrType)
	{

		MemorySegment attrSegment = arena.allocate(LAYOUT);
		TYPE_HANDLE.set(attrSegment, 0L, attrType);
		PVALUE_HANDLE.set(attrSegment, 0L, MemorySegment.NULL);
		LENGTH_HANDLE.set(attrSegment, 0L, 0L);

    // query length
		try
		{
		  nativeApi.getAttributeValue(sessionId, objectHandle, attrSegment, 1L);
			long length = (long) LENGTH_HANDLE.get(attrSegment, 0L);
			if (length <= 0)
			{
				return null;
			}
	    // allocate memory for value
			MemorySegment valueSegment = arena.allocate(JAVA_BYTE, length);
			PVALUE_HANDLE.set(attrSegment, 0L, valueSegment);
			LENGTH_HANDLE.set(attrSegment, 0L, length);

	    // get attribute value
			nativeApi.getAttributeValue(sessionId, objectHandle, attrSegment, 1L);
			byte[] value = valueSegment.asSlice(0, length).toArray(JAVA_BYTE);
			return new Pkcs11AttributeLinux(attrType, value);
		}
		catch (Pkcs11Exception e)
		{
			long rv = e.getRc();
			Pkcs11ReturnCode rc = Pkcs11ReturnCode.lookup(rv);
			if (rc == Pkcs11ReturnCode.CKR_ATTRIBUTE_TYPE_INVALID)
			{
	      // attribute does not exist
				logger.info("Attribute " + attrType + " can not be read");
				
				return null;
			}
			else
			{
				throw new Pkcs11Exception("C_GetAttributeValue failed with " + rc.name());
			}
		}
	}	
	
		
	@Override
	public long getType()
	{
		return type;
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

	@Override
	public long asLong()
	{
		if (value.length == 8)
		{
			ByteBuffer buffer = ByteBuffer.wrap(value).order(ByteOrder.nativeOrder());
			return buffer.getLong();
		}
		else if (value.length == 4)
		{
			ByteBuffer buffer = ByteBuffer.wrap(value).order(ByteOrder.nativeOrder());
			return Integer.toUnsignedLong(buffer.getInt());
		}
		else
		{
			throw new IllegalStateException("Cannot convert value of length " + value.length + " to long");
		}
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

		// max 8 Bytes → can be interpreted as a long value
		if (value.length <= 8)
		{
			long result = 0;
			for (int i = 0; i < value.length; i++)
			{
				result <<= 8;
				result |= (value[i] & 0xFF);
			}
			return Long.toUnsignedString(result);
		}

		// fallback for any other length 
		StringBuilder sb = new StringBuilder();
		for (byte b : value)
		{
			sb.append((b & 0xFF)).append(" ");
		}
		return sb.toString().trim();
	}

	public static long getLayoutSize() 
	{
    return LAYOUT.byteSize();
	}
	
}
