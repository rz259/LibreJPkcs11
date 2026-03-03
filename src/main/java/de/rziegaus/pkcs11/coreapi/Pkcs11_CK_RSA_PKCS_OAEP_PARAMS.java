package de.rziegaus.pkcs11.coreapi;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.VarHandle;

final class Pkcs11_CK_RSA_PKCS_OAEP_PARAMS
{
	
	public static final GroupLayout LAYOUT = MemoryLayout.structLayout(
			JAVA_LONG.withName("hashAlg"), // CK_MECHANISM_TYPE CK_ULONG
	    JAVA_LONG.withName("mgf"), // CK_RSA_PKCS_MGF_TYPE
	    JAVA_LONG.withName("source"), // CK_RSA_PKCS_OAEP_SOURCE_TYPE
	    ADDRESS.withName("pSourceData"), // CK_VOID_PTR
	    JAVA_LONG.withName("ulSourceDataLen") // CK_ULONG
	);

	private final MemorySegment segment;

	public Pkcs11_CK_RSA_PKCS_OAEP_PARAMS(MemorySegment segment)
	{
		this.segment = segment;
	}

	public static Pkcs11_CK_RSA_PKCS_OAEP_PARAMS allocate(Arena arena)
	{
		return new Pkcs11_CK_RSA_PKCS_OAEP_PARAMS(arena.allocate(LAYOUT));
	}

	public MemorySegment segment()
	{
		return segment;
	}

	// ------------------------------
	// VarHandles for getter/setter
	// ------------------------------
	private static final VarHandle hashAlgVH = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("hashAlg"));
	private static final VarHandle mgfVH = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("mgf"));
	private static final VarHandle sourceVH = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("source"));
	private static final VarHandle pSourceDataVH = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("pSourceData"));
	private static final VarHandle ulSourceDataLenVH = LAYOUT
	    .varHandle(MemoryLayout.PathElement.groupElement("ulSourceDataLen"));

	public void setHashAlg(long value)
	{
		hashAlgVH.set(segment, value);
	}

	public void setMgf(long value)
	{
		mgfVH.set(segment, value);
	}

	public void setSource(long value)
	{
		sourceVH.set(segment, value);
	}

	public void setSourceData(MemorySegment data)
	{
		pSourceDataVH.set(segment, data);
	}

	public void setSourceDataLen(long len)
	{
		ulSourceDataLenVH.set(segment, len);
	}

	public long getHashAlg()
	{
		return (long) hashAlgVH.get(segment);
	}

	public long getMgf()
	{
		return (long) mgfVH.get(segment);
	}

	public long getSource()
	{
		return (long) sourceVH.get(segment);
	}

	public MemorySegment getSourceData()
	{
		return (MemorySegment) pSourceDataVH.get(segment);
	}

	public long getSourceDataLen()
	{
		return (long) ulSourceDataLenVH.get(segment);
	}
}
