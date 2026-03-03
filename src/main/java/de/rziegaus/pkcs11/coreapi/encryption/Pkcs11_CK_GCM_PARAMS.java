package de.rziegaus.pkcs11.coreapi.encryption;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.VarHandle;

import de.rziegaus.pkcs11.common.Pkcs11Layouts;

final class Pkcs11_CK_GCM_PARAMS
{

	// ---------- LAYOUT ----------
	public static final StructLayout LAYOUT = MemoryLayout.structLayout(ADDRESS.withName("pIv"),
	    Pkcs11Layouts.CK_ULONG.withName("ulIvLen"), Pkcs11Layouts.CK_ULONG.withName("ulIvBits"), ADDRESS.withName("pAAD"),
	    Pkcs11Layouts.CK_ULONG.withName("ulAADLen"), Pkcs11Layouts.CK_ULONG.withName("ulTagBits"));

	public static final VarHandle P_IV = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("pIv"));
	public static final VarHandle UL_IV_LEN = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulIvLen"));
	public static final VarHandle UL_IV_BITS = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulIvBits"));
	public static final VarHandle P_AAD = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("pAAD"));
	public static final VarHandle UL_AAD_LEN = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulAADLen"));
	public static final VarHandle UL_TAGBITS = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("ulTagBits"));

	public  byte[] iv;
	public  Long ivBits; 
	public  byte[] aad;
	public  long tagBits; 

	public Pkcs11_CK_GCM_PARAMS()
	{
	}

	public Pkcs11_CK_GCM_PARAMS(byte[] iv, byte[] aad, long tagBits)
	{
		this.iv = iv != null ? iv.clone() : null;
		this.aad = aad != null ? aad.clone() : null;
		this.tagBits = tagBits;
	}

	// ---------- fluent setter ----------
	public Pkcs11_CK_GCM_PARAMS iv(byte[] iv)
	{
		this.iv = iv != null ? iv.clone() : null;
		return this;
	}

	public Pkcs11_CK_GCM_PARAMS ivBits(long ivBits)
	{
		this.ivBits = ivBits;
		return this;
	}

	public Pkcs11_CK_GCM_PARAMS aad(byte[] aad)
	{
		this.aad = aad != null ? aad.clone() : null;
		return this;
	}

	public Pkcs11_CK_GCM_PARAMS tagBits(long tagBits)
	{
		this.tagBits = tagBits;
		return this;
	}

	public byte[] iv()
	{
		return iv != null ? iv.clone() : null;
	}

	public Long ivBits()
	{
		return ivBits;
	}

	public byte[] aad()
	{
		return aad != null ? aad.clone() : null;
	}

	public long tagBits()
	{
		return tagBits;
	}

	public MemorySegment toSegment(Arena arena)
	{
		MemorySegment seg = arena.allocate(LAYOUT);

		// IV
		MemorySegment ivSeg = (iv != null && iv.length > 0) ? arena.allocate(JAVA_BYTE, iv.length) : MemorySegment.NULL;
		if (ivSeg != MemorySegment.NULL)
		{
			ivSeg.copyFrom(MemorySegment.ofArray(iv));
			P_IV.set(seg, 0L, ivSeg);
			UL_IV_LEN.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(iv.length));
			long bits = (ivBits != null) ? ivBits.longValue() : (long) iv.length * 8L;
			UL_IV_BITS.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(bits));
		}
		else
		{
			P_IV.set(seg, 0L, MemorySegment.NULL);
			UL_IV_LEN.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(0));
			UL_IV_BITS.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(0));
		}

		// AAD
		MemorySegment aadSeg = (aad != null && aad.length > 0) ? arena.allocate(JAVA_BYTE, aad.length) : MemorySegment.NULL;
		if (aadSeg != MemorySegment.NULL)
		{
			aadSeg.copyFrom(MemorySegment.ofArray(aad));
			P_AAD.set(seg, 0L, aadSeg);
			UL_AAD_LEN.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(aad.length));
		}
		else
		{
			P_AAD.set(seg, 0L, MemorySegment.NULL);
			UL_AAD_LEN.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(0));
		}

		// Tag-Bits
		UL_TAGBITS.set(seg, 0L, Pkcs11Layouts.toCkUlongValue(tagBits));

		return seg;
	}

	public static MemorySegment create(Arena arena, byte[] iv, byte[] aad, long tagBits)
	{
		return new Pkcs11_CK_GCM_PARAMS(iv, aad, tagBits).toSegment(arena);
	}
}
