package de.rziegaus.pkcs11.coreapi;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.VarHandle;

import de.rziegaus.pkcs11.common.Pkcs11Constants;
import de.rziegaus.pkcs11.coreapi.transport.Pkcs11RsaOaepParams;

public final class Pkcs11Mechanism
{

	private static final MemoryLayout LAYOUT = MemoryLayout.structLayout(ValueLayout.JAVA_LONG.withName("mechanism"),
	    ValueLayout.ADDRESS.withName("pParameter"), ValueLayout.JAVA_LONG.withName("ulParameterLen"));

	private static final VarHandle MECHANISM_HANDLE = LAYOUT
	    .varHandle(MemoryLayout.PathElement.groupElement("mechanism"));
	private static final VarHandle PARAMETER_HANDLE = LAYOUT
	    .varHandle(MemoryLayout.PathElement.groupElement("pParameter"));
	private static final VarHandle PARAMETER_LEN_HANDLE = LAYOUT
	    .varHandle(MemoryLayout.PathElement.groupElement("ulParameterLen"));

	private final MemorySegment segment;

	private Pkcs11Mechanism(MemorySegment segment)
	{
		this.segment = segment;
	}

	public static Pkcs11Mechanism create(long mechanismType, MemorySegment parameter, long parameterLen, Arena arena)
	{
		MemorySegment segment = arena.allocate(LAYOUT);
		MECHANISM_HANDLE.set(segment, 0L, mechanismType);
		PARAMETER_HANDLE.set(segment, 0L, parameter != null ? parameter : MemorySegment.NULL);
		PARAMETER_LEN_HANDLE.set(segment, 0L, parameterLen);
		return new Pkcs11Mechanism(segment);
	}

	public MemorySegment segment()
	{
		return segment;
	}

	public static Pkcs11Mechanism createRsaOaepSha256(Pkcs11RsaOaepParams oaep, Arena arena)
	{
		// prepare label 
		byte[] label = (oaep.label != null) ? oaep.label : new byte[0];

		MemorySegment sourceData = arena.allocate(label.length);
		if (label.length > 0)
		{
			sourceData.copyFrom(MemorySegment.ofArray(label));
		}

		// fill native strukture
		Pkcs11_CK_RSA_PKCS_OAEP_PARAMS params = Pkcs11_CK_RSA_PKCS_OAEP_PARAMS.allocate(arena);
    params.setHashAlg(oaep.hashAlg);                     // CKM_SHA256
    params.setMgf(oaep.mgf);                             // CKG_MGF1_SHA256
    params.setSource(Pkcs11Constants.CKZ_DATA_SPECIFIED);// 0x00000001
    params.setSourceData(sourceData);                    // label or null
    params.setSourceDataLen(label.length);

    return Pkcs11Mechanism.create(
        (long) Pkcs11Constants.CKM_RSA_PKCS_OAEP,
        params.segment(),
        Pkcs11_CK_RSA_PKCS_OAEP_PARAMS.LAYOUT.byteSize(),
        arena
    );	
    }

	public static Pkcs11Mechanism createAesKeyGen(Arena arena)
	{
		Pkcs11Mechanism mechanism = Pkcs11Mechanism.create(Pkcs11Constants.CKM_AES_KEY_GEN, MemorySegment.NULL, 0, arena);
		return mechanism;
	}}
