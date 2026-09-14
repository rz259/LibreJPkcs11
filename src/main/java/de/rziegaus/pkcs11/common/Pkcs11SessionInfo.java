package de.rziegaus.pkcs11.common;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.GroupLayout;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.VarHandle;

public class Pkcs11SessionInfo
{
	// MemoryLayout für FFM
	public static final GroupLayout LAYOUT = MemoryLayout.structLayout(JAVA_LONG.withName("slotId"), // CK_SLOT_ID
	    JAVA_LONG.withName("state"), // CK_STATE
	    JAVA_LONG.withName("flags"), // CK_FLAGS
	    JAVA_LONG.withName("handle") // CK_SESSION_HANDLE
	);

	private final long slotId;
	private final long state;
	private final long flags;
	private final long handle;

	public Pkcs11SessionInfo(long slotId, long state, long flags, long handle)
	{
		this.slotId = slotId;
		this.state = state;
		this.flags = flags;
		this.handle = handle;
	}

	public Pkcs11SessionInfo(MemorySegment seg)
	{
		VarHandle SLOT_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("slotId"));
		VarHandle STATE_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("state"));
		VarHandle FLAGS_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("flags"));
		VarHandle HANDLE_HANDLE = LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("handle"));

		this.slotId = (long) SLOT_HANDLE.get(seg);
		this.state = (long) STATE_HANDLE.get(seg);
		this.flags = (long) FLAGS_HANDLE.get(seg);
		this.handle = (long) HANDLE_HANDLE.get(seg);
	}
	
	public long getSlotId()
	{
		return slotId;
	}

	public long getState()
	{
		return state;
	}

	public long getFlags()
	{
		return flags;
	}

	public long getHandle()
	{
		return handle;
	}

	// Hilfsmethode zum Lesen aus MemorySegment
	public static Pkcs11SessionInfo fromMemorySegment(MemorySegment seg)
	{
		VarHandle SLOT_HANDLE = LAYOUT.varHandle(groupElement("slotId"));
		VarHandle STATE_HANDLE = LAYOUT.varHandle(groupElement("state"));
		VarHandle FLAGS_HANDLE = LAYOUT.varHandle(groupElement("flags"));
		VarHandle HANDLE_HANDLE = LAYOUT.varHandle(groupElement("handle"));

		return new Pkcs11SessionInfo((long) SLOT_HANDLE.get(seg), (long) STATE_HANDLE.get(seg),
		    (long) FLAGS_HANDLE.get(seg), (long) HANDLE_HANDLE.get(seg));
	}
}