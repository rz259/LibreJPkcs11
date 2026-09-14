package de.rziegaus.pkcs11.coreapi;

import de.rziegaus.pkcs11.common.Pkcs11Enums.SessionFlag;
import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;

public class Pkcs11Session implements AutoCloseable 
{
	private final IPkcs11CoreApi coreApi;
	private final long sessionHandle;
	private final long slotId;
	private boolean authenticated = false;
	private boolean closed = false;

	
	private Pkcs11Session(IPkcs11CoreApi coreApi, long sessionHandle, long slotId) 
	{
    this.coreApi   = coreApi;
    this.sessionHandle = sessionHandle;
    this.slotId = slotId;
    setAuthenticated(true);
    closed = false;
  }

	public static Pkcs11Session openAndLogin(IPkcs11CoreApi coreApi, long slotId, UserType userType, byte [] pin, SessionFlag ... flags )
	{
		long sessionHandle = coreApi.openSession(slotId, flags);
		coreApi.login(sessionHandle, userType, pin);
		return new Pkcs11Session(coreApi, sessionHandle, slotId);
	}

	public long getSessionId()
	{
		if (closed == false)
		  return sessionHandle;
		throw new IllegalStateException("Session is closed");
	}

	public boolean isClosed()
	{
		return closed;
	}
	
	@Override
	public void close()
	{
		if (closed == true)
		{
			return;
		}
		
		try
		{
			if (authenticated)
			{
		    coreApi.logout(this);
		    authenticated = false;
			}
		}
		finally
		{
			try
			{
		    coreApi.closeSession(sessionHandle);
			}
			finally
			{
		    closed = true;
			}
		}
	}

	public long getSlotId()
	{
	  return slotId;	
	}
	
	
	public boolean isAuthenticated()
	{
		return authenticated;
	}

	public void setAuthenticated(boolean authenticated)
	{
		this.authenticated = authenticated;
	}
}
