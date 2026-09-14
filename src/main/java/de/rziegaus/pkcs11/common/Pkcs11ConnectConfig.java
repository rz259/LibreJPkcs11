package de.rziegaus.pkcs11.common;

import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;

/**
 * record describing the parameters needed to initialize, create a session and
 * log in to that session
 * 
 * @param modulePath describes the path of the shared libary to load
 * @param serialNumber describes the serialnumber of the device to use
 * @param readWrite  determines if the session to create should be a r/w or a
 *                   r/o session
 * @param userType   determines if to login as as user oder a security officer
 * @param pinFile    filename (including path) that contains the pin needed to login
 * 
 * */

public record Pkcs11ConnectConfig(
		String modulePath, 
		String serialNumber, 
		boolean readWrite, 
		UserType userType, 
		String pinFile)
{
	public static Pkcs11ConnectConfig fromFile(String fileName) 
	{
    return Pkcs11ConnectConfigParser.fromFile(fileName);
	}
}