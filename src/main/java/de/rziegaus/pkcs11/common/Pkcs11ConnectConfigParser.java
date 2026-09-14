package de.rziegaus.pkcs11.common;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;

import de.rziegaus.pkcs11.common.Pkcs11Enums.UserType;
import de.rziegaus.pkcs11.exception.Pkcs11ConnectConfigException;

/**
 * creates a Pkcs11ConnectConfig from a file
 */
public class Pkcs11ConnectConfigParser
{
	public static Pkcs11ConnectConfig fromFile(String fileName)
	{
		String json;
		String modulePath;
		String serialNumber; 
		boolean readWrite;
		UserType userType;
		String pinFile;

		try
		{
			json = Files.readString(Paths.get(fileName));
			modulePath = extract(json, "modulePath");
			serialNumber = extract(json, "serialNumber");
			
			readWrite = Boolean.parseBoolean(extract(json, "readWrite"));
			userType = UserType.valueOf(extract(json, "userType"));
			pinFile = extract(json, "pinFile");
			return new Pkcs11ConnectConfig(modulePath,serialNumber, readWrite, userType, pinFile);
		}
		catch (IOException e)
		{
			throw new Pkcs11ConnectConfigException(e.getMessage());
		}
	}

	private static String extract(String json, String key) throws Pkcs11ConnectConfigException
	{
		String pattern = "\"" + key + "\"";
		int start = json.indexOf(pattern);
		if (start < 0)
			throw new Pkcs11ConnectConfigException("Key  " + key + " is missing in config file");
		start = json.indexOf(":", start) + 1;

		// trim values and remove ""
		String value = json.substring(start).trim();
		if (value.startsWith("\""))
		{
			value = value.substring(1, value.indexOf("\"", 1));
		}
		else
		{
			int end = value.indexOf(",");
			if (end < 0)
				end = value.indexOf("}");
			value = value.substring(0, end).trim();
		}
		return value;
	}

}
