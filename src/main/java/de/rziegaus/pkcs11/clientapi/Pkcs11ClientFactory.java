package de.rziegaus.pkcs11.clientapi;

import java.util.HashMap;
import java.util.Map;

import de.rziegaus.pkcs11.common.Pkcs11ConnectConfig;
import de.rziegaus.pkcs11.coreapi.IPkcs11CoreApi;
import de.rziegaus.pkcs11.coreapi.Pkcs11CoreApi;

public class Pkcs11ClientFactory
{
	private final Map<String, IPkcs11CoreApi> modules = new HashMap<>();
	private final Map<String, IPkcs11ClientApi> clients = new HashMap<>();

	public synchronized IPkcs11ClientApi connect(Pkcs11ConnectConfig config)
	{
		return clients.computeIfAbsent(config.modulePath(), path ->
		{
			IPkcs11CoreApi coreApi = getOrCreateCoreApi(path);
			return new Pkcs11ClientApi(coreApi);
		});
	}

	private IPkcs11CoreApi getOrCreateCoreApi(String modulePath)
	{
		return modules.computeIfAbsent(modulePath, path ->
		{
			Pkcs11CoreApi api = new Pkcs11CoreApi(path);
			api.initialize();
			return api;
		});
	}
}