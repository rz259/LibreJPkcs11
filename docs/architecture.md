# Architecture

The API consists of three layers

- a native layer (Native API) which provides functions similar to the native pkcs#11 functions in C
- a core layer (Core API) on top of the native layer to provide abstractions in Java but still very similar to the C functions. This consists of several classes
- a convenience layer (Client API) which provides convenience methods for the most used methods

DO NOT use the native layer directly. To avoid direct access to the native functions the native layer is also in the coreapi package but there is no direct access to them

## Native layer

The native layer only consists of an interface INativeApi and its implementation NativeApi. It implements most of the PKCS11 API functions by calling the corresponding C functions. Those "native" functions are just a thin layer that call the C function and do some error checking.

ATTENTION: 

These functions do not return a return code instead they throw an exception - either Pkcs11Exception or an exception derived form Pkcs11Exception.
You can get the original return code by calling the method getRc() on the exception.

You should never call the native functions directly - that's what the core layer does. For this reason there is no direct access to the native layer provided.

## Core layer

To reduce complexity the core layer consists of several packages 

- coreapi
- digest
- encryption
- signature

The core methods prepare the parameters for the native methods and provide some abstraction level.

## Client API

Generally you should only use the client API layer to interact with the PKCS token. These methods provide a comfort layer which is much more suited than the core layer.

If you find that there are missing methods for your purpose you might want to extend the ClientApi and provide the functionality needed by calling the core layer methods.

However I do recommend NOT to mix client api and core api calls in your code.


