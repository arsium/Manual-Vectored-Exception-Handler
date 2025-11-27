# Manual Vectored Exception Handler

The POC here was to add manually my own VEH to the list without any dependencies (No IAT, No CRT). Since all x64 bits process use this, it gives me some interest to understand. Many exploits go through those ones too. Works on Windows 10 and 11.

## Step

* VEH works as a linked list
* It is obfuscated with EncodePointer
* It is not directly exported

## In details :

1. Find LdrpVectorHandlerList through RtlRemoveVectoredExceptionHandler
2. Dump the linked list from LdrpVectorHandlerList 
3. Encode our callback address with RtlEncodePointer
4. Add our PVECTORED_EXCEPTION_HANDLER to this list 

## Important 

If you wanna use it, don't forget to update RIP offsets !

Sources : 

* [Vectored [Exception] Handlers on x64 Windows](https://www.unknowncheats.me/forum/c-and-c-/567151-vectored-exception-handlers-x64-windows.html)

* [Exception Junction - Where All Exceptions Meet Their Handler](https://bruteratel.com/research/2024/10/20/Exception-Junction/)

* [InjectVEH.c](https://gist.github.com/rxwx/fec434dd551eb57390833b7e029a61b1)

* [ClearVEH.c](https://github.com/rad9800/misc/blob/main/bypasses/ClearVeh.c)

* [Fun with Exception Handlers](https://mannyfreddy.gitbook.io/ya-boy-manny)


![W10](https://github.com/arsium/Manual-Vectored-Exception-Handler/blob/main/W10.jpg?raw=true)
![W11](https://github.com/arsium/Manual-Vectored-Exception-Handler/blob/main/W11.jpg?raw=true)
