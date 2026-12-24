@echo off
setlocal
pushd "%~dp0"
if exist "C:\Program Files\LLVM\bin\clang++.exe" (
  "C:\Program Files\LLVM\bin\clang++.exe" --target=x86_64-w64-mingw32 -std=c++17 -O2 -w ^
    -IC:\msys64\mingw64\include\c++\16.2.0 ^
    -IC:\msys64\mingw64\include\c++\16.2.0\x86_64-w64-mingw32 ^
    -IC:\msys64\mingw64\include\c++\16.2.0\backward ^
    -IC:\msys64\mingw64\include ^
    -LC:\msys64\mingw64\lib\gcc\x86_64-w64-mingw32\16.2.0 ^
    -LC:\msys64\mingw64\lib ^
    -shared -static -nostdlib++ bpl_relay.cpp -o bpl_relay.dll ^
    -lstdc++ -lgcc -lgcc_eh -lwinpthread -lws2_32 -lpsapi -ladvapi32 -lkernel32 -lmsvcrt
) else if exist "C:\msys64\mingw64\bin\g++.exe" (
  "C:\msys64\mingw64\bin\g++.exe" -std=c++17 -O2 -s -shared -static -static-libgcc -static-libstdc++ bpl_relay.cpp -o bpl_relay.dll -lws2_32 -lpsapi -ladvapi32
) else (
  if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
    if errorlevel 1 exit /b 1
    cl.exe /nologo /std:c++17 /O2 /W3 /LD /EHsc bpl_relay.cpp /link /OUT:bpl_relay.dll ws2_32.lib advapi32.lib psapi.lib
  ) else (
    echo No supported x64 C++ compiler found.
    popd
    exit /b 1
  )
)
set "status=%errorlevel%"
popd
exit /b %status%
