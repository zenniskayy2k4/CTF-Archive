nó có cái chuỗi so sánh base64, giải mã nó ra thì có cần thiết không ạ

int __cdecl main(int argc, const char **argv, const char **envp)
{
  __int16 *v3; // rsi
  _QWORD *v4; // rax
  int v5; // ebx
  char v7[40]; // [rsp+0h] [rbp-40h] BYREF
  unsigned __int64 v8; // [rsp+28h] [rbp-18h]

  v8 = __readfsqword(0x28u);
  touchVisibleProtections();
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v3 = (__int16 *)"Tip: maintenance logs may be dirty, reflected, or rotated.\n";
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  do
  {
    printMenu();
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string(v7, v3);
    v3 = (__int16 *)v7;
    v4 = (_QWORD *)std::getline<char,std::char_traits<char>,std::allocator<char>>((std::istream *)&std::cin);
    if ( (unsigned __int8)std::ios::operator!((char *)v4 + *(_QWORD *)(*v4 - 24LL), v7) )
    {
      v5 = 0;
      goto LABEL_26;
    }
    v3 = a1234567890;
    if ( (unsigned __int8)std::operator==<char>(v7, a1234567890) )
    {
      readFacilityLog();
    }
    else
    {
      v3 = &a1234567890[1];
      if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[1]) )
      {
        toggleLights();
      }
      else
      {
        v3 = &a1234567890[2];
        if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[2]) )
        {
          cycleVentRoute();
        }
        else
        {
          v3 = &a1234567890[3];
          if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[3]) )
          {
            rotateCameraBus();
          }
          else
          {
            v3 = &a1234567890[4];
            if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[4]) )
            {
              applyDoorPatch();
            }
            else
            {
              v3 = &a1234567890[5];
              if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[5]) )
              {
                toggleBatteryBridge();
              }
              else
              {
                v3 = &a1234567890[6];
                if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[6]) )
                {
                  maintenanceConsole();
                }
                else
                {
                  v3 = &a1234567890[7];
                  if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[7]) )
                  {
                    enterOverrideToken();
                  }
                  else
                  {
                    v3 = &a1234567890[8];
                    if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[8]) )
                    {
                      showStatus();
                    }
                    else
                    {
                      if ( (unsigned __int8)std::operator==<char>(v7, &a1234567890[9]) )
                      {
                        v3 = (__int16 *)"Terminal shutting down.\n";
                        std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
                        v5 = 0;
                        goto LABEL_26;
                      }
                      v3 = (__int16 *)"Unknown selection.\n";
                      std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    v5 = 1;
LABEL_26:
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v7);
  }
  while ( v5 == 1 );
  return 0;
}

__int64 touchVisibleProtections(void)
{
  return 4294967040LL;
}

__int64 printMenu(void)
{
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  return std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
}

unsigned __int64 readFacilityLog(void)
{
  __int64 v0; // rax
  std::ostream *v1; // rax
  __int64 v2; // rax
  std::ostream *v3; // rax
  __int64 v4; // rbx
  __int64 v5; // rax
  std::ostream *v6; // rax
  __int64 v7; // rbx
  __int64 v8; // rax
  std::ostream *v9; // rax
  char v11; // [rsp+Fh] [rbp-81h] BYREF
  unsigned __int64 v12; // [rsp+10h] [rbp-80h]
  char *v13; // [rsp+18h] [rbp-78h]
  char v14[32]; // [rsp+20h] [rbp-70h] BYREF
  char v15[40]; // [rsp+40h] [rbp-50h] BYREF
  unsigned __int64 v16; // [rsp+68h] [rbp-28h]

  v16 = __readfsqword(0x28u);
  if ( !(_BYTE)`guard variable for'readFacilityLog(void)::logs
    && _cxa_guard_acquire(&`guard variable for'readFacilityLog(void)::logs) )
  {
    v13 = &v11;
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
      &readFacilityLog(void)::logs,
      "[ops/07] Corridor override refuses to arm while hallway lights are ON.",
      &v11);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
      (char *)&readFacilityLog(void)::logs + 32,
      "[maint/11] East bypass keeps enough pressure in the service hatch to avoid feedback.",
      &v11);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
      (char *)&readFacilityLog(void)::logs + 64,
      "[cam/03] Camera bus 3 loses sight of the mirror relay for 4.2 seconds each sweep.",
      &v11);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
      v14,
      "[patch/02] Apply the door patch twice. The third write trips watchdog.",
      &v11);
    reverseCopy((char *)&readFacilityLog(void)::logs + 96, v14);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
      v15,
      "[svc/01] Mirror first. Then hush.",
      &v11);
    rot13Copy((char *)&readFacilityLog(void)::logs + 128, v15);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
      (char *)&readFacilityLog(void)::logs + 160,
      "[power/06] Bridge emergency battery before maintenance work or the speaker amp browns out.",
      &v11);
    _cxa_atexit(
      std::array<std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>,6ul>::~array,
      &readFacilityLog(void)::logs,
      &_dso_handle);
    _cxa_guard_release(&`guard variable for'readFacilityLog(void)::logs);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v15);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v14);
    std::__new_allocator<char>::~__new_allocator(&v11);
  }
  v12 = qword_5D90F8 % 6uLL;
  v0 = std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v1 = (std::ostream *)std::ostream::operator<<(v0, v12);
  std::operator<<<std::char_traits<char>>(v1);
  v2 = std::array<std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>,6ul>::operator[](
         &readFacilityLog(void)::logs,
         v12);
  v3 = (std::ostream *)std::operator<<<char>(&std::cout, v2);
  std::operator<<<std::char_traits<char>>(v3);
  if ( byte_5D90F1 && v12 == 3 )
  {
    v4 = std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
    v5 = std::array<std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>,6ul>::operator[](
           &readFacilityLog(void)::logs,
           v12);
    reverseCopy(v15, v5);
    v6 = (std::ostream *)std::operator<<<char>(v4, v15);
    std::operator<<<std::char_traits<char>>(v6);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v15);
  }
  if ( byte_5D90F1 && v12 == 4 )
  {
    v7 = std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
    v8 = std::array<std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>,6ul>::operator[](
           &readFacilityLog(void)::logs,
           v12);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string(v14, v8);
    rot13Copy(v15, v14);
    v9 = (std::ostream *)std::operator<<<char>(v7, v15);
    std::operator<<<std::char_traits<char>>(v9);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v15);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v14);
  }
  ++qword_5D90F8;
  return v16 - __readfsqword(0x28u);
}

__int64 __fastcall reverseCopy(__int64 a1, __int64 a2)
{
  char v3; // [rsp+1Fh] [rbp-31h] BYREF
  char v4[8]; // [rsp+20h] [rbp-30h] BYREF
  char v5[8]; // [rsp+28h] [rbp-28h] BYREF
  char *v6; // [rsp+30h] [rbp-20h]
  unsigned __int64 v7; // [rsp+38h] [rbp-18h]

  v7 = __readfsqword(0x28u);
  v6 = &v3;
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::rend(v5, a2);
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::rbegin(v4, a2);
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::reverse_iterator<__gnu_cxx::__normal_iterator<char const*,std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>>>,void>(
    a1,
    v4,
    v5,
    &v3);
  std::__new_allocator<char>::~__new_allocator(&v3);
  return a1;
}

__int64 __fastcall rot13Copy(__int64 a1, __int64 a2)
{
  char *v3; // [rsp+18h] [rbp-38h] BYREF
  __int64 v4[2]; // [rsp+20h] [rbp-30h] BYREF
  char *v5; // [rsp+30h] [rbp-20h]
  char **v6; // [rsp+38h] [rbp-18h]
  __int64 *v7; // [rsp+40h] [rbp-10h]
  unsigned __int64 v8; // [rsp+48h] [rbp-8h]

  v8 = __readfsqword(0x28u);
  v4[1] = a2;
  v3 = (char *)std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::begin(a2);
  v4[0] = std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::end(a2);
  while ( 1 )
  {
    v6 = &v3;
    v7 = v4;
    if ( v3 == (char *)v4[0] )
      break;
    v5 = v3;
    if ( *v3 <= 96 || *v5 > 122 )
    {
      if ( *v5 > 64 && *v5 <= 90 )
        *v5 = (*v5 - 52) % 26 + 65;
    }
    else
    {
      *v5 = (*v5 - 84) % 26 + 97;
    }
    ++v3;
  }
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string(a1, a2);
  return a1;
}

__int64 __fastcall reverseCopy(__int64 a1, __int64 a2)
{
  char v3; // [rsp+1Fh] [rbp-31h] BYREF
  char v4[8]; // [rsp+20h] [rbp-30h] BYREF
  char v5[8]; // [rsp+28h] [rbp-28h] BYREF
  char *v6; // [rsp+30h] [rbp-20h]
  unsigned __int64 v7; // [rsp+38h] [rbp-18h]

  v7 = __readfsqword(0x28u);
  v6 = &v3;
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::rend(v5, a2);
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::rbegin(v4, a2);
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::reverse_iterator<__gnu_cxx::__normal_iterator<char const*,std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>>>,void>(
    a1,
    v4,
    v5,
    &v3);
  std::__new_allocator<char>::~__new_allocator(&v3);
  return a1;
}

__int64 toggleLights(void)
{
  std::ostream *v0; // rdx
  std::ostream *v1; // rax

  g_state ^= 1u;
  v0 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v1 = (std::ostream *)std::operator<<<std::char_traits<char>>(v0);
  return std::operator<<<std::char_traits<char>>(v1);
}

__int64 cycleVentRoute(void)
{
  std::ostream *v0; // rbx
  std::ostream *v1; // rax

  dword_5D90E4 = (dword_5D90E4 + 1) % 3;
  v0 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  ventName(dword_5D90E4);
  v1 = (std::ostream *)std::operator<<<std::char_traits<char>>(v0);
  return std::operator<<<std::char_traits<char>>(v1);
}

const char *__fastcall ventName(int a1)
{
  if ( a1 == 2 )
    return "purge stack";
  if ( a1 > 2 )
    return "unknown";
  if ( !a1 )
    return "north shaft";
  if ( a1 == 1 )
    return "east bypass";
  else
    return "unknown";
}

__int64 rotateCameraBus(void)
{
  std::ostream *v0; // rbx
  std::ostream *v1; // rax

  dword_5D90E8 = (dword_5D90E8 + 1) % 4;
  v0 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  cameraName(dword_5D90E8);
  v1 = (std::ostream *)std::operator<<<std::char_traits<char>>(v0);
  return std::operator<<<std::char_traits<char>>(v1);
}

const char *__fastcall cameraName(int a1)
{
  if ( a1 == 3 )
    return "bus 3 / mirror relay";
  if ( a1 <= 3 )
  {
    switch ( a1 )
    {
      case 2:
        return "bus 2 / vault";
      case 0:
        return "bus 0 / foyer";
      case 1:
        return "bus 1 / corridor";
    }
  }
  return "unknown";
}

__int64 applyDoorPatch(void)
{
  dword_5D90EC = (dword_5D90EC + 1) % 4;
  return std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
}

__int64 toggleBatteryBridge(void)
{
  std::ostream *v0; // rdx
  std::ostream *v1; // rax

  byte_5D90F0 ^= 1u;
  v0 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v1 = (std::ostream *)std::operator<<<std::char_traits<char>>(v0);
  return std::operator<<<std::char_traits<char>>(v1);
}

unsigned __int64 maintenanceConsole(void)
{
  _QWORD *v0; // rax
  int v1; // ebx
  __int64 v2; // rbx
  std::ostream *v3; // rax
  __int64 v4; // rbx
  std::ostream *v5; // rax
  char v7; // [rsp+Fh] [rbp-B1h] BYREF
  char *v8; // [rsp+10h] [rbp-B0h]
  char *v9; // [rsp+18h] [rbp-A8h]
  char v10[32]; // [rsp+20h] [rbp-A0h] BYREF
  char v11[32]; // [rsp+40h] [rbp-80h] BYREF
  char v12[32]; // [rsp+60h] [rbp-60h] BYREF
  char v13[40]; // [rsp+80h] [rbp-40h] BYREF
  unsigned __int64 v14; // [rsp+A8h] [rbp-18h]

  v14 = __readfsqword(0x28u);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  do
  {
    std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string(v10, "svc> ");
    v0 = (_QWORD *)std::getline<char,std::char_traits<char>,std::allocator<char>>((std::istream *)&std::cin);
    if ( (unsigned __int8)std::ios::operator!((char *)v0 + *(_QWORD *)(*v0 - 24LL), v10) )
    {
      v1 = 0;
    }
    else if ( (unsigned __int8)std::operator==<char>(v10, "back") )
    {
      v1 = 0;
    }
    else
    {
      if ( (unsigned __int8)std::operator==<char>(v10, "help") )
      {
        std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
        std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
        std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
        std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
      }
      else
      {
        if ( (unsigned __int8)std::operator==<char>(v10, "mirror") )
        {
          if ( dword_5D90E8 == 3 )
            byte_5D90F1 = 1;
        }
        else if ( (unsigned __int8)std::operator==<char>(v10, "hush") )
        {
          if ( byte_5D90F0 == 1 && !g_state && dword_5D90E4 == 1 && byte_5D90F1 == 1 )
            byte_5D90F2 = 1;
        }
        else if ( (unsigned __int8)std::operator==<char>(v10, "decode") )
        {
          v2 = std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
          v8 = &v7;
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
            v11,
            "[patch/02] Apply the door patch twice. The third write trips watchdog.",
            &v7);
          reverseCopy((__int64)v12, (__int64)v11);
          reverseCopy((__int64)v13, (__int64)v12);
          v3 = (std::ostream *)std::operator<<<char>(v2, v13);
          std::operator<<<std::char_traits<char>>(v3);
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v13);
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v12);
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v11);
          std::__new_allocator<char>::~__new_allocator(&v7);
          v4 = std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
          v9 = &v7;
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
            v11,
            "[svc/01] Mirror first. Then hush.",
            &v7);
          rot13Copy((__int64)v12, (__int64)v11);
          rot13Copy((__int64)v13, (__int64)v12);
          v5 = (std::ostream *)std::operator<<<char>(v4, v13);
          std::operator<<<std::char_traits<char>>(v5);
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v13);
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v12);
          std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v11);
          std::__new_allocator<char>::~__new_allocator(&v7);
        }
        else if ( (unsigned __int8)std::operator==<char>(v10, "reset") )
        {
          byte_5D90F1 = 0;
          byte_5D90F2 = 0;
        }
        std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
      }
      v1 = 1;
    }
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v10);
  }
  while ( v1 == 1 );
  return v14 - __readfsqword(0x28u);
}

unsigned __int64 enterOverrideToken(void)
{
  _QWORD *v0; // rax
  std::ostream *v1; // rax
  char v3[32]; // [rsp+0h] [rbp-60h] BYREF
  char v4[40]; // [rsp+20h] [rbp-40h] BYREF
  unsigned __int64 v5; // [rsp+48h] [rbp-18h]

  v5 = __readfsqword(0x28u);
  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string(v3, "override token> ");
  v0 = (_QWORD *)std::getline<char,std::char_traits<char>,std::allocator<char>>((std::istream *)&std::cin);
  if ( !(unsigned __int8)std::ios::operator!((char *)v0 + *(_QWORD *)(*v0 - 24LL), v3) )
  {
    validate(v4, v3);
    v1 = (std::ostream *)std::operator<<<char>(&std::cout, v4);
    std::operator<<<std::char_traits<char>>(v1);
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v4);
  }
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string(v3);
  return v5 - __readfsqword(0x28u);
}

// attributes: thunk
__int64 __fastcall validate(__int64 a1, __int64 a2)
{
  return _Z8validateRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE_0(a1, a2);
}

void __fastcall validate()
{
  __int64 i; // rbp
  int v1; // edi
  _QWORD *v2; // rax
  __int64 j; // rdx
  __int64 k; // rbx
  __int64 v5; // rbp
  __int64 v6; // [rsp+78h] [rbp-48h]

  __getcallerseflags();
  v6 = v5;
  for ( i = 11091028LL; ; i = 11091028LL )
  {
    v1 = 32;
    do
    {
      if ( !_InterlockedCompareExchange((volatile signed __int32 *)(i + 211), 1, 0) )
      {
        *(_QWORD *)(i + 187) = 0x400000LL;
        *(_QWORD *)(i + 243) = 1811834148LL;
        *(_QWORD *)(i + 243) ^= 0x6B5B5524uLL;
        if ( i == 11091028 )
        {
          *(__int64 *)((char *)&qword_A5EC48[170] + 4) = 37632LL;
          *(__int64 *)((char *)&qword_A93D28[2] + 7) = 10875292LL;
        }
        *(_QWORD *)(i + 195) = v6 ^ 0x7FDFF267;
        *(_QWORD *)(i + 195) ^= 0x7FDFF267uLL;
        *(_QWORD *)(i + 178) = 1867537414LL;
        *(_QWORD *)(i + 178) ^= 0x6FFD0BB4uLL;
        v2 = qword_AA7DE0 + 3296;
        for ( j = *(__int64 *)((char *)qword_A93D28 + 3);
              j != 11176640 && i != 11091028;
              j = *(__int64 *)((char *)qword_A93D28 + 3) )
        {
          _mm_pause();
        }
        if ( j != 11176640 )
        {
          for ( k = 658LL; k; k = (unsigned int)(k - 1) )
            *v2++ += 0x400000LL;
          *(__int64 *)((char *)qword_A93D28 + 3) = 11176640LL;
        }
        if ( *(_QWORD *)(i + 215) != 11176640LL )
        {
          *(_QWORD *)(i + 215) = 1990756759LL;
          *(_QWORD *)(i + 215) -= 1979580119LL;
        }
        __asm { jmp     qword ptr [rax] }
      }
      i = i - 2162244385LL + 2162244769LL;
      --v1;
    }
    while ( v1 );
    _mm_pause();
  }
}

__int64 showStatus(void)
{
  std::ostream *v0; // rdx
  std::ostream *v1; // rax
  std::ostream *v2; // rbx
  std::ostream *v3; // rax
  std::ostream *v4; // rbx
  std::ostream *v5; // rax
  __int64 v6; // rax
  std::ostream *v7; // rax
  std::ostream *v8; // rdx
  std::ostream *v9; // rax
  std::ostream *v10; // rdx
  std::ostream *v11; // rax
  std::ostream *v12; // rdx
  std::ostream *v13; // rax

  std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v0 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v1 = (std::ostream *)std::operator<<<std::char_traits<char>>(v0);
  std::operator<<<std::char_traits<char>>(v1);
  v2 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  ventName(dword_5D90E4);
  v3 = (std::ostream *)std::operator<<<std::char_traits<char>>(v2);
  std::operator<<<std::char_traits<char>>(v3);
  v4 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  cameraName(dword_5D90E8);
  v5 = (std::ostream *)std::operator<<<std::char_traits<char>>(v4);
  std::operator<<<std::char_traits<char>>(v5);
  v6 = std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v7 = (std::ostream *)std::ostream::operator<<(v6, (unsigned int)dword_5D90EC);
  std::operator<<<std::char_traits<char>>(v7);
  v8 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v9 = (std::ostream *)std::operator<<<std::char_traits<char>>(v8);
  std::operator<<<std::char_traits<char>>(v9);
  v10 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v11 = (std::ostream *)std::operator<<<std::char_traits<char>>(v10);
  std::operator<<<std::char_traits<char>>(v11);
  v12 = (std::ostream *)std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
  v13 = (std::ostream *)std::operator<<<std::char_traits<char>>(v12);
  std::operator<<<std::char_traits<char>>(v13);
  return std::operator<<<std::char_traits<char>>((std::ostream *)&std::cout);
}

__int64 GLOBAL__sub_I__Z8validateRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE()
{
  return __static_initialization_and_destruction_0();
}

unsigned __int64 __static_initialization_and_destruction_0(void)
{
  char v1; // [rsp+Fh] [rbp-21h] BYREF
  char *v2; // [rsp+10h] [rbp-20h]
  unsigned __int64 v3; // [rsp+18h] [rbp-18h]
  v3 = __readfsqword(0x28u);
  v2 = &v1;
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
    &flag,
    "..."
    "...",
    &v1);
  std::__new_allocator<char>::~__new_allocator(&v1);
  _cxa_atexit(
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string,
    &flag,
    &_dso_handle);
  return v3 - __readfsqword(0x28u);
}

__int64 GLOBAL__sub_I__Z8validateRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE()
{
  return __static_initialization_and_destruction_0();
}

unsigned __int64 __static_initialization_and_destruction_0(void)
{
  char v1; // [rsp+Fh] [rbp-21h] BYREF
  char *v2; // [rsp+10h] [rbp-20h]
  unsigned __int64 v3; // [rsp+18h] [rbp-18h]

  v3 = __readfsqword(0x28u);
  v2 = &v1;
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
    &flag,
    "",
    &v1);
  std::__new_allocator<char>::~__new_allocator(&v1);
  _cxa_atexit(
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string,
    &flag,
    &_dso_handle);
  return v3 - __readfsqword(0x28u);
}

unsigned __int64 __static_initialization_and_destruction_0(void)
{
  char v1; // [rsp+Fh] [rbp-21h] BYREF
  char *v2; // [rsp+10h] [rbp-20h]
  unsigned __int64 v3; // [rsp+18h] [rbp-18h]

  v3 = __readfsqword(0x28u);
  v2 = &v1;
  std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::basic_string<std::allocator<char>>(
    &flag,
    "Ki...S"
    "T1ZJ...kNF"
    "IE...FT"
    "U0l...1JJ"
    "VFk...1RS"
    "VUN...REVP"
    "QkZ...ywg"
    "Q09...UyBQ"
    "RV...VVU"
    "SE...URF"
    "RC...EVE"
    "IEF...EVU"
    "RSB...5U"
    "RUdS...DI0"
    "LzA1L...U"
    "SFJP...0Mx"
    "RkI..Ng==",
    &v1);
  std::__new_allocator<char>::~__new_allocator(&v1);
  _cxa_atexit(
    std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::~basic_string,
    &flag,
    &_dso_handle);
  return v3 - __readfsqword(0x28u);
}