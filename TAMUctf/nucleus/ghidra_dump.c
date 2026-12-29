
// Function: FUN_140001000

undefined * FUN_140001000(void)

{
  return &DAT_140005678;
}


// Function: FUN_140001010

void FUN_140001010(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  uVar1 = __acrt_iob_func(1);
  puVar2 = (undefined8 *)FUN_140001000();
  __stdio_common_vfprintf(*puVar2,uVar1,param_1,0,&local_res10);
  return;
}


// Function: FUN_140001070

int FUN_140001070(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  ulonglong *puVar2;
  undefined8 local_res20;
  
  local_res20 = param_4;
  puVar2 = (ulonglong *)FUN_140001000();
  iVar1 = __stdio_common_vsprintf(*puVar2 | 2,param_1,param_2,param_3,0,&local_res20);
  if (iVar1 < 0) {
    iVar1 = -1;
  }
  return iVar1;
}


// Function: FUN_1400010d0

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_1400010d0(LPCSTR param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  uint uVar1;
  uint *puVar2;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  DWORD DVar7;
  DWORD DVar8;
  BOOL BVar9;
  int iVar10;
  int iVar11;
  HANDLE pvVar12;
  void *lpBuffer;
  byte *pbVar13;
  ulonglong uVar14;
  uint uVar15;
  ulonglong uVar16;
  byte bVar17;
  uint uVar18;
  undefined8 uVar19;
  undefined8 uVar20;
  LPDWORD lpNumberOfBytesRead;
  uint uVar21;
  undefined1 auStackY_188 [32];
  DWORD local_148 [4];
  CHAR local_138 [272];
  ulonglong local_28;
  
  local_28 = DAT_140005000 ^ (ulonglong)auStackY_188;
  uVar14 = 0;
  uVar19 = 0x104;
  local_148[0] = 0;
  DVar8 = GetModuleFileNameA((HMODULE)0x0,local_138,0x104);
  if (DVar8 == 0) {
    DVar8 = GetLastError();
    FUN_140001010("Failed to get source path. Error: %lu\n",(ulonglong)DVar8,uVar19,param_4);
    return;
  }
  uVar20 = 0;
  uVar19 = 1;
  pvVar12 = CreateFileA(local_138,0x80000000,1,(LPSECURITY_ATTRIBUTES)0x0,3,0x80,(HANDLE)0x0);
  if (pvVar12 == (HANDLE)0xffffffffffffffff) {
    DVar8 = GetLastError();
    FUN_140001010("Failed to open source for reading. Error: %lu\n",(ulonglong)DVar8,uVar19,uVar20);
    return;
  }
  DVar8 = GetFileSize(pvVar12,(LPDWORD)0x0);
  uVar16 = (ulonglong)DVar8;
  lpBuffer = malloc((ulonglong)DVar8);
  if (lpBuffer != (void *)0x0) {
    lpNumberOfBytesRead = local_148;
    BVar9 = ReadFile(pvVar12,lpBuffer,DVar8,lpNumberOfBytesRead,(LPOVERLAPPED)0x0);
    if (BVar9 != 0) {
      CloseHandle(pvVar12);
      DVar7 = local_148[0];
      if (local_148[0] != 0) {
        iVar10 = getchar();
        iVar11 = iVar10;
        while ((iVar11 != 10 && (iVar11 != -1))) {
          iVar11 = getchar();
        }
        bVar17 = (byte)iVar10;
        uVar21 = CONCAT22(CONCAT11(bVar17,bVar17),CONCAT11(bVar17,bVar17));
        if (DVar7 != 0) {
          if (0x3f < DVar7) {
            uVar18 = 0x20;
            uVar16 = uVar14;
            do {
              uVar15 = (int)uVar16 + 0x40;
              uVar14 = (ulonglong)uVar15;
              puVar2 = (uint *)((longlong)lpBuffer + uVar16);
              uVar1 = puVar2[1];
              uVar4 = puVar2[2];
              uVar5 = puVar2[3];
              puVar3 = (uint *)((longlong)lpBuffer + uVar16);
              *puVar3 = *puVar2 ^ uVar21;
              puVar3[1] = uVar1 ^ uVar21;
              puVar3[2] = uVar4 ^ uVar21;
              puVar3[3] = uVar5 ^ uVar21;
              puVar2 = (uint *)((ulonglong)(uVar18 - 0x10) + (longlong)lpBuffer);
              uVar1 = puVar2[1];
              uVar4 = puVar2[2];
              uVar5 = puVar2[3];
              puVar3 = (uint *)((ulonglong)(uVar18 - 0x10) + (longlong)lpBuffer);
              *puVar3 = *puVar2 ^ uVar21;
              puVar3[1] = uVar1 ^ uVar21;
              puVar3[2] = uVar4 ^ uVar21;
              puVar3[3] = uVar5 ^ uVar21;
              puVar2 = (uint *)((ulonglong)uVar18 + (longlong)lpBuffer);
              uVar1 = puVar2[1];
              uVar4 = puVar2[2];
              uVar5 = puVar2[3];
              puVar3 = (uint *)((ulonglong)uVar18 + (longlong)lpBuffer);
              *puVar3 = *puVar2 ^ uVar21;
              puVar3[1] = uVar1 ^ uVar21;
              puVar3[2] = uVar4 ^ uVar21;
              puVar3[3] = uVar5 ^ uVar21;
              uVar1 = uVar18 + 0x10;
              uVar18 = uVar18 + 0x40;
              puVar2 = (uint *)((ulonglong)uVar1 + (longlong)lpBuffer);
              uVar4 = puVar2[1];
              uVar5 = puVar2[2];
              uVar6 = puVar2[3];
              puVar3 = (uint *)((ulonglong)uVar1 + (longlong)lpBuffer);
              *puVar3 = *puVar2 ^ uVar21;
              puVar3[1] = uVar4 ^ uVar21;
              puVar3[2] = uVar5 ^ uVar21;
              puVar3[3] = uVar6 ^ uVar21;
              uVar16 = uVar14;
            } while (uVar15 < (DVar7 & 0xffffffc0));
            if (DVar7 <= uVar15) goto LAB_1400012d5;
          }
          pbVar13 = (byte *)(uVar14 + (longlong)lpBuffer);
          uVar14 = (ulonglong)(DVar7 - (int)uVar14);
          do {
            *pbVar13 = *pbVar13 ^ bVar17;
            pbVar13 = pbVar13 + 1;
            uVar14 = uVar14 - 1;
          } while (uVar14 != 0);
        }
      }
LAB_1400012d5:
      pvVar12 = BeginUpdateResourceA(param_1,0);
      if (pvVar12 != (HANDLE)0x0) {
        BVar9 = UpdateResourceA(pvVar12,(LPCSTR)0xa,(LPCSTR)0x65,0,lpBuffer,DVar8);
        EndUpdateResourceW(pvVar12,(uint)(BVar9 == 0));
      }
      free(lpBuffer);
      return;
    }
    DVar8 = GetLastError();
    FUN_140001010("Failed to read file. Error: %lu\n",(ulonglong)DVar8,uVar16,lpNumberOfBytesRead);
    free(lpBuffer);
  }
  CloseHandle(pvVar12);
  return;
}


// Function: FUN_140001360

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined8 FUN_140001360(void)

{
  byte bVar1;
  DWORD DVar2;
  byte *pbVar3;
  byte *lpFilename;
  byte *_Src;
  undefined8 in_R9;
  undefined1 auStack_258 [32];
  byte local_238 [272];
  byte local_128 [272];
  ulonglong local_18;
  
  local_18 = DAT_140005000 ^ (ulonglong)auStack_258;
  lpFilename = local_128;
  _Src = (byte *)0x104;
  DVar2 = GetModuleFileNameA((HMODULE)0x0,(LPSTR)lpFilename,0x104);
  if (DVar2 != 0) {
    _Src = local_128;
    strcpy_s((char *)local_238,0x104,(char *)_Src);
    pbVar3 = local_238 + (int)(DVar2 - 5);
    bVar1 = *pbVar3;
    lpFilename = (byte *)(ulonglong)bVar1;
    if ((byte)(bVar1 - 0x30) < 10) {
      if (bVar1 == 0x39) {
        FUN_140001070(pbVar3,(longlong)(int)(0x104 - (DVar2 - 5)),"10.exe",in_R9);
      }
      else {
        *pbVar3 = bVar1 + 1;
      }
      _Src = (byte *)0x0;
      lpFilename = local_238;
      CopyFileA((LPCSTR)local_128,(LPCSTR)lpFilename,0);
    }
  }
  FUN_1400010d0((LPCSTR)local_238,lpFilename,_Src,in_R9);
  return 0;
}


// Function: __security_check_cookie

/* WARNING: This is an inlined function */

void __cdecl __security_check_cookie(uintptr_t _StackCookie)

{
  if ((_StackCookie == DAT_140005000) && ((short)(_StackCookie >> 0x30) == 0)) {
    return;
  }
  FUN_140001708();
  return;
}


// Function: FUN_140001460

void FUN_140001460(void)

{
  code *pcVar1;
  bool bVar2;
  char cVar3;
  int iVar4;
  undefined8 uVar5;
  undefined4 *puVar6;
  ulonglong uVar7;
  undefined7 extraout_var;
  
  _set_app_type(1);
  uVar5 = FUN_140001b4c();
  _set_fmode((int)uVar5);
  uVar5 = FUN_140001b40();
  puVar6 = (undefined4 *)__p__commode();
  *puVar6 = (int)uVar5;
  uVar5 = __scrt_initialize_onexit_tables(1);
  if ((char)uVar5 != '\0') {
    FUN_140001dd4();
    atexit(FUN_140001e10);
    uVar7 = FUN_140001b44();
    iVar4 = _configure_narrow_argv(uVar7 & 0xffffffff);
    if (iVar4 == 0) {
      FUN_140001b54();
      bVar2 = FUN_140001b90();
      if ((int)CONCAT71(extraout_var,bVar2) != 0) {
        __setusermatherr(FUN_140001b40);
      }
      _guard_check_icall();
      _guard_check_icall();
      uVar5 = FUN_140001b40();
      _configthreadlocale((int)uVar5);
      cVar3 = FUN_140001b64();
      if (cVar3 != '\0') {
        _initialize_narrow_environment();
      }
      FUN_140001b40();
      uVar5 = thunk_FUN_140001b40();
      if ((int)uVar5 == 0) {
        return;
      }
    }
  }
  FUN_140001bb8(7);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}


// Function: FUN_140001518

undefined8 FUN_140001518(void)

{
  FUN_140001b74();
  return 0;
}


// Function: FUN_140001528

void FUN_140001528(void)

{
  ulonglong uVar1;
  
  FUN_140001d60();
  uVar1 = FUN_140001b40();
  _set_new_mode(uVar1 & 0xffffffff);
  return;
}


// Function: FUN_140001544

ulonglong FUN_140001544(void)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  undefined8 uVar4;
  longlong *plVar5;
  ulonglong uVar6;
  uint *puVar7;
  ulonglong uVar8;
  undefined8 unaff_RBX;
  undefined8 in_R9;
  undefined1 uVar9;
  
  iVar3 = (int)unaff_RBX;
  uVar4 = FUN_14000188c(1);
  if ((char)uVar4 == '\0') {
    FUN_140001bb8(7);
  }
  else {
    bVar1 = false;
    uVar9 = 0;
    uVar4 = __scrt_acquire_startup_lock();
    iVar3 = (int)CONCAT71((int7)((ulonglong)unaff_RBX >> 8),(char)uVar4);
    if (DAT_1400055f0 != 1) {
      if (DAT_1400055f0 == 0) {
        DAT_1400055f0 = 1;
        iVar3 = _initterm_e(&DAT_140003270,&DAT_140003288);
        if (iVar3 != 0) {
          return 0xff;
        }
        _initterm(&DAT_140003258,&DAT_140003268);
        DAT_1400055f0 = 2;
      }
      else {
        bVar1 = true;
        uVar9 = 1;
      }
      __scrt_release_startup_lock((char)uVar4);
      plVar5 = (longlong *)FUN_140001b9c();
      if ((*plVar5 != 0) && (uVar6 = FUN_140001954((longlong)plVar5), (char)uVar6 != '\0')) {
        (*(code *)PTR__guard_dispatch_icall_140003230)(0,2,0,in_R9,uVar9);
      }
      plVar5 = (longlong *)FUN_140001ba4();
      if ((*plVar5 != 0) && (uVar6 = FUN_140001954((longlong)plVar5), (char)uVar6 != '\0')) {
        _register_thread_local_exe_atexit_callback(*plVar5);
      }
      _get_initial_narrow_environment();
      __p___argv();
      puVar7 = (uint *)__p___argc();
      uVar8 = (ulonglong)*puVar7;
      uVar6 = FUN_140001360();
      iVar3 = (int)uVar6;
      bVar2 = FUN_140001d0c();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        __scrt_uninitialize_crt(CONCAT71((int7)(uVar8 >> 8),1),'\0');
        return uVar6 & 0xffffffff;
      }
      goto LAB_1400016b0;
    }
  }
  FUN_140001bb8(7);
LAB_1400016b0:
                    /* WARNING: Subroutine does not return */
  exit(iVar3);
}


// Function: entry

void entry(void)

{
  FUN_140001a90();
  FUN_140001544();
  return;
}


// Function: __raise_securityfailure

/* Library Function - Single Match
    __raise_securityfailure
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __raise_securityfailure(_EXCEPTION_POINTERS *param_1)

{
  HANDLE pvVar1;
  
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)0x0);
  UnhandledExceptionFilter(param_1);
  pvVar1 = GetCurrentProcess();
                    /* WARNING: Could not recover jumptable at 0x000140001701. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  TerminateProcess(pvVar1,0xc0000409);
  return;
}


// Function: FUN_140001708

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140001708(void)

{
  code *pcVar1;
  BOOL BVar2;
  undefined1 *puVar3;
  undefined1 auStack_38 [8];
  undefined1 auStack_30 [48];
  
  puVar3 = auStack_38;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(2);
    puVar3 = auStack_30;
  }
  *(undefined8 *)(puVar3 + -8) = 0x140001733;
  FUN_1400017dc((PCONTEXT)&DAT_140005120);
  _DAT_140005090 = *(undefined8 *)(puVar3 + 0x38);
  _DAT_1400051b8 = puVar3 + 0x40;
  _DAT_1400051a0 = *(undefined8 *)(puVar3 + 0x40);
  _DAT_140005080 = 0xc0000409;
  _DAT_140005084 = 1;
  _DAT_140005098 = 1;
  DAT_1400050a0 = 2;
  *(undefined8 *)(puVar3 + 0x20) = DAT_140005000;
  *(undefined8 *)(puVar3 + 0x28) = DAT_140005040;
  *(undefined8 *)(puVar3 + -8) = 0x1400017d5;
  DAT_140005218 = _DAT_140005090;
  __raise_securityfailure((_EXCEPTION_POINTERS *)&PTR_DAT_1400032b0);
  return;
}


// Function: FUN_1400017dc

void FUN_1400017dc(PCONTEXT param_1)

{
  DWORD64 ControlPc;
  PRUNTIME_FUNCTION FunctionEntry;
  int iVar1;
  DWORD64 local_res8;
  ulonglong local_res10;
  PVOID local_res18 [2];
  
  RtlCaptureContext();
  ControlPc = param_1->Rip;
  iVar1 = 0;
  do {
    FunctionEntry = RtlLookupFunctionEntry(ControlPc,&local_res8,(PUNWIND_HISTORY_TABLE)0x0);
    if (FunctionEntry == (PRUNTIME_FUNCTION)0x0) {
      return;
    }
    RtlVirtualUnwind(0,local_res8,ControlPc,FunctionEntry,param_1,local_res18,&local_res10,
                     (PKNONVOLATILE_CONTEXT_POINTERS)0x0);
    iVar1 = iVar1 + 1;
  } while (iVar1 < 2);
  return;
}


// Function: __scrt_acquire_startup_lock

/* Library Function - Single Match
    __scrt_acquire_startup_lock
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

ulonglong __scrt_acquire_startup_lock(void)

{
  ulonglong uVar1;
  bool bVar2;
  undefined7 extraout_var;
  ulonglong uVar3;
  
  bVar2 = __scrt_is_ucrt_dll_in_use();
  uVar3 = CONCAT71(extraout_var,bVar2);
  if ((int)uVar3 == 0) {
LAB_14000187e:
    uVar3 = uVar3 & 0xffffffffffffff00;
  }
  else {
    do {
      uVar3 = 0;
      LOCK();
      bVar2 = DAT_1400055f8 == 0;
      uVar1 = *(ulonglong *)((longlong)Self + 8);
      if (!bVar2) {
        uVar3 = DAT_1400055f8;
        uVar1 = DAT_1400055f8;
      }
      DAT_1400055f8 = uVar1;
      UNLOCK();
      if (bVar2) goto LAB_14000187e;
    } while (*(ulonglong *)((longlong)Self + 8) != uVar3);
    uVar3 = CONCAT71((int7)(uVar3 >> 8),1);
  }
  return uVar3;
}


// Function: FUN_14000188c

longlong FUN_14000188c(int param_1)

{
  char cVar1;
  uint7 extraout_var;
  uint7 uVar2;
  undefined7 extraout_var_00;
  uint7 extraout_var_01;
  
  if (param_1 == 0) {
    DAT_140005600 = 1;
  }
  FUN_140001e4c();
  cVar1 = FUN_140001b64();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_140001b64();
    if (cVar1 != '\0') {
      return CONCAT71(extraout_var_00,1);
    }
    FUN_140001b64();
    uVar2 = extraout_var_01;
  }
  return (ulonglong)uVar2 << 8;
}


// Function: __scrt_initialize_onexit_tables

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* Library Function - Single Match
    __scrt_initialize_onexit_tables
   
   Library: Visual Studio 2019 Release */

undefined8 __scrt_initialize_onexit_tables(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  ulonglong in_RAX;
  undefined7 extraout_var;
  undefined8 uVar3;
  
  if (DAT_140005601 == '\0') {
    if (1 < param_1) {
      FUN_140001bb8(5);
      pcVar1 = (code *)swi(3);
      uVar3 = (*pcVar1)();
      return uVar3;
    }
    bVar2 = __scrt_is_ucrt_dll_in_use();
    if (((int)CONCAT71(extraout_var,bVar2) == 0) || (param_1 != 0)) {
      in_RAX = 0xffffffffffffffff;
      DAT_140005608 = _DAT_1400032c0;
      uRam0000000140005610 = _UNK_1400032c8;
      _DAT_140005618 = 0xffffffffffffffff;
      _DAT_140005620 = _DAT_1400032c0;
      uRam0000000140005628 = _UNK_1400032c8;
      _DAT_140005630 = 0xffffffffffffffff;
    }
    else {
      in_RAX = _initialize_onexit_table(&DAT_140005608);
      if (((int)in_RAX != 0) ||
         (in_RAX = _initialize_onexit_table(&DAT_140005620), (int)in_RAX != 0)) {
        return in_RAX & 0xffffffffffffff00;
      }
    }
    DAT_140005601 = '\x01';
  }
  return CONCAT71((int7)(in_RAX >> 8),1);
}


// Function: FUN_140001954

ulonglong FUN_140001954(longlong param_1)

{
  word *pwVar1;
  ulonglong uVar2;
  uint7 uVar3;
  longlong lVar4;
  word *pwVar5;
  
  uVar2 = 0x5a4d;
  if (IMAGE_DOS_HEADER_140000000.e_magic == (char  [2])0x5a4d) {
    lVar4 = (longlong)(int)IMAGE_DOS_HEADER_140000000.e_lfanew;
    if ((*(int *)(IMAGE_DOS_HEADER_140000000.e_magic + lVar4) == 0x4550) &&
       (uVar2 = 0x20b,
       *(short *)((longlong)IMAGE_DOS_HEADER_140000000.e_res_4_ + lVar4 + -4) == 0x20b)) {
      pwVar5 = (word *)(IMAGE_DOS_HEADER_140000000.e_magic + lVar4 +
                       (ulonglong)
                       *(ushort *)((longlong)IMAGE_DOS_HEADER_140000000.e_res_4_ + lVar4 + -8) +
                       0x18);
      uVar2 = (ulonglong)*(ushort *)(IMAGE_DOS_HEADER_140000000.e_magic + lVar4 + 6);
      pwVar1 = pwVar5 + uVar2 * 0x14;
      for (; pwVar5 != pwVar1; pwVar5 = pwVar5 + 0x14) {
        if (((ulonglong)*(uint *)(pwVar5 + 6) <= param_1 - 0x140000000U) &&
           (uVar2 = (ulonglong)(*(int *)(pwVar5 + 4) + *(uint *)(pwVar5 + 6)),
           param_1 - 0x140000000U < uVar2)) goto LAB_1400019ca;
      }
      pwVar5 = (word *)0x0;
LAB_1400019ca:
      if (pwVar5 == (word *)0x0) {
        return uVar2 & 0xffffffffffffff00;
      }
      uVar3 = (uint7)(uVar2 >> 8);
      if (*(int *)(pwVar5 + 0x12) < 0) {
        return (ulonglong)uVar3 << 8;
      }
      return CONCAT71(uVar3,1);
    }
  }
  return uVar2 & 0xffffffffffffff00;
}


// Function: __scrt_release_startup_lock

/* Library Function - Single Match
    __scrt_release_startup_lock
   
   Libraries: Visual Studio 2015 Release, Visual Studio 2017 Release, Visual Studio 2019 Release */

void __scrt_release_startup_lock(char param_1)

{
  bool bVar1;
  undefined3 extraout_var;
  
  bVar1 = __scrt_is_ucrt_dll_in_use();
  if ((CONCAT31(extraout_var,bVar1) != 0) && (param_1 == '\0')) {
    LOCK();
    DAT_1400055f8 = 0;
    UNLOCK();
  }
  return;
}


// Function: __scrt_uninitialize_crt

/* Library Function - Single Match
    __scrt_uninitialize_crt
   
   Library: Visual Studio 2019 Release */

undefined1 __scrt_uninitialize_crt(undefined8 param_1,char param_2)

{
  if ((DAT_140005600 == '\0') || (param_2 == '\0')) {
    FUN_140001b64();
    FUN_140001b64();
  }
  return 1;
}


// Function: _onexit

/* Library Function - Single Match
    _onexit
   
   Library: Visual Studio 2019 Release */

_onexit_t __cdecl _onexit(_onexit_t _Func)

{
  int iVar1;
  _onexit_t p_Var2;
  
  if (DAT_140005608 == -1) {
    iVar1 = _crt_atexit();
  }
  else {
    iVar1 = _register_onexit_function(&DAT_140005608);
  }
  p_Var2 = (_onexit_t)0x0;
  if (iVar1 == 0) {
    p_Var2 = _Func;
  }
  return p_Var2;
}


// Function: atexit

/* Library Function - Single Match
    atexit
   
   Library: Visual Studio 2019 Release */

int __cdecl atexit(_func_5014 *param_1)

{
  _onexit_t p_Var1;
  
  p_Var1 = _onexit((_onexit_t)param_1);
  return (p_Var1 != (_onexit_t)0x0) - 1;
}


// Function: FUN_140001a90

void FUN_140001a90(void)

{
  DWORD DVar1;
  _FILETIME local_res8;
  LARGE_INTEGER local_res10;
  _FILETIME local_18 [2];
  
  if (DAT_140005000 == 0x2b992ddfa232) {
    local_res8.dwLowDateTime = 0;
    local_res8.dwHighDateTime = 0;
    GetSystemTimeAsFileTime(&local_res8);
    local_18[0] = local_res8;
    DVar1 = GetCurrentThreadId();
    local_18[0] = (_FILETIME)((ulonglong)local_18[0] ^ (ulonglong)DVar1);
    DVar1 = GetCurrentProcessId();
    local_18[0] = (_FILETIME)((ulonglong)local_18[0] ^ (ulonglong)DVar1);
    QueryPerformanceCounter(&local_res10);
    DAT_140005000 =
         ((ulonglong)local_res10.s.LowPart << 0x20 ^
          CONCAT44(local_res10.s.HighPart,local_res10.s.LowPart) ^ (ulonglong)local_18[0] ^
         (ulonglong)local_18) & 0xffffffffffff;
    if (DAT_140005000 == 0x2b992ddfa232) {
      DAT_140005000 = 0x2b992ddfa233;
    }
  }
  DAT_140005040 = ~DAT_140005000;
  return;
}


// Function: FUN_140001b40

undefined8 FUN_140001b40(void)

{
  return 0;
}


// Function: FUN_140001b44

undefined8 FUN_140001b44(void)

{
  return 1;
}


// Function: FUN_140001b4c

undefined8 FUN_140001b4c(void)

{
  return 0x4000;
}


// Function: FUN_140001b54

void FUN_140001b54(void)

{
                    /* WARNING: Could not recover jumptable at 0x000140001b5b. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  InitializeSListHead(&DAT_140005640);
  return;
}


// Function: FUN_140001b64

undefined1 FUN_140001b64(void)

{
  return 1;
}


// Function: _guard_check_icall

void _guard_check_icall(void)

{
  return;
}


// Function: FUN_140001b6c

undefined * FUN_140001b6c(void)

{
  return &DAT_140005650;
}


// Function: FUN_140001b74

void FUN_140001b74(void)

{
  ulonglong *puVar1;
  
  puVar1 = (ulonglong *)FUN_140001000();
  *puVar1 = *puVar1 | 0x24;
  puVar1 = (ulonglong *)FUN_140001b6c();
  *puVar1 = *puVar1 | 2;
  return;
}


// Function: FUN_140001b90

bool FUN_140001b90(void)

{
  return DAT_14000504c == 0;
}


// Function: FUN_140001b9c

undefined * FUN_140001b9c(void)

{
  return &DAT_140005670;
}


// Function: FUN_140001ba4

undefined * FUN_140001ba4(void)

{
  return &DAT_140005668;
}


// Function: FUN_140001bac

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140001bac(void)

{
  _DAT_140005658 = 0;
  return;
}


// Function: FUN_140001bb8

void FUN_140001bb8(undefined4 param_1)

{
  code *pcVar1;
  BOOL BVar2;
  LONG LVar3;
  PRUNTIME_FUNCTION FunctionEntry;
  undefined1 *puVar4;
  undefined8 unaff_retaddr;
  DWORD64 local_res10;
  undefined1 local_res18 [8];
  undefined1 local_res20 [8];
  undefined1 auStack_5c8 [8];
  undefined1 auStack_5c0 [232];
  undefined1 local_4d8 [152];
  undefined1 *local_440;
  DWORD64 local_3e0;
  
  puVar4 = auStack_5c8;
  BVar2 = IsProcessorFeaturePresent(0x17);
  if (BVar2 != 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)(param_1);
    puVar4 = auStack_5c0;
  }
  *(undefined8 *)(puVar4 + -8) = 0x140001bec;
  FUN_140001bac();
  *(undefined8 *)(puVar4 + -8) = 0x140001bfd;
  memset(local_4d8,0,0x4d0);
  *(undefined8 *)(puVar4 + -8) = 0x140001c07;
  RtlCaptureContext(local_4d8);
  *(undefined8 *)(puVar4 + -8) = 0x140001c21;
  FunctionEntry = RtlLookupFunctionEntry(local_3e0,&local_res10,(PUNWIND_HISTORY_TABLE)0x0);
  if (FunctionEntry != (PRUNTIME_FUNCTION)0x0) {
    *(undefined8 *)(puVar4 + 0x38) = 0;
    *(undefined1 **)(puVar4 + 0x30) = local_res18;
    *(undefined1 **)(puVar4 + 0x28) = local_res20;
    *(undefined1 **)(puVar4 + 0x20) = local_4d8;
    *(undefined8 *)(puVar4 + -8) = 0x140001c65;
    RtlVirtualUnwind(0,local_res10,local_3e0,FunctionEntry,*(PCONTEXT *)(puVar4 + 0x20),
                     *(PVOID **)(puVar4 + 0x28),*(PDWORD64 *)(puVar4 + 0x30),
                     *(PKNONVOLATILE_CONTEXT_POINTERS *)(puVar4 + 0x38));
  }
  local_440 = &stack0x00000008;
  *(undefined8 *)(puVar4 + -8) = 0x140001c97;
  memset(puVar4 + 0x50,0,0x98);
  *(undefined8 *)(puVar4 + 0x60) = unaff_retaddr;
  *(undefined4 *)(puVar4 + 0x50) = 0x40000015;
  *(undefined4 *)(puVar4 + 0x54) = 1;
  *(undefined8 *)(puVar4 + -8) = 0x140001cb9;
  BVar2 = IsDebuggerPresent();
  *(undefined1 **)(puVar4 + 0x40) = puVar4 + 0x50;
  *(undefined1 **)(puVar4 + 0x48) = local_4d8;
  *(undefined8 *)(puVar4 + -8) = 0x140001cd6;
  SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)0x0);
  *(undefined8 *)(puVar4 + -8) = 0x140001ce1;
  LVar3 = UnhandledExceptionFilter((_EXCEPTION_POINTERS *)(puVar4 + 0x40));
  if ((LVar3 == 0) && (BVar2 != 1)) {
    *(undefined8 *)(puVar4 + -8) = 0x140001cf2;
    FUN_140001bac();
  }
  return;
}


// Function: FUN_140001d0c

bool FUN_140001d0c(void)

{
  HMODULE pHVar1;
  longlong lVar2;
  bool bVar3;
  
  pHVar1 = GetModuleHandleW((LPCWSTR)0x0);
  if ((((pHVar1 == (HMODULE)0x0) || ((short)pHVar1->unused != 0x5a4d)) ||
      (lVar2 = (longlong)pHVar1[0xf].unused, *(int *)((longlong)&pHVar1->unused + lVar2) != 0x4550))
     || ((*(short *)((longlong)&pHVar1[6].unused + lVar2) != 0x20b ||
         (*(uint *)((longlong)&pHVar1[0x21].unused + lVar2) < 0xf)))) {
    bVar3 = false;
  }
  else {
    bVar3 = *(int *)((longlong)&pHVar1[0x3e].unused + lVar2) != 0;
  }
  return bVar3;
}


// Function: FUN_140001d60

void FUN_140001d60(void)

{
                    /* WARNING: Could not recover jumptable at 0x000140001d67. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  SetUnhandledExceptionFilter(FUN_140001d70);
  return;
}


// Function: FUN_140001d70

undefined8 FUN_140001d70(undefined8 *param_1)

{
  int iVar1;
  int *piVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  piVar2 = (int *)*param_1;
  if ((*piVar2 == -0x1f928c9d) && (piVar2[6] == 4)) {
    iVar1 = piVar2[8];
    if ((iVar1 == 0x19930520) || ((iVar1 + 0xe66cfadfU < 2 || (iVar1 == 0x1994000)))) {
      puVar4 = (undefined8 *)__current_exception();
      *puVar4 = piVar2;
      uVar3 = param_1[1];
      puVar4 = (undefined8 *)__current_exception_context();
      *puVar4 = uVar3;
                    /* WARNING: Subroutine does not return */
      terminate();
    }
  }
  return 0;
}


// Function: FUN_140001dd4

void FUN_140001dd4(void)

{
  longlong *plVar1;
  
  for (plVar1 = &DAT_1400038d8; plVar1 < &DAT_1400038d8; plVar1 = plVar1 + 1) {
    if (*plVar1 != 0) {
      (*(code *)PTR__guard_dispatch_icall_140003230)();
    }
  }
  return;
}


// Function: FUN_140001e10

void FUN_140001e10(void)

{
  longlong *plVar1;
  
  for (plVar1 = &DAT_1400038e8; plVar1 < &DAT_1400038e8; plVar1 = plVar1 + 1) {
    if (*plVar1 != 0) {
      (*(code *)PTR__guard_dispatch_icall_140003230)();
    }
  }
  return;
}


// Function: FUN_140001e4c

/* WARNING: Removing unreachable block (ram,0x000140001f3d) */
/* WARNING: Removing unreachable block (ram,0x000140001f2d) */
/* WARNING: Removing unreachable block (ram,0x000140001f08) */
/* WARNING: Removing unreachable block (ram,0x000140001e86) */
/* WARNING: Removing unreachable block (ram,0x000140001e64) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_140001e4c(void)

{
  int *piVar1;
  uint *puVar2;
  int *piVar3;
  longlong lVar4;
  uint uVar5;
  byte bVar6;
  ulonglong uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  ulonglong uVar11;
  uint in_XCR0;
  
  piVar1 = (int *)cpuid_basic_info(0);
  puVar2 = (uint *)cpuid_Version_info(1);
  uVar5 = puVar2[3];
  if ((piVar1[2] == 0x49656e69 && piVar1[3] == 0x6c65746e) && piVar1[1] == 0x756e6547) {
    uVar8 = *puVar2 & 0xfff3ff0;
    _DAT_140005060 = 0x8000;
    _DAT_140005068 = 0xffffffffffffffff;
    if ((((uVar8 == 0x106c0) || (uVar8 == 0x20660)) || (uVar8 == 0x20670)) ||
       ((uVar8 - 0x30650 < 0x21 &&
        ((0x100010001U >> ((ulonglong)(uVar8 - 0x30650) & 0x3f) & 1) != 0)))) {
      DAT_140005660 = DAT_140005660 | 1;
    }
  }
  uVar8 = 0;
  uVar9 = 0;
  uVar10 = 0;
  uVar11 = 0;
  if (6 < *piVar1) {
    piVar3 = (int *)cpuid_Extended_Feature_Enumeration_info(7);
    uVar8 = piVar3[1];
    uVar9 = piVar3[2];
    if ((uVar8 >> 9 & 1) != 0) {
      DAT_140005660 = DAT_140005660 | 2;
    }
    if (0 < *piVar3) {
      lVar4 = cpuid_Extended_Feature_Enumeration_info(7);
      uVar10 = *(uint *)(lVar4 + 8);
    }
    if (0x23 < *piVar1) {
      lVar4 = cpuid(0x24);
      uVar11 = (ulonglong)*(uint *)(lVar4 + 4);
    }
  }
  _DAT_140005058 = 1;
  DAT_14000505c = 2;
  uVar7 = DAT_140005050 & 0xfffffffffffffffe;
  if ((uVar5 >> 0x14 & 1) != 0) {
    _DAT_140005058 = 2;
    DAT_14000505c = 6;
    uVar7 = DAT_140005050 & 0xffffffffffffffee;
  }
  DAT_140005050 = uVar7;
  if ((uVar5 >> 0x1b & 1) != 0) {
    if (((uVar5 >> 0x1c & 1) != 0) && (bVar6 = (byte)in_XCR0, (bVar6 & 6) == 6)) {
      _DAT_140005058 = 3;
      uVar7 = DAT_140005050;
      uVar5 = DAT_14000505c | 8;
      if ((uVar8 & 0x20) != 0) {
        _DAT_140005058 = 5;
        uVar7 = DAT_140005050 & 0xfffffffffffffffd;
        uVar5 = DAT_14000505c | 0x28;
        if (((uVar8 & 0xd0030000) == 0xd0030000) && ((bVar6 & 0xe0) == 0xe0)) {
          DAT_14000505c = DAT_14000505c | 0x68;
          _DAT_140005058 = 6;
          uVar7 = DAT_140005050 & 0xffffffffffffffd9;
          uVar5 = DAT_14000505c;
        }
      }
      DAT_14000505c = uVar5;
      DAT_140005050 = uVar7;
      if ((uVar9 >> 0x17 & 1) != 0) {
        DAT_140005050 = DAT_140005050 & 0xfffffffffeffffff;
      }
      if (((uVar10 >> 0x13 & 1) != 0) && ((bVar6 & 0xe0) == 0xe0)) {
        _DAT_14000565c = (uint)uVar11 & 0x400ff;
        DAT_140005050 = ~((ulonglong)((uint)(uVar11 >> 0x10) & 6) | 0x1000029) & DAT_140005050;
        if (1 < (byte)_DAT_14000565c) {
          DAT_140005050 = DAT_140005050 & 0xffffffffffffffbf;
        }
      }
    }
    if (((uVar10 >> 0x15 & 1) != 0) && ((in_XCR0 >> 0x13 & 1) != 0)) {
      DAT_140005050 = DAT_140005050 & 0xffffffffffffff7f;
    }
  }
  return 0;
}


// Function: __scrt_is_ucrt_dll_in_use

/* Library Function - Single Match
    __scrt_is_ucrt_dll_in_use
   
   Library: Visual Studio 2019 Release */

bool __scrt_is_ucrt_dll_in_use(void)

{
  return DAT_140005070 != 0;
}


// Function: FUN_140002194

undefined8 FUN_140002194(undefined8 param_1,undefined8 param_2,undefined8 param_3,longlong param_4)

{
  FUN_1400021b4(param_2,param_4);
  return 1;
}


// Function: FUN_1400021b4

/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_1400021b4(undefined8 param_1,longlong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = (ulonglong)*(uint *)(*(longlong *)(param_2 + 0x10) + 8);
  uVar1 = *(ulonglong *)(param_2 + 8);
  if ((*(byte *)(uVar2 + 3 + uVar1) & 0xf) != 0) {
    uVar1 = (ulonglong)*(byte *)(uVar2 + 3 + uVar1) & 0xfffffff0;
  }
  return uVar1;
}


// Function: _guard_dispatch_icall

/* WARNING: This is an inlined function */

void _guard_dispatch_icall(void)

{
  code *UNRECOVERED_JUMPTABLE;
  
                    /* WARNING: Could not recover jumptable at 0x000140002230. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


// Function: FUN_140002256

void FUN_140002256(undefined8 *param_1)

{
  _seh_filter_exe(*(undefined4 *)*param_1,param_1);
  return;
}


// Function: FUN_140002274

bool FUN_140002274(undefined8 *param_1)

{
  return *(int *)*param_1 == -0x3ffffffb;
}

