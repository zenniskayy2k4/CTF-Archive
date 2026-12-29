
// Function: entry

undefined8 entry(HMODULE param_1,int param_2)

{
  FARPROC pFVar1;
  CHAR local_18 [16];
  
  GetTickCount();
  if (param_2 == 1) {
    builtin_memcpy(local_18,"CreateThread",0xd);
    pFVar1 = GetProcAddress(*(HMODULE *)
                             (*(longlong *)
                               **(undefined8 **)
                                 (*(longlong *)((longlong)ProcessEnvironmentBlock + 0x18) + 0x20) +
                             0x20),local_18);
    DisableThreadLibraryCalls(param_1);
    if (pFVar1 != (FARPROC)0x0) {
      (*pFVar1)(0,0,FUN_180001500,0,0,0);
    }
    GetTickCount();
  }
  return 1;
}


// Function: FUN_180001130

ulonglong FUN_180001130(char *param_1)

{
  ulonglong uVar1;
  longlong lVar2;
  char cVar3;
  ulonglong uVar4;
  code *lpBaseAddress;
  HANDLE hProcess;
  uint uVar5;
  ulonglong uVar6;
  ulonglong *puVar7;
  ulonglong uVar8;
  undefined8 local_res8;
  undefined8 local_res10;
  undefined8 local_res18;
  ulonglong local_78 [8];
  
  uVar4 = 0;
  if (*param_1 != '\0') {
    do {
      uVar4 = uVar4 + 1;
    } while (param_1[uVar4] != '\0');
    if (uVar4 == 0x3e) {
      lpBaseAddress = VirtualAlloc((LPVOID)0x0,0x400,0x3000,0x40);
      puVar7 = local_78;
      local_res10 = 0xdeadbeef1337c0de;
      local_78[0] = 0x8bfbb4b3bccda3c6;
      uVar8 = 1;
      local_res18 = -0x3501454174520ff3;
      local_78[1] = 0x3535088f390968ca;
      uVar4 = 0;
      local_78[2] = 0x50577fe3ab709ef8;
      local_78[3] = 0x828b4d8d589a8ccb;
      local_78[4] = 0x3072828b04e41825;
      local_78[5] = 0x251f8d7224a8516;
      local_78[6] = 0xa024c2bcab37290f;
      local_78[7] = 0xcf2aa0c934732c19;
      do {
        lVar2 = local_res18;
        uVar1 = local_res10;
        local_res8 = 0;
        uVar6 = 0x3e - uVar4;
        if (uVar6 < 9) {
          if (uVar6 != 0) goto LAB_180001278;
        }
        else {
          uVar6 = 8;
LAB_180001278:
          FUN_180001910((undefined1 *)&local_res8,(longlong)(param_1 + uVar4),uVar6);
        }
        *(undefined4 *)lpBaseAddress = 0x170b0f53;
        lpBaseAddress[4] = SUB81(local_res8,0);
        lpBaseAddress[5] = local_res8._1_1_;
        lpBaseAddress[6] = local_res8._2_1_;
        lpBaseAddress[7] = local_res8._3_1_;
        lpBaseAddress[8] = local_res8._4_1_;
        lpBaseAddress[9] = local_res8._5_1_;
        lpBaseAddress[10] = local_res8._6_1_;
        lpBaseAddress[0xb] = local_res8._7_1_;
        *(undefined4 *)(lpBaseAddress + 0xc) = 0xb0f9090;
        *(undefined4 *)(lpBaseAddress + 0x10) = 0xe801eb99;
        *(undefined2 *)(lpBaseAddress + 0x14) = 0xbb48;
        lpBaseAddress[0x17] = local_res10._1_1_;
        lpBaseAddress[0x18] = local_res10._2_1_;
        lpBaseAddress[0x19] = local_res10._3_1_;
        lpBaseAddress[0x1a] = local_res10._4_1_;
        lpBaseAddress[0x1b] = local_res10._5_1_;
        lpBaseAddress[0x1c] = local_res10._6_1_;
        lpBaseAddress[0x1d] = local_res10._7_1_;
        uVar6 = *puVar7;
        lpBaseAddress[0x16] = SUB81(uVar1,0);
        uVar6 = uVar6 ^ 0x6666666666666666;
        *(undefined4 *)(lpBaseAddress + 0x1e) = 0xc03302eb;
        *(undefined4 *)(lpBaseAddress + 0x22) = 0x48620b0f;
        lpBaseAddress[0x26] = (code)0xbb;
        lpBaseAddress[0x28] = local_res18._1_1_;
        lpBaseAddress[0x29] = local_res18._2_1_;
        lpBaseAddress[0x2a] = local_res18._3_1_;
        lpBaseAddress[0x2b] = local_res18._4_1_;
        lpBaseAddress[0x2c] = local_res18._5_1_;
        lpBaseAddress[0x2d] = local_res18._6_1_;
        lpBaseAddress[0x2e] = local_res18._7_1_;
        lpBaseAddress[0x27] = SUB81(lVar2,0);
        *(undefined4 *)(lpBaseAddress + 0x2f) = 0xe8;
        *(undefined4 *)(lpBaseAddress + 0x33) = 0x4834800;
        *(undefined4 *)(lpBaseAddress + 0x37) = 0xe9c30b24;
        *(undefined4 *)(lpBaseAddress + 0x3b) = 0x44332211;
        *(undefined4 *)(lpBaseAddress + 0x3f) = 0x482b0b0f;
        lpBaseAddress[0x43] = (code)0xbb;
        lpBaseAddress[0x45] = SUB81(uVar6 >> 8,0);
        lpBaseAddress[0x46] = SUB81(uVar6 >> 0x10,0);
        lpBaseAddress[0x47] = SUB81(uVar6 >> 0x18,0);
        lpBaseAddress[0x48] = SUB81(uVar6 >> 0x20,0);
        lpBaseAddress[0x49] = SUB81(uVar6 >> 0x28,0);
        lpBaseAddress[0x4a] = SUB81(uVar6 >> 0x30,0);
        lpBaseAddress[0x44] = SUB81(uVar6,0);
        lpBaseAddress[0x4b] = SUB81(uVar6 >> 0x38,0);
        *(undefined4 *)(lpBaseAddress + 0x4c) = 0x840f02eb;
        *(undefined4 *)(lpBaseAddress + 0x50) = 0xf1e0b0f;
        *(undefined4 *)(lpBaseAddress + 0x54) = 0xb60fc094;
        *(undefined2 *)(lpBaseAddress + 0x58) = 0x5bc0;
        lpBaseAddress[0x5a] = (code)0xc3;
        hProcess = GetCurrentProcess();
        FlushInstructionCache(hProcess,lpBaseAddress,0x5b);
        cVar3 = (*lpBaseAddress)();
        if (cVar3 == '\0') {
          uVar8 = 0;
          goto LAB_1800014a7;
        }
        local_res10 = (uVar1 >> 0x33 | uVar1 << 0xd) ^ uVar6;
        local_res18 = lVar2 + 0x1122334455667788;
        uVar5 = (int)uVar4 + 8;
        uVar4 = (ulonglong)uVar5;
        puVar7 = puVar7 + 1;
        if (0x3f < (int)uVar5) {
LAB_1800014a7:
          VirtualFree(lpBaseAddress,0,0x8000);
          return uVar8;
        }
      } while( true );
    }
  }
  return uVar4 & 0xffffffffffffff00;
}


// Function: FUN_180001500

void FUN_180001500(void)

{
  uint uVar1;
  longlong lVar2;
  DWORD DVar3;
  HANDLE pvVar4;
  HANDLE pvVar5;
  HMODULE hModule;
  FARPROC pFVar6;
  FARPROC pFVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  uint local_res8 [2];
  undefined1 local_res10 [8];
  undefined4 local_res18;
  CHAR local_d8 [16];
  CHAR local_c8 [16];
  char local_b8 [128];
  
  DVar3 = GetTickCount();
  if (DVar3 == 0x1337) {
                    /* WARNING: Subroutine does not return */
    ExitProcess(0);
  }
  AddVectoredExceptionHandler(1,FUN_1800016f0);
  AllocConsole();
  pvVar4 = GetStdHandle(0xfffffff5);
  pvVar5 = GetStdHandle(0xfffffff6);
  builtin_memcpy(local_c8,"WriteConsoleA",0xe);
  builtin_memcpy(local_d8,"ReadConsoleA",0xd);
  hModule = GetModuleHandleA("kernel32.dll");
  pFVar6 = GetProcAddress(hModule,local_c8);
  pFVar7 = GetProcAddress(hModule,local_d8);
  lVar11 = 0;
  lVar10 = lVar11;
  do {
    lVar9 = lVar10 + 1;
    lVar2 = lVar10 + 1;
    lVar10 = lVar9;
  } while ("Target Flag format: f13{...}\n"[lVar2] != '\0');
  (*pFVar6)(pvVar4,"Target Flag format: f13{...}\n",lVar9,local_res10,0);
  local_b8[0] = '\0';
  local_b8[1] = '\0';
  local_b8[2] = '\0';
  local_b8[3] = '\0';
  local_b8[4] = '\0';
  local_b8[5] = '\0';
  local_b8[6] = '\0';
  local_b8[7] = '\0';
  local_b8[8] = '\0';
  local_b8[9] = '\0';
  local_b8[10] = '\0';
  local_b8[0xb] = '\0';
  local_b8[0xc] = '\0';
  local_b8[0xd] = '\0';
  local_b8[0xe] = '\0';
  local_b8[0xf] = '\0';
  local_b8[0x10] = '\0';
  local_b8[0x11] = '\0';
  local_b8[0x12] = '\0';
  local_b8[0x13] = '\0';
  local_b8[0x14] = '\0';
  local_b8[0x15] = '\0';
  local_b8[0x16] = '\0';
  local_b8[0x17] = '\0';
  local_b8[0x18] = '\0';
  local_b8[0x19] = '\0';
  local_b8[0x1a] = '\0';
  local_b8[0x1b] = '\0';
  local_b8[0x1c] = '\0';
  local_b8[0x1d] = '\0';
  local_b8[0x1e] = '\0';
  local_b8[0x1f] = '\0';
  local_b8[0x20] = '\0';
  local_b8[0x21] = '\0';
  local_b8[0x22] = '\0';
  local_b8[0x23] = '\0';
  local_b8[0x24] = '\0';
  local_b8[0x25] = '\0';
  local_b8[0x26] = '\0';
  local_b8[0x27] = '\0';
  local_b8[0x28] = '\0';
  local_b8[0x29] = '\0';
  local_b8[0x2a] = '\0';
  local_b8[0x2b] = '\0';
  local_b8[0x2c] = '\0';
  local_b8[0x2d] = '\0';
  local_b8[0x2e] = '\0';
  local_b8[0x2f] = '\0';
  local_b8[0x30] = '\0';
  local_b8[0x31] = '\0';
  local_b8[0x32] = '\0';
  local_b8[0x33] = '\0';
  local_b8[0x34] = '\0';
  local_b8[0x35] = '\0';
  local_b8[0x36] = '\0';
  local_b8[0x37] = '\0';
  local_b8[0x38] = '\0';
  local_b8[0x39] = '\0';
  local_b8[0x3a] = '\0';
  local_b8[0x3b] = '\0';
  local_b8[0x3c] = '\0';
  local_b8[0x3d] = '\0';
  local_b8[0x3e] = '\0';
  local_b8[0x3f] = '\0';
  local_b8[0x40] = '\0';
  local_b8[0x41] = '\0';
  local_b8[0x42] = '\0';
  local_b8[0x43] = '\0';
  local_b8[0x44] = '\0';
  local_b8[0x45] = '\0';
  local_b8[0x46] = '\0';
  local_b8[0x47] = '\0';
  local_b8[0x48] = '\0';
  local_b8[0x49] = '\0';
  local_b8[0x4a] = '\0';
  local_b8[0x4b] = '\0';
  local_b8[0x4c] = '\0';
  local_b8[0x4d] = '\0';
  local_b8[0x4e] = '\0';
  local_b8[0x4f] = '\0';
  local_b8[0x50] = '\0';
  local_b8[0x51] = '\0';
  local_b8[0x52] = '\0';
  local_b8[0x53] = '\0';
  local_b8[0x54] = '\0';
  local_b8[0x55] = '\0';
  local_b8[0x56] = '\0';
  local_b8[0x57] = '\0';
  local_b8[0x58] = '\0';
  local_b8[0x59] = '\0';
  local_b8[0x5a] = '\0';
  local_b8[0x5b] = '\0';
  local_b8[0x5c] = '\0';
  local_b8[0x5d] = '\0';
  local_b8[0x5e] = '\0';
  local_b8[0x5f] = '\0';
  local_b8[0x60] = '\0';
  local_b8[0x61] = '\0';
  local_b8[0x62] = '\0';
  local_b8[99] = '\0';
  local_b8[100] = '\0';
  local_b8[0x65] = '\0';
  local_b8[0x66] = '\0';
  local_b8[0x67] = '\0';
  local_b8[0x68] = '\0';
  local_b8[0x69] = '\0';
  local_b8[0x6a] = '\0';
  local_b8[0x6b] = '\0';
  local_b8[0x6c] = '\0';
  local_b8[0x6d] = '\0';
  local_b8[0x6e] = '\0';
  local_b8[0x6f] = '\0';
  local_b8[0x70] = '\0';
  local_b8[0x71] = '\0';
  local_b8[0x72] = '\0';
  local_b8[0x73] = '\0';
  local_b8[0x74] = '\0';
  local_b8[0x75] = '\0';
  local_b8[0x76] = '\0';
  local_b8[0x77] = '\0';
  local_b8[0x78] = '\0';
  local_b8[0x79] = '\0';
  local_b8[0x7a] = '\0';
  local_b8[0x7b] = '\0';
  local_b8[0x7c] = '\0';
  local_b8[0x7d] = '\0';
  local_b8[0x7e] = '\0';
  local_b8[0x7f] = '\0';
  lVar10 = lVar11;
  do {
    do {
      lVar9 = lVar10 + 1;
      lVar2 = lVar10 + 1;
      lVar10 = lVar9;
    } while ("Enter flag: "[lVar2] != '\0');
    (*pFVar6)(pvVar4,"Enter flag: ",lVar9,local_res10,0);
    local_res8[0] = 0;
    (*pFVar7)(pvVar5,local_b8,0x7f,local_res8,0);
    uVar1 = local_res8[0];
    do {
      local_res8[0] = uVar1;
      if (local_res8[0] == 0) break;
      uVar1 = local_res8[0] - 1;
    } while ((local_b8[uVar1] == '\n') || (local_b8[uVar1] == '\r'));
    local_b8[local_res8[0]] = '\0';
    local_res18 = 0;
    uVar8 = FUN_180001130(local_b8);
    lVar10 = lVar11;
    if ((char)uVar8 == '\0') {
      do {
        lVar9 = lVar10 + 1;
        lVar2 = lVar10 + 1;
        lVar10 = lVar9;
      } while ("[-] Wrong.\n"[lVar2] != '\0');
      (*pFVar6)(pvVar4,"[-] Wrong.\n",lVar9,local_res10,0);
      lVar10 = lVar11;
    }
    else {
      do {
        lVar9 = lVar10 + 1;
        lVar2 = lVar10 + 1;
        lVar10 = lVar9;
      } while ("[+] Correct!\n"[lVar2] != '\0');
      (*pFVar6)(pvVar4,"[+] Correct!\n",lVar9,local_res10,0);
      lVar10 = lVar11;
    }
  } while( true );
}


// Function: FUN_1800016f0

undefined8 FUN_1800016f0(undefined8 *param_1)

{
  char cVar1;
  char *lpAddress;
  HANDLE hProcess;
  DWORD local_res8 [2];
  
  if (((*(int *)*param_1 == -0x3fffffe3) &&
      (lpAddress = *(char **)(param_1[1] + 0xf8), *lpAddress == '\x0f')) && (lpAddress[1] == '\v'))
  {
    cVar1 = lpAddress[2];
    VirtualProtect(lpAddress,0x10,0x40,local_res8);
    switch(cVar1) {
    case '\x17':
      lpAddress[0] = 'H';
      lpAddress[1] = -0x48;
      lpAddress[2] = lpAddress[3];
      lpAddress[3] = lpAddress[4];
      lpAddress[4] = lpAddress[5];
      lpAddress[5] = lpAddress[6];
      lpAddress[6] = lpAddress[7];
      lpAddress[7] = lpAddress[8];
      lpAddress[8] = lpAddress[9];
      lpAddress[9] = lpAddress[10];
      lpAddress[10] = -0x70;
      lpAddress[0xb] = -0x70;
      lpAddress[0xc] = -0x70;
      break;
    case '\x1e':
      lpAddress[0] = 'H';
      lpAddress[1] = '9';
      lpAddress[2] = -0x28;
      break;
    case '+':
      lpAddress[0] = 'H';
      lpAddress[1] = ')';
      lpAddress[2] = -0x28;
      break;
    case 'b':
      lpAddress[0] = 'H';
      lpAddress[1] = '1';
      lpAddress[2] = -0x28;
      break;
    case -0x67:
      lpAddress[0] = 'H';
      lpAddress[1] = '\x0f';
      lpAddress[2] = -0x38;
      break;
    case -0x3c:
      lpAddress[0] = 'H';
      lpAddress[1] = -0x75;
      lpAddress[2] = '\x01';
    }
    VirtualProtect(lpAddress,0x10,local_res8[0],local_res8);
    hProcess = GetCurrentProcess();
    FlushInstructionCache(hProcess,lpAddress,0x10);
    return 0xffffffff;
  }
  return 0;
}


// Function: FUN_180001910

undefined1 * FUN_180001910(undefined1 *param_1,longlong param_2,longlong param_3)

{
  undefined1 *puVar1;
  
  if (param_3 != 0) {
    puVar1 = param_1;
    do {
      *puVar1 = puVar1[param_2 - (longlong)param_1];
      puVar1 = puVar1 + 1;
      param_3 = param_3 + -1;
    } while (param_3 != 0);
  }
  return param_1;
}

