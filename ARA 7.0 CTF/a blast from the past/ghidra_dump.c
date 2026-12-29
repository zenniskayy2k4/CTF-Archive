
// Function: FUN_00401010

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int FUN_00401010(void)

{
  short sVar1;
  int iVar2;
  int iVar3;
  undefined4 *puVar4;
  int iVar5;
  undefined4 *puVar6;
  size_t sVar7;
  void *_Dst;
  int extraout_EAX;
  undefined4 *puVar8;
  int extraout_EAX_00;
  int unaff_FS_OFFSET;
  int local_34;
  _startupinfo local_24 [3];
  undefined1 *local_18;
  
  local_18 = &stack0x00000004;
  iVar5 = *(int *)(*(int *)(unaff_FS_OFFSET + 0x18) + 4);
  while( true ) {
    iVar3 = 0;
    LOCK();
    iVar2 = iVar5;
    if (DAT_00419038 != 0) {
      iVar3 = DAT_00419038;
      iVar2 = DAT_00419038;
    }
    DAT_00419038 = iVar2;
    UNLOCK();
    if (iVar3 == 0) {
      local_34 = 0;
      goto LAB_00401069;
    }
    if (iVar5 == iVar3) break;
    Sleep(1000);
  }
  local_34 = 1;
LAB_00401069:
  if (DAT_0041903c == 1) {
    _amsg_exit(0x1f);
    iVar5 = extraout_EAX_00;
    goto LAB_004013e7;
  }
  if (DAT_0041903c == 0) {
    DAT_0041903c = 1;
    FUN_00403060();
    DAT_00419074 = SetUnhandledExceptionFilter(FUN_00403400);
    FUN_00412470(&DAT_00401000);
    FUN_00403840();
    DAT_00419008 = 0;
    _DAT_00419050 = 1;
    _DAT_0041904c = 1;
    _DAT_00419048 = 1;
    if ((IMAGE_DOS_HEADER_00400000.e_magic == (char  [2])0x5a4d) &&
       (*(int *)(IMAGE_DOS_HEADER_00400000.e_lfanew + 0x400000) == 0x4550)) {
      sVar1 = *(short *)((int)IMAGE_DOS_HEADER_00400000.e_res_4_ +
                        (IMAGE_DOS_HEADER_00400000.e_lfanew - 4));
      if (sVar1 == 0x10b) {
        if (0xe < *(uint *)(&UNK_00400074 + IMAGE_DOS_HEADER_00400000.e_lfanew)) {
          DAT_00419008 = (uint)(*(int *)(&UNK_004000e8 + IMAGE_DOS_HEADER_00400000.e_lfanew) != 0);
        }
      }
      else if ((sVar1 == 0x20b) &&
              (0xe < *(uint *)(&UNK_00400084 + IMAGE_DOS_HEADER_00400000.e_lfanew))) {
        DAT_00419008 = (uint)(*(int *)(&UNK_004000f8 + IMAGE_DOS_HEADER_00400000.e_lfanew) != 0);
      }
    }
    if (DAT_0041905c == 0) {
      __set_app_type(1);
    }
    else {
      __set_app_type(2);
    }
    puVar4 = (undefined4 *)__p__fmode();
    *puVar4 = DAT_00419070;
    puVar4 = (undefined4 *)__p__commode();
    *puVar4 = DAT_00419058;
    iVar5 = FUN_00402d40();
    if (-1 < iVar5) {
      if (DAT_004130d4 == 1) {
        FUN_004033e0(&LAB_00402e30);
      }
      if (DAT_004130cc == -1) {
        FUN_00412480(-1);
      }
      iVar5 = FUN_004122a0(&DAT_00415ee4,&DAT_00415ee8);
      if (iVar5 != 0) {
        return 0xff;
      }
      local_24[0].newmode = DAT_00419044;
      iVar3 = FUN_004122f0(&DAT_00419014,(int *)&DAT_00419010,&DAT_0041900c,DAT_00419040,local_24);
      iVar5 = DAT_00419014;
      if ((-1 < iVar3) &&
         (puVar6 = malloc(DAT_00419014 * 4 + 4), puVar4 = DAT_00419010, puVar6 != (undefined4 *)0x0)
         ) {
        iVar3 = 0;
        puVar8 = puVar6;
        if (0 < iVar5) {
          do {
            sVar7 = strlen((char *)puVar4[iVar3]);
            _Dst = malloc(sVar7 + 1);
            puVar6[iVar3] = _Dst;
            if (_Dst == (void *)0x0) goto LAB_004012f7;
            puVar8 = puVar4 + iVar3;
            iVar3 = iVar3 + 1;
            memcpy(_Dst,(void *)*puVar8,sVar7 + 1);
          } while (iVar5 != iVar3);
          puVar8 = puVar6 + iVar5;
        }
        *puVar8 = 0;
        DAT_00419010 = puVar6;
        initterm(&DAT_00415edc,&DAT_00415ee0);
        FUN_00402d20();
        DAT_0041903c = 2;
        goto LAB_0040108e;
      }
    }
LAB_004012f7:
    _amsg_exit(8);
    iVar5 = extraout_EAX;
  }
  else {
    DAT_00419004 = 1;
LAB_0040108e:
    if (local_34 == 0) {
      DAT_00419038 = local_34;
      LOCK();
      UNLOCK();
    }
    if (PTR_tls_callback_0_00414f98 != (undefined *)0x0) {
      (*(code *)PTR_tls_callback_0_00414f98)(0,2,0);
    }
    puVar4 = (undefined4 *)__p___initenv();
    *puVar4 = DAT_0041900c;
    iVar5 = FUN_004014f0();
    if (DAT_00419008 == 0) {
LAB_004013e7:
                    /* WARNING: Subroutine does not return */
      exit(iVar5);
    }
    if (DAT_00419004 != 0) {
      return iVar5;
    }
  }
  _cexit();
  return iVar5;
}


// Function: entry

void entry(void)

{
  DAT_0041905c = 0;
  FUN_00401010();
  return;
}


// Function: FUN_00401420

void FUN_00401420(void)

{
  HMODULE hModule;
  FARPROC pFVar1;
  
  hModule = GetModuleHandleA("libgcc_s_dw2-1.dll");
  if (hModule == (HMODULE)0x0) {
    DAT_00413000 = (FARPROC)0x0;
    pFVar1 = (FARPROC)0x0;
  }
  else {
    DAT_00419018 = LoadLibraryA("libgcc_s_dw2-1.dll");
    pFVar1 = GetProcAddress(hModule,"__register_frame_info");
    DAT_00413000 = GetProcAddress(hModule,"__deregister_frame_info");
  }
  if (pFVar1 != (FARPROC)0x0) {
    (*pFVar1)(&DAT_004160d8,&DAT_0041901c);
  }
  atexit(FUN_004014c0);
  return;
}


// Function: FUN_004014c0

void FUN_004014c0(void)

{
  if (DAT_00413000 != (code *)0x0) {
    (*DAT_00413000)(&DAT_004160d8);
  }
  if (DAT_00419018 != (HMODULE)0x0) {
    FreeLibrary(DAT_00419018);
  }
  return;
}


// Function: FUN_004014f0

undefined4 FUN_004014f0(void)

{
  uint uVar1;
  FILE *pFVar2;
  size_t sVar3;
  undefined4 uVar4;
  byte *pbVar5;
  byte abStack_28a [10];
  uint auStack_280 [46];
  byte local_1c5 [12];
  undefined4 local_1b9;
  undefined4 local_1b5;
  undefined4 local_1b1;
  undefined4 local_1ad;
  undefined4 local_1a9;
  undefined4 local_1a5;
  undefined4 local_1a1;
  undefined4 local_19d;
  char acStack_199 [10];
  char acStack_18f [100];
  byte abStack_12b [40];
  undefined1 auStack_103 [64];
  undefined1 uStack_c3;
  byte local_c2 [2];
  undefined4 auStack_c0 [36];
  undefined4 uStack_30;
  FILE *pFStack_2c;
  uint uStack_28;
  uint uStack_24;
  uint uStack_20;
  int iStack_1c;
  uint uStack_18;
  uint uStack_14;
  
  FUN_00402d20();
  _local_c2 = 0;
  uStack_30 = 0;
  pbVar5 = local_c2 + 2;
  for (uVar1 = (uint)((int)&pFStack_2c - (int)(local_c2 + 2)) >> 2; uVar1 != 0; uVar1 = uVar1 - 1) {
    pbVar5[0] = 0;
    pbVar5[1] = 0;
    pbVar5[2] = 0;
    pbVar5[3] = 0;
    pbVar5 = pbVar5 + 4;
  }
  local_1b9 = 0;
  local_1b5 = 0;
  local_1b1 = 0;
  local_1ad = 0;
  local_1a9 = 0;
  local_1a5 = 0;
  local_1a1 = 0;
  local_19d = 0;
  local_1c5[0] = 0x74;
  local_1c5[1] = 0x68;
  local_1c5[2] = 0x69;
  local_1c5[3] = 0x73;
  local_1c5[4] = 0x2d;
  local_1c5[5] = 0x61;
  local_1c5[6] = 0x2d;
  local_1c5[7] = 0x6e;
  local_1c5[8] = 0x6f;
  local_1c5[9] = 0x6e;
  local_1c5[10] = 99;
  local_1c5[0xb] = 0x65;
  FUN_00403c50(&DAT_00414044);
  pFVar2 = (FILE *)(*(code *)PTR_FUN_004132ac)(0);
  fgets(acStack_199,10,pFVar2);
  FUN_00403c50(&DAT_00414044);
  pFVar2 = (FILE *)(*(code *)PTR_FUN_004132ac)(0);
  fgets(acStack_18f,100,pFVar2);
  FUN_00403c50(&DAT_00414044);
  pFVar2 = (FILE *)(*(code *)PTR_FUN_004132ac)(0);
  fgets((char *)abStack_12b,0x28,pFVar2);
  sVar3 = strcspn(acStack_199,"\n");
  acStack_199[sVar3] = '\0';
  sVar3 = strcspn(acStack_18f,"\n");
  acStack_18f[sVar3] = '\0';
  sVar3 = strcspn((char *)abStack_12b,"\n");
  abStack_12b[sVar3] = 0;
  uStack_14 = 0;
  while( true ) {
    if (DAT_00413048 <= uStack_14) {
      uStack_24 = 0xc;
      for (uStack_18 = 0; uStack_18 < uStack_24; uStack_18 = uStack_18 + 1) {
        local_1c5[uStack_18] = local_1c5[uStack_18] ^ 0xcd;
      }
      strcat((char *)local_c2,acStack_199);
      sVar3 = strlen((char *)local_c2);
      (local_c2 + sVar3)[0] = 0x7c;
      (local_c2 + sVar3)[1] = 0;
      strcat((char *)local_c2,acStack_18f);
      sVar3 = strlen((char *)local_c2);
      (local_c2 + sVar3)[0] = 0x7c;
      (local_c2 + sVar3)[1] = 0;
      strcat((char *)local_c2,(char *)abStack_12b);
      sVar3 = strlen((char *)local_c2);
      FUN_004020f3(local_c2,sVar3,(int)auStack_103);
      uStack_c3 = 0;
      for (iStack_1c = 0; iStack_1c < 0x20; iStack_1c = iStack_1c + 1) {
        FUN_00403cc0();
      }
      FUN_00402b68(auStack_280,&local_1b9,(undefined4 *)local_1c5,0,0);
      FUN_00402be3(auStack_280,0x413060,DAT_004130a8);
      abStack_28a[0] = 0x9d;
      abStack_28a[1] = 0x9a;
      abStack_28a[2] = 0x81;
      abStack_28a[3] = 0x82;
      abStack_28a[4] = 0x8a;
      abStack_28a[5] = 0xc1;
      abStack_28a[6] = 0x8c;
      abStack_28a[7] = 0x80;
      abStack_28a[8] = 0x82;
      abStack_28a[9] = 0xef;
      uStack_28 = 10;
      for (uStack_20 = 0; uStack_20 < uStack_28; uStack_20 = uStack_20 + 1) {
        abStack_28a[uStack_20] = abStack_28a[uStack_20] ^ 0xef;
      }
      pFStack_2c = fopen((char *)abStack_28a,"wb");
      if (pFStack_2c == (FILE *)0x0) {
        perror("Failed to open file");
        uVar4 = 1;
      }
      else {
        fwrite(&DAT_00413060,1,DAT_004130a8,pFStack_2c);
        fclose(pFStack_2c);
        FUN_00403c50(&DAT_00414068);
        uVar4 = 0x43;
      }
      return uVar4;
    }
    abStack_12b[uStack_14] = abStack_12b[uStack_14] ^ 0x67;
    if (abStack_12b[uStack_14] != s_____G_G0____5G0__5_G7_534GVG___G_00413020[uStack_14]) break;
    uStack_14 = uStack_14 + 1;
  }
  return 0;
}


// Function: FUN_004019dc

void __cdecl FUN_004019dc(undefined4 *param_1)

{
  param_1[2] = 0x6a09e667;
  param_1[3] = 0xbb67ae85;
  param_1[4] = 0x3c6ef372;
  param_1[5] = 0xa54ff53a;
  param_1[6] = 0x510e527f;
  param_1[7] = 0x9b05688c;
  param_1[8] = 0x1f83d9ab;
  param_1[9] = 0x5be0cd19;
  *param_1 = 0;
  param_1[1] = 0;
  *(undefined1 *)(param_1 + 0x1a) = 0;
  return;
}


// Function: FUN_00401a49

void __cdecl FUN_00401a49(int param_1,byte *param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint local_148 [8];
  uint auStack_128 [72];
  uint local_8;
  
  for (local_8 = 0; local_8 < 0x10; local_8 = local_8 + 1) {
    auStack_128[local_8] =
         (uint)*param_2 << 0x18 | (uint)param_2[1] << 0x10 | (uint)param_2[2] << 8 |
         (uint)param_2[3];
    param_2 = param_2 + 4;
  }
  for (local_8 = 0x10; local_8 < 0x40; local_8 = local_8 + 1) {
    auStack_128[local_8] =
         auStack_128[local_8 - 0x10] +
         (auStack_128[local_8 - 0xf] >> 3 ^
         (auStack_128[local_8 - 0xf] >> 7 | auStack_128[local_8 - 0xf] << 0x19) ^
         (auStack_128[local_8 - 0xf] << 0xe | auStack_128[local_8 - 0xf] >> 0x12)) +
         auStack_128[local_8 - 7] +
         (auStack_128[local_8 - 2] >> 10 ^
         (auStack_128[local_8 - 2] << 0xf | auStack_128[local_8 - 2] >> 0x11) ^
         (auStack_128[local_8 - 2] << 0xd | auStack_128[local_8 - 2] >> 0x13));
  }
  for (local_8 = 0; local_8 < 8; local_8 = local_8 + 1) {
    local_148[local_8] = *(uint *)(param_1 + 8 + local_8 * 4);
  }
  for (local_8 = 0; local_8 < 0x40; local_8 = local_8 + 1) {
    iVar1 = auStack_128[local_8] +
            local_148[7] +
            ((local_148[4] << 7 | local_148[4] >> 0x19) ^
            (local_148[4] >> 6 | local_148[4] << 0x1a) ^
            (local_148[4] >> 0xb | local_148[4] << 0x15)) +
            (local_148[6] & ~local_148[4] ^ local_148[4] & local_148[5]) +
            *(int *)(CRYPT_SHACAL2_K + local_8 * 4);
    uVar3 = local_148[2] ^ local_148[1];
    uVar2 = local_148[2] & local_148[1];
    local_148[7] = local_148[6];
    local_148[6] = local_148[5];
    local_148[5] = local_148[4];
    local_148[4] = iVar1 + local_148[3];
    local_148[3] = local_148[2];
    local_148[2] = local_148[1];
    local_148[1] = local_148[0];
    local_148[0] = (uVar2 ^ local_148[0] & uVar3) +
                   ((local_148[0] << 10 | local_148[0] >> 0x16) ^
                   (local_148[0] >> 2 | local_148[0] << 0x1e) ^
                   (local_148[0] >> 0xd | local_148[0] << 0x13)) + iVar1;
  }
  for (local_8 = 0; local_8 < 8; local_8 = local_8 + 1) {
    *(uint *)(param_1 + 8 + local_8 * 4) = *(int *)(param_1 + 8 + local_8 * 4) + local_148[local_8];
  }
  return;
}


// Function: FUN_00401d1b

void __cdecl FUN_00401d1b(uint *param_1,byte *param_2,uint param_3)

{
  uint uVar1;
  byte local_50 [64];
  byte *local_10;
  
  local_10 = param_2;
  uVar1 = *param_1;
  *param_1 = uVar1 + param_3;
  param_1[1] = param_1[1] + (uint)CARRY4(uVar1,param_3);
  if (0x3f < param_3 + (byte)param_1[0x1a]) {
    memcpy(local_50,param_1 + 10,(uint)(byte)param_1[0x1a]);
    memcpy(local_50 + (byte)param_1[0x1a],local_10,0x40 - (byte)param_1[0x1a]);
    local_10 = local_10 + (0x40 - (uint)(byte)param_1[0x1a]);
    param_3 = (param_3 + (byte)param_1[0x1a]) - 0x40;
    *(undefined1 *)(param_1 + 0x1a) = 0;
    FUN_00401a49((int)param_1,local_50);
  }
  for (; 0x3f < param_3; param_3 = param_3 - 0x40) {
    FUN_00401a49((int)param_1,local_10);
    local_10 = local_10 + 0x40;
  }
  memcpy((void *)((int)param_1 + (byte)param_1[0x1a] + 0x28),local_10,param_3);
  *(char *)(param_1 + 0x1a) = (char)param_3 + (char)param_1[0x1a];
  return;
}


// Function: FUN_00401e5a

void __cdecl FUN_00401e5a(uint *param_1)

{
  int local_18;
  uint local_14;
  uint local_10;
  
  *(undefined1 *)((int)param_1 + (byte)param_1[0x1a] + 0x28) = 0x80;
  *(char *)(param_1 + 0x1a) = (char)param_1[0x1a] + '\x01';
  memset((void *)((int)param_1 + (byte)param_1[0x1a] + 0x28),0,0x40 - (byte)param_1[0x1a]);
  if (0x38 < (byte)param_1[0x1a]) {
    FUN_00401a49((int)param_1,(byte *)(param_1 + 10));
    memset(param_1 + 10,0,0x40);
  }
  local_10 = param_1[1] << 3 | *param_1 >> 0x1d;
  local_14 = *param_1 << 3;
  for (local_18 = 8; 0 < local_18; local_18 = local_18 + -1) {
    *(char *)((int)param_1 + local_18 + 0x5f) = (char)local_14;
    local_14 = local_14 >> 8 | local_10 << 0x18;
    local_10 = local_10 >> 8;
  }
  FUN_00401a49((int)param_1,(byte *)(param_1 + 10));
  return;
}


// Function: FUN_00401f5e

void __cdecl FUN_00401f5e(int param_1,int param_2)

{
  undefined4 local_8;
  
  for (local_8 = 0; local_8 < 8; local_8 = local_8 + 1) {
    *(char *)(param_2 + local_8 * 4) =
         (char)((uint)*(undefined4 *)(param_1 + 8 + local_8 * 4) >> 0x18);
    *(char *)(param_2 + local_8 * 4 + 1) =
         (char)((uint)*(undefined4 *)(param_1 + 8 + local_8 * 4) >> 0x10);
    *(char *)(param_2 + local_8 * 4 + 2) =
         (char)((uint)*(undefined4 *)(param_1 + 8 + local_8 * 4) >> 8);
    *(char *)(param_2 + local_8 * 4 + 3) = (char)*(undefined4 *)(param_1 + 8 + local_8 * 4);
  }
  return;
}


// Function: FUN_00402002

void __cdecl FUN_00402002(int param_1,uint param_2,int param_3)

{
  byte bVar1;
  uint local_8;
  
  for (local_8 = 0; local_8 < param_2; local_8 = local_8 + 1) {
    bVar1 = *(byte *)(local_8 + param_1);
    *(undefined *)(param_3 + local_8 * 2) = PTR_s_0123456789abcdef_00414f54[bVar1 >> 4];
    *(undefined *)(param_3 + local_8 * 2 + 1) = PTR_s_0123456789abcdef_00414f54[bVar1 & 0xf];
  }
  return;
}


// Function: FUN_004020a6

void __cdecl FUN_004020a6(byte *param_1,uint param_2,int param_3)

{
  uint local_7c [30];
  
  FUN_004019dc(local_7c);
  FUN_00401d1b(local_7c,param_1,param_2);
  FUN_00401e5a(local_7c);
  FUN_00401f5e((int)local_7c,param_3);
  return;
}


// Function: FUN_004020f3

void __cdecl FUN_004020f3(byte *param_1,uint param_2,int param_3)

{
  undefined1 local_2c [40];
  
  FUN_004020a6(param_1,param_2,(int)local_2c);
  FUN_00402002((int)local_2c,0x20,param_3);
  return;
}


// Function: FUN_00402130

uint __cdecl FUN_00402130(uint param_1,byte param_2)

{
  return param_1 << (param_2 & 0x1f) | param_1 >> 0x20 - (param_2 & 0x1f);
}


// Function: FUN_00402141

undefined4 __cdecl FUN_00402141(undefined4 *param_1)

{
  return *param_1;
}


// Function: FUN_00402195

void __cdecl FUN_00402195(int param_1,undefined4 *param_2,undefined4 *param_3)

{
  undefined4 uVar1;
  
  memcpy((void *)(param_1 + 0x44),param_2,0x20);
  memcpy((void *)(param_1 + 100),param_3,0xc);
  uVar1 = FUN_00402141((undefined4 *)"expand 32-byte k");
  *(undefined4 *)(param_1 + 0x78) = uVar1;
  uVar1 = FUN_00402141((undefined4 *)"nd 32-byte k");
  *(undefined4 *)(param_1 + 0x7c) = uVar1;
  uVar1 = FUN_00402141((undefined4 *)"2-byte k");
  *(undefined4 *)(param_1 + 0x80) = uVar1;
  uVar1 = FUN_00402141((undefined4 *)"te k");
  *(undefined4 *)(param_1 + 0x84) = uVar1;
  uVar1 = FUN_00402141(param_2);
  *(undefined4 *)(param_1 + 0x88) = uVar1;
  uVar1 = FUN_00402141(param_2 + 1);
  *(undefined4 *)(param_1 + 0x8c) = uVar1;
  uVar1 = FUN_00402141(param_2 + 2);
  *(undefined4 *)(param_1 + 0x90) = uVar1;
  uVar1 = FUN_00402141(param_2 + 3);
  *(undefined4 *)(param_1 + 0x94) = uVar1;
  uVar1 = FUN_00402141(param_2 + 4);
  *(undefined4 *)(param_1 + 0x98) = uVar1;
  uVar1 = FUN_00402141(param_2 + 5);
  *(undefined4 *)(param_1 + 0x9c) = uVar1;
  uVar1 = FUN_00402141(param_2 + 6);
  *(undefined4 *)(param_1 + 0xa0) = uVar1;
  uVar1 = FUN_00402141(param_2 + 7);
  *(undefined4 *)(param_1 + 0xa4) = uVar1;
  *(undefined4 *)(param_1 + 0xa8) = 0;
  uVar1 = FUN_00402141(param_3);
  *(undefined4 *)(param_1 + 0xac) = uVar1;
  uVar1 = FUN_00402141(param_3 + 1);
  *(undefined4 *)(param_1 + 0xb0) = uVar1;
  uVar1 = FUN_00402141(param_3 + 2);
  *(undefined4 *)(param_1 + 0xb4) = uVar1;
  memcpy((void *)(param_1 + 100),param_3,0xc);
  return;
}


// Function: FUN_00402353

void __cdecl FUN_00402353(int param_1,undefined4 param_2,int param_3)

{
  int iVar1;
  
  *(undefined4 *)(param_1 + 0xa8) = param_2;
  iVar1 = FUN_00402141((undefined4 *)(param_1 + 100));
  *(int *)(param_1 + 0xac) = iVar1 + param_3;
  return;
}


// Function: FUN_0040239a

void __cdecl FUN_0040239a(uint *param_1)

{
  uint uVar1;
  uint *puVar2;
  int local_18;
  int local_14;
  int local_10;
  
  for (local_10 = 0; local_10 < 0x10; local_10 = local_10 + 1) {
    param_1[local_10] = param_1[local_10 + 0x1e];
  }
  for (local_14 = 0; local_14 < 10; local_14 = local_14 + 1) {
    *param_1 = *param_1 + param_1[4];
    uVar1 = FUN_00402130(*param_1 ^ param_1[0xc],0x10);
    param_1[0xc] = uVar1;
    param_1[8] = param_1[8] + param_1[0xc];
    uVar1 = FUN_00402130(param_1[8] ^ param_1[4],0xc);
    param_1[4] = uVar1;
    *param_1 = *param_1 + param_1[4];
    uVar1 = FUN_00402130(*param_1 ^ param_1[0xc],8);
    param_1[0xc] = uVar1;
    param_1[8] = param_1[8] + param_1[0xc];
    uVar1 = FUN_00402130(param_1[8] ^ param_1[4],7);
    param_1[4] = uVar1;
    param_1[1] = param_1[1] + param_1[5];
    uVar1 = FUN_00402130(param_1[1] ^ param_1[0xd],0x10);
    param_1[0xd] = uVar1;
    param_1[9] = param_1[9] + param_1[0xd];
    uVar1 = FUN_00402130(param_1[9] ^ param_1[5],0xc);
    param_1[5] = uVar1;
    param_1[1] = param_1[1] + param_1[5];
    uVar1 = FUN_00402130(param_1[1] ^ param_1[0xd],8);
    param_1[0xd] = uVar1;
    param_1[9] = param_1[9] + param_1[0xd];
    uVar1 = FUN_00402130(param_1[9] ^ param_1[5],7);
    param_1[5] = uVar1;
    param_1[2] = param_1[2] + param_1[6];
    uVar1 = FUN_00402130(param_1[2] ^ param_1[0xe],0x10);
    param_1[0xe] = uVar1;
    param_1[10] = param_1[10] + param_1[0xe];
    uVar1 = FUN_00402130(param_1[10] ^ param_1[6],0xc);
    param_1[6] = uVar1;
    param_1[2] = param_1[2] + param_1[6];
    uVar1 = FUN_00402130(param_1[2] ^ param_1[0xe],8);
    param_1[0xe] = uVar1;
    param_1[10] = param_1[10] + param_1[0xe];
    uVar1 = FUN_00402130(param_1[10] ^ param_1[6],7);
    param_1[6] = uVar1;
    param_1[3] = param_1[3] + param_1[7];
    uVar1 = FUN_00402130(param_1[3] ^ param_1[0xf],0x10);
    param_1[0xf] = uVar1;
    param_1[0xb] = param_1[0xb] + param_1[0xf];
    uVar1 = FUN_00402130(param_1[0xb] ^ param_1[7],0xc);
    param_1[7] = uVar1;
    param_1[3] = param_1[3] + param_1[7];
    uVar1 = FUN_00402130(param_1[3] ^ param_1[0xf],8);
    param_1[0xf] = uVar1;
    param_1[0xb] = param_1[0xb] + param_1[0xf];
    uVar1 = FUN_00402130(param_1[0xb] ^ param_1[7],7);
    param_1[7] = uVar1;
    *param_1 = *param_1 + param_1[5];
    uVar1 = FUN_00402130(*param_1 ^ param_1[0xf],0x10);
    param_1[0xf] = uVar1;
    param_1[10] = param_1[10] + param_1[0xf];
    uVar1 = FUN_00402130(param_1[10] ^ param_1[5],0xc);
    param_1[5] = uVar1;
    *param_1 = *param_1 + param_1[5];
    uVar1 = FUN_00402130(*param_1 ^ param_1[0xf],8);
    param_1[0xf] = uVar1;
    param_1[10] = param_1[10] + param_1[0xf];
    uVar1 = FUN_00402130(param_1[10] ^ param_1[5],7);
    param_1[5] = uVar1;
    param_1[1] = param_1[1] + param_1[6];
    uVar1 = FUN_00402130(param_1[1] ^ param_1[0xc],0x10);
    param_1[0xc] = uVar1;
    param_1[0xb] = param_1[0xb] + param_1[0xc];
    uVar1 = FUN_00402130(param_1[0xb] ^ param_1[6],0xc);
    param_1[6] = uVar1;
    param_1[1] = param_1[1] + param_1[6];
    uVar1 = FUN_00402130(param_1[1] ^ param_1[0xc],8);
    param_1[0xc] = uVar1;
    param_1[0xb] = param_1[0xb] + param_1[0xc];
    uVar1 = FUN_00402130(param_1[0xb] ^ param_1[6],7);
    param_1[6] = uVar1;
    param_1[2] = param_1[2] + param_1[7];
    uVar1 = FUN_00402130(param_1[2] ^ param_1[0xd],0x10);
    param_1[0xd] = uVar1;
    param_1[8] = param_1[8] + param_1[0xd];
    uVar1 = FUN_00402130(param_1[8] ^ param_1[7],0xc);
    param_1[7] = uVar1;
    param_1[2] = param_1[2] + param_1[7];
    uVar1 = FUN_00402130(param_1[2] ^ param_1[0xd],8);
    param_1[0xd] = uVar1;
    param_1[8] = param_1[8] + param_1[0xd];
    uVar1 = FUN_00402130(param_1[8] ^ param_1[7],7);
    param_1[7] = uVar1;
    param_1[3] = param_1[3] + param_1[4];
    uVar1 = FUN_00402130(param_1[3] ^ param_1[0xe],0x10);
    param_1[0xe] = uVar1;
    param_1[9] = param_1[9] + param_1[0xe];
    uVar1 = FUN_00402130(param_1[9] ^ param_1[4],0xc);
    param_1[4] = uVar1;
    param_1[3] = param_1[3] + param_1[4];
    uVar1 = FUN_00402130(param_1[3] ^ param_1[0xe],8);
    param_1[0xe] = uVar1;
    param_1[9] = param_1[9] + param_1[0xe];
    uVar1 = FUN_00402130(param_1[9] ^ param_1[4],7);
    param_1[4] = uVar1;
  }
  for (local_18 = 0; local_18 < 0x10; local_18 = local_18 + 1) {
    param_1[local_18] = param_1[local_18] + param_1[local_18 + 0x1e];
  }
  puVar2 = param_1 + 0x2a;
  *puVar2 = *puVar2 + 1;
  if ((*puVar2 == 0) && (param_1[0x2b] = param_1[0x2b] + 1, param_1[0x2b] == 0)) {
    assert("0 != counter[1]","chacha20-c/chacha20.c",0x59);
  }
  return;
}


// Function: FUN_00402b68

void __cdecl
FUN_00402b68(void *param_1,undefined4 *param_2,undefined4 *param_3,undefined4 param_4,int param_5)

{
  memset(param_1,0,0xb8);
  FUN_00402195((int)param_1,param_2,param_3);
  FUN_00402353((int)param_1,param_4,param_5);
  *(undefined4 *)((int)param_1 + 0x70) = param_4;
  *(int *)((int)param_1 + 0x74) = param_5;
  *(undefined4 *)((int)param_1 + 0x40) = 0x40;
  return;
}


// Function: FUN_00402be3

void __cdecl FUN_00402be3(uint *param_1,int param_2,uint param_3)

{
  uint local_10;
  
  for (local_10 = 0; local_10 < param_3; local_10 = local_10 + 1) {
    if (0x3f < param_1[0x10]) {
      FUN_0040239a(param_1);
      param_1[0x10] = 0;
    }
    *(byte *)(local_10 + param_2) =
         *(byte *)(local_10 + param_2) ^ *(byte *)((int)param_1 + param_1[0x10]);
    param_1[0x10] = param_1[0x10] + 1;
  }
  return;
}


// Function: FUN_00402c70

void FUN_00402c70(void)

{
  undefined *puVar1;
  code *pcVar2;
  
  pcVar2 = *(code **)PTR_DAT_004130c0;
  if (pcVar2 == (code *)0x0) {
    return;
  }
  do {
    (*pcVar2)();
    puVar1 = PTR_DAT_004130c0 + 4;
    pcVar2 = *(code **)(PTR_DAT_004130c0 + 4);
    PTR_DAT_004130c0 = puVar1;
  } while (pcVar2 != (code *)0x0);
  return;
}


// Function: FUN_00402cb0

void FUN_00402cb0(void)

{
  int iVar1;
  int iVar2;
  
  iVar2 = DAT_00415ec8;
  if (DAT_00415ec8 == -1) {
    iVar1 = 0;
    do {
      iVar2 = iVar1;
      iVar1 = iVar2 + 1;
    } while ((&DAT_00415ec8)[iVar2 + 1] != 0);
  }
  for (; iVar2 != 0; iVar2 = iVar2 + -1) {
    (*(code *)(&DAT_00415ec8)[iVar2])();
  }
  atexit(FUN_00402c70);
  return;
}


// Function: FUN_00402d20

void FUN_00402d20(void)

{
  if (DAT_00419034 != 0) {
    return;
  }
  DAT_00419034 = 1;
  FUN_00402cb0();
  return;
}


// Function: FUN_00402d40

undefined4 FUN_00402d40(void)

{
  return 0;
}


// Function: tls_callback_1

void tls_callback_1(undefined4 param_1,uint param_2)

{
  if ((param_2 != 3) && (param_2 != 0)) {
    return;
  }
  FUN_00403730(param_1,param_2);
  return;
}


// Function: tls_callback_0

/* WARNING: Removing unreachable block (ram,0x00402dcd) */
/* WARNING: Removing unreachable block (ram,0x00402dd0) */
/* WARNING: Removing unreachable block (ram,0x00402dd6) */
/* WARNING: Removing unreachable block (ram,0x00402dd8) */
/* WARNING: Removing unreachable block (ram,0x00402de3) */

void tls_callback_0(undefined4 param_1,int param_2)

{
  if (DAT_004130d0 != 2) {
    DAT_004130d0 = 2;
  }
  if ((param_2 != 2) && (param_2 == 1)) {
    FUN_00403730(param_1,1);
    return;
  }
  return;
}


// Function: FUN_00402eb0

void FUN_00402eb0(char *param_1)

{
  FILE *pFVar1;
  
  pFVar1 = (FILE *)FUN_004124a0(2);
  fprintf(pFVar1,"Mingw-w64 runtime failure:\n");
  pFVar1 = (FILE *)FUN_004124a0(2);
  vfprintf(pFVar1,param_1,&stack0x00000008);
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_00402f00

void FUN_00402f00(void)

{
  uint in_EAX;
  uint *puVar1;
  char *pcVar2;
  undefined4 *puVar3;
  int iVar4;
  SIZE_T SVar5;
  DWORD flNewProtect;
  BOOL BVar6;
  int iVar7;
  int iVar8;
  PDWORD lpflOldProtect;
  _MEMORY_BASIC_INFORMATION local_28;
  
  if (DAT_00419064 < 1) {
    iVar8 = 0;
  }
  else {
    iVar7 = 0;
    puVar1 = (uint *)(DAT_00419068 + 0xc);
    do {
      if ((*puVar1 <= in_EAX) && (in_EAX < *puVar1 + *(int *)(puVar1[1] + 8))) {
        return;
      }
      iVar7 = iVar7 + 1;
      puVar1 = puVar1 + 5;
      iVar8 = DAT_00419064;
    } while (iVar7 != DAT_00419064);
  }
  pcVar2 = FUN_00403950(in_EAX);
  if (pcVar2 == (char *)0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_00402eb0("Address %p has no image-section");
  }
  iVar8 = iVar8 * 0x14;
  puVar3 = (undefined4 *)(DAT_00419068 + iVar8);
  puVar3[4] = pcVar2;
  *puVar3 = 0;
  iVar4 = FUN_00403a90();
  iVar7 = *(int *)(pcVar2 + 0xc);
  *(LPCVOID *)(DAT_00419068 + 0xc + iVar8) = (LPCVOID)(iVar4 + iVar7);
  SVar5 = VirtualQuery((LPCVOID)(iVar4 + iVar7),&local_28,0x1c);
  if (SVar5 != 0) {
    if (((local_28.Protect - 4 & 0xfffffffb) != 0) && ((local_28.Protect - 0x40 & 0xffffffbf) != 0))
    {
      flNewProtect = 0x40;
      if (local_28.Protect == 2) {
        flNewProtect = 4;
      }
      lpflOldProtect = (PDWORD)(iVar8 + DAT_00419068);
      lpflOldProtect[2] = local_28.RegionSize;
      lpflOldProtect[1] = (DWORD)local_28.BaseAddress;
      BVar6 = VirtualProtect(local_28.BaseAddress,local_28.RegionSize,flNewProtect,lpflOldProtect);
      if (BVar6 == 0) {
        GetLastError();
                    /* WARNING: Subroutine does not return */
        FUN_00402eb0("  VirtualProtect failed with code 0x%x");
      }
    }
    DAT_00419064 = DAT_00419064 + 1;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_00402eb0("  VirtualQuery failed for %d bytes at address %p");
}


// Function: FUN_00403060

/* WARNING: Unable to track spacebase fully for stack */
/* WARNING: Removing unreachable block (ram,0x004030cb) */
/* WARNING: Removing unreachable block (ram,0x004030d4) */
/* WARNING: Removing unreachable block (ram,0x00403210) */
/* WARNING: Removing unreachable block (ram,0x0040321a) */
/* WARNING: Removing unreachable block (ram,0x00403228) */
/* WARNING: Removing unreachable block (ram,0x00403334) */
/* WARNING: Removing unreachable block (ram,0x004030d9) */
/* WARNING: Removing unreachable block (ram,0x004030e3) */
/* WARNING: Removing unreachable block (ram,0x0040322d) */
/* WARNING: Removing unreachable block (ram,0x00403239) */
/* WARNING: Removing unreachable block (ram,0x00403240) */
/* WARNING: Removing unreachable block (ram,0x0040327a) */
/* WARNING: Removing unreachable block (ram,0x00403347) */
/* WARNING: Removing unreachable block (ram,0x004030ee) */
/* WARNING: Removing unreachable block (ram,0x0040336b) */
/* WARNING: Removing unreachable block (ram,0x004030fa) */
/* WARNING: Removing unreachable block (ram,0x00403109) */
/* WARNING: Removing unreachable block (ram,0x00403110) */
/* WARNING: Removing unreachable block (ram,0x004032d0) */
/* WARNING: Removing unreachable block (ram,0x004032e2) */
/* WARNING: Removing unreachable block (ram,0x004032e7) */
/* WARNING: Removing unreachable block (ram,0x004032f5) */
/* WARNING: Removing unreachable block (ram,0x004032fc) */
/* WARNING: Removing unreachable block (ram,0x00403303) */
/* WARNING: Removing unreachable block (ram,0x0040313c) */
/* WARNING: Removing unreachable block (ram,0x00403290) */
/* WARNING: Removing unreachable block (ram,0x004032a6) */
/* WARNING: Removing unreachable block (ram,0x00403320) */
/* WARNING: Removing unreachable block (ram,0x00403145) */
/* WARNING: Removing unreachable block (ram,0x00403351) */
/* WARNING: Removing unreachable block (ram,0x0040314e) */
/* WARNING: Removing unreachable block (ram,0x0040315f) */
/* WARNING: Removing unreachable block (ram,0x00403164) */
/* WARNING: Removing unreachable block (ram,0x00403172) */
/* WARNING: Removing unreachable block (ram,0x0040317d) */
/* WARNING: Removing unreachable block (ram,0x004032aa) */
/* WARNING: Removing unreachable block (ram,0x00403186) */
/* WARNING: Removing unreachable block (ram,0x00403195) */
/* WARNING: Removing unreachable block (ram,0x004031b3) */
/* WARNING: Removing unreachable block (ram,0x004031bb) */
/* WARNING: Removing unreachable block (ram,0x004031c3) */
/* WARNING: Removing unreachable block (ram,0x004031d0) */
/* WARNING: Removing unreachable block (ram,0x004031e2) */
/* WARNING: Removing unreachable block (ram,0x004031fc) */
/* WARNING: Removing unreachable block (ram,0x00403207) */

void FUN_00403060(void)

{
  uint uVar1;
  undefined1 auStack_39 [41];
  
  if (DAT_00419060 == 0) {
    DAT_00419060 = 1;
    FUN_004039d0();
    uVar1 = FUN_00403c20();
    DAT_00419064 = 0;
    DAT_00419068 = (uint)(auStack_39 + -uVar1) & 0xfffffff0;
  }
  return;
}


// Function: FUN_004033e0

void __cdecl FUN_004033e0(undefined4 param_1)

{
  DAT_0041906c = param_1;
  __setusermatherr();
  return;
}


// Function: FUN_00403400

undefined4 FUN_00403400(undefined4 *param_1)

{
  uint uVar1;
  code *extraout_EAX;
  code *extraout_EAX_00;
  code *extraout_EAX_01;
  code *pcVar2;
  code *extraout_EAX_02;
  undefined4 uVar3;
  
  uVar1 = *(uint *)*param_1;
  if (uVar1 == 0xc0000093) {
LAB_004034da:
    uVar3 = 0;
    signal(8);
    pcVar2 = extraout_EAX_01;
    if (extraout_EAX_01 == (code *)0x1) {
      signal(8);
      FUN_00403840();
      return 0xffffffff;
    }
LAB_004034f7:
    if (pcVar2 != (code *)0x0) {
      (*pcVar2)(8,uVar3);
      return 0xffffffff;
    }
  }
  else {
    if (uVar1 < 0xc0000094) {
      if (uVar1 != 0xc000001d) {
        if (uVar1 < 0xc000001e) {
          if (uVar1 == 0xc0000005) {
            uVar3 = 0;
            signal(0xb);
            if (extraout_EAX == (code *)0x1) {
              signal(0xb);
              return 0xffffffff;
            }
            if (extraout_EAX != (code *)0x0) {
              (*extraout_EAX)(0xb,uVar3);
              return 0xffffffff;
            }
          }
          goto LAB_00403460;
        }
        if (4 < uVar1 + 0x3fffff73) goto LAB_00403460;
        goto LAB_004034da;
      }
    }
    else {
      if (uVar1 == 0xc0000094) {
        uVar3 = 0;
        signal(8);
        pcVar2 = extraout_EAX_02;
        if (extraout_EAX_02 == (code *)0x1) {
          signal(8);
          return 0xffffffff;
        }
        goto LAB_004034f7;
      }
      if (uVar1 != 0xc0000096) goto LAB_00403460;
    }
    uVar3 = 0;
    signal(4);
    if (extraout_EAX_00 == (code *)0x1) {
      signal(4);
      return 0xffffffff;
    }
    if (extraout_EAX_00 != (code *)0x0) {
      (*extraout_EAX_00)(4,uVar3);
      return 0xffffffff;
    }
  }
LAB_00403460:
  if (DAT_00419074 != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00403471. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar3 = (*DAT_00419074)();
    return uVar3;
  }
  return 0;
}


// Function: FUN_004035a0

void FUN_004035a0(void)

{
  DWORD *pDVar1;
  LPVOID pvVar2;
  DWORD DVar3;
  
  EnterCriticalSection((LPCRITICAL_SECTION)&DAT_00419080);
  for (pDVar1 = DAT_00419078; pDVar1 != (DWORD *)0x0; pDVar1 = (DWORD *)pDVar1[2]) {
    pvVar2 = TlsGetValue(*pDVar1);
    DVar3 = GetLastError();
    if ((pvVar2 != (LPVOID)0x0) && (DVar3 == 0)) {
      (*(code *)pDVar1[1])(pvVar2);
    }
  }
  LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00419080);
  return;
}


// Function: FUN_00403730

undefined4 __cdecl FUN_00403730(undefined4 param_1,uint param_2)

{
  void *pvVar1;
  void *_Memory;
  
  if (param_2 != 2) {
    if (param_2 < 3) {
      if (param_2 == 0) {
        if (DAT_0041907c != 0) {
          FUN_004035a0();
        }
        if (DAT_0041907c == 1) {
          DAT_0041907c = 1;
          _Memory = DAT_00419078;
          while (_Memory != (void *)0x0) {
            pvVar1 = *(void **)((int)_Memory + 8);
            free(_Memory);
            _Memory = pvVar1;
          }
          DAT_00419078 = (void *)0x0;
          DAT_0041907c = 0;
          DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_00419080);
        }
      }
      else {
        if (DAT_0041907c == 0) {
          InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_00419080);
        }
        DAT_0041907c = 1;
      }
    }
    else if ((param_2 == 3) && (DAT_0041907c != 0)) {
      FUN_004035a0();
    }
    return 1;
  }
  FUN_00403840();
  return 1;
}


// Function: FUN_00403840

void FUN_00403840(void)

{
  return;
}


// Function: FUN_00403950

char * __cdecl FUN_00403950(int param_1)

{
  char *pcVar1;
  uint uVar2;
  
  if (((IMAGE_DOS_HEADER_00400000.e_magic == (char  [2])0x5a4d) &&
      (*(int *)(IMAGE_DOS_HEADER_00400000.e_lfanew + 0x400000) == 0x4550)) &&
     (*(short *)((int)IMAGE_DOS_HEADER_00400000.e_res_4_ + (IMAGE_DOS_HEADER_00400000.e_lfanew - 4))
      == 0x10b)) {
    pcVar1 = (char *)(IMAGE_DOS_HEADER_00400000.e_lfanew + 0x400018 +
                     (uint)*(ushort *)
                            ((int)IMAGE_DOS_HEADER_00400000.e_res_4_ +
                            (IMAGE_DOS_HEADER_00400000.e_lfanew - 8)));
    if (*(ushort *)(IMAGE_DOS_HEADER_00400000.e_magic + IMAGE_DOS_HEADER_00400000.e_lfanew + 6) != 0
       ) {
      uVar2 = 0;
      do {
        if ((*(uint *)(pcVar1 + 0xc) <= param_1 - 0x400000U) &&
           (param_1 - 0x400000U < *(uint *)(pcVar1 + 0xc) + *(int *)(pcVar1 + 8))) {
          return pcVar1;
        }
        uVar2 = uVar2 + 1;
        pcVar1 = pcVar1 + 0x28;
      } while (*(ushort *)
                (IMAGE_DOS_HEADER_00400000.e_magic + IMAGE_DOS_HEADER_00400000.e_lfanew + 6) !=
               uVar2);
    }
    return (char *)0x0;
  }
  return (char *)0x0;
}


// Function: FUN_004039d0

undefined4 FUN_004039d0(void)

{
  if (((IMAGE_DOS_HEADER_00400000.e_magic == (char  [2])0x5a4d) &&
      (*(int *)(IMAGE_DOS_HEADER_00400000.e_lfanew + 0x400000) == 0x4550)) &&
     (*(short *)((int)IMAGE_DOS_HEADER_00400000.e_res_4_ + (IMAGE_DOS_HEADER_00400000.e_lfanew - 4))
      == 0x10b)) {
    return (uint)*(ushort *)
                  (IMAGE_DOS_HEADER_00400000.e_magic + IMAGE_DOS_HEADER_00400000.e_lfanew + 6);
  }
  return 0;
}


// Function: FUN_00403a90

undefined4 FUN_00403a90(void)

{
  if (((IMAGE_DOS_HEADER_00400000.e_magic == (char  [2])0x5a4d) &&
      (*(int *)(IMAGE_DOS_HEADER_00400000.e_lfanew + 0x400000) == 0x4550)) &&
     (*(short *)((int)IMAGE_DOS_HEADER_00400000.e_res_4_ + (IMAGE_DOS_HEADER_00400000.e_lfanew - 4))
      == 0x10b)) {
    return 0x400000;
  }
  return 0;
}


// Function: FUN_00403c20

uint FUN_00403c20(void)

{
  uint in_EAX;
  uint uVar1;
  undefined4 *puVar2;
  
  puVar2 = (undefined4 *)&stack0x00000004;
  uVar1 = in_EAX;
  if (0xfff < in_EAX) {
    do {
      puVar2 = puVar2 + -0x400;
      *puVar2 = *puVar2;
      uVar1 = uVar1 - 0x1000;
    } while (0x1000 < uVar1);
  }
  *(undefined4 *)((int)puVar2 - uVar1) = *(undefined4 *)((int)puVar2 - uVar1);
  return in_EAX;
}


// Function: FUN_00403c50

undefined4 __cdecl FUN_00403c50(undefined4 param_1)

{
  uint uVar1;
  int iVar2;
  undefined4 uVar3;
  
  uVar1 = FUN_004124a0(1);
  FUN_00412380(uVar1);
  iVar2 = FUN_004124a0(1);
  uVar3 = FUN_00409b30(0x6000,iVar2,0,param_1,&stack0x00000008);
  uVar1 = FUN_004124a0(1);
  FUN_004123f0(uVar1);
  return uVar3;
}


// Function: FUN_00403cc0

void FUN_00403cc0(void)

{
  FUN_00403cf0();
  return;
}


// Function: FUN_00403cf0

/* WARNING: Unable to track spacebase fully for stack */

void FUN_00403cf0(void)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  undefined4 *puVar4;
  undefined4 uStack_8;
  
  uStack_8 = 0x403cfb;
  uVar2 = FUN_00403c20();
  iVar1 = -uVar2;
  puVar4 = (undefined4 *)(&stack0x0000000c + iVar1);
  for (iVar3 = 0x404; iVar3 != 0; iVar3 = iVar3 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  (&stack0x00001010)[iVar1] = 1;
  *(undefined4 *)(&stack0x0000000c + iVar1) = *(undefined4 *)(&stack0x0000102c + iVar1);
  *(undefined4 *)(&stack0x00000004 + iVar1) = *(undefined4 *)(&stack0x00001034 + iVar1);
  *(undefined4 *)(&stack0x00000000 + iVar1) = *(undefined4 *)(&stack0x00001030 + iVar1);
  *(undefined1 **)(&stack0xfffffffc + iVar1) = &stack0x0000000c + iVar1;
  *(undefined4 *)((int)&uStack_8 + iVar1) = 0x403d3f;
  FUN_00404010(*(float10 **)(&stack0xfffffffc + iVar1),*(byte **)(&stack0x00000000 + iVar1),
               *(float10 **)(&stack0x00000004 + iVar1));
  return;
}


// Function: FUN_00403d50

void __fastcall FUN_00403d50(size_t param_1,int param_2)

{
  undefined4 *in_EAX;
  void *pvVar1;
  
  if (in_EAX != (undefined4 *)0x0) {
    pvVar1 = (void *)*in_EAX;
    if ((pvVar1 != (void *)0x0) && (param_2 - (int)pvVar1 != param_1)) {
      pvVar1 = realloc(pvVar1,param_2 - (int)pvVar1);
      if (pvVar1 != (void *)0x0) {
        *in_EAX = pvVar1;
      }
    }
    return;
  }
  return;
}


// Function: FUN_00403d90

void __fastcall FUN_00403d90(undefined4 param_1,undefined4 *param_2)

{
  uint *puVar1;
  int iVar2;
  undefined4 *in_EAX;
  uint uVar3;
  uint *_Memory;
  
  if (param_2 != (undefined4 *)0x0) {
    free((void *)*param_2);
    *param_2 = 0;
  }
  if ((in_EAX != (undefined4 *)0x0) && (_Memory = (uint *)*in_EAX, (uint *)*in_EAX != (uint *)0x0))
  {
    do {
      uVar3 = 0;
      if (*_Memory != 0) {
        do {
          free(*(void **)_Memory[uVar3 + 2]);
          iVar2 = uVar3 + 2;
          uVar3 = uVar3 + 1;
          *(undefined4 *)_Memory[iVar2] = 0;
        } while (uVar3 < *_Memory);
      }
      puVar1 = (uint *)_Memory[1];
      free(_Memory);
      _Memory = puVar1;
    } while (puVar1 != (uint *)0x0);
    *in_EAX = 0;
  }
  return;
}


// Function: FUN_00403e20

void * __fastcall FUN_00403e20(void *param_1,size_t *param_2)

{
  size_t in_EAX;
  void *pvVar1;
  uint _Size;
  
  if (*param_2 != in_EAX) {
    return param_1;
  }
  _Size = *param_2 * 2;
  if (_Size < 0x100) {
    _Size = 0x100;
  }
  if (param_1 == (void *)0x0) {
    pvVar1 = malloc(_Size);
    if (pvVar1 == (void *)0x0) {
      return (void *)0x0;
    }
  }
  else {
    pvVar1 = realloc(param_1,_Size);
    if (pvVar1 == (void *)0x0) {
      free(param_1);
      return (void *)0x0;
    }
  }
  *param_2 = _Size;
  return pvVar1;
}


// Function: FUN_00403e90

int __fastcall FUN_00403e90(undefined4 *param_1,undefined4 *param_2,undefined4 *param_3)

{
  void *pvVar1;
  void *_Memory;
  int in_EAX;
  
  if (in_EAX != -1) {
    if (param_2 != (undefined4 *)0x0) {
      _Memory = (void *)*param_2;
      while (_Memory != (void *)0x0) {
        pvVar1 = *(void **)((int)_Memory + 4);
        free(_Memory);
        _Memory = pvVar1;
      }
      *param_2 = 0;
    }
    if (param_1 != (undefined4 *)0x0) {
      free((void *)*param_1);
      *param_1 = 0;
    }
    if (param_3 != (undefined4 *)0x0) {
      free((void *)*param_3);
      *param_3 = 0;
    }
    return in_EAX;
  }
  FUN_00403d90(param_1,param_3);
  return -1;
}


// Function: FUN_00403f20

uint __fastcall FUN_00403f20(undefined4 param_1,int *param_2)

{
  byte bVar1;
  int iVar2;
  FILE *_File;
  undefined4 *in_EAX;
  uint uVar3;
  
  iVar2 = in_EAX[0x402];
  if (iVar2 == 0) {
    if ((*(byte *)(in_EAX + 0x403) & 1) == 0) {
      _File = (FILE *)*in_EAX;
      if ((*(byte *)(in_EAX + 0x401) & 1) == 0) {
        uVar3 = getc(_File);
        if (uVar3 != 0xffffffff) {
          *param_2 = *param_2 + 1;
          return uVar3;
        }
      }
      else {
        bVar1 = *(byte *)&_File->_ptr;
        if (bVar1 != 0) {
          *param_2 = *param_2 + 1;
          *in_EAX = (undefined1 *)((int)&_File->_ptr + 1);
          return (uint)bVar1;
        }
      }
      *(byte *)(in_EAX + 0x403) = *(byte *)(in_EAX + 0x403) | 1;
    }
    uVar3 = 0xffffffff;
  }
  else {
    in_EAX[0x402] = iVar2 + -1;
    uVar3 = in_EAX[iVar2];
    *param_2 = *param_2 + 1;
  }
  return uVar3;
}


// Function: FUN_00403fb0

void __fastcall FUN_00403fb0(int *param_1,undefined4 *param_2,byte param_3)

{
  int iVar1;
  int in_EAX;
  
  if (((param_3 & 1) == 0) && (in_EAX == -1)) {
    return;
  }
  if ((*(byte *)(param_2 + 0x401) & 1) != 0) {
    *param_1 = *param_1 + -1;
    iVar1 = param_2[0x402];
    param_2[iVar1 + 1] = in_EAX;
    param_2[0x402] = iVar1 + 1;
    return;
  }
  ungetc(in_EAX,(FILE *)*param_2);
  *param_1 = *param_1 + -1;
  return;
}


// Function: FUN_00404010

/* WARNING: Type propagation algorithm not settling */

int __cdecl FUN_00404010(float10 *param_1,byte *param_2,float10 *param_3)

{
  byte bVar1;
  byte *pbVar2;
  uint *puVar3;
  int iVar4;
  code *pcVar5;
  uint *puVar6;
  bool bVar7;
  undefined1 uVar8;
  lconv *plVar9;
  int iVar10;
  uint uVar11;
  size_t sVar12;
  int *piVar13;
  int iVar14;
  float10 *pfVar15;
  float10 *pfVar16;
  float10 *pfVar17;
  void *pvVar18;
  int iVar19;
  float10 *pfVar20;
  ulong uVar21;
  byte bVar22;
  float10 *extraout_ECX;
  float10 *extraout_ECX_00;
  float10 *extraout_ECX_01;
  float10 *extraout_ECX_02;
  float10 *extraout_ECX_03;
  float10 *extraout_ECX_04;
  float10 *extraout_ECX_05;
  float10 *extraout_ECX_06;
  float10 *extraout_ECX_07;
  float10 *extraout_ECX_08;
  float10 *extraout_ECX_09;
  float10 *extraout_ECX_10;
  float10 *extraout_ECX_11;
  float10 *extraout_ECX_12;
  float10 *extraout_ECX_13;
  float10 *extraout_ECX_14;
  undefined4 extraout_ECX_15;
  float10 *extraout_ECX_16;
  float10 *extraout_ECX_17;
  float10 *extraout_ECX_18;
  float10 *extraout_ECX_19;
  float10 *extraout_ECX_20;
  float10 *extraout_ECX_21;
  undefined4 extraout_ECX_22;
  float10 *extraout_ECX_23;
  float10 *extraout_ECX_24;
  undefined4 extraout_ECX_25;
  float10 *extraout_ECX_26;
  float10 *extraout_ECX_27;
  undefined4 extraout_ECX_28;
  float10 *extraout_ECX_29;
  float10 *extraout_ECX_30;
  float10 *extraout_ECX_31;
  float10 *extraout_ECX_32;
  float10 *extraout_ECX_33;
  float10 *extraout_ECX_34;
  undefined4 extraout_ECX_35;
  float10 *extraout_ECX_36;
  float10 *extraout_ECX_37;
  float10 *extraout_ECX_38;
  float10 *extraout_ECX_39;
  float10 *extraout_ECX_40;
  float10 *extraout_ECX_41;
  float10 *extraout_ECX_42;
  float10 *extraout_ECX_43;
  float10 *extraout_ECX_44;
  float10 *extraout_ECX_45;
  float10 *extraout_ECX_46;
  float10 *extraout_ECX_47;
  undefined4 extraout_ECX_48;
  float10 *extraout_ECX_49;
  float10 *extraout_ECX_50;
  float10 *extraout_ECX_51;
  float10 *extraout_ECX_52;
  float10 *extraout_ECX_53;
  float10 *extraout_ECX_54;
  float10 *extraout_ECX_55;
  undefined4 extraout_ECX_56;
  float10 *extraout_ECX_57;
  float10 *extraout_ECX_58;
  float10 *extraout_ECX_59;
  float10 *extraout_ECX_60;
  float10 *extraout_ECX_61;
  undefined4 uVar23;
  undefined4 extraout_ECX_62;
  float10 *extraout_ECX_63;
  float10 *extraout_ECX_64;
  undefined4 extraout_ECX_65;
  float10 *extraout_ECX_66;
  float10 *extraout_ECX_67;
  float10 *extraout_ECX_68;
  float10 *extraout_ECX_69;
  float10 *extraout_ECX_70;
  float10 *extraout_ECX_71;
  float10 *extraout_ECX_72;
  float10 *extraout_ECX_73;
  float10 *extraout_ECX_74;
  float10 *extraout_ECX_75;
  float10 *extraout_ECX_76;
  float10 *extraout_ECX_77;
  float10 *extraout_ECX_78;
  float10 *extraout_ECX_79;
  float10 *extraout_ECX_80;
  undefined4 extraout_ECX_81;
  float10 *extraout_ECX_82;
  float10 *extraout_ECX_83;
  float10 *extraout_ECX_84;
  byte bVar24;
  uint uVar25;
  uint uVar26;
  undefined2 *puVar27;
  undefined1 *puVar28;
  char cVar29;
  byte *pbVar30;
  float10 *pfVar31;
  float10 *pfVar32;
  float10 *pfVar33;
  byte *pbVar34;
  undefined *puVar35;
  char *pcVar36;
  bool bVar37;
  float10 fVar38;
  float10 fVar39;
  double dVar40;
  float10 *local_a4;
  int local_9c;
  float10 *local_98;
  float10 *local_94;
  float10 *local_90;
  uint local_8c;
  uint local_88;
  float10 *local_84;
  float10 *local_80;
  float10 *local_7c;
  float10 *local_78;
  float10 *local_74;
  float10 *local_6c;
  char local_68;
  uint *local_48;
  int local_44;
  float10 *local_40;
  float10 *local_3c;
  float10 *local_38;
  byte local_31 [5];
  undefined4 local_2c;
  undefined4 local_28;
  undefined4 local_24;
  undefined4 local_20;
  
  local_48 = (uint *)0x0;
  local_44 = 0;
  local_40 = (float10 *)0x0;
  local_3c = (float10 *)0x0;
  local_2c = 0;
  local_28 = 0;
  if ((param_1 == (float10 *)0x0) || (*(int *)param_1 == 0 || param_2 == (byte *)0x0)) {
    piVar13 = _errno();
    *piVar13 = 0x16;
    return -1;
  }
  plVar9 = localeconv();
  pbVar2 = (byte *)plVar9->decimal_point;
  plVar9 = localeconv();
  pfVar32 = (float10 *)plVar9->thousands_sep;
  local_90 = pfVar32;
  if ((pfVar32 != (float10 *)0x0) && (local_90 = (float10 *)0x0, *(char *)pfVar32 != '\0')) {
    local_90 = pfVar32;
  }
  bVar24 = *param_2;
  if (bVar24 == 0) {
    local_9c = 0;
    pfVar32 = (float10 *)0x0;
    goto LAB_00404301;
  }
  local_88 = 0;
  pfVar32 = (float10 *)0x0;
  uVar11 = 0;
  local_84 = param_3;
  local_9c = 0;
  local_80 = (float10 *)0x0;
  local_98 = (float10 *)0x0;
  local_74 = (float10 *)0x0;
  local_78 = (float10 *)0x0;
LAB_00404102:
  if ((char)bVar24 < '\0') {
    sVar12 = strlen((char *)param_2);
    iVar10 = FUN_00412160(param_2,sVar12,(byte *)&local_2c);
    if (iVar10 < 1) goto LAB_0040410a;
    pbVar30 = param_2 + iVar10;
    pfVar33 = extraout_ECX_02;
    while ((pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar32 != (float10 *)0xffffffff
           && (bVar24 = *param_2, param_2 = param_2 + 1, pfVar32 == (float10 *)(uint)bVar24))) {
      pfVar33 = extraout_ECX_03;
      if (param_2 == pbVar30) goto LAB_00404227;
    }
    iVar10 = local_44 + -1;
    if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
      ungetc((int)pfVar32,*(FILE **)param_1);
      pfVar33 = extraout_ECX_53;
    }
    else {
      iVar14 = *(int *)((int)param_1 + 0x1008);
      *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
      *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
      pfVar33 = param_1;
    }
    local_44 = iVar10;
    puVar6 = local_48;
    if (local_9c + 1U < 2) goto LAB_00404830;
    while (puVar6 != (uint *)0x0) {
      puVar3 = (uint *)puVar6[1];
      free(puVar6);
      puVar6 = puVar3;
    }
    goto LAB_00404650;
  }
LAB_0040410a:
  pbVar30 = param_2 + 1;
  bVar24 = *param_2;
  if (bVar24 == 0x25) {
    iVar10 = isdigit((uint)param_2[1]);
    if (iVar10 != 0) {
      pbVar34 = param_2 + 2;
      local_6c = (float10 *)(param_2[1] - 0x30);
      while( true ) {
        iVar10 = isdigit((uint)*pbVar34);
        bVar24 = *pbVar34;
        if (iVar10 == 0) break;
        pbVar34 = pbVar34 + 1;
        local_6c = (float10 *)((bVar24 - 0x30) + (int)local_6c * 10);
      }
      if (bVar24 == 0x24) {
        pbVar30 = pbVar34 + 1;
        goto LAB_004043d3;
      }
    }
    local_6c = (float10 *)0x0;
LAB_004043d3:
    bVar24 = *pbVar30;
    local_94 = (float10 *)0x0;
    do {
      if (bVar24 == 0x2a) {
        bVar24 = pbVar30[1];
        local_94 = (float10 *)((uint)local_94 | 0x80);
      }
      else if (bVar24 == 0x27) {
        bVar24 = pbVar30[1];
        if (local_90 != (float10 *)0x0) {
          local_94 = (float10 *)((uint)local_94 | 0x100);
        }
      }
      else {
        if (bVar24 != 0x49) goto LAB_00404434;
        bVar24 = pbVar30[1];
        if (bVar24 == 0x36) {
          if (pbVar30[2] != 0x34) goto LAB_0040442a;
          bVar24 = pbVar30[3];
          pbVar30 = pbVar30 + 2;
          local_94 = (float10 *)((uint)local_94 | 0xc);
        }
        else if (bVar24 == 0x33) {
          if (pbVar30[2] != 0x32) goto LAB_0040442a;
          bVar24 = pbVar30[3];
          pbVar30 = pbVar30 + 2;
          local_94 = (float10 *)((uint)local_94 | 4);
        }
        else {
          local_94 = (float10 *)((uint)local_94 | 4);
        }
      }
      pbVar30 = pbVar30 + 1;
    } while( true );
  }
  iVar10 = isspace((int)(uint)bVar24);
  param_2 = pbVar30;
  if (iVar10 != 0) {
    uVar11 = 1;
    pfVar33 = extraout_ECX;
    goto LAB_00404227;
  }
  pfVar32 = (float10 *)FUN_00403f20(extraout_ECX,&local_44);
  pfVar33 = extraout_ECX_00;
  if (pfVar32 != (float10 *)0xffffffff) {
    if (uVar11 != 0) {
      iVar10 = isspace((int)pfVar32);
      pfVar33 = extraout_ECX_06;
      while( true ) {
        if (iVar10 == 0) goto LAB_00404159;
        pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
        if (pfVar32 == (float10 *)0xffffffff) break;
        iVar10 = isspace((int)pfVar32);
        pfVar33 = extraout_ECX_07;
      }
      pfVar33 = extraout_ECX_08;
      puVar6 = local_48;
      if (local_9c + 1U < 2) goto LAB_00404830;
      while (puVar6 != (uint *)0x0) {
        puVar3 = (uint *)puVar6[1];
        free(puVar6);
        puVar6 = puVar3;
      }
      goto LAB_00404650;
    }
LAB_00404159:
    if ((float10 *)(uint)bVar24 != pfVar32) {
      iVar10 = local_44 + -1;
      if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
        ungetc((int)pfVar32,*(FILE **)param_1);
        pfVar33 = extraout_ECX_09;
      }
      else {
        iVar14 = *(int *)((int)param_1 + 0x1008);
        *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
        *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
        pfVar33 = param_1;
      }
      local_44 = iVar10;
      puVar6 = local_48;
      if (local_9c == -1) goto LAB_00404830;
      while (puVar6 != (uint *)0x0) {
        puVar3 = (uint *)puVar6[1];
        free(puVar6);
        puVar6 = puVar3;
      }
      local_48 = (uint *)0x0;
      if (local_98 != (float10 *)0x0) {
        free(*(void **)local_98);
        *(float *)local_98 = 0.0;
      }
      goto LAB_004041f5;
    }
    uVar11 = 0;
    goto LAB_00404227;
  }
  puVar6 = local_48;
  if (local_9c + 1U < 2) goto LAB_00404830;
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  goto LAB_00404650;
joined_r0x004057d7:
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  goto LAB_00404650;
joined_r0x00406581:
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  goto LAB_00404650;
LAB_00404543:
  piVar13 = _errno();
  uVar25 = (uint)bVar24;
  *piVar13 = iVar10;
  pfVar32 = (float10 *)0xffffffff;
  pfVar33 = extraout_ECX_05;
LAB_00404560:
  bVar24 = (byte)uVar25;
  if (bVar24 != 99) {
    if (bVar24 != 0x73) {
      if ('g' < (char)bVar24) {
        pfVar33 = (float10 *)(local_8c - 0x69);
        if (0xf < (byte)pfVar33) goto switchD_00404592_caseD_1;
        goto LAB_004044d6;
      }
      if ((char)bVar24 < '%') goto switchD_00404592_caseD_1;
      switch(uVar25 - 0x25 & 0xff) {
      case 0:
        pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
        if (pfVar32 == (float10 *)0xffffffff) goto LAB_00406fec;
        pfVar33 = extraout_ECX_34;
        if (pfVar32 != (float10 *)0x25) {
          FUN_00403fb0(&local_44,(undefined4 *)param_1,1);
          goto LAB_00404ebb;
        }
        goto LAB_0040542f;
      default:
        goto switchD_00404592_caseD_1;
      case 0x1c:
      case 0x20:
      case 0x21:
      case 0x22:
      case 0x3c:
      case 0x40:
      case 0x41:
      case 0x42:
        local_7c = (float10 *)((int)local_7c - (uint)(0 < (int)local_7c));
        pfVar16 = (float10 *)FUN_00403f20(local_7c,&local_44);
        if (pfVar16 == (float10 *)0xffffffff) goto LAB_00406fec;
        pfVar32 = pfVar16;
        if (((int)pfVar16 - 0x2bU & 0xfffffffd) == 0) {
          if ((local_7c == (float10 *)0x0) ||
             (pfVar32 = (float10 *)FUN_00403f20(extraout_ECX_28,&local_44),
             pfVar32 == (float10 *)0xffffffff)) goto LAB_00404ebb;
          local_7c = (float10 *)((int)local_7c - (uint)(0 < (int)local_7c));
        }
        iVar10 = tolower((int)pfVar32);
        pfVar33 = local_3c;
        uVar8 = SUB41(pfVar32,0);
        if (iVar10 == 0x6e) {
          pfVar32 = extraout_ECX_29;
          pfVar31 = local_3c;
          if (local_40 == (float10 *)0x0) {
            if (local_3c == (float10 *)0x0) {
              pfVar31 = malloc(0x100);
              pfVar32 = extraout_ECX_79;
              if (pfVar31 == (float10 *)0x0) goto LAB_0040793b;
            }
            else {
              pfVar31 = realloc(local_3c,0x100);
              pfVar32 = extraout_ECX_70;
              if (pfVar31 == (float10 *)0x0) {
                free(pfVar33);
LAB_0040793b:
                DAT_00000000 = 0;
                    /* WARNING: Does not return */
                pcVar5 = (code *)invalidInstructionException();
                (*pcVar5)();
              }
            }
            local_40 = (float10 *)0x100;
          }
          *(undefined1 *)pfVar31 = uVar8;
          pfVar15 = (float10 *)0x1;
          local_3c = pfVar31;
          while (((pfVar33 = pfVar32, local_7c != (float10 *)0x0 &&
                  (pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44), pfVar33 = extraout_ECX_71,
                  pfVar32 != (float10 *)0xffffffff)) &&
                 (iVar10 = tolower((int)pfVar32), pfVar31 = local_3c, pfVar33 = extraout_ECX_72,
                 iVar10 == *(char *)((int)pfVar15 + 0x41523a)))) {
            local_7c = (float10 *)((int)local_7c - (uint)(0 < (int)local_7c));
            pfVar20 = local_3c;
            pfVar33 = local_40;
            if (pfVar15 == local_40) {
              pfVar33 = (float10 *)((int)pfVar15 * 2);
              if (pfVar33 < (float10 *)0x100) {
                pfVar33 = (float10 *)0x100;
              }
              if (local_3c == (float10 *)0x0) {
                pfVar20 = malloc((size_t)pfVar33);
                if (pfVar20 == (float10 *)0x0) {
                  pfVar20 = (float10 *)0x0;
                  pfVar33 = local_40;
                }
              }
              else {
                pfVar20 = realloc(local_3c,(size_t)pfVar33);
                if (pfVar20 == (float10 *)0x0) {
                  free(pfVar31);
                  pfVar20 = (float10 *)0x0;
                  pfVar33 = local_40;
                }
              }
            }
            local_40 = pfVar33;
            cVar29 = *(char *)((int)pfVar15 + 0x41523b);
            local_a4 = (float10 *)((int)pfVar15 + 1);
            *(char *)((int)pfVar20 + (int)pfVar15) = (char)pfVar32;
            pfVar15 = local_a4;
            local_3c = pfVar20;
            if (cVar29 == '\0') goto LAB_00405bbe;
          }
          puVar6 = local_48;
          if (local_9c == -1) goto LAB_00404830;
          while (puVar6 != (uint *)0x0) {
            puVar3 = (uint *)puVar6[1];
            free(puVar6);
            puVar6 = puVar3;
          }
        }
        else {
          iVar10 = tolower((int)pfVar32);
          pfVar31 = local_3c;
          if (iVar10 != 0x69) {
            local_68 = 'e';
            local_a4 = (float10 *)0x0;
            if ((local_7c != (float10 *)0x0) && (pfVar32 == (float10 *)0x30)) {
              pfVar32 = extraout_ECX_30;
              pfVar33 = local_3c;
              if (local_40 == (float10 *)0x0) {
                if (local_3c == (float10 *)0x0) {
                  pfVar33 = malloc(0x100);
                  pfVar32 = extraout_ECX_82;
                  if (pfVar33 == (float10 *)0x0) goto LAB_004076b1;
                }
                else {
                  pfVar33 = realloc(local_3c,0x100);
                  pfVar32 = extraout_ECX_77;
                  if (pfVar33 == (float10 *)0x0) {
                    free(pfVar31);
LAB_004076b1:
                    DAT_00000000 = 0;
                    /* WARNING: Does not return */
                    pcVar5 = (code *)invalidInstructionException();
                    (*pcVar5)();
                  }
                }
                local_40 = (float10 *)0x100;
              }
              *(undefined1 *)pfVar33 = 0x30;
              local_3c = pfVar33;
              pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44);
              if ((int)local_7c < 1) {
                iVar10 = tolower((int)pfVar32);
                if (iVar10 == 0x78) {
                  local_3c = FUN_00403e20(pfVar33,(size_t *)&local_40);
                  *(char *)((int)local_3c + 1) = (char)pfVar32;
                  local_94 = (float10 *)((uint)local_94 & 0xfffffeff | 0x40);
                  pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44);
                  local_68 = 'p';
                  local_a4 = (float10 *)0x2;
                }
                else {
                  local_68 = 'e';
                  local_a4 = (float10 *)0x1;
                }
              }
              else if ((float10 *)((int)local_7c + -1) == (float10 *)0x0) {
                local_68 = 'e';
                local_7c = (float10 *)0x0;
                local_a4 = (float10 *)0x1;
              }
              else {
                iVar10 = tolower((int)pfVar32);
                if (iVar10 == 0x78) {
                  local_3c = FUN_00403e20(pfVar33,(size_t *)&local_40);
                  *(char *)((int)local_3c + 1) = (char)pfVar32;
                  local_94 = (float10 *)((uint)local_94 & 0xfffffeff | 0x40);
                  pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44);
                  local_7c = (float10 *)((int)local_7c + -2);
                  local_68 = 'p';
                  local_a4 = (float10 *)0x2;
                }
                else {
                  local_68 = 'e';
                  local_a4 = (float10 *)0x1;
                  local_7c = (float10 *)((int)local_7c + -1);
                }
              }
            }
            bVar37 = false;
            bVar7 = false;
LAB_004052d0:
            iVar10 = isdigit((int)pfVar32);
            if (iVar10 != 0) goto LAB_0040538f;
            do {
              iVar10 = 0;
              if (bVar37) {
                if ((*(char *)((int)local_3c + -1 + (int)local_a4) == local_68) &&
                   (((int)pfVar32 - 0x2bU & 0xfffffffd) == 0)) goto LAB_0040538f;
LAB_00405307:
                bVar24 = *pbVar2;
                pfVar33 = local_7c;
                if ((int)local_7c < 1) {
                  if (!bVar7) {
                    pfVar31 = (float10 *)0x7fffffff;
                    goto LAB_00405a4b;
                  }
                  if (bVar24 != 0) goto LAB_0040532d;
                }
                else {
                  pfVar31 = local_7c;
                  if (bVar7) {
                    if (bVar24 == 0) {
                      pfVar32 = (float10 *)FUN_00403f20(local_7c,&local_44);
                      if (pfVar32 != (float10 *)0xffffffff) goto LAB_00405371;
                    }
                    else {
LAB_0040532d:
                      if ((local_90 != (float10 *)0x0) && (*(char *)local_90 == '\0'))
                      goto LAB_00405342;
LAB_00405b5d:
                      if (pfVar32 != (float10 *)0xffffffff) {
                        iVar10 = local_44 + -1;
                        if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
                          ungetc((int)pfVar32,*(FILE **)param_1);
                          local_44 = iVar10;
                        }
                        else {
                          iVar14 = *(int *)((int)param_1 + 0x1008);
                          *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
                          *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
                          local_44 = iVar10;
                        }
                      }
                    }
LAB_00405ba2:
                    if ((local_a4 == (float10 *)0x0) ||
                       ((((uint)local_94 & 0x40) != 0 && (local_a4 == (float10 *)0x2))))
                    goto LAB_00404ebb;
                    goto LAB_00405bbe;
                  }
LAB_00405a4b:
                  pfVar33 = (float10 *)(uint)bVar24;
                  pbVar30 = pbVar2;
                  pfVar15 = local_90;
                  if (pfVar33 == pfVar32) {
                    do {
                      pbVar34 = pbVar30 + 1;
                      if (*pbVar34 == 0) goto LAB_00405ab1;
                      if (pfVar31 == (float10 *)0x0) goto LAB_0040662e;
                      pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
                      pfVar33 = extraout_ECX_40;
                      if (pfVar32 == (float10 *)0xffffffff) {
                        bVar24 = pbVar30[1];
                        break;
                      }
                      bVar24 = *pbVar34;
                      pfVar31 = (float10 *)((int)pfVar31 + -1);
                      pbVar30 = pbVar34;
                    } while (pfVar32 == (float10 *)(uint)bVar24);
                    if (bVar24 != 0) {
LAB_0040662e:
                      if (((uint)local_94 & 0x100) == 0) {
LAB_00406636:
                        if (local_90 == (float10 *)0x0) goto LAB_00405b5d;
                      }
                      else {
                        iVar14 = (int)pbVar34 - (int)pbVar2;
                        if (iVar14 < 1) {
                          if (pbVar34 != pbVar2) goto LAB_00406636;
LAB_004066a2:
                          if ((float10 *)(uint)*(byte *)pfVar15 == pfVar32) {
                            do {
                              pfVar15 = (float10 *)((int)pfVar15 + 1);
                              if (((*(char *)pfVar15 == '\0') || (pfVar31 == (float10 *)0x0)) ||
                                 (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44),
                                 pfVar33 = extraout_ECX_57, pfVar32 == (float10 *)0xffffffff))
                              break;
                              pfVar31 = (float10 *)((int)pfVar31 + -1);
                            } while (pfVar32 == (float10 *)(uint)*(byte *)pfVar15);
                          }
                        }
                        else {
                          do {
                            pfVar33 = (float10 *)(uint)pbVar2[iVar10];
                            if (*(byte *)pfVar15 != pbVar2[iVar10]) break;
                            pfVar15 = (float10 *)((int)pfVar15 + 1);
                            iVar10 = (int)pfVar15 - (int)local_90;
                            pfVar33 = local_90;
                          } while (iVar10 < iVar14);
                          if (iVar10 == iVar14) goto LAB_004066a2;
                        }
                      }
                      if (*(char *)pfVar15 == '\0') {
                        if (0 < (int)local_7c) {
                          bVar7 = false;
                          local_7c = pfVar31;
                        }
                        goto LAB_00405342;
                      }
                      goto LAB_00405b5d;
                    }
                  }
                  else if (bVar24 != 0) {
                    if (((uint)local_94 & 0x100) != 0) goto LAB_004066a2;
                    goto LAB_00406636;
                  }
LAB_00405ab1:
                  bVar24 = *pbVar2;
                  pfVar15 = local_3c;
                  pfVar20 = local_a4;
                  while (local_3c = pfVar15, bVar24 != 0) {
                    pfVar17 = pfVar15;
                    pfVar33 = local_40;
                    if (pfVar20 == local_40) {
                      pfVar33 = (float10 *)((int)pfVar20 * 2);
                      if (pfVar33 < (float10 *)0x100) {
                        pfVar33 = (float10 *)0x100;
                      }
                      if (pfVar15 == (float10 *)0x0) {
                        pfVar17 = malloc((size_t)pfVar33);
                        if (pfVar17 == (float10 *)0x0) {
                          pfVar17 = (float10 *)0x0;
                          pfVar33 = local_40;
                        }
                      }
                      else {
                        pfVar17 = realloc(pfVar15,(size_t)pfVar33);
                        if (pfVar17 == (float10 *)0x0) {
                          pfVar17 = (float10 *)0x0;
                          free(pfVar15);
                          pfVar33 = local_40;
                        }
                      }
                    }
                    local_40 = pfVar33;
                    pfVar33 = (float10 *)(uint)(pbVar2 + (-1 - (int)local_a4))[(int)pfVar20 + 1];
                    *(byte *)((int)pfVar17 + (int)pfVar20) =
                         (pbVar2 + (-1 - (int)local_a4))[(int)pfVar20 + 1];
                    bVar24 = (pbVar2 + (1 - (int)local_a4))[(int)pfVar20];
                    pfVar15 = pfVar17;
                    pfVar20 = (float10 *)((int)pfVar20 + 1);
                  }
                  local_a4 = pfVar20;
                  if (0 < (int)local_7c) {
                    local_7c = pfVar31;
                  }
                }
                bVar7 = true;
              }
              else {
                if ((((uint)local_94 & 0x40) != 0) && (iVar14 = isxdigit((int)pfVar32), iVar14 != 0)
                   ) goto LAB_0040538f;
                if ((local_a4 == (float10 *)0x0) ||
                   (iVar14 = tolower((int)pfVar32), pfVar33 = local_3c, local_68 != (char)iVar14))
                goto LAB_00405307;
                pfVar15 = local_3c;
                pfVar31 = local_40;
                if (local_a4 == local_40) {
                  pfVar31 = (float10 *)((int)local_a4 * 2);
                  if (pfVar31 < (float10 *)0x100) {
                    pfVar31 = (float10 *)0x100;
                  }
                  if (local_3c == (float10 *)0x0) {
                    pfVar15 = malloc((size_t)pfVar31);
                    if (pfVar15 == (float10 *)0x0) {
                      pfVar15 = (float10 *)0x0;
                      pfVar31 = local_40;
                    }
                  }
                  else {
                    pfVar15 = realloc(local_3c,(size_t)pfVar31);
                    if (pfVar15 == (float10 *)0x0) {
                      pfVar15 = (float10 *)0x0;
                      free(pfVar33);
                      pfVar31 = local_40;
                    }
                  }
                }
                local_40 = pfVar31;
                bVar37 = true;
                *(char *)((int)pfVar15 + (int)local_a4) = local_68;
                bVar7 = true;
                pfVar33 = local_a4;
                local_3c = pfVar15;
                local_a4 = (float10 *)((int)local_a4 + 1);
              }
LAB_00405342:
              while( true ) {
                if ((local_7c == (float10 *)0x0) ||
                   (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44),
                   pfVar32 == (float10 *)0xffffffff)) goto LAB_00405ba2;
                if ((int)local_7c < 1) goto LAB_004052d0;
LAB_00405371:
                local_7c = (float10 *)((int)local_7c + -1);
                iVar10 = isdigit((int)pfVar32);
                if (iVar10 == 0) break;
LAB_0040538f:
                pfVar31 = local_3c;
                pfVar15 = local_3c;
                pfVar33 = local_40;
                if (local_a4 == local_40) {
                  pfVar33 = (float10 *)((int)local_a4 * 2);
                  if (pfVar33 < (float10 *)0x100) {
                    pfVar33 = (float10 *)0x100;
                  }
                  if (local_3c == (float10 *)0x0) {
                    pfVar15 = malloc((size_t)pfVar33);
                    if (pfVar15 == (float10 *)0x0) {
                      pfVar15 = (float10 *)0x0;
                      pfVar33 = local_40;
                    }
                  }
                  else {
                    pfVar15 = realloc(local_3c,(size_t)pfVar33);
                    if (pfVar15 == (float10 *)0x0) {
                      pfVar15 = (float10 *)0x0;
                      free(pfVar31);
                      pfVar33 = local_40;
                    }
                  }
                }
                local_40 = pfVar33;
                *(char *)((int)pfVar15 + (int)local_a4) = (char)pfVar32;
                pfVar33 = local_a4;
                local_3c = pfVar15;
                local_a4 = (float10 *)((int)local_a4 + 1);
              }
            } while( true );
          }
          pfVar33 = extraout_ECX_30;
          pfVar32 = local_3c;
          if (local_40 == (float10 *)0x0) {
            if (local_3c == (float10 *)0x0) {
              pfVar32 = malloc(0x100);
              pfVar33 = extraout_ECX_78;
              if (pfVar32 == (float10 *)0x0) goto LAB_0040792a;
            }
            else {
              pfVar32 = realloc(local_3c,0x100);
              pfVar33 = extraout_ECX_67;
              if (pfVar32 == (float10 *)0x0) {
                free(pfVar31);
LAB_0040792a:
                DAT_00000000 = 0;
                    /* WARNING: Does not return */
                pcVar5 = (code *)invalidInstructionException();
                (*pcVar5)();
              }
            }
            local_40 = (float10 *)0x100;
          }
          *(undefined1 *)pfVar32 = uVar8;
          local_a4 = (float10 *)0x1;
          local_3c = pfVar32;
          while (((pfVar31 = local_a4, local_7c != (float10 *)0x0 &&
                  (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar33 = extraout_ECX_68,
                  pfVar32 != (float10 *)0xffffffff)) &&
                 (iVar10 = tolower((int)pfVar32), pfVar15 = local_3c, pfVar33 = extraout_ECX_69,
                 iVar10 == *(char *)((int)pfVar31 + 0x41523e)))) {
            local_7c = (float10 *)((int)local_7c - (uint)(0 < (int)local_7c));
            pfVar33 = local_3c;
            pfVar20 = local_40;
            if (pfVar31 == local_40) {
              pfVar20 = (float10 *)((int)pfVar31 * 2);
              if (pfVar20 < (float10 *)0x100) {
                pfVar20 = (float10 *)0x100;
              }
              if (local_3c == (float10 *)0x0) {
                pfVar33 = malloc((size_t)pfVar20);
                if (pfVar33 == (float10 *)0x0) {
                  pfVar33 = (float10 *)0x0;
                  pfVar20 = local_40;
                }
              }
              else {
                pfVar33 = realloc(local_3c,(size_t)pfVar20);
                if (pfVar33 == (float10 *)0x0) {
                  free(pfVar15);
                  pfVar33 = (float10 *)0x0;
                  pfVar20 = local_40;
                }
              }
            }
            local_40 = pfVar20;
            cVar29 = *(char *)((int)pfVar31 + 0x41523f);
            local_a4 = (float10 *)((int)pfVar31 + 1);
            *(char *)((int)pfVar33 + (int)pfVar31) = (char)pfVar32;
            local_3c = pfVar33;
            if (cVar29 == '\0') goto LAB_00407387;
          }
          puVar6 = local_48;
          if (local_9c == -1) goto LAB_00404830;
          while (puVar6 != (uint *)0x0) {
            puVar3 = (uint *)puVar6[1];
            free(puVar6);
            puVar6 = puVar3;
          }
        }
        goto LAB_00404650;
      case 0x1e:
        goto switchD_00404592_caseD_1e;
      case 0x2e:
        goto switchD_00404592_caseD_2e;
      case 0x33:
      case 0x3f:
        goto switchD_00404592_caseD_33;
      case 0x36:
        goto switchD_00404592_caseD_36;
      case 0x3e:
        goto switchD_00404592_caseD_3e;
      }
    }
    if (((uint)local_94 & 4) == 0) goto LAB_004048a6;
switchD_00404592_caseD_2e:
    pfVar32 = (float10 *)((uint)local_94 & 0x80);
    pfVar16 = (float10 *)((uint)local_94 & 0x80);
    if (pfVar32 == (float10 *)0x0) {
      if (((uint)local_94 & 0x600) == 0) {
        if (local_6c == (float10 *)0x0) {
          local_80 = *(float10 **)local_84;
          local_84 = (float10 *)((int)local_84 + 4);
        }
        else {
          local_80 = param_3;
          if (local_6c != (float10 *)0x1) {
            local_80 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
          }
          local_80 = *(float10 **)local_80;
        }
        if (local_80 == (float10 *)0x0) goto LAB_00404ebb;
      }
      else {
        if (local_6c == (float10 *)0x0) {
          local_98 = *(float10 **)local_84;
          local_84 = (float10 *)((int)local_84 + 4);
        }
        else {
          local_98 = param_3;
          if (local_6c != (float10 *)0x1) {
            local_98 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
          }
          local_98 = *(float10 **)local_98;
        }
        if (local_98 == (float10 *)0x0) goto LAB_004070c5;
        local_80 = malloc(200);
        puVar6 = local_48;
        *(float10 **)local_98 = local_80;
        if (local_80 == (float10 *)0x0) goto LAB_00404ebb;
        if (local_48 == (uint *)0x0) {
LAB_00404d24:
          local_48 = malloc(0x88);
          uVar11 = 1;
          uVar25 = 0;
          *local_48 = 0;
          local_48[1] = (uint)puVar6;
        }
        else {
          uVar25 = *local_48;
          uVar11 = uVar25 + 1;
          if (0x1f < uVar25) goto LAB_00404d24;
        }
        *local_48 = uVar11;
        local_48[uVar25 + 2] = (uint)local_98;
        local_78 = (float10 *)0x64;
        pfVar32 = local_98;
      }
    }
    pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44);
    if (pfVar32 == (float10 *)0xffffffff) {
      pfVar33 = extraout_ECX_20;
      puVar6 = local_48;
      if (1 < local_9c + 1U) goto joined_r0x00406f91;
      goto LAB_00404830;
    }
    local_24 = 0;
    local_20 = 0;
LAB_00404da9:
    iVar10 = isspace((int)pfVar32);
    if (iVar10 == 0) {
      pfVar33 = (float10 *)0x0;
      if ((char)((uint)pfVar16 >> 7) != '\x01') {
        pfVar33 = local_80;
      }
      do {
        local_31[0] = (byte)pfVar32;
        iVar10 = FUN_00411fc0((LPWSTR)pfVar33,local_31,1,(byte *)&local_24);
        if (iVar10 != -2) goto LAB_00405986;
        pfVar32 = (float10 *)FUN_00403f20(extraout_ECX_22,&local_44);
      } while (pfVar32 != (float10 *)0xffffffff);
      piVar13 = _errno();
      *piVar13 = 0x2a;
      pfVar33 = extraout_ECX_24;
      puVar6 = local_48;
      if (local_9c == -1) goto LAB_00404830;
      while (puVar6 != (uint *)0x0) {
        puVar3 = (uint *)puVar6[1];
        free(puVar6);
        puVar6 = puVar3;
      }
      goto LAB_00404650;
    }
    iVar10 = local_44 + -1;
    if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
      ungetc((int)pfVar32,*(FILE **)param_1);
      pfVar33 = extraout_ECX_84;
      local_44 = iVar10;
    }
    else {
      iVar14 = *(int *)((int)param_1 + 0x1008);
      *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
      *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
      pfVar33 = extraout_ECX_21;
      local_44 = iVar10;
    }
LAB_004059e5:
    if (pfVar16 == (float10 *)0x0) {
      *(undefined2 *)local_80 = 0;
      FUN_00403d50((int)local_78 * 2,(int)local_80 + 2);
      local_9c = local_9c + 1;
      local_98 = (float10 *)0x0;
      uVar11 = 0;
      pfVar33 = extraout_ECX_39;
      local_80 = (float10 *)((int)local_80 + 2);
      goto LAB_00404227;
    }
    goto LAB_0040542f;
  }
  if (((uint)local_94 & 4) == 0) {
switchD_00404592_caseD_3e:
    pfVar16 = (float10 *)0x1;
    if (local_7c != (float10 *)0xffffffff) {
      pfVar16 = local_7c;
    }
    if (((uint)local_94 & 0x80) != 0) {
      pfVar32 = (float10 *)FUN_00403f20((uint)local_94 & 0x80,&local_44);
      pfVar33 = extraout_ECX_31;
      if (pfVar32 == (float10 *)0xffffffff) goto LAB_00404ebb;
      do {
        pfVar16 = (float10 *)((int)pfVar16 + -1);
        if ((int)pfVar16 < 1) break;
        pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
        pfVar33 = extraout_ECX_32;
      } while (pfVar32 != (float10 *)0xffffffff);
      goto LAB_0040542f;
    }
    if (((uint)local_94 & 0x600) == 0) {
      if (local_6c == (float10 *)0x0) {
        local_74 = *(float10 **)local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        local_74 = param_3;
        if (local_6c != (float10 *)0x1) {
          local_74 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_74 = *(float10 **)local_74;
      }
      uVar11 = 0;
      if (local_74 == (float10 *)0x0) goto LAB_00404ebb;
    }
    else {
      if (local_6c == (float10 *)0x0) {
        local_98 = *(float10 **)local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        local_98 = param_3;
        if (local_6c != (float10 *)0x1) {
          local_98 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_98 = *(float10 **)local_98;
      }
      if (local_98 == (float10 *)0x0) goto LAB_004070c5;
      local_78 = (float10 *)0x400;
      if ((int)pfVar16 < 0x401) {
        local_78 = pfVar16;
      }
      local_74 = malloc((size_t)local_78);
      puVar6 = local_48;
      *(float10 **)local_98 = local_74;
      if (local_74 == (float10 *)0x0) goto LAB_00404ebb;
      if (local_48 == (uint *)0x0) {
LAB_0040473f:
        local_48 = malloc(0x88);
        uVar11 = 1;
        uVar25 = 0;
        *local_48 = 0;
        local_48[1] = (uint)puVar6;
      }
      else {
        uVar25 = *local_48;
        uVar11 = uVar25 + 1;
        if (0x1f < uVar25) goto LAB_0040473f;
      }
      *local_48 = uVar11;
      local_48[uVar25 + 2] = (uint)local_98;
    }
    pfVar32 = (float10 *)FUN_00403f20(uVar11,&local_44);
    pfVar33 = extraout_ECX_10;
    if (pfVar32 == (float10 *)0xffffffff) goto LAB_00404ebb;
    do {
      if ((((uint)local_94 & 0x600) != 0) &&
         (pfVar33 = *(float10 **)local_98, local_74 == (float10 *)((int)pfVar33 + (int)local_78))) {
        pfVar31 = (float10 *)((int)pfVar16 + -1);
        if ((int)local_78 < (int)pfVar16) {
          pfVar31 = local_78;
        }
        pfVar31 = (float10 *)((int)local_78 + (int)pfVar31);
        while (pvVar18 = realloc(pfVar33,(size_t)pfVar31), pvVar18 == (void *)0x0) {
          pfVar33 = extraout_ECX_12;
          if (pfVar31 <= (float10 *)((int)local_78 + 1)) goto LAB_00404830;
          pfVar33 = *(float10 **)local_98;
          pfVar31 = (float10 *)((int)local_78 + 1);
        }
        *(void **)local_98 = pvVar18;
        local_74 = (float10 *)((int)pvVar18 + (int)local_78);
        pfVar33 = local_78;
        local_78 = pfVar31;
      }
      pfVar16 = (float10 *)((int)pfVar16 + -1);
      *(char *)local_74 = (char)pfVar32;
      local_74 = (float10 *)((int)local_74 + 1);
    } while ((0 < (int)pfVar16) &&
            (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar33 = extraout_ECX_11,
            pfVar32 != (float10 *)0xffffffff));
    if ((local_98 != (float10 *)0x0) &&
       (((pvVar18 = *(void **)local_98, pvVar18 != (void *)0x0 &&
         (local_78 != (float10 *)((int)local_74 - (int)pvVar18))) &&
        (pvVar18 = realloc(pvVar18,(size_t)((int)local_74 - (int)pvVar18)),
        pfVar33 = extraout_ECX_52, pvVar18 != (void *)0x0)))) {
      *(void **)local_98 = pvVar18;
    }
    goto LAB_00405974;
  }
switchD_00404592_caseD_1e:
  pfVar16 = (float10 *)0x1;
  if (local_7c != (float10 *)0xffffffff) {
    pfVar16 = local_7c;
  }
  uVar11 = (uint)local_94 & 0x80;
  if (((uint)local_94 & 0x80) == 0) {
    if (((uint)local_94 & 0x600) == 0) {
      if (local_6c == (float10 *)0x0) {
        local_80 = *(float10 **)local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        local_80 = param_3;
        if (local_6c != (float10 *)0x1) {
          local_80 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_80 = *(float10 **)local_80;
      }
      if (local_80 == (float10 *)0x0) goto LAB_00404ebb;
    }
    else {
      if (local_6c == (float10 *)0x0) {
        local_98 = *(float10 **)local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        local_98 = param_3;
        if (local_6c != (float10 *)0x1) {
          local_98 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_98 = *(float10 **)local_98;
      }
      if (local_98 == (float10 *)0x0) goto LAB_004070c5;
      local_78 = (float10 *)0x400;
      if ((int)pfVar16 < 0x401) {
        local_78 = pfVar16;
      }
      local_80 = malloc((int)local_78 * 2);
      puVar6 = local_48;
      *(float10 **)local_98 = local_80;
      if (local_80 == (float10 *)0x0) goto LAB_00404ebb;
      if (local_48 == (uint *)0x0) {
LAB_00404b53:
        local_48 = malloc(0x88);
        uVar25 = 1;
        uVar26 = 0;
        *local_48 = 0;
        local_48[1] = (uint)puVar6;
      }
      else {
        uVar26 = *local_48;
        uVar25 = uVar26 + 1;
        if (0x1f < uVar26) goto LAB_00404b53;
      }
      *local_48 = uVar25;
      local_48[uVar26 + 2] = (uint)local_98;
      pfVar33 = local_98;
    }
  }
  pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
  if (pfVar32 != (float10 *)0xffffffff) {
    local_24 = 0;
    local_20 = 0;
    local_7c = pfVar16;
LAB_00404bc9:
    local_31[0] = (byte)pfVar32;
    if ((uVar11 == 0) && (((uint)local_94 & 0x600) != 0)) {
      pvVar18 = *(void **)local_98;
      iVar10 = (int)local_78 * 2;
      if (local_80 == (float10 *)((int)pvVar18 + iVar10)) {
        pfVar16 = (float10 *)((int)local_78 + 1);
        pfVar33 = (float10 *)((int)local_7c + -1);
        if ((int)local_78 <= (int)local_7c) {
          pfVar33 = local_78;
        }
        local_78 = (float10 *)((int)pfVar33 + (int)local_78);
        while (pvVar18 = realloc(pvVar18,(int)local_78 * 2), pvVar18 == (void *)0x0) {
          pfVar33 = extraout_ECX_18;
          if (local_78 <= pfVar16) goto LAB_00404830;
          pvVar18 = *(void **)local_98;
          local_78 = pfVar16;
        }
        *(void **)local_98 = pvVar18;
        local_80 = (float10 *)((int)pvVar18 + iVar10);
      }
    }
    pfVar33 = (float10 *)0x0;
    if ((char)(uVar11 >> 7) != '\x01') {
      pfVar33 = local_80;
    }
    while( true ) {
      iVar10 = FUN_00411fc0((LPWSTR)pfVar33,local_31,1,(byte *)&local_24);
      if (iVar10 != -2) goto LAB_00405924;
      pfVar32 = (float10 *)FUN_00403f20(extraout_ECX_19,&local_44);
      if (pfVar32 == (float10 *)0xffffffff) break;
      local_31[0] = (byte)pfVar32;
    }
    piVar13 = _errno();
    *piVar13 = 0x2a;
    pfVar33 = extraout_ECX_23;
    puVar6 = local_48;
    if (local_9c == -1) goto LAB_00404830;
    while (puVar6 != (uint *)0x0) {
      puVar3 = (uint *)puVar6[1];
      free(puVar6);
      puVar6 = puVar3;
    }
    goto LAB_00404650;
  }
  pfVar33 = extraout_ECX_17;
  puVar6 = local_48;
  if (local_9c + 1U < 2) goto LAB_00404830;
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  goto LAB_00404650;
switchD_00404592_caseD_36:
  pfVar16 = (float10 *)((uint)local_94 & 0x80);
  if (((uint)local_94 & 4) == 0) {
    if (pfVar16 == (float10 *)0x0) {
      if (((uint)local_94 & 0x600) == 0) {
        if (local_6c == (float10 *)0x0) {
          local_74 = *(float10 **)local_84;
          local_84 = (float10 *)((int)local_84 + 4);
          pfVar32 = local_74;
        }
        else {
          local_74 = param_3;
          if (local_6c != (float10 *)0x1) {
            local_74 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
          }
          local_74 = *(float10 **)local_74;
          pfVar32 = local_74;
        }
        goto joined_r0x00406a1e;
      }
      if (local_6c == (float10 *)0x0) {
        local_98 = *(float10 **)local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        local_98 = param_3;
        if (local_6c != (float10 *)0x1) {
          local_98 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_98 = *(float10 **)local_98;
      }
      if (local_98 == (float10 *)0x0) goto LAB_004070c5;
      local_74 = malloc(100);
      *(float10 **)local_98 = local_74;
      puVar6 = local_48;
      pfVar32 = local_74;
joined_r0x00405e29:
      local_48 = puVar6;
      if (pfVar32 == (float10 *)0x0) goto LAB_00404ebb;
      if (puVar6 == (uint *)0x0) {
LAB_004054d4:
        local_48 = malloc(0x88);
        uVar11 = 1;
        uVar25 = 0;
        *local_48 = 0;
        local_48[1] = (uint)puVar6;
      }
      else {
        uVar25 = *puVar6;
        uVar11 = uVar25 + 1;
        if (0x1f < uVar25) goto LAB_004054d4;
      }
      *local_48 = uVar11;
      local_48[uVar25 + 2] = (uint)local_98;
      local_78 = (float10 *)0x64;
    }
  }
  else if (pfVar16 == (float10 *)0x0) {
    if (((uint)local_94 & 0x600) != 0) {
      if (local_6c == (float10 *)0x0) {
        local_98 = *(float10 **)local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        local_98 = param_3;
        if (local_6c != (float10 *)0x1) {
          local_98 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_98 = *(float10 **)local_98;
      }
      if (local_98 == (float10 *)0x0) goto LAB_004070c5;
      local_80 = malloc(200);
      *(float10 **)local_98 = local_80;
      puVar6 = local_48;
      pfVar32 = local_80;
      goto joined_r0x00405e29;
    }
    if (local_6c == (float10 *)0x0) {
      local_80 = *(float10 **)local_84;
      local_84 = (float10 *)((int)local_84 + 4);
      pfVar32 = local_80;
    }
    else {
      local_80 = param_3;
      if (local_6c != (float10 *)0x1) {
        local_80 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
      }
      local_80 = *(float10 **)local_80;
      pfVar32 = local_80;
    }
joined_r0x00406a1e:
    if (pfVar32 == (float10 *)0x0) goto LAB_00404ebb;
  }
  bVar24 = pbVar30[1];
  pbVar30 = pbVar30 + 2;
  if (bVar24 != 0x5e) {
    pbVar30 = param_2;
  }
  pfVar31 = (float10 *)0x7fffffff;
  if (-1 < (int)local_7c) {
    pfVar31 = local_7c;
  }
  if (local_40 < (float10 *)0x100) {
    local_40 = (float10 *)0x100;
    if (local_3c != (float10 *)0x0) {
      free(local_3c);
    }
    local_3c = malloc(0x100);
  }
  pfVar15 = local_3c;
  memset(local_3c,0,0x100);
  iVar10 = local_44;
  bVar22 = *pbVar30;
  pfVar33 = extraout_ECX_33;
  if ((bVar22 == 0x5d) || (param_2 = pbVar30, bVar22 == 0x2d)) {
    *(undefined1 *)((int)pfVar15 + (int)(char)bVar22) = 1;
    param_2 = pbVar30 + 1;
    bVar22 = pbVar30[1];
  }
joined_r0x004055ad:
  while( true ) {
    if (bVar22 == 0) {
      puVar6 = local_48;
      if (local_9c != -1) {
        while (puVar6 != (uint *)0x0) {
          puVar3 = (uint *)puVar6[1];
          free(puVar6);
          puVar6 = puVar3;
        }
        local_48 = (uint *)0x0;
        if (local_98 != (float10 *)0x0) {
          free(*(void **)local_98);
          *(float *)local_98 = 0.0;
        }
        free(pfVar15);
        return local_9c;
      }
      goto LAB_00404830;
    }
    param_2 = param_2 + 1;
    if (bVar22 == 0x5d) break;
    while( true ) {
      uVar11 = (uint)bVar22;
      if (bVar22 != 0x2d) goto LAB_004055c0;
      bVar22 = *param_2;
      pfVar33 = (float10 *)(uint)bVar22;
      if ((bVar22 == 0) || (bVar22 == 0x5d)) goto LAB_004055c0;
      bVar1 = param_2[-2];
      if (bVar22 < bVar1) goto LAB_004055c0;
      if (bVar1 < bVar22) break;
      param_2 = param_2 + 1;
    }
    pfVar33 = (float10 *)((uint)bVar1 + (int)pfVar15);
    cVar29 = (char)pfVar33;
    do {
      *(undefined1 *)pfVar33 = 1;
      pfVar33 = (float10 *)((int)pfVar33 + 1);
      bVar22 = *param_2;
    } while ((byte)((bVar1 - cVar29) + (char)pfVar33) < bVar22);
  }
  if (((uint)local_94 & 4) != 0) {
    pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
    if (pfVar32 == (float10 *)0xffffffff) goto LAB_00406fec;
    iVar14 = 0;
    local_24 = 0;
    local_20 = 0;
    pfVar33 = extraout_ECX_43;
    do {
      if ((bool)*(char *)((int)pfVar15 + (int)pfVar32) == (bVar24 == 0x5e)) {
        iVar19 = local_44 + -1;
        if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
          ungetc((int)pfVar32,*(FILE **)param_1);
          local_44 = iVar19;
        }
        else {
          iVar4 = *(int *)((int)param_1 + 0x1008);
          *(float10 **)((int)param_1 + iVar4 * 4 + 4) = pfVar32;
          *(int *)((int)param_1 + 0x1008) = iVar4 + 1;
          local_44 = iVar19;
        }
        break;
      }
      if (pfVar16 == (float10 *)0x0) {
        iVar14 = iVar14 + 1;
        local_31[0] = (byte)pfVar32;
        iVar19 = FUN_00411fc0((LPWSTR)local_80,local_31,1,(byte *)&local_24);
        pfVar33 = extraout_ECX_45;
        if (iVar19 != -2) {
          local_80 = (float10 *)((int)local_80 + 2);
          if (((uint)local_94 & 0x600) == 0) {
            iVar14 = 0;
          }
          else {
            iVar14 = 0;
            pvVar18 = *(void **)local_98;
            pfVar33 = (float10 *)((int)local_78 * 2);
            if (local_80 == (float10 *)((int)pvVar18 + (int)pfVar33)) {
              pfVar20 = (float10 *)((int)local_78 + 1);
              local_78 = pfVar33;
              while (pvVar18 = realloc(pvVar18,(int)local_78 * 2), pvVar18 == (void *)0x0) {
                if (local_78 <= pfVar20) goto joined_r0x0040790e;
                pvVar18 = *(void **)local_98;
                local_78 = pfVar20;
              }
              iVar14 = 0;
              *(void **)local_98 = pvVar18;
              local_80 = (float10 *)((int)pvVar18 + (int)pfVar33);
            }
          }
          goto LAB_00405eb0;
        }
      }
      else {
LAB_00405eb0:
        pfVar31 = (float10 *)((int)pfVar31 + -1);
        if ((int)pfVar31 < 1) break;
      }
      pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
      pfVar33 = extraout_ECX_44;
    } while (pfVar32 != (float10 *)0xffffffff);
    if (iVar14 == 0) {
      if (local_44 != iVar10) {
        uVar11 = 0;
        pfVar33 = pfVar16;
        if (pfVar16 == (float10 *)0x0) {
          *(undefined2 *)local_80 = 0;
          local_80 = (float10 *)((int)local_80 + 2);
          if ((local_98 != (float10 *)0x0) && (pvVar18 = *(void **)local_98, pvVar18 != (void *)0x0)
             ) {
            pfVar16 = (float10 *)((int)local_78 * 2);
            if ((pfVar16 != (float10 *)((int)local_80 - (int)pvVar18)) &&
               (pvVar18 = realloc(pvVar18,(size_t)((int)local_80 - (int)pvVar18)),
               pfVar16 = extraout_ECX_66, pvVar18 != (void *)0x0)) {
              *(void **)local_98 = pvVar18;
            }
          }
          local_9c = local_9c + 1;
          uVar11 = 0;
          local_98 = (float10 *)0x0;
          pfVar33 = pfVar16;
        }
        goto LAB_00404227;
      }
    }
    else {
LAB_004074bc:
      piVar13 = _errno();
      *piVar13 = 0x2a;
    }
    goto LAB_00404ebb;
  }
  pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
  if (pfVar32 == (float10 *)0xffffffff) goto LAB_00406fec;
  pfVar33 = extraout_ECX_59;
  pfVar20 = local_74;
  while (local_74 = pfVar20, (bool)*(char *)((int)pfVar15 + (int)pfVar32) != (bVar24 == 0x5e)) {
    if (pfVar16 == (float10 *)0x0) {
      local_74 = (float10 *)((int)pfVar20 + 1);
      *(char *)pfVar20 = (char)pfVar32;
      if (((uint)local_94 & 0x600) != 0) {
        pvVar18 = *(void **)local_98;
        pfVar33 = (float10 *)((int)local_78 + (int)pvVar18);
        if (local_74 == (float10 *)((int)local_78 + (int)pvVar18)) {
          pfVar20 = (float10 *)((int)local_78 * 2);
          while (pvVar18 = realloc(pvVar18,(size_t)pfVar20), pvVar18 == (void *)0x0) {
            if (pfVar20 <= (float10 *)((int)local_78 + 1)) goto LAB_004077a8;
            pvVar18 = *(void **)local_98;
            pfVar20 = (float10 *)((int)local_78 + 1);
          }
          *(void **)local_98 = pvVar18;
          local_74 = (float10 *)((int)local_78 + (int)pvVar18);
          pfVar33 = local_98;
          local_78 = pfVar20;
        }
      }
    }
    pfVar31 = (float10 *)((int)pfVar31 + -1);
    if ((pfVar31 == (float10 *)0x0) ||
       (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar33 = extraout_ECX_60,
       pfVar20 = local_74, pfVar32 == (float10 *)0xffffffff)) goto LAB_00406d7c;
  }
  iVar14 = local_44 + -1;
  if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
    ungetc((int)pfVar32,*(FILE **)param_1);
    pfVar33 = extraout_ECX_83;
    local_44 = iVar14;
  }
  else {
    iVar19 = *(int *)((int)param_1 + 0x1008);
    *(float10 **)((int)param_1 + iVar19 * 4 + 4) = pfVar32;
    *(int *)((int)param_1 + 0x1008) = iVar19 + 1;
    pfVar33 = param_1;
    local_44 = iVar14;
  }
LAB_00406d7c:
  if (local_44 == iVar10) goto LAB_00404ebb;
  uVar11 = 0;
  if (pfVar16 == (float10 *)0x0) {
    *(undefined1 *)local_74 = 0;
    local_74 = (float10 *)((int)local_74 + 1);
    if ((((local_98 != (float10 *)0x0) && (pvVar18 = *(void **)local_98, pvVar18 != (void *)0x0)) &&
        (local_78 != (float10 *)((int)local_74 - (int)pvVar18))) &&
       (pvVar18 = realloc(pvVar18,(size_t)((int)local_74 - (int)pvVar18)), pfVar33 = extraout_ECX_73
       , pvVar18 != (void *)0x0)) {
      *(void **)local_98 = pvVar18;
    }
    local_9c = local_9c + 1;
    uVar11 = 0;
    local_98 = (float10 *)0x0;
  }
  goto LAB_00404227;
LAB_004077a8:
  if (((uint)local_94 & 0x400) == 0) {
    *(undefined1 *)((int)*(float *)local_98 + -1 + (int)local_78) = 0;
    local_98 = (float10 *)0x0;
  }
  goto LAB_00407645;
LAB_004055c0:
  *(undefined1 *)((int)pfVar15 + uVar11) = 1;
  bVar22 = *param_2;
  goto joined_r0x004055ad;
LAB_00405986:
  if (iVar10 != 1) goto LAB_004074bc;
  local_80 = (float10 *)((int)local_80 + 2);
  pfVar33 = pfVar16;
  if (((pfVar16 == (float10 *)0x0) && (((uint)local_94 & 0x600) != 0)) &&
     (pfVar33 = (float10 *)((int)local_78 * 2),
     local_80 == (float10 *)((int)*(float *)local_98 + (int)pfVar33))) {
    pfVar31 = (float10 *)((int)local_78 + 1);
    local_78 = pfVar33;
    while (pvVar18 = realloc(*(void **)local_98,(int)local_78 * 2), pvVar18 == (void *)0x0) {
      bVar37 = local_78 <= pfVar31;
      local_78 = pfVar31;
      if (bVar37) goto joined_r0x0040790e;
    }
    *(void **)local_98 = pvVar18;
    local_80 = (float10 *)((int)pvVar18 + (int)pfVar33);
  }
  if (((0 < (int)local_7c) &&
      (local_7c = (float10 *)((int)local_7c + -1), local_7c == (float10 *)0x0)) ||
     (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar33 = extraout_ECX_38,
     pfVar32 == (float10 *)0xffffffff)) goto LAB_004059e5;
  goto LAB_00404da9;
joined_r0x00406f91:
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  goto LAB_00404650;
LAB_00405924:
  if (iVar10 != 1) goto LAB_004074bc;
  local_7c = (float10 *)((int)local_7c + -1);
  local_80 = (float10 *)((int)local_80 + 2);
  pfVar33 = extraout_ECX_19;
  if (((int)local_7c < 1) ||
     (pfVar32 = (float10 *)FUN_00403f20(extraout_ECX_19,&local_44), pfVar33 = extraout_ECX_36,
     pfVar32 == (float10 *)0xffffffff)) goto LAB_00405955;
  goto LAB_00404bc9;
LAB_00405955:
  if (uVar11 == 0) {
    FUN_00403d50((int)local_78 * 2,(int)local_80);
    pfVar33 = extraout_ECX_37;
LAB_00405974:
    uVar11 = (uint)local_94 & 0x80;
    local_9c = local_9c + 1;
    local_98 = (float10 *)0x0;
    goto LAB_00404227;
  }
LAB_0040542f:
  uVar11 = 0;
LAB_00404227:
  bVar24 = *param_2;
  if (bVar24 == 0) goto code_r0x00404239;
  goto LAB_00404102;
LAB_00407387:
  if ((local_7c != (float10 *)0x0) &&
     (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar32 != (float10 *)0xffffffff)) {
    iVar10 = tolower((int)pfVar32);
    if (iVar10 == 0x69) {
      if (0 < (int)local_7c) {
        local_7c = (float10 *)((int)local_7c + -1);
      }
      local_3c = FUN_00403e20(pfVar33,(size_t *)&local_40);
      *(char *)((int)local_3c + (int)local_a4) = (char)pfVar32;
      pfVar33 = (float10 *)((int)pfVar31 + 2);
      pcVar36 = "inity";
      do {
        if (((local_7c == (float10 *)0x0) ||
            (pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44), pfVar32 == (float10 *)0xffffffff)
            ) || (iVar10 = tolower((int)pfVar32), iVar10 != pcVar36[1])) goto LAB_00404ebb;
        if (0 < (int)local_7c) {
          local_7c = (float10 *)((int)local_7c + -1);
        }
        local_3c = FUN_00403e20(local_3c,(size_t *)&local_40);
        local_a4 = (float10 *)((int)pfVar33 + 1);
        cVar29 = pcVar36[2];
        *(char *)((int)local_3c + (int)pfVar33) = (char)pfVar32;
        pfVar33 = local_a4;
        pcVar36 = pcVar36 + 1;
      } while (cVar29 != '\0');
    }
    else {
      FUN_00403fb0(&local_44,(undefined4 *)param_1,0);
    }
  }
LAB_00405bbe:
  pfVar31 = local_3c;
  pfVar15 = local_3c;
  pfVar33 = local_40;
  if (local_a4 == local_40) {
    pfVar33 = (float10 *)((int)local_a4 * 2);
    if (pfVar33 < (float10 *)0x100) {
      pfVar33 = (float10 *)0x100;
    }
    if (local_3c == (float10 *)0x0) {
      pfVar15 = malloc((size_t)pfVar33);
      if (pfVar15 == (float10 *)0x0) {
        pfVar15 = (float10 *)0x0;
        pfVar33 = local_40;
      }
    }
    else {
      pfVar15 = realloc(local_3c,(size_t)pfVar33);
      if (pfVar15 == (float10 *)0x0) {
        free(pfVar31);
        pfVar15 = (float10 *)0x0;
        pfVar33 = local_40;
      }
    }
  }
  local_40 = pfVar33;
  *(undefined1 *)((int)pfVar15 + (int)local_a4) = 0;
  uVar11 = (uint)local_94 & 0x80;
  local_3c = pfVar15;
  if (((uint)local_94 & 8) == 0) {
    if (((uint)local_94 & 4) == 0) {
      fVar38 = FUN_00407a70((byte *)pfVar15,(int *)&local_38);
      pfVar33 = extraout_ECX_64;
      if (uVar11 != 0) goto LAB_0040655a;
      if (pfVar15 == local_38) goto LAB_00404ebb;
      fVar39 = -fVar38;
      if (pfVar16 != (float10 *)0x2d) {
        fVar39 = fVar38;
      }
      if (local_6c != (float10 *)0x0) {
        pfVar33 = param_3;
        if (local_6c != (float10 *)0x1) {
          pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_6c = *(float10 **)pfVar33;
        *(float *)local_6c = (float)fVar39;
        goto joined_r0x004074e6;
      }
      **(float **)local_84 = (float)fVar39;
      local_6c = local_84;
      local_84 = (float10 *)((int)local_84 + 4);
    }
    else {
      fVar38 = FUN_00407b10((byte *)pfVar15,(int *)&local_38);
      pfVar33 = extraout_ECX_41;
      if (uVar11 != 0) {
LAB_0040655a:
        if (pfVar15 == local_38) goto LAB_00404ebb;
        goto LAB_0040542f;
      }
      if (pfVar15 == local_38) goto LAB_00404ebb;
      dVar40 = (double)fVar38;
      if (pfVar16 == (float10 *)0x2d) {
        dVar40 = -dVar40;
      }
      if (local_6c == (float10 *)0x0) {
        **(double **)local_84 = dVar40;
        local_6c = local_84;
        local_84 = (float10 *)((int)local_84 + 4);
      }
      else {
        pfVar33 = param_3;
        if (local_6c != (float10 *)0x1) {
          pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
        }
        local_6c = *(float10 **)pfVar33;
        *(double *)local_6c = dVar40;
joined_r0x004074e6:
        if (pfVar15 == local_38) goto LAB_00404ebb;
      }
    }
  }
  else {
    fVar38 = FUN_00407b10((byte *)pfVar15,(int *)&local_38);
    pfVar33 = extraout_ECX_63;
    if (uVar11 != 0) goto LAB_0040655a;
    if (pfVar15 == local_38) goto LAB_00404ebb;
    if (pfVar16 == (float10 *)0x2d) {
      fVar38 = -fVar38;
    }
    if (local_6c != (float10 *)0x0) {
      pfVar33 = param_3;
      if (local_6c != (float10 *)0x1) {
        pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
      }
      local_6c = *(float10 **)pfVar33;
      *local_6c = fVar38;
      goto joined_r0x004074e6;
    }
    **(float10 **)local_84 = fVar38;
    local_6c = local_84;
    local_84 = (float10 *)((int)local_84 + 4);
  }
LAB_004051d8:
  local_9c = local_9c + 1;
  uVar11 = 0;
  pfVar33 = local_6c;
  goto LAB_00404227;
joined_r0x00404f2c:
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  goto LAB_00404650;
code_r0x00404239:
  if (uVar11 != 0) {
    do {
      uVar11 = FUN_00403f20(pfVar33,&local_44);
      iVar10 = isspace(uVar11);
      pfVar33 = extraout_ECX_01;
    } while (iVar10 != 0);
    if (uVar11 != 0xffffffff) {
      iVar10 = local_44 + -1;
      if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
        ungetc(uVar11,*(FILE **)param_1);
        pfVar33 = extraout_ECX_74;
        local_44 = iVar10;
      }
      else {
        iVar14 = *(int *)((int)param_1 + 0x1008);
        *(uint *)((int)param_1 + iVar14 * 4 + 4) = uVar11;
        *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
        local_44 = iVar10;
      }
    }
  }
  pfVar32 = local_3c;
  puVar6 = local_48;
  if (local_9c == -1) {
LAB_00404830:
    FUN_00403d90(pfVar33,&local_3c);
    return -1;
  }
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
  local_48 = (uint *)0x0;
  if (local_98 != (float10 *)0x0) {
    free(*(void **)local_98);
    *(float *)local_98 = 0.0;
  }
LAB_00404301:
  free(pfVar32);
  return local_9c;
joined_r0x0040790e:
  if (((uint)local_94 & 0x400) == 0) {
    *(undefined2 *)((int)*(float *)local_98 + -2 + (int)pfVar33) = 0;
    local_98 = (float10 *)0x0;
  }
LAB_00407645:
  iVar10 = FUN_00403e90((undefined4 *)local_98,&local_48,&local_3c);
  return iVar10;
LAB_0040442a:
  local_94 = (float10 *)((uint)local_94 | 4);
  pbVar30 = pbVar30 + 1;
LAB_00404434:
  pfVar33 = (float10 *)0x0;
  while( true ) {
    iVar10 = isdigit((uint)*pbVar30);
    bVar24 = *pbVar30;
    uVar25 = (uint)bVar24;
    if (iVar10 == 0) break;
    pbVar30 = pbVar30 + 1;
    pfVar33 = (float10 *)((uVar25 - 0x30) + (int)pfVar33 * 10);
  }
  local_7c = (float10 *)0xffffffff;
  if (pfVar33 != (float10 *)0x0) {
    local_7c = pfVar33;
  }
  pfVar33 = extraout_ECX_04;
  if (bVar24 == 0) {
    puVar6 = local_48;
    if (local_9c != -1) goto joined_r0x004057d7;
    goto LAB_00404830;
  }
  switch(uVar25 - 0x4c & 0xff) {
  case 0:
  case 0x25:
    uVar25 = (uint)pbVar30[1];
    local_94 = (float10 *)((uint)local_94 | 0xc);
    pbVar30 = pbVar30 + 1;
    break;
  case 1:
  case 2:
  case 3:
  case 4:
  case 5:
  case 6:
  case 7:
  case 8:
  case 9:
  case 10:
  case 0xb:
  case 0xc:
  case 0xd:
  case 0xe:
  case 0xf:
  case 0x10:
  case 0x11:
  case 0x12:
  case 0x13:
  case 0x14:
  case 0x16:
  case 0x17:
  case 0x18:
  case 0x19:
  case 0x1a:
  case 0x1b:
  case 0x1d:
  case 0x1f:
  case 0x22:
  case 0x23:
  case 0x24:
  case 0x26:
  case 0x27:
  case 0x29:
  case 0x2a:
  case 0x2b:
  case 0x2c:
  case 0x2d:
    break;
  case 0x15:
    uVar25 = (uint)pbVar30[1];
    pfVar33 = (float10 *)(uVar25 & 0xfffffff7);
    if (((char)pfVar33 == 'S') || (pbVar30[1] == 0x73)) {
      local_94 = (float10 *)((uint)local_94 | 0x200);
      pbVar30 = pbVar30 + 1;
      goto switchD_0040447c_default;
    }
    param_2 = pbVar30 + 1;
    local_8c = 0x61;
    goto LAB_00404a30;
  case 0x1c:
    uVar25 = (uint)pbVar30[1];
    if (pbVar30[1] == 0x68) {
      uVar25 = (uint)pbVar30[2];
      local_94 = (float10 *)((uint)local_94 | 1);
      pbVar30 = pbVar30 + 2;
    }
    else {
      local_94 = (float10 *)((uint)local_94 | 2);
      pbVar30 = pbVar30 + 1;
    }
    break;
  case 0x1e:
    uVar25 = (uint)pbVar30[1];
    local_94 = (float10 *)((uint)local_94 | 8);
    pbVar30 = pbVar30 + 1;
    break;
  case 0x20:
    uVar25 = (uint)pbVar30[1];
    if (pbVar30[1] == 0x6c) {
      uVar25 = (uint)pbVar30[2];
      local_94 = (float10 *)((uint)local_94 | 0xc);
      pbVar30 = pbVar30 + 2;
    }
    else {
      local_94 = (float10 *)((uint)local_94 | 4);
      pbVar30 = pbVar30 + 1;
    }
    break;
  case 0x21:
    uVar25 = (uint)pbVar30[1];
    if (pbVar30[1] == 0x6c) {
      uVar25 = (uint)pbVar30[2];
      local_94 = (float10 *)((uint)local_94 | 0x404);
      pbVar30 = pbVar30 + 2;
    }
    else {
      local_94 = (float10 *)((uint)local_94 | 0x400);
      pbVar30 = pbVar30 + 1;
    }
    break;
  case 0x28:
  case 0x2e:
    local_94 = (float10 *)((uint)local_94 | 4);
    uVar25 = (uint)pbVar30[1];
    pbVar30 = pbVar30 + 1;
    break;
  default:
    goto switchD_0040447c_default;
  }
  if ((char)uVar25 == '\0') {
    puVar6 = local_48;
    if (local_9c != -1) goto joined_r0x00406581;
    goto LAB_00404830;
  }
switchD_0040447c_default:
  param_2 = pbVar30 + 1;
  bVar24 = (byte)uVar25;
  local_8c = uVar25;
  if (uVar11 == 0) {
    if (((bVar24 & 0xdf) == 0x43) || (bVar24 == 0x5b)) goto LAB_00404560;
    pfVar33 = (float10 *)0x5;
    if (bVar24 != 0x6e) goto LAB_00404a30;
LAB_004044d6:
    bVar22 = (byte)pfVar33;
    if ((1 << (bVar22 & 0x1f) & 0x90c1U) == 0) {
      if (bVar22 != 10) {
        if (bVar22 != 5) {
switchD_00404592_caseD_1:
          puVar6 = local_48;
          if (local_9c != -1) goto joined_r0x00404f2c;
          goto LAB_00404830;
        }
        uVar11 = (uint)local_94 & 0x80;
        pfVar33 = local_94;
        if (((uint)local_94 & 0x80) == 0) {
          if (((uint)local_94 & 8) == 0) {
            uVar11 = (uint)local_94 & 4;
            if (((uint)local_94 & 4) == 0) {
              pfVar33 = (float10 *)0x0;
              if (((uint)local_94 & 2) == 0) {
                uVar11 = (uint)local_94 & 1;
                if (((uint)local_94 & 1) == 0) {
                  if (local_6c == (float10 *)0x0) {
                    **(int **)local_84 = local_44;
                    pfVar33 = local_84;
                    local_84 = (float10 *)((int)local_84 + 4);
                  }
                  else {
                    pfVar16 = param_3;
                    if (local_6c != (float10 *)0x1) {
                      pfVar16 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                    }
                    **(int **)pfVar16 = local_44;
                  }
                }
                else {
                  if (local_6c == (float10 *)0x0) {
                    puVar28 = *(undefined1 **)local_84;
                    pfVar33 = local_84;
                    local_84 = (float10 *)((int)local_84 + 4);
                  }
                  else {
                    pfVar16 = param_3;
                    if (local_6c != (float10 *)0x1) {
                      pfVar16 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                    }
                    puVar28 = *(undefined1 **)pfVar16;
                  }
                  *puVar28 = (char)local_44;
                  uVar11 = 0;
                }
              }
              else {
                if (local_6c == (float10 *)0x0) {
                  puVar27 = *(undefined2 **)local_84;
                  pfVar33 = local_84;
                  local_84 = (float10 *)((int)local_84 + 4);
                }
                else {
                  pfVar16 = param_3;
                  if (local_6c != (float10 *)0x1) {
                    pfVar16 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                  }
                  puVar27 = *(undefined2 **)pfVar16;
                }
                *puVar27 = (short)local_44;
              }
            }
            else {
              if (local_6c == (float10 *)0x0) {
                piVar13 = *(int **)local_84;
                local_6c = (float10 *)((int)local_84 + 4);
                local_84 = local_6c;
              }
              else {
                pfVar33 = param_3;
                if (local_6c != (float10 *)0x1) {
                  pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                }
                piVar13 = *(int **)pfVar33;
              }
              *piVar13 = local_44;
              uVar11 = 0;
              pfVar33 = local_6c;
            }
          }
          else {
            if (local_6c == (float10 *)0x0) {
              piVar13 = *(int **)local_84;
              local_6c = local_84;
              local_84 = (float10 *)((int)local_84 + 4);
            }
            else {
              pfVar33 = param_3;
              if (local_6c != (float10 *)0x1) {
                pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
              }
              piVar13 = *(int **)pfVar33;
            }
            *piVar13 = local_44;
            piVar13[1] = 0;
            pfVar33 = local_6c;
          }
          goto LAB_00404227;
        }
        goto LAB_0040542f;
      }
LAB_004048a6:
      uVar11 = (uint)local_94 & 0x80;
      if (uVar11 == 0) {
        if (((uint)local_94 & 0x600) == 0) {
          if (local_6c == (float10 *)0x0) {
            local_74 = *(float10 **)local_84;
            local_84 = (float10 *)((int)local_84 + 4);
          }
          else {
            local_74 = param_3;
            if (local_6c != (float10 *)0x1) {
              local_74 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
            }
            local_74 = *(float10 **)local_74;
          }
          if (local_74 == (float10 *)0x0) goto LAB_00404ebb;
        }
        else {
          if (local_6c == (float10 *)0x0) {
            local_98 = *(float10 **)local_84;
            local_84 = (float10 *)((int)local_84 + 4);
          }
          else {
            local_98 = param_3;
            if (local_6c != (float10 *)0x1) {
              local_98 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
            }
            local_98 = *(float10 **)local_98;
          }
          if (local_98 == (float10 *)0x0) {
LAB_004070c5:
            iVar10 = FUN_00403e90((undefined4 *)0x0,&local_48,&local_3c);
            return iVar10;
          }
          local_74 = malloc(100);
          puVar6 = local_48;
          *(float10 **)local_98 = local_74;
          if (local_74 == (float10 *)0x0) goto LAB_00404ebb;
          if (local_48 == (uint *)0x0) {
LAB_00404920:
            local_48 = malloc(0x88);
            uVar11 = 1;
            uVar25 = 0;
            *local_48 = 0;
            local_48[1] = (uint)puVar6;
          }
          else {
            uVar25 = *local_48;
            uVar11 = uVar25 + 1;
            if (0x1f < uVar25) goto LAB_00404920;
          }
          *local_48 = uVar11;
          local_48[uVar25 + 2] = (uint)local_98;
          local_78 = (float10 *)0x64;
        }
      }
      pfVar32 = (float10 *)FUN_00403f20(uVar11,&local_44);
      if (pfVar32 == (float10 *)0xffffffff) {
LAB_00406fec:
        iVar10 = FUN_00403e90((undefined4 *)local_98,&local_48,&local_3c);
        return iVar10;
      }
      while (iVar10 = isspace((int)pfVar32), pfVar33 = extraout_ECX_14, iVar10 == 0) {
        if (((uint)local_94 & 0x80) == 0) {
          *(char *)local_74 = (char)pfVar32;
          local_74 = (float10 *)((int)local_74 + 1);
          if (((uint)local_94 & 0x600) != 0) {
            pvVar18 = *(void **)local_98;
            pfVar33 = (float10 *)((int)local_78 + (int)pvVar18);
            if (local_74 == pfVar33) {
              pfVar16 = (float10 *)((int)local_78 * 2);
              while (pvVar18 = realloc(pvVar18,(size_t)pfVar16), pvVar18 == (void *)0x0) {
                if (pfVar16 <= (float10 *)((int)local_78 + 1)) goto LAB_004077a8;
                pvVar18 = *(void **)local_98;
                pfVar16 = (float10 *)((int)local_78 + 1);
              }
              *(void **)local_98 = pvVar18;
              local_74 = (float10 *)((int)local_78 + (int)pvVar18);
              pfVar33 = extraout_ECX_54;
              local_78 = pfVar16;
            }
          }
        }
        if (((0 < (int)local_7c) &&
            (local_7c = (float10 *)((int)local_7c + -1), local_7c == (float10 *)0x0)) ||
           (pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44), pfVar33 = extraout_ECX_13,
           pfVar32 == (float10 *)0xffffffff)) goto LAB_00405cdc;
      }
      iVar10 = local_44 + -1;
      if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
        ungetc((int)pfVar32,*(FILE **)param_1);
        pfVar33 = extraout_ECX_75;
        local_44 = iVar10;
      }
      else {
        iVar14 = *(int *)((int)param_1 + 0x1008);
        *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
        *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
        local_44 = iVar10;
      }
LAB_00405cdc:
      if (((uint)local_94 & 0x80) == 0) {
        *(undefined1 *)local_74 = 0;
        local_74 = (float10 *)((int)local_74 + 1);
        if (((local_98 != (float10 *)0x0) && (pvVar18 = *(void **)local_98, pvVar18 != (void *)0x0))
           && ((local_78 != (float10 *)((int)local_74 - (int)pvVar18) &&
               (pvVar18 = realloc(pvVar18,(size_t)((int)local_74 - (int)pvVar18)),
               pfVar33 = extraout_ECX_42, pvVar18 != (void *)0x0)))) {
          *(void **)local_98 = pvVar18;
        }
        local_9c = local_9c + 1;
        local_98 = (float10 *)0x0;
        uVar11 = 0;
        goto LAB_00404227;
      }
      goto LAB_0040542f;
    }
switchD_00404592_caseD_33:
    switch(bVar24) {
    case 0x58:
    case 0x78:
      local_88 = 0x10;
      break;
    case 100:
      local_94 = (float10 *)((uint)local_94 | 0x10);
      local_88 = 10;
      break;
    case 0x69:
      local_94 = (float10 *)((uint)local_94 | 0x10);
      local_88 = 0;
      break;
    case 0x6f:
      local_88 = 8;
      break;
    case 0x70:
      local_88 = 0x10;
      local_94 = (float10 *)((uint)local_94 & 0xfffffff1 | 0x24);
      break;
    case 0x75:
      local_88 = 10;
    }
    pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
    pfVar33 = local_3c;
    if (pfVar32 == (float10 *)0xffffffff) goto LAB_00406fec;
    pfVar16 = (float10 *)0x0;
    bVar37 = true;
    if (((int)pfVar32 - 0x2bU & 0xfffffffd) == 0) {
      uVar23 = extraout_ECX_25;
      pfVar16 = local_3c;
      if (local_40 == (float10 *)0x0) {
        if (local_3c == (float10 *)0x0) {
          pfVar16 = malloc(0x100);
          uVar23 = extraout_ECX_81;
          if (pfVar16 == (float10 *)0x0) goto LAB_004128f8;
        }
        else {
          pfVar16 = realloc(local_3c,0x100);
          uVar23 = extraout_ECX_56;
          if (pfVar16 == (float10 *)0x0) {
            free(pfVar33);
LAB_004128f8:
            DAT_00000000 = 0;
                    /* WARNING: Does not return */
            pcVar5 = (code *)invalidInstructionException();
            (*pcVar5)();
          }
        }
        local_40 = (float10 *)0x100;
      }
      *(char *)pfVar16 = (char)pfVar32;
      bVar37 = true;
      if (0 < (int)local_7c) {
        local_7c = (float10 *)((int)local_7c + -1);
        bVar37 = local_7c != (float10 *)0x0;
      }
      local_3c = pfVar16;
      pfVar32 = (float10 *)FUN_00403f20(uVar23,&local_44);
      pfVar16 = (float10 *)0x1;
    }
    pfVar33 = local_3c;
    if ((pfVar32 == (float10 *)0x30) && (bVar37)) {
      pfVar31 = (float10 *)((int)pfVar16 + 1);
      if ((int)local_7c < 1) {
        if (pfVar16 == local_40) goto LAB_0040505c;
        *(undefined1 *)((int)local_3c + (int)pfVar16) = 0x30;
        pfVar32 = (float10 *)FUN_00403f20(local_7c,&local_44);
LAB_00406a54:
        iVar10 = tolower((int)pfVar32);
        if (iVar10 == 0x78) {
          uVar11 = local_88;
          if ((local_88 & 0xffffffef) == 0) {
            if (0 < (int)local_7c) {
              local_7c = (float10 *)((int)local_7c + -1);
            }
            pfVar32 = (float10 *)FUN_00403f20(extraout_ECX_65,&local_44);
            local_88 = 0x10;
            uVar11 = local_88;
          }
        }
        else {
          uVar11 = 8;
          if (local_88 != 0) {
            uVar11 = local_88;
          }
        }
        local_88 = uVar11;
        uVar11 = local_88;
        if ((pfVar32 != (float10 *)0xffffffff) && (local_7c != (float10 *)0x0)) goto LAB_00405ff4;
      }
      else {
        pfVar32 = (float10 *)((int)local_7c + -1);
        pfVar15 = local_3c;
        local_7c = pfVar32;
        if (pfVar16 == local_40) {
LAB_0040505c:
          if (local_3c == (float10 *)0x0) {
            pfVar15 = malloc(0x100);
            pfVar32 = extraout_ECX_76;
            if (pfVar15 != (float10 *)0x0) goto LAB_0040507c;
            pfVar15 = (float10 *)0x0;
          }
          else {
            pfVar15 = realloc(local_3c,0x100);
            pfVar32 = extraout_ECX_26;
            if (pfVar15 == (float10 *)0x0) {
              pfVar15 = (float10 *)0x0;
              free(pfVar33);
              pfVar32 = extraout_ECX_80;
            }
            else {
LAB_0040507c:
              local_40 = (float10 *)0x100;
            }
          }
        }
        *(undefined1 *)((int)pfVar15 + (int)pfVar16) = 0x30;
        local_3c = pfVar15;
        pfVar32 = (float10 *)FUN_00403f20(pfVar32,&local_44);
        if (local_7c != (float10 *)0x0) goto LAB_00406a54;
        uVar11 = 8;
        if (local_88 != 0) {
          uVar11 = local_88;
        }
      }
LAB_004050c5:
      local_88 = uVar11;
      if (pfVar31 == (float10 *)0x1) {
LAB_004050ca:
        if ((*(char *)local_3c - 0x2bU & 0xfd) == 0) {
LAB_004060fd:
          FUN_00403fb0(&local_44,(undefined4 *)param_1,0);
          goto LAB_00404ebb;
        }
        pfVar31 = (float10 *)0x1;
      }
      if (pfVar32 != (float10 *)0xffffffff) {
LAB_004050e9:
        iVar10 = local_44 + -1;
        if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
          ungetc((int)pfVar32,*(FILE **)param_1);
          local_44 = iVar10;
        }
        else {
          iVar14 = *(int *)((int)param_1 + 0x1008);
          *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
          *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
          local_44 = iVar10;
        }
      }
      pfVar16 = local_3c;
      if (pfVar31 == local_40) {
        pfVar33 = (float10 *)((int)pfVar31 * 2);
        if (pfVar33 < (float10 *)0x100) {
          pfVar33 = (float10 *)0x100;
        }
        if (local_3c == (float10 *)0x0) {
          pfVar16 = malloc((size_t)pfVar33);
          if (pfVar16 != (float10 *)0x0) {
LAB_00405159:
            local_40 = pfVar33;
          }
        }
        else {
LAB_004069d0:
          pfVar15 = local_3c;
          pfVar16 = realloc(local_3c,(size_t)pfVar33);
          if (pfVar16 != (float10 *)0x0) goto LAB_00405159;
          free(pfVar15);
        }
      }
    }
    else {
      uVar11 = 10;
      if (local_88 != 0) {
        uVar11 = local_88;
      }
      local_88 = uVar11;
      if ((pfVar32 == (float10 *)0xffffffff) || (pfVar31 = pfVar16, !bVar37)) {
        if (pfVar16 == (float10 *)0x0) goto LAB_004060e6;
        goto LAB_004050ca;
      }
LAB_00405ff4:
      while (local_88 == 0x10) {
        iVar10 = isxdigit((int)pfVar32);
        pfVar33 = extraout_ECX_47;
        if (iVar10 == 0) goto LAB_004060da;
LAB_00406030:
        pfVar16 = pfVar31;
        pfVar31 = (float10 *)((int)pfVar31 + 1);
LAB_0040603d:
        pfVar15 = local_3c;
        pfVar20 = local_3c;
        pfVar17 = local_40;
        if (pfVar16 == local_40) {
          pfVar33 = (float10 *)((int)pfVar16 * 2);
          if (pfVar33 < (float10 *)0x100) {
            pfVar33 = (float10 *)0x100;
          }
          pfVar17 = pfVar33;
          if (local_3c == (float10 *)0x0) {
            pfVar20 = malloc((size_t)pfVar33);
            if (pfVar20 == (float10 *)0x0) {
              pfVar20 = (float10 *)0x0;
              pfVar17 = local_40;
            }
          }
          else {
            pfVar20 = realloc(local_3c,(size_t)pfVar33);
            if (pfVar20 == (float10 *)0x0) {
              pfVar20 = (float10 *)0x0;
              free(pfVar15);
              pfVar33 = extraout_ECX_50;
              pfVar17 = local_40;
            }
          }
        }
        local_40 = pfVar17;
        *(char *)((int)pfVar20 + (int)pfVar16) = (char)pfVar32;
        local_7c = (float10 *)((int)local_7c - (uint)(0 < (int)local_7c));
        local_3c = pfVar20;
        pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
        if ((pfVar32 == (float10 *)0xffffffff) || (local_7c == (float10 *)0x0)) goto LAB_004060da;
      }
      iVar10 = isdigit((int)pfVar32);
      pfVar33 = extraout_ECX_46;
      if ((iVar10 != 0) && ((int)pfVar32 + -0x2f <= (int)local_88)) goto LAB_00406030;
      if (local_88 == 10) {
        if (((uint)local_94 & 0x100) != 0) {
          bVar24 = *(byte *)local_90;
          if ((int)local_7c < 1) {
            pfVar15 = (float10 *)0x7fffffff;
            pfVar16 = local_90;
            if (pfVar32 == (float10 *)(uint)bVar24) goto LAB_00406185;
            if (bVar24 != 0) goto LAB_004061f1;
LAB_004061a8:
            pfVar16 = (float10 *)((int)pfVar31 + -1);
            goto LAB_0040603d;
          }
          pfVar16 = local_90;
          pfVar15 = local_7c;
          if (pfVar32 != (float10 *)(uint)bVar24) {
            if (bVar24 == 0) {
LAB_004061a6:
              local_7c = pfVar15;
              goto LAB_004061a8;
            }
LAB_004061f1:
            if (pfVar31 == (float10 *)0x0) goto LAB_004060e6;
            if (pfVar31 != (float10 *)0x1) goto LAB_004050e9;
            goto LAB_004050ca;
          }
LAB_00406185:
          while (pfVar20 = pfVar16, pfVar16 = (float10 *)((int)pfVar20 + 1),
                *(char *)pfVar16 != '\0') {
            if (pfVar15 == (float10 *)0x0) goto LAB_0040622b;
            pfVar32 = (float10 *)FUN_00403f20(pfVar33,&local_44);
            pfVar33 = extraout_ECX_49;
            if ((pfVar32 == (float10 *)0xffffffff) ||
               (pfVar15 = (float10 *)((int)pfVar15 + -1),
               pfVar32 != (float10 *)(uint)*(byte *)pfVar16)) break;
          }
          if (*(char *)pfVar16 == '\0') {
            if ((int)local_7c < 1) goto LAB_004061a8;
            goto LAB_004061a6;
          }
LAB_0040622b:
          if (local_90 < pfVar16) {
            FUN_00403fb0(&local_44,(undefined4 *)param_1,0);
            pfVar32 = pfVar20;
            if (local_90 < pfVar20) {
              do {
                iVar10 = local_44 + -1;
                if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
                  ungetc((uint)*(byte *)pfVar32,*(FILE **)param_1);
                }
                else {
                  iVar14 = *(int *)((int)param_1 + 0x1008);
                  *(uint *)((int)param_1 + iVar14 * 4 + 4) = (uint)*(byte *)pfVar32;
                  *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
                }
                pfVar32 = (float10 *)((int)pfVar32 + -1);
                local_44 = iVar10;
              } while (pfVar32 != local_90);
              pfVar20 = (float10 *)((int)pfVar20 + (int)local_90 + (1 - (int)pfVar16));
            }
            pfVar32 = (float10 *)(uint)*(byte *)pfVar20;
            if (pfVar31 == (float10 *)0x0) goto LAB_004060e6;
            if (pfVar31 == (float10 *)0x1) {
              if ((*(char *)local_3c - 0x2bU & 0xfd) != 0) {
                pfVar31 = (float10 *)0x1;
                goto LAB_004050e9;
              }
              goto LAB_004060fd;
            }
            goto LAB_004050e9;
          }
        }
      }
      else {
        local_88 = 8;
      }
LAB_004060da:
      uVar11 = local_88;
      if (pfVar31 != (float10 *)0x0) goto LAB_004050c5;
LAB_004060e6:
      if ((((uint)local_94 & 0x20) == 0) || (iVar10 = tolower((int)pfVar32), (char)iVar10 != '('))
      goto LAB_004060fd;
      cVar29 = 'n';
      puVar35 = &DAT_00415235;
      uVar23 = extraout_ECX_48;
      do {
        pfVar32 = (float10 *)FUN_00403f20(uVar23,&local_44);
        if ((pfVar32 == (float10 *)0xffffffff) ||
           (iVar10 = tolower((int)pfVar32), pfVar33 = local_3c, cVar29 != (char)iVar10))
        goto LAB_004060fd;
        cVar29 = puVar35[1];
        puVar35 = puVar35 + 1;
        uVar23 = extraout_ECX_62;
      } while (cVar29 != '\0');
      if (local_40 == (float10 *)0x0) {
        if (local_3c == (float10 *)0x0) {
          pfVar16 = malloc(0x100);
          if (pfVar16 == (float10 *)0x0) goto LAB_00412909;
        }
        else {
          pfVar16 = realloc(local_3c,0x100);
          if (pfVar16 == (float10 *)0x0) {
            free(pfVar33);
LAB_00412909:
            DAT_00000000 = 0;
                    /* WARNING: Does not return */
            pcVar5 = (code *)invalidInstructionException();
            (*pcVar5)();
          }
        }
        local_40 = (float10 *)0x100;
        pfVar31 = (float10 *)0x1;
        *(undefined1 *)pfVar16 = 0x30;
      }
      else {
        *(undefined1 *)local_3c = 0x30;
        if (local_40 == (float10 *)0x1) {
          pfVar33 = (float10 *)0x100;
          pfVar31 = (float10 *)0x1;
          goto LAB_004069d0;
        }
        pfVar31 = (float10 *)0x1;
        pfVar16 = local_3c;
      }
    }
    *(undefined1 *)((int)pfVar16 + (int)pfVar31) = 0;
    local_3c = pfVar16;
    if (((uint)local_94 & 8) == 0) {
      if (((uint)local_94 & 0x10) == 0) {
        uVar21 = strtoul((char *)pfVar16,(char **)&local_38,local_88);
        if (local_38 == pfVar16) goto LAB_00404ebb;
        pfVar33 = extraout_ECX_61;
        if (((uint)local_94 & 0x80) == 0) {
          if (((uint)local_94 & 4) != 0) goto LAB_00406e94;
          if (((uint)local_94 & 2) != 0) goto LAB_00407588;
          if (((uint)local_94 & 1) == 0) {
            if (local_6c != (float10 *)0x0) {
              pfVar33 = (float10 *)0x0;
              pfVar16 = local_6c;
              while (pfVar16 = (float10 *)((int)pfVar16 + -1), pfVar16 != (float10 *)0x0) {
                pfVar33 = (float10 *)0x1;
              }
              goto LAB_004076fc;
            }
LAB_00407689:
            **(ulong **)local_84 = uVar21;
            local_6c = pfVar33;
            local_84 = (float10 *)((int)local_84 + 4);
          }
          else {
            if (local_6c != (float10 *)0x0) {
              pfVar33 = (float10 *)0x0;
              pfVar16 = local_6c;
              while (pfVar16 = (float10 *)((int)pfVar16 + -1), pfVar16 != (float10 *)0x0) {
                pfVar33 = (float10 *)0x1;
              }
              goto LAB_0040682d;
            }
LAB_00406327:
            **(undefined1 **)local_84 = (char)uVar21;
            local_6c = local_84;
            local_84 = (float10 *)((int)local_84 + 4);
          }
          goto LAB_004051d8;
        }
      }
      else {
        uVar21 = strtol((char *)pfVar16,(char **)&local_38,local_88);
        if (local_38 == pfVar16) {
LAB_00404ebb:
          iVar10 = FUN_00403e90((undefined4 *)local_98,&local_48,&local_3c);
          return iVar10;
        }
        pfVar33 = extraout_ECX_51;
        if (((uint)local_94 & 0x80) == 0) {
          if (((uint)local_94 & 4) == 0) {
            if (((uint)local_94 & 2) == 0) {
              if (((uint)local_94 & 1) == 0) {
                if (local_6c == (float10 *)0x0) goto LAB_00407689;
                pfVar33 = (float10 *)0x0;
                pfVar16 = local_6c;
                while (pfVar16 = (float10 *)((int)pfVar16 + -1), pfVar16 != (float10 *)0x0) {
                  pfVar33 = (float10 *)0x1;
                }
LAB_004076fc:
                pfVar16 = param_3;
                if ((char)pfVar33 != '\0') {
                  pfVar16 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                  pfVar33 = local_6c;
                }
                **(ulong **)pfVar16 = uVar21;
                local_6c = pfVar33;
              }
              else {
                if (local_6c == (float10 *)0x0) goto LAB_00406327;
                pfVar33 = (float10 *)0x0;
                pfVar16 = local_6c;
                while (pfVar16 = (float10 *)((int)pfVar16 + -1), pfVar16 != (float10 *)0x0) {
                  pfVar33 = (float10 *)0x1;
                }
LAB_0040682d:
                pfVar16 = param_3;
                if ((char)pfVar33 != '\0') {
                  pfVar16 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                  pfVar33 = local_6c;
                }
                **(undefined1 **)pfVar16 = (char)uVar21;
                local_6c = pfVar33;
              }
            }
            else {
LAB_00407588:
              if (local_6c == (float10 *)0x0) {
                local_6c = (float10 *)((int)local_84 + 4);
                puVar27 = *(undefined2 **)local_84;
                local_84 = local_6c;
              }
              else {
                pfVar33 = param_3;
                if (local_6c != (float10 *)0x1) {
                  pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
                }
                puVar27 = *(undefined2 **)pfVar33;
              }
              *puVar27 = (short)uVar21;
            }
          }
          else {
LAB_00406e94:
            if (local_6c == (float10 *)0x0) {
              **(ulong **)local_84 = uVar21;
              local_6c = (float10 *)((int)local_84 + 4);
              local_84 = (float10 *)((int)local_84 + 4);
            }
            else {
              pfVar33 = param_3;
              if (local_6c != (float10 *)0x1) {
                pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
              }
              **(ulong **)pfVar33 = uVar21;
              local_6c = local_6c;
            }
          }
          goto LAB_004051d8;
        }
      }
    }
    else {
      if (((uint)local_94 & 0x10) == 0) {
        dVar40 = (double)FUN_00411870((char *)pfVar16,&local_38,local_88);
        pfVar33 = extraout_ECX_58;
      }
      else {
        dVar40 = (double)FUN_00411b10((char *)pfVar16,&local_38,local_88);
        pfVar33 = extraout_ECX_27;
      }
      if (local_38 == pfVar16) goto LAB_00404ebb;
      if (((uint)local_94 & 0x80) == 0) {
        if (local_6c == (float10 *)0x0) {
          local_6c = *(float10 **)local_84;
          local_84 = (float10 *)((int)local_84 + 4);
        }
        else {
          pfVar33 = param_3;
          if (local_6c != (float10 *)0x1) {
            pfVar33 = (float10 *)((int)param_3 + (int)local_6c * 4 + -4);
          }
          local_6c = *(float10 **)pfVar33;
        }
        *(double *)local_6c = dVar40;
        goto LAB_004051d8;
      }
    }
    goto LAB_0040542f;
  }
LAB_00404a30:
  piVar13 = _errno();
  iVar10 = *piVar13;
  piVar13 = _errno();
  *piVar13 = 0;
  if (pfVar32 != (float10 *)0xffffffff) {
    uVar23 = extraout_ECX_15;
    do {
      pfVar32 = (float10 *)FUN_00403f20(uVar23,&local_44);
      if (pfVar32 == (float10 *)0xffffffff) goto LAB_00404a74;
      iVar14 = isspace((int)pfVar32);
      uVar23 = extraout_ECX_35;
    } while (iVar14 != 0);
    piVar13 = _errno();
    uVar25 = (uint)bVar24;
    *piVar13 = iVar10;
    iVar10 = local_44 + -1;
    if ((*(byte *)((int)param_1 + 0x1004) & 1) == 0) {
      ungetc((int)pfVar32,*(FILE **)param_1);
      uVar25 = (uint)bVar24;
      pfVar33 = extraout_ECX_55;
      local_44 = iVar10;
    }
    else {
      iVar14 = *(int *)((int)param_1 + 0x1008);
      *(float10 **)((int)param_1 + iVar14 * 4 + 4) = pfVar32;
      *(int *)((int)param_1 + 0x1008) = iVar14 + 1;
      pfVar33 = param_1;
      local_44 = iVar10;
    }
    goto LAB_00404560;
  }
LAB_00404a74:
  piVar13 = _errno();
  if (*piVar13 != 4) {
    iVar14 = isspace(-1);
    if (iVar14 == 0) goto LAB_00404543;
    goto LAB_00404a74;
  }
  pfVar33 = extraout_ECX_16;
  puVar6 = local_48;
  if (local_9c + 1U < 2) goto LAB_00404830;
  while (puVar6 != (uint *)0x0) {
    puVar3 = (uint *)puVar6[1];
    free(puVar6);
    puVar6 = puVar3;
  }
LAB_00404650:
  local_48 = (uint *)0x0;
  if (local_98 != (float10 *)0x0) {
    free(*(void **)local_98);
    *(float *)local_98 = 0.0;
  }
LAB_004041f5:
  free(local_3c);
  return local_9c;
}


// Function: FUN_00407a70

float10 __cdecl FUN_00407a70(byte *param_1,int *param_2)

{
  uint uVar1;
  float local_14;
  uint local_10 [4];
  
  uVar1 = FUN_0040e000(param_1,param_2,(uint *)&DAT_004130d8,local_10,(uint *)&local_14);
  switch(uVar1 & 7) {
  default:
    local_14 = 0.0;
    break;
  case 1:
  case 5:
    local_14 = (float)((local_10[0] + 0x96) * 0x800000 | (uint)local_14 & 0x7fffff);
    break;
  case 2:
    break;
  case 3:
    local_14 = INFINITY;
    break;
  case 4:
    local_14 = NAN;
  }
  if ((uVar1 & 8) != 0) {
    local_14 = (float)((uint)local_14 | 0x80000000);
  }
  return (float10)local_14;
}


// Function: FUN_00407b10

float10 __cdecl FUN_00407b10(byte *param_1,int *param_2)

{
  uint uVar1;
  short local_24 [2];
  uint local_20;
  undefined4 local_1c;
  undefined1 local_18 [6];
  undefined4 uStack_12;
  
  _local_18 = (float10)0;
  uVar1 = FUN_0040e000(param_1,param_2,(uint *)&DAT_004130f0,(uint *)local_24,&local_20);
  switch(uVar1 & 7) {
  case 1:
  case 5:
    _local_18 = (float10)CONCAT28(local_24[0] + 0x403e,_local_18);
  case 2:
    _local_18 = CONCAT44(local_1c,local_20);
  default:
    break;
  case 3:
    _local_18 = (float10)CONCAT46(0x7fff8000,local_18);
    if ((uVar1 & 8) == 0) {
      return _local_18;
    }
    goto LAB_00407b84;
  case 4:
    _local_18 = CONCAT44(DAT_00413124,DAT_00413120);
    _local_18 = (float10)CONCAT28(DAT_00413128,_local_18);
  }
  if ((uVar1 & 8) != 0) {
LAB_00407b84:
    _local_18 = (float10)CONCAT28(uStack_12._2_2_ | 0x8000,_local_18);
  }
  return _local_18;
}


// Function: FUN_00407be0

void __fastcall FUN_00407be0(uint *param_1,uint param_2,float10 param_3,uint *param_4)

{
  float10 fVar1;
  uint in_EAX;
  int iVar2;
  uint uVar3;
  ushort uStack_34;
  uint local_24;
  undefined4 local_20;
  float10 local_1c;
  
  local_1c = param_3;
  fVar1 = (float10)0;
  uStack_34 = (ushort)((unkuint10)param_3 >> 0x40);
  if (NAN(param_3)) {
    if (param_3 == fVar1) {
      local_24 = 4;
      iVar2 = 0;
      uVar3 = 0;
      goto LAB_00407c3c;
    }
    local_24 = 3;
    iVar2 = 0;
  }
  else if (param_3 != fVar1) {
    if (param_3 == fVar1) {
      local_24 = 2;
      iVar2 = -0x403d;
    }
    else {
      local_24 = 1;
      iVar2 = (int)(short)((uStack_34 & 0x7fff) + 0xbfc2);
    }
  }
  else {
    local_24 = 0;
    iVar2 = 0;
  }
  uVar3 = uStack_34 & 0x8000;
LAB_00407c3c:
  *param_4 = uVar3;
  FUN_0040aa80((int *)&DAT_00413108,iVar2,(uint *)&local_1c,&local_24,in_EAX,param_2,param_1,
               &local_20);
  return;
}


// Function: FUN_00407cd0

void __fastcall FUN_00407cd0(undefined4 param_1,undefined4 *param_2)

{
  int in_EAX;
  int iVar1;
  
  if (((param_2[1] & 0x4000) != 0) || (iVar1 = param_2[8], iVar1 < (int)param_2[9])) {
    if ((param_2[1] & 0x2000) != 0) {
      fputc(in_EAX,(FILE *)*param_2);
      param_2[8] = param_2[8] + 1;
      return;
    }
    *(char *)((int)&((FILE *)*param_2)->_ptr + param_2[8]) = (char)in_EAX;
    iVar1 = param_2[8];
  }
  param_2[8] = iVar1 + 1;
  return;
}


// Function: FUN_00407d30

void __fastcall FUN_00407d30(undefined4 *param_1,int param_2)

{
  LPSTR pCVar1;
  WCHAR *in_EAX;
  int iVar2;
  undefined4 extraout_ECX;
  undefined4 extraout_ECX_00;
  undefined4 extraout_ECX_01;
  undefined4 uVar3;
  undefined4 extraout_ECX_02;
  int iVar4;
  LPSTR pCVar5;
  LPSTR pCVar6;
  bool bVar7;
  WCHAR *local_44;
  int local_40;
  CHAR local_2c [28];
  
  FUN_004116f0(local_2c,L'\0');
  iVar2 = param_1[3];
  iVar4 = iVar2;
  if (param_2 <= iVar2) {
    iVar4 = param_2;
  }
  if (-1 < iVar2) {
    param_2 = iVar4;
  }
  if (param_2 < (int)param_1[2]) {
    iVar2 = param_1[2] - param_2;
    param_1[2] = iVar2;
    if ((*(byte *)((int)param_1 + 5) & 4) == 0) {
      param_1[2] = iVar2 + -1;
      uVar3 = extraout_ECX;
      do {
        FUN_00407cd0(uVar3,param_1);
        iVar2 = param_1[2];
        param_1[2] = iVar2 + -1;
        uVar3 = extraout_ECX_02;
      } while (iVar2 != 0);
      local_44 = in_EAX;
      local_40 = param_2 + -1;
      if (param_2 < 1) goto LAB_00407e4c;
    }
    else {
      local_44 = in_EAX;
      local_40 = param_2 + -1;
      if (param_2 < 1) {
        param_1[2] = param_1[2] + -1;
        uVar3 = extraout_ECX;
        goto LAB_00407e40;
      }
    }
  }
  else {
    param_1[2] = 0xffffffff;
    local_44 = in_EAX;
    local_40 = param_2 + -1;
    if (param_2 < 1) {
      param_1[2] = 0xfffffffe;
      return;
    }
  }
  do {
    iVar2 = FUN_004116f0(local_2c,*local_44);
    uVar3 = extraout_ECX_00;
    if (iVar2 < 1) break;
    pCVar1 = local_2c + iVar2;
    pCVar5 = local_2c;
    do {
      while( true ) {
        pCVar6 = pCVar5 + 1;
        if (((param_1[1] & 0x4000) != 0) || (iVar2 = param_1[8], iVar2 < (int)param_1[9])) break;
LAB_00407dc9:
        param_1[8] = iVar2 + 1;
        pCVar5 = pCVar6;
        if (pCVar6 == pCVar1) goto LAB_00407e0a;
      }
      if ((param_1[1] & 0x2000) == 0) {
        *(CHAR *)((int)&((FILE *)*param_1)->_ptr + param_1[8]) = *pCVar5;
        iVar2 = param_1[8];
        goto LAB_00407dc9;
      }
      fputc((int)*pCVar5,(FILE *)*param_1);
      param_1[8] = param_1[8] + 1;
      pCVar5 = pCVar6;
    } while (pCVar6 != pCVar1);
LAB_00407e0a:
    bVar7 = local_40 != 0;
    uVar3 = 0;
    local_44 = local_44 + 1;
    local_40 = local_40 + -1;
  } while (bVar7);
LAB_00407e4c:
  while (iVar2 = param_1[2], param_1[2] = iVar2 + -1, 0 < iVar2) {
LAB_00407e40:
    FUN_00407cd0(uVar3,param_1);
    uVar3 = extraout_ECX_01;
  }
  return;
}


// Function: FUN_00407eb0

void __fastcall FUN_00407eb0(undefined4 *param_1,int param_2)

{
  char *in_EAX;
  uint uVar1;
  int iVar2;
  undefined4 *puVar3;
  undefined4 *extraout_ECX;
  int iVar4;
  char *pcVar5;
  
  iVar2 = param_1[3];
  iVar4 = iVar2;
  if (param_2 <= iVar2) {
    iVar4 = param_2;
  }
  if (-1 < iVar2) {
    param_2 = iVar4;
  }
  pcVar5 = in_EAX;
  if (param_2 < (int)param_1[2]) {
    iVar2 = param_1[2] - param_2;
    param_1[2] = iVar2;
    uVar1 = param_1[1];
    if ((uVar1 & 0x400) == 0) {
      param_1[2] = iVar2 + -1;
      puVar3 = param_1;
      do {
        FUN_00407cd0(puVar3,param_1);
        iVar2 = param_1[2];
        param_1[2] = iVar2 + -1;
        puVar3 = extraout_ECX;
      } while (iVar2 != 0);
      if (param_2 == 0) goto LAB_00407f50;
      uVar1 = param_1[1];
    }
    else if (param_2 == 0) {
      param_1[2] = param_1[2] + -1;
      goto LAB_00407f60;
    }
  }
  else {
    param_1[2] = 0xffffffff;
    if (param_2 == 0) {
      param_1[2] = 0xfffffffe;
      return;
    }
    uVar1 = param_1[1];
  }
  while( true ) {
    if (((uVar1 & 0x4000) != 0) || (iVar2 = param_1[8], iVar2 < (int)param_1[9])) {
      if ((uVar1 & 0x2000) == 0) {
        *(char *)((int)&((FILE *)*param_1)->_ptr + param_1[8]) = *pcVar5;
        iVar2 = param_1[8];
      }
      else {
        fputc((int)*pcVar5,(FILE *)*param_1);
        iVar2 = param_1[8];
      }
    }
    param_1[8] = iVar2 + 1;
    if (in_EAX + (param_2 - (int)(pcVar5 + 1)) == (char *)0x0) break;
    uVar1 = param_1[1];
    pcVar5 = pcVar5 + 1;
  }
LAB_00407f50:
  while (iVar2 = param_1[2], param_1[2] = iVar2 + -1, 0 < iVar2) {
    uVar1 = param_1[1];
LAB_00407f60:
    if (((uVar1 & 0x4000) != 0) || (iVar2 = param_1[8], iVar2 < (int)param_1[9])) {
      if ((uVar1 & 0x2000) == 0) {
        *(undefined1 *)((int)&((FILE *)*param_1)->_ptr + param_1[8]) = 0x20;
        iVar2 = param_1[8];
      }
      else {
        fputc(0x20,(FILE *)*param_1);
        iVar2 = param_1[8];
      }
    }
    param_1[8] = iVar2 + 1;
  }
  return;
}


// Function: FUN_00408010

void __fastcall FUN_00408010(undefined4 param_1,undefined4 *param_2)

{
  char *in_EAX;
  uint uVar1;
  size_t sVar2;
  
  if (in_EAX == (char *)0x0) {
    in_EAX = "(null)";
  }
  if (-1 < (int)param_2[3]) {
    uVar1 = FUN_00411e00(in_EAX,param_2[3]);
    FUN_00407eb0(param_2,uVar1);
    return;
  }
  sVar2 = strlen(in_EAX);
  FUN_00407eb0(param_2,sVar2);
  return;
}


// Function: FUN_00408070

void __fastcall FUN_00408070(undefined4 *param_1,int param_2)

{
  uint uVar1;
  int in_EAX;
  int iVar2;
  byte *pbVar3;
  byte local_20 [16];
  
  param_1[3] = 0xffffffff;
  uVar1 = param_1[1];
  if (in_EAX == 0) {
    if ((uVar1 & 0x100) == 0) {
      if ((uVar1 & 0x40) == 0) {
        pbVar3 = local_20;
        goto LAB_0040809a;
      }
      local_20[0] = 0x20;
    }
    else {
      local_20[0] = 0x2b;
    }
  }
  else {
    local_20[0] = 0x2d;
  }
  pbVar3 = local_20 + 1;
LAB_0040809a:
  iVar2 = 0;
  do {
    pbVar3[iVar2] = *(byte *)(param_2 + iVar2) & 0xdf | (byte)uVar1 & 0x20;
    iVar2 = iVar2 + 1;
  } while (iVar2 != 3);
  FUN_00407eb0(param_1,(int)(pbVar3 + (3 - (int)local_20)));
  return;
}


// Function: FUN_00408100

/* WARNING: Unable to track spacebase fully for stack */

void __fastcall FUN_00408100(byte *param_1,byte *param_2,int *param_3)

{
  byte bVar1;
  int in_EAX;
  uint uVar2;
  int iVar3;
  int iVar4;
  byte *pbVar5;
  uint extraout_ECX;
  byte *pbVar6;
  uint extraout_ECX_00;
  uint extraout_ECX_01;
  uint extraout_ECX_02;
  byte bVar7;
  int iVar8;
  byte bVar9;
  uint uVar10;
  undefined1 *puVar11;
  int *piVar12;
  byte *pbVar13;
  byte *pbVar14;
  byte *pbVar15;
  undefined1 auStack_5c [20];
  undefined4 local_48;
  uint local_44;
  int local_40;
  uint local_3c;
  int local_38;
  byte *local_34;
  byte *local_30;
  byte *local_2c;
  byte local_25;
  uint local_24;
  byte *local_20;
  
  local_38 = in_EAX;
  local_34 = param_2;
  local_30 = param_1;
  if (in_EAX == 0x6f) {
    local_40 = param_3[3];
    local_3c = param_3[1];
    if ((local_3c & 0x1000) == 0) {
      iVar3 = param_3[2];
    }
    else {
      if ((short)param_3[7] != 0) {
        local_24 = 3;
        goto LAB_0040835d;
      }
      iVar3 = param_3[2];
    }
    uVar2 = FUN_00403c20();
    piVar12 = (int *)(auStack_5c + -uVar2);
    local_24 = 3;
    local_2c = (byte *)((int)&local_48 + -uVar2 + 3 & 0xfffffff0);
    uVar2 = extraout_ECX_01;
LAB_00408495:
    bVar7 = 7;
    if (local_34 != (byte *)0x0 || local_30 != (byte *)0x0) goto LAB_00408185;
    param_3[1] = local_3c & 0xfffff7ff;
    iVar4 = local_40;
    pbVar5 = local_2c;
    pbVar6 = local_2c;
    if (0 < local_40) goto LAB_004083b9;
LAB_004084c6:
    pbVar6 = pbVar5;
    if (local_40 == 0) goto LAB_004083eb;
    goto LAB_004084e0;
  }
  local_40 = param_3[3];
  local_3c = param_3[1];
  if (((local_3c & 0x1000) == 0) || ((short)param_3[7] == 0)) {
    iVar3 = param_3[2];
    uVar2 = FUN_00403c20();
    puVar11 = auStack_5c + -uVar2;
    local_24 = 4;
    local_2c = (byte *)((int)&local_48 + -uVar2 + 3 & 0xfffffff0);
    uVar2 = extraout_ECX;
  }
  else {
    local_24 = 4;
LAB_0040835d:
    iVar3 = param_3[2];
    uVar2 = FUN_00403c20();
    iVar4 = -uVar2;
    puVar11 = auStack_5c + iVar4;
    piVar12 = (int *)(auStack_5c + iVar4);
    local_2c = (byte *)((int)&local_48 + iVar4 + 3 & 0xfffffff0);
    uVar2 = extraout_ECX_00;
    if (local_38 == 0x6f) goto LAB_00408495;
  }
  bVar7 = 0xf;
  piVar12 = (int *)puVar11;
  if (local_34 == (byte *)0x0 && local_30 == (byte *)0x0) {
    param_3[1] = local_3c & 0xfffff7ff;
    iVar4 = local_40;
    pbVar6 = local_2c;
    if (local_40 < 1) {
      if (local_40 != 0) goto LAB_004084e0;
      if (0 < iVar3) goto LAB_004086b5;
      local_3c = local_3c & 0xfffff7ff;
      param_3[2] = -1;
LAB_00408676:
      if ((local_3c & 0x800) != 0) {
        pbVar6[1] = 0x30;
        uVar10 = 0xffffffff;
        *pbVar6 = (byte)local_38;
        pbVar6 = pbVar6 + 2;
        goto LAB_00408628;
      }
    }
    else {
LAB_004083b9:
      pbVar5 = pbVar6 + iVar4;
      if (((int)pbVar5 - (int)pbVar6 & 1U) == 0) goto LAB_004083d0;
      *pbVar6 = 0x30;
      for (pbVar6 = pbVar6 + 1; pbVar6 != pbVar5; pbVar6 = pbVar6 + 2) {
LAB_004083d0:
        *pbVar6 = 0x30;
        pbVar6[1] = 0x30;
      }
      pbVar6 = pbVar5;
      if (pbVar5 == local_2c) {
LAB_004084e0:
        *pbVar6 = 0x30;
        pbVar6 = pbVar6 + 1;
        iVar4 = (int)pbVar6 - (int)local_2c;
        if (iVar3 <= iVar4) goto LAB_004083fa;
      }
      else {
LAB_004083eb:
        iVar4 = (int)pbVar5 - (int)local_2c;
        pbVar6 = pbVar5;
        if (iVar3 <= iVar4) {
LAB_004083fa:
          param_3[2] = -1;
          if (local_38 == 0x6f) goto LAB_0040840e;
          local_3c = param_3[1];
          goto LAB_00408676;
        }
      }
LAB_004084f5:
      uVar10 = iVar3 - iVar4;
      param_3[2] = uVar10;
      local_3c = param_3[1];
      if (local_38 == 0x6f) {
joined_r0x0040859e:
        uVar2 = local_3c;
        if ((local_40 < 0) && (pbVar5 = pbVar6, (local_3c & 0x600) == 0x200)) {
LAB_004085b4:
          pbVar6 = pbVar5 + uVar10;
          pbVar15 = pbVar5;
          if ((uVar10 & 1) == 0) goto LAB_004085d0;
          *pbVar5 = 0x30;
          for (pbVar15 = pbVar5 + 1; pbVar6 != pbVar15; pbVar15 = pbVar15 + 2) {
LAB_004085d0:
            *pbVar15 = 0x30;
            pbVar15[1] = 0x30;
          }
          if ((local_38 == 0x6f) || ((local_3c & 0x800) == 0)) {
            uVar10 = 0xffffffff;
          }
          else {
            pbVar6[1] = 0x30;
            *pbVar6 = (byte)local_38;
            pbVar6 = pbVar5 + uVar10 + 2;
            uVar10 = 0xffffffff;
          }
          goto LAB_00408628;
        }
      }
      else {
LAB_00408591:
        if ((local_3c & 0x800) == 0) goto joined_r0x0040859e;
        uVar10 = uVar10 - 2;
        if ((int)uVar10 < 1) goto LAB_0040861b;
        uVar2 = local_3c;
        if ((local_40 < 0) && (pbVar5 = pbVar6, (local_3c & 0x600) == 0x200)) goto LAB_004085b4;
LAB_00408256:
        *pbVar6 = (byte)local_38;
        pbVar6[1] = 0x30;
        pbVar6 = pbVar6 + 2;
      }
joined_r0x0040851e:
      if ((local_3c & 0x400) != 0) {
        pbVar15 = (byte *)(uVar10 - 1);
        if (pbVar6 <= local_2c) {
LAB_00408308:
          do {
            if (((uVar2 & 0x4000) == 0) && (iVar3 = param_3[8], param_3[9] <= iVar3)) {
LAB_004082fa:
              param_3[8] = iVar3 + 1;
            }
            else {
              if ((uVar2 & 0x2000) == 0) {
                *(undefined1 *)(*param_3 + param_3[8]) = 0x20;
                iVar3 = param_3[8];
                goto LAB_004082fa;
              }
              piVar12[1] = *param_3;
              *piVar12 = 0x20;
              piVar12[-1] = 0x40832c;
              fputc(*piVar12,(FILE *)piVar12[1]);
              param_3[8] = param_3[8] + 1;
            }
            if (pbVar15 == (byte *)0x0) {
              return;
            }
            pbVar15 = pbVar15 + -1;
            uVar2 = param_3[1];
          } while( true );
        }
        local_20 = pbVar15;
        local_24 = uVar10;
        pbVar5 = local_2c;
        goto LAB_004082a6;
      }
      do {
        uVar10 = uVar10 - 1;
        *(undefined4 *)((int)piVar12 + -4) = 0x40853c;
        FUN_00407cd0(uVar2,param_3);
        uVar2 = extraout_ECX_02;
      } while (uVar10 != 0);
    }
    if (local_2c < pbVar6) {
      local_20 = (byte *)0xfffffffe;
      local_24 = 0xffffffff;
      uVar2 = param_3[1];
      pbVar5 = local_2c;
      goto LAB_004082a6;
    }
  }
  else {
LAB_00408185:
    local_44 = uVar2;
    local_48 = iVar3;
    local_20 = local_2c;
    local_25 = bVar7;
    pbVar15 = local_34;
    pbVar14 = local_30;
    do {
      pbVar5 = local_20;
      bVar1 = bVar7 & (byte)pbVar15;
      local_34 = local_20;
      pbVar6 = local_20 + 1;
      bVar9 = bVar1 + 0x30;
      local_20 = pbVar6;
      if (0x39 < bVar9) {
        bVar9 = bVar1 + 0x37 | (byte)local_38 & 0x20;
      }
      *pbVar5 = bVar9;
      uVar10 = (int)pbVar14 << 0x20 - ((byte)local_24 & 0x1f);
      pbVar13 = (byte *)((uint)pbVar14 >> ((byte)local_24 & 0x1f));
      pbVar14 = pbVar13;
      pbVar15 = (byte *)((uint)pbVar15 >> ((byte)local_24 & 0x1f) | uVar10);
      if ((local_24 & 0x20) != 0) {
        pbVar14 = (byte *)0x0;
        pbVar15 = pbVar13;
      }
    } while (pbVar15 != (byte *)0x0 || pbVar14 != (byte *)0x0);
    if (pbVar6 == local_2c) {
      param_3[1] = local_3c & 0xfffff7ff;
      iVar4 = local_40;
      if (0 < local_40) goto LAB_004083b9;
      if (local_38 == 0x6f) {
        if (local_40 == 0) {
          if (iVar3 < 1) goto LAB_00408770;
          goto LAB_004086b5;
        }
      }
      else if (local_40 == 0) {
        if (iVar3 < 1) {
          local_3c = local_3c & 0xfffff7ff;
          param_3[2] = -1;
          goto LAB_00408676;
        }
LAB_004086b5:
        iVar4 = 0;
        goto LAB_004084f5;
      }
      goto LAB_004084e0;
    }
    if (local_40 < 1) {
      if (local_38 == 0x6f) {
        if ((local_3c & 0x800) != 0) {
          *pbVar6 = 0x30;
          pbVar5 = pbVar5 + 2;
          if (pbVar5 == local_2c) goto LAB_004084c6;
          goto LAB_004083eb;
        }
        if ((int)pbVar6 - (int)local_2c < iVar3) {
          uVar10 = iVar3 - ((int)pbVar6 - (int)local_2c);
          param_3[2] = uVar10;
          goto joined_r0x0040859e;
        }
LAB_00408770:
        param_3[2] = -1;
LAB_0040840e:
        if (pbVar6 <= local_2c) {
          return;
        }
        local_20 = (byte *)0xfffffffe;
        local_24 = 0xffffffff;
        uVar2 = param_3[1];
        pbVar5 = local_2c;
        goto LAB_004082a6;
      }
      if (iVar3 <= (int)pbVar6 - (int)local_2c) {
LAB_00408730:
        param_3[2] = -1;
        goto LAB_00408676;
      }
      uVar10 = iVar3 - ((int)pbVar6 - (int)local_2c);
      param_3[2] = uVar10;
      goto LAB_00408591;
    }
    iVar8 = (int)pbVar6 - (int)local_2c;
    iVar4 = local_40 - iVar8;
    if (0 < local_40 - iVar8) goto LAB_004083b9;
    if (local_38 == 0x6f) {
      if ((local_3c & 0x800) != 0) {
        *pbVar6 = 0x30;
        pbVar5 = pbVar5 + 2;
        pbVar6 = local_2c;
        if (local_2c == pbVar5) goto LAB_004084e0;
        goto LAB_004083eb;
      }
      if (iVar3 <= iVar8) goto LAB_00408770;
      uVar10 = iVar3 - iVar8;
      param_3[2] = uVar10;
      goto joined_r0x0040859e;
    }
    if (iVar3 <= iVar8) goto LAB_00408730;
    uVar10 = iVar3 - iVar8;
    param_3[2] = uVar10;
    if ((local_3c & 0x800) == 0) goto joined_r0x0040851e;
    uVar10 = uVar10 - 2;
    if (0 < (int)uVar10) goto LAB_00408256;
LAB_0040861b:
    pbVar6[1] = 0x30;
    *pbVar6 = (byte)local_38;
    pbVar6 = pbVar6 + 2;
LAB_00408628:
    if (local_2c < pbVar6) {
      local_24 = uVar10;
      local_20 = (byte *)(uVar10 - 1);
      uVar2 = local_3c;
      pbVar5 = local_2c;
LAB_004082a6:
      do {
        pbVar6 = pbVar6 + -1;
        if (((uVar2 & 0x4000) == 0) && (iVar3 = param_3[8], param_3[9] <= iVar3)) {
LAB_00408299:
          param_3[8] = iVar3 + 1;
          pbVar15 = local_20;
        }
        else {
          bVar7 = *pbVar6;
          if ((uVar2 & 0x2000) == 0) {
            *(byte *)(*param_3 + param_3[8]) = bVar7;
            iVar3 = param_3[8];
            goto LAB_00408299;
          }
          piVar12[1] = *param_3;
          *piVar12 = (int)(char)bVar7;
          piVar12[-1] = 0x4082cc;
          fputc(*piVar12,(FILE *)piVar12[1]);
          param_3[8] = param_3[8] + 1;
          pbVar15 = local_20;
        }
        local_20 = pbVar15;
        if (pbVar6 <= pbVar5) goto LAB_004082d9;
        uVar2 = param_3[1];
      } while( true );
    }
  }
  return;
LAB_004082d9:
  if ((int)local_24 < 1) {
    return;
  }
  uVar2 = param_3[1];
  goto LAB_00408308;
}


// Function: FUN_00408810

/* WARNING: Unable to track spacebase fully for stack */

void __fastcall FUN_00408810(int *param_1,uint param_2)

{
  char cVar1;
  longlong lVar2;
  int iVar3;
  uint in_EAX;
  uint uVar4;
  int iVar5;
  char *pcVar6;
  int iVar7;
  uint extraout_ECX;
  uint uVar8;
  uint extraout_ECX_00;
  char *pcVar9;
  int aiStack_60 [6];
  undefined4 local_48;
  int *local_44;
  uint local_40;
  uint local_3c;
  char *local_38;
  uint local_34;
  undefined4 local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  uint local_20;
  
  local_48 = param_1[3];
  local_40 = param_1[1];
  aiStack_60[5] = param_1[2];
  aiStack_60[0] = 0x408860;
  uVar4 = FUN_00403c20();
  iVar3 = -uVar4;
  local_38 = (char *)((int)&local_48 + iVar3 + 3 & 0xfffffff0);
  if ((local_40 & 0x80) == 0) {
LAB_00408885:
    local_20 = param_2;
    local_24 = in_EAX;
    if (in_EAX != 0 || param_2 != 0) goto LAB_00408895;
    iVar5 = local_48;
    uVar4 = extraout_ECX;
    pcVar9 = local_38;
    if (0 < local_48) goto LAB_0040899f;
LAB_00408b59:
    if (local_48 != 0) {
LAB_00408b09:
      *pcVar9 = '0';
      pcVar6 = pcVar9 + 1;
      goto LAB_004089d9;
    }
    if (aiStack_60[5] < 1) goto LAB_00408a30;
    if ((local_40 & 0x1c0) != 0) {
      param_1[2] = aiStack_60[5] + -1;
    }
  }
  else {
    if (-1 < (int)param_2) {
      param_1[1] = local_40 & 0xffffff7f;
      local_40 = local_40 & 0xffffff7f;
      goto LAB_00408885;
    }
    local_24 = -in_EAX;
    local_20 = -(param_2 + (in_EAX != 0));
LAB_00408895:
    local_44 = param_1;
    local_3c = local_40 & 0x1000;
    pcVar9 = local_38;
    while( true ) {
      if ((((local_38 != pcVar9) && ((local_40 & 0x1000) != 0)) && ((short)param_1[7] != 0)) &&
         (((int)pcVar9 - (int)local_38 & 0x80000003U) == 3)) {
        *pcVar9 = ',';
        pcVar9 = pcVar9 + 1;
      }
      uVar8 = local_24 + local_20 + (uint)CARRY4(local_24,local_20);
      uVar8 = uVar8 - (((uint)((ulonglong)uVar8 * 0xcccccccd >> 0x20) & 0xfffffffc) + uVar8 / 5);
      lVar2 = (ulonglong)(local_24 - uVar8) * 0xcccccccd;
      uVar4 = (uint)lVar2;
      local_34 = uVar4 & 1;
      local_28 = (int)((ulonglong)lVar2 >> 0x20) +
                 (local_20 - (local_24 < uVar8)) * -0x33333333 + (local_24 - uVar8) * -0x33333334;
      local_30 = 0;
      pcVar6 = pcVar9 + 1;
      uVar4 = uVar4 >> 1 | local_28 * -0x80000000;
      local_28 = local_28 >> 1;
      local_2c = uVar4;
      *pcVar9 = (char)local_34 * '\x05' + (char)uVar8 + '0';
      if (local_20 == 0 && (uint)(9 < local_24) <= -local_20) break;
      local_20 = local_28;
      local_24 = uVar4;
      pcVar9 = pcVar6;
    }
    pcVar9 = pcVar6;
    if (local_48 < 1) {
      if (local_38 != pcVar6) goto LAB_004089d9;
      goto LAB_00408b59;
    }
    iVar5 = local_48 - ((int)pcVar6 - (int)local_38);
    if (iVar5 < 1) {
      if (local_38 != pcVar6) goto LAB_004089d9;
      goto LAB_00408b09;
    }
LAB_0040899f:
    pcVar6 = pcVar9 + iVar5;
    if (((int)pcVar6 - (int)pcVar9 & 1U) == 0) goto LAB_004089c0;
    *pcVar9 = '0';
    for (pcVar9 = pcVar9 + 1; pcVar9 != pcVar6; pcVar9 = pcVar9 + 2) {
LAB_004089c0:
      *pcVar9 = '0';
      pcVar9[1] = '0';
    }
    pcVar9 = pcVar6;
    if (local_38 == pcVar6) goto LAB_00408b09;
LAB_004089d9:
    pcVar9 = pcVar6;
    if (aiStack_60[5] < 1) goto LAB_00408a30;
    iVar5 = aiStack_60[5] - ((int)pcVar6 - (int)local_38);
    param_1[2] = iVar5;
    if (iVar5 < 1) goto LAB_00408a30;
    if ((local_40 & 0x1c0) != 0) {
      param_1[2] = iVar5 + -1;
    }
    if ((local_48 < 0) && ((local_40 & 0x600) == 0x200)) {
      iVar5 = param_1[2];
      param_1[2] = iVar5 + -1;
      if (0 < iVar5) {
        pcVar9 = pcVar6 + iVar5;
        if (((int)pcVar9 - (int)pcVar6 & 1U) == 0) goto LAB_00408c30;
        *pcVar6 = '0';
        for (pcVar6 = pcVar6 + 1; pcVar6 != pcVar9; pcVar6 = pcVar6 + 2) {
LAB_00408c30:
          *pcVar6 = '0';
          pcVar6[1] = '0';
        }
        param_1[2] = -1;
      }
      goto LAB_00408a30;
    }
  }
  if (((local_40 & 0x400) == 0) && (iVar5 = param_1[2], param_1[2] = iVar5 + -1, 0 < iVar5)) {
    do {
      *(undefined4 *)((int)aiStack_60 + iVar3) = 0x408bcc;
      FUN_00407cd0(uVar4,param_1);
      iVar5 = param_1[2];
      param_1[2] = iVar5 + -1;
      uVar4 = extraout_ECX_00;
    } while (0 < iVar5);
    local_40 = param_1[1];
  }
LAB_00408a30:
  pcVar6 = local_38;
  if ((local_40 & 0x80) == 0) {
    if ((local_40 & 0x100) == 0) {
      if ((local_40 & 0x40) != 0) {
        *pcVar9 = ' ';
        pcVar9 = pcVar9 + 1;
      }
    }
    else {
      *pcVar9 = '+';
      pcVar9 = pcVar9 + 1;
    }
  }
  else {
    *pcVar9 = '-';
    pcVar9 = pcVar9 + 1;
  }
  uVar4 = local_40;
  if (local_38 < pcVar9) {
    do {
      pcVar9 = pcVar9 + -1;
      if (((uVar4 & 0x4000) == 0) && (iVar5 = param_1[8], param_1[9] <= iVar5)) {
LAB_00408a59:
        param_1[8] = iVar5 + 1;
      }
      else {
        cVar1 = *pcVar9;
        if ((uVar4 & 0x2000) == 0) {
          *(char *)(*param_1 + param_1[8]) = cVar1;
          iVar5 = param_1[8];
          goto LAB_00408a59;
        }
        *(int *)((int)aiStack_60 + iVar3 + 8) = *param_1;
        *(int *)((int)aiStack_60 + iVar3 + 4) = (int)cVar1;
        *(undefined4 *)((int)aiStack_60 + iVar3) = 0x408a8c;
        fputc(*(int *)((int)aiStack_60 + iVar3 + 4),*(FILE **)((int)aiStack_60 + iVar3 + 8));
        param_1[8] = param_1[8] + 1;
      }
      if (pcVar6 == pcVar9) break;
      uVar4 = param_1[1];
    } while( true );
  }
  iVar5 = param_1[2];
  while( true ) {
    iVar7 = iVar5 + -1;
    param_1[2] = iVar7;
    if (iVar5 < 1) break;
    if (((param_1[1] & 0x4000U) != 0) || (iVar5 = param_1[8], iVar5 < param_1[9])) {
      if ((param_1[1] & 0x2000U) == 0) {
        *(undefined1 *)(*param_1 + param_1[8]) = 0x20;
        iVar5 = param_1[8];
        iVar7 = param_1[2];
      }
      else {
        *(int *)((int)aiStack_60 + iVar3 + 8) = *param_1;
        *(undefined4 *)((int)aiStack_60 + iVar3 + 4) = 0x20;
        *(undefined4 *)((int)aiStack_60 + iVar3) = 0x408ae6;
        fputc(*(int *)((int)aiStack_60 + iVar3 + 4),*(FILE **)((int)aiStack_60 + iVar3 + 8));
        iVar5 = param_1[8];
        iVar7 = param_1[2];
      }
    }
    param_1[8] = iVar5 + 1;
    iVar5 = iVar7;
  }
  return;
}


// Function: FUN_00408c50

/* WARNING: Unable to track spacebase fully for stack */

void __fastcall FUN_00408c50(undefined4 param_1)

{
  char *pcVar1;
  int *in_EAX;
  uint uVar2;
  int iVar3;
  lconv *plVar4;
  int iVar5;
  undefined4 extraout_ECX;
  undefined4 extraout_ECX_00;
  undefined4 extraout_EDX;
  int iVar6;
  char *pcVar7;
  char *pcVar8;
  undefined4 uStackY_50;
  char acStack_3c [12];
  undefined1 *local_30;
  WCHAR local_26;
  byte local_24 [20];
  
  if (in_EAX[4] == -3) {
    local_24[0] = 0;
    local_24[1] = 0;
    local_24[2] = 0;
    local_24[3] = 0;
    local_24[4] = 0;
    local_24[5] = 0;
    local_24[6] = 0;
    local_24[7] = 0;
    uStackY_50 = 0x408d43;
    plVar4 = localeconv();
    uStackY_50 = 0x408d63;
    iVar5 = FUN_00411fc0(&local_26,(byte *)plVar4->decimal_point,0x10,local_24);
    if (iVar5 < 1) {
      local_26 = *(WCHAR *)(in_EAX + 5);
    }
    else {
      *(WCHAR *)(in_EAX + 5) = local_26;
    }
    in_EAX[4] = iVar5;
    param_1 = extraout_ECX_00;
  }
  else {
    local_26 = *(WCHAR *)(in_EAX + 5);
  }
  if (local_26 == L'\0') {
    uStackY_50 = 0x408d24;
    FUN_00407cd0(param_1,in_EAX);
    return;
  }
  uStackY_50 = 0x408c86;
  local_30 = &stack0xffffffb4;
  uVar2 = FUN_00403c20();
  iVar5 = -uVar2;
  local_24[0] = 0;
  local_24[1] = 0;
  local_24[2] = 0;
  local_24[3] = 0;
  pcVar1 = acStack_3c + iVar5;
  local_24[4] = 0;
  local_24[5] = 0;
  local_24[6] = 0;
  local_24[7] = 0;
  *(byte **)(&stack0xffffffbc + iVar5) = local_24;
  *(undefined4 *)(&stack0xffffffb8 + iVar5) = extraout_EDX;
  *(char **)(&stack0xffffffb4 + iVar5) = pcVar1;
  *(undefined4 *)((int)&uStackY_50 + iVar5) = 0x408cad;
  iVar3 = FUN_004116f0(*(LPSTR *)(&stack0xffffffb4 + iVar5),*(WCHAR *)(&stack0xffffffb8 + iVar5));
  if (iVar3 < 1) {
    *(undefined4 *)((int)&uStackY_50 + iVar5) = 0x408d8c;
    FUN_00407cd0(extraout_ECX,in_EAX);
  }
  else {
    pcVar7 = pcVar1;
    do {
      while( true ) {
        pcVar8 = pcVar7 + 1;
        if (((in_EAX[1] & 0x4000U) != 0) || (iVar6 = in_EAX[8], iVar6 < in_EAX[9])) break;
LAB_00408cc9:
        in_EAX[8] = iVar6 + 1;
        pcVar7 = pcVar8;
        if (pcVar8 == pcVar1 + iVar3) {
          return;
        }
      }
      iVar6 = *in_EAX;
      if ((in_EAX[1] & 0x2000U) == 0) {
        *(char *)(iVar6 + in_EAX[8]) = *pcVar7;
        iVar6 = in_EAX[8];
        goto LAB_00408cc9;
      }
      *(int *)(&stack0xffffffb4 + iVar5) = (int)*pcVar7;
      *(int *)(&stack0xffffffb8 + iVar5) = iVar6;
      *(undefined4 *)((int)&uStackY_50 + iVar5) = 0x408cfd;
      fputc(*(int *)(&stack0xffffffb4 + iVar5),*(FILE **)(&stack0xffffffb8 + iVar5));
      in_EAX[8] = in_EAX[8] + 1;
      pcVar7 = pcVar8;
    } while (pcVar8 != pcVar1 + iVar3);
  }
  return;
}


// Function: FUN_00408da0

void __fastcall FUN_00408da0(int param_1,char *param_2,undefined4 *param_3)

{
  int in_EAX;
  int iVar1;
  uint extraout_ECX;
  uint extraout_ECX_00;
  uint extraout_ECX_01;
  undefined4 extraout_ECX_02;
  undefined4 extraout_ECX_03;
  undefined4 uVar2;
  uint uVar3;
  uint extraout_ECX_04;
  uint extraout_ECX_05;
  undefined4 extraout_ECX_06;
  undefined4 extraout_ECX_07;
  uint extraout_ECX_08;
  uint extraout_ECX_09;
  undefined4 extraout_ECX_10;
  uint uVar4;
  uint local_20;
  
  uVar3 = param_3[2];
  if (param_1 < 1) {
    if (0 < (int)uVar3) {
      iVar1 = param_3[3];
      uVar3 = uVar3 - 1;
      if ((int)uVar3 <= iVar1) goto LAB_00409105;
      local_20 = uVar3 - iVar1;
      if (iVar1 < 1) goto LAB_00409160;
      local_20 = local_20 - 1;
      param_3[2] = local_20;
      goto LAB_00408fc0;
    }
    if ((uVar3 != 0) || (uVar4 = param_3[3], -1 < (int)uVar4)) {
LAB_00409105:
      param_3[2] = 0xffffffff;
      goto joined_r0x0040900b;
    }
    local_20 = -uVar4;
    param_3[2] = local_20;
    if ((*(byte *)((int)param_3 + 5) & 8) != 0) {
      local_20 = ~uVar4;
      param_3[2] = local_20;
      goto LAB_00408fc0;
    }
LAB_00408fc8:
    if (in_EAX != 0) {
      param_3[2] = local_20 - 1;
      if ((local_20 - 1 != 0) && ((*(byte *)((int)param_3 + 5) & 6) == 0)) {
LAB_00409130:
        local_20 = local_20 - 2;
LAB_00408fea:
        param_3[2] = local_20;
        do {
          FUN_00407cd0(local_20,param_3);
          iVar1 = param_3[2];
          param_3[2] = iVar1 + -1;
          local_20 = extraout_ECX_04;
          uVar3 = extraout_ECX_04;
        } while (0 < iVar1);
        goto joined_r0x0040900b;
      }
      goto LAB_00409020;
    }
    uVar3 = param_3[1];
    if ((uVar3 & 0x1c0) != 0) {
      param_3[2] = local_20 - 1;
      if ((local_20 - 1 != 0) && ((uVar3 & 0x600) == 0)) goto LAB_00409130;
      goto LAB_00408e4b;
    }
    local_20 = local_20 - 1;
    if ((uVar3 & 0x600) == 0) goto LAB_00408fea;
  }
  else {
    if ((int)uVar3 < param_1) {
      param_3[2] = 0xffffffff;
      if (((*(byte *)((int)param_3 + 5) & 0x10) != 0) && (*(short *)(param_3 + 7) != 0)) {
        local_20 = 0xffffffff;
        uVar4 = (param_1 + 2U) / 3;
        if (uVar4 != 1) goto LAB_00408e0d;
      }
    }
    else {
      iVar1 = param_3[3];
      if (iVar1 < (int)(uVar3 - param_1)) {
        local_20 = (uVar3 - param_1) - iVar1;
        if (0 < iVar1) {
          local_20 = local_20 - 1;
          uVar3 = param_3[1];
          param_3[2] = local_20;
          goto LAB_00408de0;
        }
LAB_00409160:
        uVar3 = param_3[1];
        param_3[2] = local_20;
        if ((uVar3 & 0x800) != 0) {
          local_20 = local_20 - 1;
          param_3[2] = local_20;
          if (param_1 < 1) goto LAB_00408fc0;
          goto LAB_00408de0;
        }
        if ((param_1 < 1) || (((uVar3 & 0x1000) == 0 || (*(short *)(param_3 + 7) == 0))))
        goto LAB_00408fc8;
      }
      else {
        param_3[2] = 0xffffffff;
        uVar3 = param_3[1];
        local_20 = 0xffffffff;
LAB_00408de0:
        if (((uVar3 & 0x1000) == 0) || (*(short *)(param_3 + 7) == 0)) goto LAB_00408fc0;
      }
      uVar4 = (param_1 + 2U) / 3;
      if (uVar4 != 1) {
LAB_00408e0d:
        iVar1 = (uVar4 - 1) - local_20;
        do {
          uVar3 = local_20;
          if ((int)local_20 < 1) goto joined_r0x0040900b;
          local_20 = local_20 - 1;
          param_3[2] = local_20;
        } while (iVar1 + local_20 != 0);
      }
LAB_00408fc0:
      uVar3 = local_20;
      if (0 < (int)local_20) goto LAB_00408fc8;
    }
joined_r0x0040900b:
    local_20 = uVar3;
    if (in_EAX == 0) {
      uVar3 = param_3[1];
LAB_00408e4b:
      if ((uVar3 & 0x100) == 0) {
        if ((uVar3 & 0x40) != 0) {
          FUN_00407cd0(local_20,param_3);
          local_20 = extraout_ECX;
        }
      }
      else {
        FUN_00407cd0(local_20,param_3);
        local_20 = extraout_ECX_08;
      }
    }
    else {
LAB_00409020:
      FUN_00407cd0(local_20,param_3);
      local_20 = extraout_ECX_05;
    }
  }
  if ((0 < (int)param_3[2]) && ((param_3[1] & 0x600) == 0x200)) {
    param_3[2] = param_3[2] + -1;
    do {
      FUN_00407cd0(local_20,param_3);
      iVar1 = param_3[2];
      param_3[2] = iVar1 + -1;
      local_20 = extraout_ECX_09;
    } while (0 < iVar1);
  }
  if (param_1 < 1) {
    FUN_00407cd0(local_20,param_3);
    iVar1 = param_3[3];
    if ((iVar1 < 1) && ((*(byte *)((int)param_3 + 5) & 8) == 0)) {
      uVar2 = extraout_ECX_06;
      if (param_1 == 0) goto LAB_00408f3d;
    }
    else {
      FUN_00408c50(extraout_ECX_06);
      uVar2 = extraout_ECX_10;
      if (param_1 == 0) goto LAB_00408f79;
      iVar1 = param_3[3];
    }
    param_3[3] = iVar1 + param_1;
    do {
      FUN_00407cd0(uVar2,param_3);
      param_1 = param_1 + 1;
      uVar2 = extraout_ECX_07;
    } while (param_1 != 0);
  }
  else {
    while( true ) {
      if (*param_2 != '\0') {
        param_2 = param_2 + 1;
      }
      FUN_00407cd0(local_20,param_3);
      param_1 = param_1 + -1;
      if (param_1 == 0) break;
      local_20 = extraout_ECX_00;
      if ((((*(byte *)((int)param_3 + 5) & 0x10) != 0) && (*(short *)(param_3 + 7) != 0)) &&
         ((uint)(param_1 * -0x55555555) < 0x55555556)) {
        FUN_00407d30(param_3,1);
        local_20 = extraout_ECX_01;
      }
    }
    iVar1 = param_3[3];
    if ((iVar1 < 1) && ((*(byte *)((int)param_3 + 5) & 8) == 0)) {
LAB_00408f3d:
      param_3[3] = iVar1 + -1;
      return;
    }
    FUN_00408c50(extraout_ECX_00);
    uVar2 = extraout_ECX_02;
  }
LAB_00408f79:
  while (iVar1 = param_3[3], param_3[3] = iVar1 + -1, 0 < iVar1) {
    if (*param_2 != '\0') {
      param_2 = param_2 + 1;
    }
    FUN_00407cd0(uVar2,param_3);
    uVar2 = extraout_ECX_03;
  }
  return;
}


// Function: FUN_004091e0

void __fastcall FUN_004091e0(int param_1,char *param_2,int *param_3)

{
  uint uVar1;
  undefined4 extraout_ECX;
  int iVar2;
  int iVar3;
  
  iVar2 = 1;
  iVar3 = param_1 + -1;
  uVar1 = iVar3 >> 0x1f;
  while (iVar3 = iVar3 / 10, iVar3 != 0) {
    iVar2 = iVar2 + 1;
  }
  iVar3 = param_3[10];
  if (iVar3 == -1) {
    param_3[10] = 2;
    iVar3 = 2;
  }
  if (iVar3 < iVar2) {
    iVar3 = iVar2;
  }
  iVar2 = param_3[2] - (iVar3 + 2);
  if (param_3[2] <= iVar3 + 2) {
    iVar2 = -1;
  }
  param_3[2] = iVar2;
  FUN_00408da0(1,param_2,param_3);
  param_3[3] = param_3[10];
  param_3[1] = param_3[1] | 0x1c0;
  FUN_00407cd0(extraout_ECX,param_3);
  param_3[2] = param_3[2] + iVar3 + 1;
  FUN_00408810(param_3,uVar1);
  return;
}


// Function: FUN_004092c0

void __cdecl FUN_004092c0(float10 param_1)

{
  int *in_EAX;
  char *pcVar1;
  uint uVar2;
  uint local_14;
  uint local_10 [2];
  
  if (in_EAX[3] < 0) {
    in_EAX[3] = 6;
    uVar2 = 7;
  }
  else {
    uVar2 = in_EAX[3] + 1;
  }
  pcVar1 = (char *)FUN_00407be0(local_10,uVar2,param_1,&local_14);
  if (local_10[0] != 0xffff8000) {
    FUN_004091e0(local_10[0],pcVar1,in_EAX);
    FUN_0040a840((undefined4 *)pcVar1);
    return;
  }
  FUN_00408070(in_EAX,(int)pcVar1);
  FUN_0040a840((undefined4 *)pcVar1);
  return;
}


// Function: FUN_00409350

void __cdecl FUN_00409350(float10 param_1)

{
  undefined4 *in_EAX;
  char *pcVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  uint local_14;
  uint local_10 [2];
  
  uVar4 = in_EAX[3];
  if ((int)uVar4 < 0) {
    in_EAX[3] = 6;
    uVar4 = 6;
  }
  pcVar1 = (char *)FUN_00407be0(local_10,uVar4,param_1,&local_14);
  if (local_10[0] == 0xffff8000) {
    FUN_00408070(in_EAX,(int)pcVar1);
  }
  else {
    FUN_00408da0(local_10[0],pcVar1,in_EAX);
    iVar2 = in_EAX[2];
    while( true ) {
      iVar3 = iVar2 + -1;
      in_EAX[2] = iVar3;
      if (iVar2 < 1) break;
      if (((in_EAX[1] & 0x4000) != 0) || (iVar2 = in_EAX[8], iVar2 < (int)in_EAX[9])) {
        if ((in_EAX[1] & 0x2000) == 0) {
          *(undefined1 *)((int)&((FILE *)*in_EAX)->_ptr + in_EAX[8]) = 0x20;
          iVar2 = in_EAX[8];
          iVar3 = in_EAX[2];
        }
        else {
          fputc(0x20,(FILE *)*in_EAX);
          iVar2 = in_EAX[8];
          iVar3 = in_EAX[2];
        }
      }
      in_EAX[8] = iVar2 + 1;
      iVar2 = iVar3;
    }
  }
  FUN_0040a840((undefined4 *)pcVar1);
  return;
}


// Function: FUN_00409420

void __cdecl FUN_00409420(float10 param_1)

{
  int *in_EAX;
  char *_Str;
  size_t sVar1;
  int iVar2;
  undefined4 extraout_ECX;
  undefined4 extraout_ECX_00;
  undefined4 uVar3;
  uint uVar4;
  uint local_14;
  uint local_10;
  
  uVar4 = in_EAX[3];
  if ((int)uVar4 < 0) {
    in_EAX[3] = 6;
    uVar4 = 6;
  }
  else if (uVar4 == 0) {
    in_EAX[3] = 1;
    uVar4 = 1;
  }
  _Str = (char *)FUN_00407be0(&local_10,uVar4,param_1,&local_14);
  if (local_10 != 0xffff8000) {
    if ((-4 < (int)local_10) && ((int)local_10 <= in_EAX[3])) {
      if ((in_EAX[1] & 0x800U) == 0) {
        sVar1 = strlen(_Str);
        iVar2 = sVar1 - local_10;
        in_EAX[3] = iVar2;
        if ((iVar2 < 0) && (0 < in_EAX[2])) {
          in_EAX[2] = iVar2 + in_EAX[2];
        }
      }
      else {
        in_EAX[3] = in_EAX[3] - local_10;
      }
      FUN_00408da0(local_10,_Str,in_EAX);
      uVar3 = extraout_ECX;
      while (iVar2 = in_EAX[2], in_EAX[2] = iVar2 + -1, 0 < iVar2) {
        FUN_00407cd0(uVar3,in_EAX);
        uVar3 = extraout_ECX_00;
      }
      FUN_0040a840((undefined4 *)_Str);
      return;
    }
    if ((in_EAX[1] & 0x800U) == 0) {
      sVar1 = strlen(_Str);
      in_EAX[3] = sVar1 - 1;
    }
    else {
      in_EAX[3] = in_EAX[3] + -1;
    }
    FUN_004091e0(local_10,_Str,in_EAX);
    FUN_0040a840((undefined4 *)_Str);
    return;
  }
  FUN_00408070(in_EAX,(int)_Str);
  FUN_0040a840((undefined4 *)_Str);
  return;
}


// Function: FUN_00409590

void __fastcall FUN_00409590(short param_1,uint param_2,int *param_3)

{
  byte *pbVar1;
  char cVar2;
  byte bVar3;
  short sVar4;
  uint in_EAX;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  byte bVar10;
  uint uVar11;
  uint uVar12;
  undefined4 extraout_ECX;
  undefined4 extraout_ECX_00;
  undefined4 extraout_ECX_01;
  undefined4 uVar13;
  undefined4 extraout_ECX_02;
  undefined4 extraout_ECX_03;
  undefined4 extraout_ECX_04;
  undefined4 extraout_ECX_05;
  uint extraout_ECX_06;
  uint extraout_ECX_07;
  uint extraout_ECX_08;
  uint extraout_ECX_09;
  uint uVar14;
  byte *pbVar15;
  int iVar16;
  byte *local_58;
  uint local_54;
  int local_50;
  uint local_48;
  short local_44;
  byte local_34;
  byte local_33 [35];
  
  uVar14 = param_3[3];
  if ((in_EAX == 0 && param_2 == 0) && (param_1 == 0)) {
    if (uVar14 < 0xf) {
      local_48 = 0;
      uVar6 = (0xe - uVar14) * 4;
      bVar10 = (byte)uVar6;
      bVar3 = bVar10 & 0x1f;
      uVar12 = 4 << (bVar10 & 0x1f);
      uVar5 = uVar12;
      uVar11 = 0 << bVar3 | 4U >> 0x20 - bVar3;
      if ((uVar6 & 0x20) != 0) {
        uVar5 = 0;
        uVar11 = uVar12;
      }
      sVar4 = 0;
LAB_0040973d:
      uVar12 = uVar11 * 2 + (uint)CARRY4(uVar5,uVar5);
      uVar6 = (0xf - uVar14) * 4;
      bVar10 = (byte)uVar6;
      bVar3 = bVar10 & 0x1f;
      uVar11 = uVar12 >> (bVar10 & 0x1f);
      uVar6 = uVar6 & 0x20;
      param_2 = uVar11;
      in_EAX = uVar5 * 2 >> bVar3 | uVar12 << 0x20 - bVar3;
      if (uVar6 != 0) {
        param_2 = 0;
        in_EAX = uVar11;
      }
      if ((in_EAX == 0 && param_2 == 0) && (uVar14 == 0)) goto LAB_00409775;
LAB_004096e9:
      uVar11 = uVar14 + 1;
    }
    else {
      if ((int)uVar14 < 1) {
        local_54 = param_3[1];
        uVar6 = 0;
        local_48 = 0;
        sVar4 = 0;
        goto LAB_00409784;
      }
      in_EAX = 0;
      param_2 = 0;
      local_48 = 0;
      uVar11 = 0x10;
      sVar4 = 0;
    }
LAB_004095f5:
    local_54 = param_3[1];
    pbVar15 = &local_34;
    do {
      uVar14 = in_EAX & 0xf;
      cVar2 = (char)uVar14;
      if (uVar11 == 1) {
        if (((&local_34 < pbVar15) || ((local_54 & 0x800) != 0)) || (0 < param_3[3])) {
          *pbVar15 = 0x2e;
          pbVar15 = pbVar15 + 1;
          goto LAB_00409652;
        }
        uVar6 = 1;
        if (uVar14 == 0) {
          if (param_3[3] == 0) {
            *pbVar15 = 0x30;
            pbVar15 = pbVar15 + 1;
          }
          break;
        }
        if (uVar14 < 10) {
          *pbVar15 = cVar2 + 0x30;
          pbVar15 = pbVar15 + 1;
          break;
        }
LAB_0040965d:
        bVar3 = cVar2 + 0x37U | (byte)local_54 & 0x20;
LAB_00409622:
        *pbVar15 = bVar3;
        pbVar15 = pbVar15 + 1;
      }
      else {
        if (0 < param_3[3]) {
          param_3[3] = param_3[3] + -1;
        }
LAB_00409652:
        if (uVar14 != 0) {
          if (9 < uVar14) goto LAB_0040965d;
LAB_0040961d:
          bVar3 = cVar2 + 0x30;
          goto LAB_00409622;
        }
        if ((&local_34 < pbVar15) || (-1 < param_3[3])) goto LAB_0040961d;
      }
      in_EAX = in_EAX >> 4 | param_2 << 0x1c;
      param_2 = param_2 >> 4;
      uVar11 = uVar11 - 1;
      uVar6 = 0;
    } while (uVar11 != 0);
    if (pbVar15 == &local_34) {
      if (param_3[3] < 1) goto LAB_00409784;
      goto LAB_0040978f;
    }
  }
  else {
    sVar4 = param_1 + -3;
    if (uVar14 < 0xf) {
      uVar12 = (0xe - uVar14) * 4;
      bVar10 = (byte)uVar12;
      bVar3 = bVar10 & 0x1f;
      uVar5 = 4 << (bVar10 & 0x1f);
      uVar6 = uVar5;
      uVar11 = 0 << bVar3 | 4U >> 0x20 - bVar3;
      if ((uVar12 & 0x20) != 0) {
        uVar6 = 0;
        uVar11 = uVar5;
      }
      uVar12 = in_EAX >> 1 | param_2 << 0x1f;
      uVar5 = uVar12 + uVar6;
      uVar11 = (param_2 >> 1) + uVar11 + (uint)CARRY4(uVar12,uVar6);
      if (-1 < (int)uVar11) {
        local_48 = (int)sVar4 >> 0x1f;
        goto LAB_0040973d;
      }
      sVar4 = param_1 + 1;
      uVar6 = (0xf - uVar14) * 4;
      bVar10 = (byte)uVar6;
      bVar3 = bVar10 & 0x1f;
      uVar12 = (uVar11 >> 3) >> (bVar10 & 0x1f);
      param_2 = uVar12;
      in_EAX = (uVar5 >> 3 | uVar11 * 0x20000000) >> bVar3 | (uVar11 >> 3) << 0x20 - bVar3;
      if ((uVar6 & 0x20) != 0) {
        param_2 = 0;
        in_EAX = uVar12;
      }
      local_48 = (int)sVar4 >> 0x1f;
      goto LAB_004096e9;
    }
    uVar11 = 0x10;
    local_48 = (int)sVar4 >> 0x1f;
    if ((in_EAX != 0 || param_2 != 0) || (uVar6 = uVar11, 0 < (int)uVar14)) goto LAB_004095f5;
LAB_00409775:
    local_54 = param_3[1];
LAB_00409784:
    local_58 = &local_34;
    if ((local_54 & 0x800) != 0) {
LAB_0040978f:
      local_34 = 0x2e;
      local_58 = local_33;
    }
    *local_58 = 0x30;
    pbVar15 = local_58 + 1;
  }
  local_58 = &local_34;
  iVar9 = param_3[2];
  local_50 = 2;
  if (0 < iVar9) {
    iVar7 = (int)pbVar15 - (int)local_58;
    if (0 < param_3[3]) {
      iVar7 = ((int)pbVar15 - (int)local_58) + param_3[3];
    }
    iVar8 = (iVar7 + 6) - (uint)((local_54 & 0x1c0) == 0);
    iVar7 = (int)sVar4 / 10;
    iVar16 = iVar8;
    if (iVar7 != 0) {
      do {
        iVar16 = iVar16 + 1;
        iVar7 = iVar7 / 10;
      } while (iVar7 != 0);
      local_44 = (short)iVar8;
      local_50 = (int)(short)(((short)iVar16 - local_44) + 2);
      iVar8 = iVar16;
    }
    uVar6 = 0;
    if (iVar8 < iVar9) {
      iVar9 = iVar9 - iVar8;
      if ((local_54 & 0x600) == 0) {
        param_3[2] = iVar9 + -1;
        do {
          FUN_00407cd0(uVar6,param_3);
          iVar9 = param_3[2];
          param_3[2] = iVar9 + -1;
          uVar6 = extraout_ECX_08;
        } while (0 < iVar9);
        local_54 = param_3[1];
        goto LAB_004098a0;
      }
    }
    else {
      iVar9 = -1;
    }
    param_3[2] = iVar9;
  }
LAB_004098a0:
  if ((local_54 & 0x80) == 0) {
    if ((local_54 & 0x100) == 0) {
      if ((local_54 & 0x40) != 0) {
        FUN_00407cd0(uVar6,param_3);
        uVar6 = extraout_ECX_09;
      }
    }
    else {
      FUN_00407cd0(uVar6,param_3);
      uVar6 = extraout_ECX_07;
    }
  }
  else {
    FUN_00407cd0(uVar6,param_3);
    uVar6 = extraout_ECX_06;
  }
  FUN_00407cd0(uVar6,param_3);
  FUN_00407cd0(extraout_ECX,param_3);
  uVar13 = extraout_ECX_00;
  if ((0 < param_3[2]) && ((*(byte *)((int)param_3 + 5) & 2) != 0)) {
    param_3[2] = param_3[2] + -1;
    do {
      FUN_00407cd0(uVar13,param_3);
      iVar9 = param_3[2];
      param_3[2] = iVar9 + -1;
      uVar13 = extraout_ECX_01;
    } while (0 < iVar9);
  }
  if (local_58 < pbVar15) {
    do {
      pbVar1 = pbVar15 + -1;
      pbVar15 = pbVar15 + -1;
      if (*pbVar1 == 0x2e) {
        FUN_00408c50(uVar13);
        uVar13 = extraout_ECX_04;
      }
      else if (*pbVar1 == 0x2c) {
        if ((short)param_3[7] != 0) {
          FUN_00407d30(param_3,1);
          uVar13 = extraout_ECX_05;
        }
      }
      else {
        FUN_00407cd0(uVar13,param_3);
        uVar13 = extraout_ECX_02;
      }
    } while (pbVar15 != local_58);
  }
  while (iVar9 = param_3[3], param_3[3] = iVar9 + -1, 0 < iVar9) {
    FUN_00407cd0(uVar13,param_3);
    uVar13 = extraout_ECX_03;
  }
  FUN_00407cd0(uVar13,param_3);
  param_3[2] = param_3[2] + local_50;
  param_3[1] = param_3[1] | 0x1c0;
  FUN_00408810(param_3,local_48);
  return;
}


// Function: FUN_00409b30

int FUN_00409b30(uint param_1,FILE *param_2,int param_3,byte *param_4,float10 *param_5)

{
  int iVar1;
  byte bVar2;
  int *piVar3;
  uint uVar4;
  uint uVar5;
  byte *pbVar6;
  int iVar7;
  lconv *plVar8;
  size_t sVar9;
  ushort uVar10;
  short sVar11;
  undefined4 extraout_ECX;
  byte *pbVar12;
  int iVar13;
  wchar_t *_Str;
  float10 *pfVar14;
  byte *pbVar15;
  float10 fVar16;
  int local_c4;
  int *local_bc;
  int local_ac;
  uint uStack_a8;
  ushort uStack_94;
  int local_8c;
  uint uStack_88;
  ushort uStack_74;
  WCHAR local_5e;
  byte *local_5c;
  uint local_58;
  FILE *local_48;
  uint local_44;
  int local_40;
  int local_3c;
  undefined4 local_38;
  undefined2 local_34;
  int local_30;
  WCHAR local_2c;
  int local_28;
  int local_24;
  undefined4 local_20;
  
  piVar3 = _errno();
  local_40 = -1;
  local_3c = -1;
  iVar1 = *piVar3;
  local_38 = 0xfffffffd;
  local_30 = 0;
  local_28 = 0;
  local_20 = 0xffffffff;
  param_1 = param_1 & 0x6000;
  local_34 = 0;
  local_2c = L'\0';
  uVar4 = (uint)(char)*param_4;
  local_44 = param_1;
  uVar5 = uVar4;
  local_48 = param_2;
  iVar7 = local_28;
  local_24 = param_3;
joined_r0x00409be1:
  if (uVar5 != 0) {
    pbVar12 = param_4 + 1;
    local_28 = iVar7;
    if (uVar5 != 0x25) {
      if (((local_44 & 0x4000) != 0) || (iVar7 < local_24)) {
        if ((local_44 & 0x2000) == 0) {
          *(char *)((int)&local_48->_ptr + iVar7) = (char)uVar4;
        }
        else {
          fputc(uVar5,local_48);
        }
      }
LAB_00409c1f:
      local_28 = iVar7 + 1;
      param_4 = pbVar12;
      pfVar14 = param_5;
      goto LAB_00409c29;
    }
    local_3c = -1;
    local_40 = -1;
    bVar2 = *pbVar12;
    if (bVar2 != 0) {
      local_bc = &local_40;
      local_c4 = 0;
      uVar4 = 0;
      pbVar6 = pbVar12;
      local_44 = param_1;
      do {
        iVar7 = local_28;
        param_4 = pbVar6 + 1;
        iVar13 = (int)(char)bVar2;
        pbVar15 = param_4;
        pfVar14 = param_5;
        switch(bVar2) {
        case 0x20:
          if (uVar4 == 0) {
            local_44 = local_44 | 0x40;
          }
          goto LAB_0040a110;
        default:
switchD_00409c97_caseD_21:
          if ((9 < (byte)(bVar2 - 0x30)) || (uVar4 == 4)) {
LAB_0040a6fe:
            if (((local_44 & 0x4000) != 0) || (local_28 < local_24)) {
              if ((local_44 & 0x2000) == 0) {
                *(undefined1 *)((int)&local_48->_ptr + local_28) = 0x25;
              }
              else {
                fputc(0x25,local_48);
              }
            }
            goto LAB_00409c1f;
          }
          param_4 = pbVar15;
          if (uVar4 == 0) {
            uVar4 = 1;
          }
          else {
LAB_0040a472:
            if (uVar4 == 2) {
              uVar4 = 3;
            }
          }
          if (local_bc != (int *)0x0) {
            if (*local_bc < 0) {
              bVar2 = pbVar6[1];
              *local_bc = iVar13 + -0x30;
              break;
            }
            *local_bc = iVar13 + -0x30 + *local_bc * 10;
          }
          bVar2 = pbVar6[1];
          break;
        case 0x23:
          if (uVar4 != 0) goto LAB_0040a110;
          local_44 = local_44 | 0x800;
          bVar2 = pbVar6[1];
          break;
        case 0x25:
          goto switchD_00409c97_caseD_25;
        case 0x27:
          if (uVar4 == 0) {
            local_44 = local_44 | 0x1000;
            local_5c = (byte *)0x0;
            local_58 = 0;
            plVar8 = localeconv();
            local_30 = FUN_00411fc0(&local_5e,(byte *)plVar8->thousands_sep,0x10,(byte *)&local_5c);
            if (0 < local_30) {
              local_2c = local_5e;
            }
          }
LAB_0040a110:
          bVar2 = pbVar6[1];
          break;
        case 0x2a:
          if (local_bc == (int *)0x0) {
LAB_0040a454:
            bVar2 = pbVar6[1];
            uVar4 = 4;
          }
          else if ((uVar4 & 5) == 0) {
            iVar7 = *(int *)param_5;
            param_5 = (float10 *)((int)param_5 + 4);
            *local_bc = iVar7;
            if (iVar7 < 0) {
              if (uVar4 != 0) {
                bVar2 = pbVar6[1];
                local_bc = (int *)0x0;
                local_3c = -1;
                uVar4 = 2;
                break;
              }
              local_44 = local_44 | 0x400;
              local_40 = -local_40;
            }
            bVar2 = pbVar6[1];
            local_bc = (int *)0x0;
          }
          else {
            bVar2 = pbVar6[1];
            local_bc = (int *)0x0;
            uVar4 = 4;
          }
          break;
        case 0x2b:
          if (uVar4 != 0) goto LAB_0040a110;
          local_44 = local_44 | 0x100;
          bVar2 = pbVar6[1];
          break;
        case 0x2d:
          if (uVar4 != 0) goto LAB_0040a110;
          local_44 = local_44 | 0x400;
          bVar2 = pbVar6[1];
          break;
        case 0x2e:
          if (1 < uVar4) goto LAB_0040a454;
          local_bc = &local_3c;
          bVar2 = pbVar6[1];
          uVar4 = 2;
          local_3c = 0;
          break;
        case 0x30:
          if (uVar4 != 0) {
            if (uVar4 != 4) {
              iVar13 = 0x30;
              goto LAB_0040a472;
            }
            goto LAB_0040a6fe;
          }
          local_44 = local_44 | 0x200;
          bVar2 = pbVar6[1];
          break;
        case 0x41:
          if ((local_44 & 4) != 0) goto LAB_0040a041;
LAB_0040a149:
          fVar16 = (float10)*(double *)param_5;
          pfVar14 = (float10 *)((int)param_5 + 8);
          if ((ushort)((ushort)NAN(fVar16) << 8 | (ushort)(fVar16 != (float10)0) << 10 |
                      (ushort)(fVar16 == (float10)0) << 0xe) == 0x100) goto LAB_0040a5a2;
          uStack_94 = (ushort)((unkuint10)fVar16 >> 0x40);
          if ((short)uStack_94 < 0) {
            local_44 = local_44 | 0x80;
          }
          if ((ushort)((ushort)NAN(fVar16) << 8 | (ushort)(fVar16 != (float10)0) << 10 |
                      (ushort)(fVar16 == (float10)0) << 0xe) == 0x500) {
            FUN_00408070(&local_48,0x4154de);
          }
          else {
            uStack_94 = uStack_94 & 0x7fff;
            local_ac = SUB104(fVar16,0);
            uStack_a8 = (uint)((unkuint10)fVar16 >> 0x20);
            if (uStack_94 == 0) {
LAB_0040a53d:
              if (local_ac != 0 || uStack_a8 != 0) {
                uStack_94 = 0xfc05;
              }
            }
            else {
              if (uStack_94 < 0x3c01) {
                uVar10 = 0x3c01 - uStack_94;
                uStack_a8 = uStack_a8 >> ((byte)uVar10 & 0x1f);
                if ((uVar10 & 0x20) != 0) {
                  uStack_a8 = 0;
                }
                uStack_94 = uVar10 + uStack_94;
              }
              else if (uStack_94 == 0) goto LAB_0040a53d;
              uStack_94 = uStack_94 + 0xc004;
            }
            FUN_00409590(uStack_94,uStack_a8 >> 3,(int *)&local_48);
          }
          goto LAB_00409c29;
        case 0x43:
          goto LAB_0040a206;
        case 0x45:
          if ((local_44 & 4) != 0) goto LAB_00409edd;
LAB_0040a241:
          FUN_004092c0((float10)*(double *)param_5);
          pfVar14 = (float10 *)((int)param_5 + 8);
          goto LAB_00409c29;
        case 0x46:
          if ((local_44 & 4) != 0) goto LAB_00409ea6;
LAB_0040a26e:
          FUN_00409350((float10)*(double *)param_5);
          pfVar14 = (float10 *)((int)param_5 + 8);
          goto LAB_00409c29;
        case 0x47:
          if ((local_44 & 4) != 0) goto LAB_00409f14;
LAB_0040a29b:
          FUN_00409420((float10)*(double *)param_5);
          pfVar14 = (float10 *)((int)param_5 + 8);
          goto LAB_00409c29;
        case 0x49:
          bVar2 = pbVar6[1];
          if (bVar2 == 0x36) {
            if (pbVar6[2] != 0x34) {
              local_c4 = 0;
              pbVar15 = pbVar6 + 2;
              uVar4 = 4;
              iVar13 = 0x36;
              pbVar6 = param_4;
              goto switchD_00409c97_caseD_21;
            }
            bVar2 = pbVar6[3];
            local_c4 = 3;
            param_4 = pbVar6 + 3;
            uVar4 = 4;
          }
          else if (bVar2 == 0x33) {
            if (pbVar6[2] != 0x32) {
              pbVar15 = pbVar6 + 2;
              local_c4 = 0;
              uVar4 = 4;
              iVar13 = 0x33;
              pbVar6 = param_4;
              goto switchD_00409c97_caseD_21;
            }
            bVar2 = pbVar6[3];
            local_c4 = 2;
            param_4 = pbVar6 + 3;
            uVar4 = 4;
          }
          else {
            local_c4 = 0;
            uVar4 = 4;
          }
          break;
        case 0x4c:
          bVar2 = pbVar6[1];
          local_44 = local_44 | 4;
          uVar4 = 4;
          break;
        case 0x53:
          goto switchD_00409c97_caseD_53;
        case 0x58:
        case 0x6f:
        case 0x75:
        case 0x78:
          local_44 = local_44 & 0xfffffeff;
          if (local_c4 == 3) {
            local_5c = *(byte **)param_5;
            local_58 = *(uint *)((int)param_5 + 4);
            pfVar14 = (float10 *)((int)param_5 + 8);
          }
          else {
            local_5c = *(byte **)param_5;
            pfVar14 = (float10 *)((int)param_5 + 4);
            if (local_c4 != 2) {
              if (local_c4 == 1) {
                local_5c = (byte *)((uint)local_5c & 0xffff);
                local_58 = 0;
                goto LAB_00409d96;
              }
              if (local_c4 == 5) {
                local_5c = (byte *)((uint)local_5c & 0xff);
              }
            }
            local_58 = 0;
          }
LAB_00409d96:
          if (iVar13 == 0x75) {
            FUN_00408810((int *)&local_48,local_58);
          }
          else {
            FUN_00408100(local_58,local_5c,(int *)&local_48);
          }
          goto LAB_00409c29;
        case 0x61:
          uVar5 = local_44 | 0x20;
          uVar4 = local_44 & 4;
          local_44 = uVar5;
          if (uVar4 == 0) goto LAB_0040a149;
LAB_0040a041:
          fVar16 = *param_5;
          pfVar14 = (float10 *)((int)param_5 + 0xc);
          if ((ushort)((ushort)NAN(fVar16) << 8 | (ushort)(fVar16 != (float10)0) << 10 |
                      (ushort)(fVar16 == (float10)0) << 0xe) == 0x100) {
LAB_0040a5a2:
            FUN_00408070(&local_48,0x4154da);
          }
          else {
            uStack_74 = (ushort)((unkuint10)fVar16 >> 0x40);
            if ((short)uStack_74 < 0) {
              local_44 = local_44 | 0x80;
            }
            if ((ushort)((ushort)NAN(fVar16) << 8 | (ushort)(fVar16 != (float10)0) << 10 |
                        (ushort)(fVar16 == (float10)0) << 0xe) == 0x500) {
              FUN_00408070(&local_48,0x4154de);
            }
            else {
              local_8c = SUB104(fVar16,0);
              uStack_88 = (uint)((unkuint10)fVar16 >> 0x20);
              if ((uStack_74 & 0x7fff) == 0) {
                sVar11 = 0;
                if (local_8c != 0 || uStack_88 != 0) {
                  sVar11 = -0x3ffe;
                }
              }
              else {
                sVar11 = (uStack_74 & 0x7fff) + 0xc001;
              }
              FUN_00409590(sVar11,uStack_88,(int *)&local_48);
            }
          }
          goto LAB_00409c29;
        case 99:
          local_3c = -1;
          if (local_c4 - 2U < 2) {
LAB_0040a206:
            local_3c = -1;
            local_5c = (byte *)CONCAT22(local_5c._2_2_,(short)*(undefined4 *)param_5);
            FUN_00407d30(&local_48,1);
            pfVar14 = (float10 *)((int)param_5 + 4);
          }
          else {
            local_5c = (byte *)CONCAT31(local_5c._1_3_,(char)*(undefined4 *)param_5);
            FUN_00407eb0(&local_48,1);
            pfVar14 = (float10 *)((int)param_5 + 4);
          }
          goto LAB_00409c29;
        case 100:
        case 0x69:
          local_44 = local_44 | 0x80;
          if (local_c4 == 3) {
            uVar4 = *(uint *)((int)param_5 + 4);
            pfVar14 = (float10 *)((int)param_5 + 8);
          }
          else {
            iVar7 = *(int *)param_5;
            pfVar14 = (float10 *)((int)param_5 + 4);
            uVar4 = iVar7 >> 0x1f;
            if (local_c4 != 2) {
              if (local_c4 == 1) {
                uVar4 = (int)(short)iVar7 >> 0x1f;
              }
              else if (local_c4 == 5) {
                uVar4 = (int)(char)iVar7 >> 0x1f;
              }
            }
          }
          FUN_00408810((int *)&local_48,uVar4);
          goto LAB_00409c29;
        case 0x65:
          uVar5 = local_44 | 0x20;
          uVar4 = local_44 & 4;
          local_44 = uVar5;
          if (uVar4 == 0) goto LAB_0040a241;
LAB_00409edd:
          FUN_004092c0(*param_5);
          pfVar14 = (float10 *)((int)param_5 + 0xc);
          goto LAB_00409c29;
        case 0x66:
          uVar5 = local_44 | 0x20;
          uVar4 = local_44 & 4;
          local_44 = uVar5;
          if (uVar4 == 0) goto LAB_0040a26e;
LAB_00409ea6:
          FUN_00409350(*param_5);
          pfVar14 = (float10 *)((int)param_5 + 0xc);
          goto LAB_00409c29;
        case 0x67:
          uVar5 = local_44 | 0x20;
          uVar4 = local_44 & 4;
          local_44 = uVar5;
          if (uVar4 == 0) goto LAB_0040a29b;
LAB_00409f14:
          FUN_00409420(*param_5);
          pfVar14 = (float10 *)((int)param_5 + 0xc);
          goto LAB_00409c29;
        case 0x68:
          bVar2 = pbVar6[1];
          if (bVar2 == 0x68) {
            bVar2 = pbVar6[2];
            local_c4 = 5;
            param_4 = pbVar6 + 2;
            uVar4 = 4;
          }
          else {
            local_c4 = 1;
            uVar4 = 4;
          }
          break;
        case 0x6a:
          bVar2 = pbVar6[1];
          local_c4 = 3;
          uVar4 = 4;
          break;
        case 0x6c:
          bVar2 = pbVar6[1];
          if (bVar2 == 0x6c) {
            bVar2 = pbVar6[2];
            local_c4 = 3;
            param_4 = pbVar6 + 2;
            uVar4 = 4;
          }
          else {
            local_c4 = 2;
            uVar4 = 4;
          }
          break;
        case 0x6d:
          strerror(iVar1);
          FUN_00408010(extraout_ECX,&local_48);
          goto LAB_00409c29;
        case 0x6e:
          pfVar14 = (float10 *)((int)param_5 + 4);
          if (local_c4 == 5) {
            **(undefined1 **)param_5 = (char)local_28;
          }
          else if (local_c4 == 1) {
            **(undefined2 **)param_5 = (short)local_28;
          }
          else if ((local_c4 == 2) || (local_c4 != 3)) {
            **(int **)param_5 = local_28;
          }
          else {
            piVar3 = *(int **)param_5;
            *piVar3 = local_28;
            piVar3[1] = local_28 >> 0x1f;
          }
          goto LAB_00409c29;
        case 0x70:
          if ((uVar4 == 0) && (local_44 == param_1)) {
            local_3c = 8;
            local_44 = param_1 | 0x200;
          }
          FUN_00408100(0,*(byte **)param_5,(int *)&local_48);
          pfVar14 = (float10 *)((int)param_5 + 4);
          goto LAB_00409c29;
        case 0x73:
          if (local_c4 - 2U < 2) {
switchD_00409c97_caseD_53:
            _Str = *(wchar_t **)param_5;
            if (_Str == (wchar_t *)0x0) {
              _Str = L"(null)";
            }
            if (local_3c < 0) {
              sVar9 = wcslen(_Str);
              FUN_00407d30(&local_48,sVar9);
            }
            else {
              iVar7 = FUN_00411620((int)_Str,local_3c);
              FUN_00407d30(&local_48,iVar7);
            }
            pfVar14 = (float10 *)((int)param_5 + 4);
          }
          else {
            FUN_00408010(uVar4,&local_48);
            pfVar14 = (float10 *)((int)param_5 + 4);
          }
          goto LAB_00409c29;
        case 0x74:
        case 0x7a:
          bVar2 = pbVar6[1];
          local_c4 = 0;
          uVar4 = 4;
        }
        pbVar6 = param_4;
        if (bVar2 == 0) {
          return local_28;
        }
      } while( true );
    }
  }
  return iVar7;
switchD_00409c97_caseD_25:
  if (((local_44 & 0x4000) != 0) || (local_28 < local_24)) {
    if ((local_44 & 0x2000) == 0) {
      *(undefined1 *)((int)&local_48->_ptr + local_28) = 0x25;
    }
    else {
      fputc(0x25,local_48);
    }
  }
  local_28 = iVar7 + 1;
LAB_00409c29:
  uVar4 = (uint)*param_4;
  uVar5 = (uint)(char)*param_4;
  iVar7 = local_28;
  param_5 = pfVar14;
  goto joined_r0x00409be1;
}


// Function: FUN_0040a780

int * __cdecl FUN_0040a780(int param_1)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  
  iVar3 = 0;
  if (0x13 < param_1) {
    iVar1 = 4;
    do {
      iVar1 = iVar1 * 2;
      iVar3 = iVar3 + 1;
    } while (iVar1 + 0xf < param_1);
  }
  piVar2 = (int *)FUN_0040cc90(iVar3);
  *piVar2 = iVar3;
  return piVar2 + 1;
}


// Function: FUN_0040a7c0

int * __cdecl FUN_0040a7c0(char *param_1,undefined4 *param_2,int param_3)

{
  char cVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  int iVar5;
  
  if (param_3 < 0x14) {
    iVar5 = 0;
  }
  else {
    iVar2 = 4;
    iVar5 = 0;
    do {
      iVar2 = iVar2 * 2;
      iVar5 = iVar5 + 1;
    } while (iVar2 + 0xf < param_3);
  }
  piVar3 = (int *)FUN_0040cc90(iVar5);
  *piVar3 = iVar5;
  cVar1 = *param_1;
  *(char *)(piVar3 + 1) = cVar1;
  piVar4 = piVar3 + 1;
  while (cVar1 != '\0') {
    param_1 = param_1 + 1;
    cVar1 = *param_1;
    piVar4 = (int *)((int)piVar4 + 1);
    *(char *)piVar4 = cVar1;
  }
  if (param_2 != (undefined4 *)0x0) {
    *param_2 = piVar4;
  }
  return piVar3 + 1;
}


// Function: FUN_0040a840

void __cdecl FUN_0040a840(undefined4 *param_1)

{
  *param_1 = param_1[-1];
  param_1[1] = 1 << ((byte)param_1[-1] & 0x1f);
  FUN_0040cd70(param_1 + -1);
  return;
}


// Function: FUN_0040a860

uint __cdecl FUN_0040a860(int param_1,int param_2)

{
  uint *puVar1;
  int iVar2;
  longlong lVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint *puVar8;
  uint *puVar9;
  uint *puVar10;
  uint *puVar11;
  int iVar12;
  uint uVar13;
  uint *puVar14;
  uint *puVar15;
  uint local_54;
  uint local_4c;
  
  iVar2 = *(int *)(param_2 + 0x10);
  uVar4 = 0;
  if (iVar2 <= *(int *)(param_1 + 0x10)) {
    iVar12 = iVar2 + -1;
    puVar9 = (uint *)(param_1 + 0x14);
    puVar15 = (uint *)(param_2 + 0x14);
    puVar1 = puVar15 + iVar12;
    puVar14 = puVar9 + iVar12;
    uVar4 = *puVar14 / (*puVar1 + 1);
    if (*puVar1 + 1 <= *puVar14) {
      local_4c = 0;
      local_54 = 0;
      puVar8 = puVar9;
      puVar10 = puVar15;
      do {
        puVar11 = puVar10 + 1;
        lVar3 = (ulonglong)*puVar10 * (ulonglong)uVar4 + (ulonglong)local_4c;
        uVar5 = (uint)lVar3;
        local_4c = (uint)((ulonglong)lVar3 >> 0x20);
        uVar13 = *puVar8 - uVar5;
        uVar6 = uVar13 - local_54;
        local_54 = -(uint)(uVar13 < local_54) - (uint)(*puVar8 < uVar5) & 1;
        *puVar8 = uVar6;
        puVar8 = puVar8 + 1;
        puVar10 = puVar11;
      } while (puVar11 <= puVar1);
      if (*puVar14 == 0) {
        if (puVar9 < puVar14 + -1) {
          do {
            if (puVar14[iVar12 - iVar2] != 0) break;
            iVar12 = iVar12 + -1;
          } while ((iVar2 + -2) - ((uint)((int)puVar14 + (-0x19 - param_1)) >> 2) != iVar12);
        }
        *(int *)(param_1 + 0x10) = iVar12;
      }
    }
    uVar5 = FUN_0040d470(param_1,param_2);
    if (-1 < (int)uVar5) {
      uVar5 = 0;
      puVar14 = puVar9;
      do {
        puVar8 = puVar15 + 1;
        uVar6 = *puVar14;
        uVar13 = *puVar15;
        uVar7 = uVar6 - *puVar15;
        *puVar14 = uVar7 - uVar5;
        uVar5 = -(uint)(uVar7 < uVar5) - (uint)(uVar6 < uVar13) & 1;
        puVar14 = puVar14 + 1;
        puVar15 = puVar8;
      } while (puVar8 <= puVar1);
      puVar15 = puVar9 + iVar12;
      if (*puVar15 == 0) {
        if (puVar9 < puVar15 + -1) {
          iVar2 = iVar12 + -1;
          do {
            if (*(int *)(param_1 + 0x10 + iVar12 * 4) != 0) break;
            iVar12 = iVar12 + -1;
          } while (iVar12 != iVar2 - ((uint)((int)puVar15 + (-0x19 - param_1)) >> 2));
        }
        *(int *)(param_1 + 0x10) = iVar12;
      }
      uVar4 = uVar4 + 1;
    }
  }
  return uVar4;
}


// Function: FUN_0040aa80

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

byte * __cdecl
FUN_0040aa80(int *param_1,int param_2,uint *param_3,uint *param_4,uint param_5,uint param_6,
            uint *param_7,undefined4 *param_8)

{
  double dVar1;
  ulonglong uVar2;
  double dVar3;
  bool bVar4;
  undefined4 uVar5;
  bool bVar6;
  byte bVar7;
  uint uVar8;
  int iVar9;
  undefined4 *puVar10;
  uint *puVar11;
  int iVar12;
  uint uVar13;
  byte *pbVar14;
  int iVar15;
  undefined4 *puVar16;
  undefined4 *puVar17;
  int iVar18;
  int iVar19;
  uint *puVar20;
  uint uVar21;
  byte *pbVar22;
  byte *pbVar23;
  bool bVar24;
  uint uVar25;
  float10 fVar26;
  uint local_a0;
  undefined4 *local_98;
  uint local_94;
  byte *local_90;
  uint local_88;
  uint uStack_80;
  undefined4 *local_7c;
  uint local_78;
  undefined8 local_74;
  uint local_6c;
  int local_68;
  uint local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  undefined8 local_4c;
  double local_3c;
  uint local_34;
  uint local_20 [4];
  
  local_a0 = param_5;
  local_94 = param_6;
  uVar21 = *param_4;
  *param_4 = uVar21 & 0xffffffcf;
  uVar8 = uVar21 & 7;
  if (uVar8 == 3) {
    *param_7 = 0xffff8000;
    pbVar14 = (byte *)FUN_0040a7c0("Infinity",param_8,8);
    return pbVar14;
  }
  if ((uVar21 & 4) != 0) {
    if (uVar8 != 4) {
      return (byte *)0x0;
    }
    *param_7 = 0xffff8000;
    pbVar14 = (byte *)FUN_0040a7c0("NaN",param_8,3);
    return pbVar14;
  }
  if (uVar8 != 0) {
    iVar18 = *param_1;
    iVar9 = 0x20;
    iVar19 = 0;
    if (0x20 < iVar18) {
      do {
        iVar9 = iVar9 * 2;
        iVar19 = iVar19 + 1;
      } while (iVar9 < iVar18);
    }
    puVar10 = (undefined4 *)FUN_0040cc90(iVar19);
    iVar9 = iVar18 + -1 >> 5;
    puVar11 = param_3;
    puVar20 = puVar10 + 5;
    do {
      uVar8 = *puVar11;
      puVar11 = puVar11 + 1;
      *puVar20 = uVar8;
      puVar20 = puVar20 + 1;
    } while (puVar11 <= param_3 + iVar9);
    iVar19 = iVar9 << 2;
    if ((int)(param_3 + iVar9) + 1U < (int)param_3 + 1U) {
      iVar19 = 0;
    }
    iVar9 = iVar19 + 4 >> 2;
LAB_0040aba8:
    iVar19 = iVar9 + -1;
    if (puVar10[iVar9 + 4] == 0) goto LAB_0040aba0;
    uVar8 = 0x1f;
    if (puVar10[iVar9 + 4] != 0) {
      for (; (uint)puVar10[iVar9 + 4] >> uVar8 == 0; uVar8 = uVar8 - 1) {
      }
    }
    puVar10[4] = iVar9;
    iVar9 = iVar9 * 0x20 - (uVar8 ^ 0x1f);
    goto LAB_0040abc7;
  }
LAB_0040ad70:
  *param_7 = 1;
  pbVar14 = (byte *)FUN_0040a7c0("0",param_8,1);
  return pbVar14;
LAB_0040aba0:
  iVar9 = iVar19;
  if (iVar19 == 0) goto LAB_0040ade8;
  goto LAB_0040aba8;
LAB_0040ade8:
  puVar10[4] = 0;
  iVar9 = 0;
LAB_0040abc7:
  local_20[0] = FUN_0040cb20((int)puVar10);
  local_68 = param_2;
  if (local_20[0] != 0) {
    FUN_0040c9e0((int)puVar10,local_20[0]);
    local_68 = local_20[0] + param_2;
    iVar9 = iVar9 - local_20[0];
  }
  if (puVar10[4] == 0) {
    FUN_0040cd70(puVar10);
    goto LAB_0040ad70;
  }
  fVar26 = FUN_0040d730((int)puVar10,(int *)local_20);
  uStack_80 = (uint)((ulonglong)(double)fVar26 >> 0x20);
  iVar15 = local_68 + iVar9;
  iVar19 = iVar15 + -1;
  uVar2 = (ulonglong)(double)fVar26 & 0xfffffffffffff;
  local_74 = (double)(uVar2 | 0x3ff0000000000000);
  iVar12 = 1 - iVar15;
  if (-1 < iVar19) {
    iVar12 = iVar19;
  }
  dVar1 = (double)iVar19 * _DAT_00415678 +
          (local_74 - (double)_DAT_00415660) * _DAT_00415668 + _DAT_00415670;
  if (0 < iVar12 + -0x435) {
    dVar1 = (double)(iVar12 + -0x435) * _DAT_00415680 + dVar1;
  }
  local_78 = (uint)ROUND(dVar1);
  if ((dVar1 < 0.0) && ((double)(int)local_78 != dVar1)) {
    local_78 = local_78 - 1;
  }
  iVar12 = iVar19 * 0x100000 + (uStack_80 & 0xfffff | 0x3ff00000);
  local_74._0_4_ = (undefined4 *)uVar2;
  uVar5 = (undefined4 *)local_74;
  local_74 = (double)CONCAT44(iVar12,(undefined4 *)local_74);
  dVar1 = local_74;
  iVar19 = iVar9 - iVar19;
  local_6c = iVar19 - 1;
  if (local_78 < 0x17) {
    if (local_74 < (double)(&DAT_00415720)[local_78]) {
      local_78 = local_78 - 1;
      bVar4 = false;
      goto LAB_0040ae28;
    }
    if (iVar19 < 1) {
      bVar4 = false;
      local_5c = 1 - iVar19;
      local_54 = local_78;
      local_6c = local_78;
    }
    else {
      local_6c = local_6c + local_78;
      bVar4 = false;
      local_54 = local_78;
      local_5c = 0;
    }
LAB_0040ad11:
    local_58 = 0;
    local_78 = local_54;
  }
  else {
    bVar4 = true;
LAB_0040ae28:
    local_5c = 0;
    if ((int)local_6c < 0) {
      local_6c = 0;
      local_5c = 1 - iVar19;
    }
    if (-1 < (int)local_78) {
      local_6c = local_6c + local_78;
      local_54 = local_78;
      goto LAB_0040ad11;
    }
    local_5c = local_5c - local_78;
    local_54 = 0;
    local_58 = -local_78;
  }
  local_88 = 0;
  uVar8 = local_58;
  puVar16 = puVar10;
  uVar25 = local_5c;
  if (9 < param_5) {
    local_a0 = 0;
LAB_0040b108:
    local_20[0] = (int)ROUND((double)iVar18 * _DAT_00415688) + 3;
    pbVar14 = (byte *)FUN_0040a780(local_20[0]);
    if ((-1 < local_68) && ((int)local_78 <= param_1[5])) {
      uVar13 = 0xffffffff;
LAB_0040b17b:
      iVar15 = 0;
      dVar1 = (double)(&DAT_00415720)[local_78];
LAB_0040b18e:
      local_74 = (double)CONCAT44(iVar12,uVar5);
      local_20[0] = 1;
      uVar21 = (uint)ROUND(local_74 / dVar1);
      local_a0._0_1_ = (char)uVar21;
      *pbVar14 = (char)local_a0 + 0x30;
      local_6c = local_78 + 1;
      pbVar23 = pbVar14;
      for (local_74 = local_74 - (double)(int)uVar21 * dVar1; pbVar23 = pbVar23 + 1, local_74 != 0.0
          ; local_74 = local_74 * dVar3 - (double)(int)uVar21 * dVar1) {
        if (local_20[0] == uVar13) {
          if (iVar15 == 0) {
            if ((local_74 + local_74 <= dVar1) &&
               ((local_88 = 0x10, local_74 + local_74 != dVar1 || ((uVar21 & 1) == 0)))) break;
          }
          else {
            local_88 = 0x10;
            if (iVar15 != 1) break;
          }
          local_34 = local_78;
          uVar8 = (uint)pbVar23[-1];
          goto LAB_0040b0d0;
        }
        dVar3 = (double)_DAT_00415694;
        local_20[0] = local_20[0] + 1;
        uVar21 = (uint)ROUND((local_74 * dVar3) / dVar1);
        local_a0._0_1_ = (char)uVar21;
        *pbVar23 = (char)local_a0 + 0x30;
      }
      goto LAB_0040b200;
    }
    iVar19 = param_1[1];
    local_20[0] = (iVar18 - iVar9) + 1;
    if (local_68 - (iVar18 - iVar9) < iVar19) {
      iVar15 = 0;
      local_94 = 0;
      local_50 = 0xffffffff;
      uVar13 = 0xffffffff;
LAB_0040b385:
      local_20[0] = (local_68 - iVar19) + 1;
      if (((int)local_a0 < 2 || (int)uVar13 < 1) || ((int)local_20[0] <= (int)uVar13)) {
        local_6c = local_6c + local_20[0];
        local_5c = local_5c + local_20[0];
      }
      else {
        uVar21 = uVar13 - 1;
        if ((int)local_58 < (int)uVar21) goto LAB_0040bd73;
        local_6c = local_6c + uVar13;
        uVar8 = local_58 - uVar21;
        local_5c = uVar13 + local_5c;
        local_20[0] = uVar13;
      }
    }
    else {
      local_6c = local_6c + local_20[0];
      iVar15 = 0;
      local_94 = 0;
      local_50 = 0xffffffff;
      uVar13 = 0xffffffff;
      local_5c = local_5c + local_20[0];
    }
LAB_0040b3d6:
    local_74._0_4_ = (undefined4 *)FUN_0040cef0(1);
    if ((uVar25 != 0) && (0 < (int)local_6c)) {
      local_20[0] = local_6c;
      if ((int)uVar25 <= (int)local_6c) {
        local_20[0] = uVar25;
      }
      local_5c = local_5c - local_20[0];
      local_6c = local_6c - local_20[0];
      uVar25 = uVar25 - local_20[0];
    }
    if (local_58 == 0) {
LAB_0040b424:
      local_58 = 1;
    }
    else {
      if (uVar8 != 0) {
        local_74._0_4_ = FUN_0040d170((undefined4 *)local_74,uVar8);
        puVar16 = (undefined4 *)FUN_0040cfa0((int)(undefined4 *)local_74,(int)puVar10);
        FUN_0040cd70(puVar10);
        local_58 = local_58 - uVar8;
        puVar10 = puVar16;
        if (local_58 == 0) goto LAB_0040b424;
      }
LAB_0040bca0:
      puVar10 = FUN_0040d170(puVar16,local_58);
      local_58 = 1;
    }
    goto LAB_0040b42c;
  }
  if ((int)param_5 < 6) {
    bVar6 = iVar15 + 0x3fdU < 0x7f8;
    if (param_5 == 4) {
LAB_0040b6eb:
      bVar24 = true;
    }
    else {
      if (param_5 == 5) {
LAB_0040bcc7:
        local_a0 = 5;
        bVar24 = true;
        goto LAB_0040aec2;
      }
      bVar24 = false;
      if (param_5 != 2) {
        if (param_5 == 3) goto LAB_0040aec2;
        goto LAB_0040b108;
      }
    }
LAB_0040b6f0:
    local_94 = 1;
    if (0 < (int)param_6) {
      local_94 = param_6;
    }
    local_20[0] = local_94;
    pbVar14 = (byte *)FUN_0040a780(local_94);
    local_50 = local_94;
    uVar13 = local_94;
  }
  else {
    local_a0 = param_5 - 4;
    bVar6 = false;
    if (local_a0 == 4) goto LAB_0040b6eb;
    if (local_a0 == 5) goto LAB_0040bcc7;
    bVar24 = false;
    if (local_a0 == 2) goto LAB_0040b6f0;
    local_a0 = 3;
LAB_0040aec2:
    local_50 = param_6 + local_78;
    uVar13 = local_50 + 1;
    if ((int)uVar13 < 1) {
      local_20[0] = 1;
      pbVar14 = (byte *)FUN_0040a780(1);
    }
    else {
      local_20[0] = uVar13;
      pbVar14 = (byte *)FUN_0040a780(uVar13);
    }
  }
  iVar19 = param_1[3] + -1;
  iVar15 = 0;
  if (iVar19 != 0) {
    iVar15 = 2;
    if (-1 < iVar19) {
      iVar15 = iVar19;
    }
    if ((uVar21 & 8) != 0) {
      iVar15 = 3 - iVar15;
      goto LAB_0040af26;
    }
LAB_0040b600:
    if ((local_68 < 0) || (param_1[5] < (int)local_78)) {
      if (bVar24) {
LAB_0040bbe0:
        iVar19 = param_1[1];
        if ((local_68 - (iVar18 - iVar9) < iVar19) && ((local_a0 - 3 & 0xfffffffd) != 0))
        goto LAB_0040b385;
        uVar21 = uVar13 - 1;
        if ((int)uVar21 <= (int)local_58) {
          uVar8 = local_58 - uVar21;
          if ((int)uVar13 < 0) {
            local_20[0] = 0;
            uVar25 = local_5c - uVar13;
          }
          else {
            local_6c = local_6c + uVar13;
            local_5c = uVar13 + local_5c;
            local_20[0] = uVar13;
          }
          goto LAB_0040b3d6;
        }
LAB_0040bd73:
        local_6c = local_6c + uVar13;
        local_54 = local_54 + (uVar21 - local_58);
        local_20[0] = uVar13;
        local_74._0_4_ = (undefined4 *)FUN_0040cef0(1);
        if (local_5c == 0) {
          uVar25 = 0;
          local_5c = uVar13;
          local_58 = uVar21;
        }
        else {
          local_20[0] = local_5c;
          if ((int)local_6c <= (int)local_5c) {
            local_20[0] = local_6c;
          }
          local_6c = local_6c - local_20[0];
          uVar25 = local_5c - local_20[0];
          local_5c = (uVar13 + local_5c) - local_20[0];
          local_58 = uVar21;
        }
        goto LAB_0040bca0;
      }
      goto LAB_0040b698;
    }
LAB_0040b619:
    local_74 = (double)CONCAT44(iVar12,uVar5);
    dVar1 = (double)(&DAT_00415720)[local_78];
    if ((-1 < (int)local_94) || (0 < (int)uVar13)) goto LAB_0040b18e;
    if ((uVar13 == 0) && (dVar1 * (double)_DAT_004156a0 < local_74)) {
      *pbVar14 = 0x31;
      pbVar23 = pbVar14 + 1;
      FUN_0040cd70((undefined4 *)0x0);
      local_88 = 0x20;
      local_6c = local_78 + 2;
      goto LAB_0040b200;
    }
LAB_0040bcdb:
    FUN_0040cd70((undefined4 *)0x0);
LAB_0040bcf5:
    local_6c = ~local_94 + 1;
    local_88 = 0x10;
    pbVar23 = pbVar14;
    goto LAB_0040b21d;
  }
LAB_0040af26:
  bVar6 = (bool)(uVar13 < 0xf & bVar6);
  if ((!bVar6) || (iVar15 != 0 || local_78 != 0)) goto LAB_0040b600;
  local_20[0] = 0;
  if ((bVar4) && (local_74 < 1.0)) {
    if (uVar13 == 0) {
      dVar3 = local_74 + local_74 + (double)_DAT_0041569c;
      local_74._4_4_ = (int)((ulonglong)dVar3 >> 0x20);
      local_4c = (double)CONCAT44(local_74._4_4_ + -0x3400000,SUB84(dVar3,0));
      goto LAB_0040b5be;
    }
    if (0 < (int)local_50) {
      local_34 = 0xffffffff;
      local_3c = local_74 * (double)_DAT_00415694;
      dVar1 = local_3c * (double)_DAT_00415698 + (double)_DAT_0041569c;
      local_4c._4_4_ = (int)((ulonglong)dVar1 >> 0x20);
      local_4c = (double)CONCAT44(local_4c._4_4_ + -0x3400000,SUB84(dVar1,0));
      uVar21 = local_50;
      goto LAB_0040afc4;
    }
LAB_0040b5e8:
    iVar15 = 0;
    goto LAB_0040b600;
  }
  dVar3 = local_74 + local_74 + (double)_DAT_0041569c;
  local_4c._4_4_ = (int)((ulonglong)dVar3 >> 0x20);
  local_4c = (double)CONCAT44(local_4c._4_4_ + -0x3400000,SUB84(dVar3,0));
  if (uVar13 == 0) {
LAB_0040b5be:
    if (local_4c < dVar1 - (double)_DAT_004156a0) {
      *pbVar14 = 0x31;
      pbVar23 = pbVar14 + 1;
      FUN_0040cd70((undefined4 *)0x0);
      local_6c = 2;
      local_88 = 0x20;
      goto LAB_0040b200;
    }
    if (-local_4c <= dVar1 - (double)_DAT_004156a0) goto LAB_0040b5e8;
    goto LAB_0040bcdb;
  }
  local_34 = 0;
  local_3c = local_74;
  uVar21 = uVar13;
LAB_0040afc4:
  if (bVar24) {
    pbVar23 = pbVar14 + 1;
    local_4c = (double)_DAT_004156a4 / *(double *)(&DAT_00415718 + uVar21 * 8) - local_4c;
    local_74._0_1_ = (char)(int)ROUND(local_3c);
    dVar1 = local_3c - (double)(int)ROUND(local_3c);
    *pbVar14 = (char)local_74 + 0x30;
    pbVar22 = pbVar23;
    if (local_4c <= dVar1) {
      do {
        if ((double)_DAT_00415690 - dVar1 < local_4c) {
          uVar8 = (uint)pbVar22[-1];
          pbVar23 = pbVar22;
          goto LAB_0040b0d0;
        }
        local_20[0] = local_20[0] + 1;
        if ((int)uVar21 <= (int)local_20[0]) {
          if (local_68 < 0) {
            iVar15 = 0;
            goto LAB_0040bbe0;
          }
          iVar15 = 0;
          if (-1 < param_1[5]) goto LAB_0040b619;
          goto LAB_0040bbe0;
        }
        pbVar23 = pbVar22 + 1;
        local_4c = local_4c * (double)_DAT_00415694;
        dVar1 = (double)_DAT_00415694 * dVar1;
        iVar19 = (int)ROUND(dVar1);
        local_74._0_1_ = (char)iVar19;
        dVar1 = dVar1 - (double)iVar19;
        *pbVar22 = (char)local_74 + 0x30;
        pbVar22 = pbVar23;
      } while (local_4c <= dVar1);
    }
LAB_0040c283:
    local_88 = (uint)NAN(dVar1);
    if (dVar1 != 0.0) {
      local_88 = 1;
    }
    local_88 = local_88 << 4;
    local_6c = local_34 + 1;
    goto LAB_0040b200;
  }
  local_4c = *(double *)(&DAT_00415718 + uVar21 * 8) * local_4c;
  local_20[0] = 1;
  pbVar22 = pbVar14;
  dVar1 = local_3c;
  bVar24 = false;
  while( true ) {
    iVar18 = (int)ROUND(dVar1);
    if (iVar18 != 0) {
      dVar1 = dVar1 - (double)iVar18;
      bVar24 = bVar6;
    }
    pbVar23 = pbVar22 + 1;
    uVar8 = iVar18 + 0x30;
    *pbVar22 = (byte)uVar8;
    if (local_20[0] == uVar21) break;
    local_20[0] = local_20[0] + 1;
    dVar1 = dVar1 * (double)_DAT_00415694;
    pbVar22 = pbVar23;
    bVar24 = bVar6;
  }
  if (!bVar24) {
    dVar1 = local_3c;
  }
  if (local_4c + (double)_DAT_004156a4 < dVar1) {
LAB_0040b0d0:
    do {
      pbVar22 = pbVar23 + -1;
      bVar7 = (byte)uVar8;
      if (bVar7 != 0x39) goto LAB_0040b0d7;
      if (pbVar22 == pbVar14) {
        *pbVar14 = 0x30;
        bVar7 = pbVar23[-1];
        local_34 = local_34 + 1;
        goto LAB_0040b0d7;
      }
      uVar8 = (uint)pbVar23[-2];
      pbVar23 = pbVar22;
    } while( true );
  }
  if (dVar1 < (double)_DAT_004156a4 - local_4c) goto LAB_0040c283;
  if ((-1 < local_68) && (-1 < param_1[5])) goto LAB_0040b17b;
  iVar15 = 0;
LAB_0040b698:
  if ((local_5c == 0) || (local_6c == 0)) {
    if (local_58 != 0) goto LAB_0040bd40;
    local_74._0_4_ = (undefined4 *)0x0;
  }
  else {
    local_20[0] = local_6c;
    if ((int)local_5c <= (int)local_6c) {
      local_20[0] = local_5c;
    }
    local_5c = local_5c - local_20[0];
    local_6c = local_6c - local_20[0];
    if (local_58 == 0) {
      local_74._0_4_ = (undefined4 *)0x0;
      uVar25 = local_5c;
    }
    else {
LAB_0040bd40:
      puVar10 = FUN_0040d170(puVar10,local_58);
      local_58 = 0;
      local_74._0_4_ = (undefined4 *)0x0;
      uVar25 = local_5c;
    }
  }
LAB_0040b42c:
  local_7c = (undefined4 *)FUN_0040cef0(1);
  if (local_54 == 0) {
    if ((iVar9 == 1 && (int)local_a0 < 2) && (param_1[1] + 1 < param_2)) {
      local_5c = local_5c + 1;
      local_6c = local_6c + 1;
      local_54 = 1;
    }
    uVar21 = 0x1f;
  }
  else {
    local_7c = FUN_0040d170(local_7c,local_54);
    if ((iVar9 == 1 && (int)local_a0 < 2) && (param_1[1] + 1 < param_2)) {
      local_5c = local_5c + 1;
      local_6c = local_6c + 1;
      local_54 = 1;
    }
    else {
      local_54 = 0;
    }
    uVar21 = 0x1f;
    if (local_7c[local_7c[4] + 4] != 0) {
      for (; (uint)local_7c[local_7c[4] + 4] >> uVar21 == 0; uVar21 = uVar21 - 1) {
      }
    }
    uVar21 = uVar21 ^ 0x1f;
  }
  uVar21 = (uVar21 - local_6c) - 4 & 0x1f;
  local_20[0] = uVar21;
  if (0 < (int)(local_5c + uVar21)) {
    puVar10 = (undefined4 *)FUN_0040d2f0(puVar10,local_5c + uVar21);
  }
  if (0 < (int)(local_6c + local_20[0])) {
    local_7c = (undefined4 *)FUN_0040d2f0(local_7c,local_6c + local_20[0]);
  }
  bVar6 = (int)local_a0 < 3;
  if ((bVar4) && (uVar8 = FUN_0040d470((int)puVar10,(int)local_7c), (int)uVar8 < 0)) {
    puVar10 = FUN_0040cde0(puVar10,10,0);
    uVar8 = local_78 - 1;
    if (local_58 == 0) {
      if (bVar6 || 0 < (int)local_50) {
        local_6c = local_78;
        goto LAB_0040ba80;
      }
    }
    else {
      local_74._0_4_ = FUN_0040cde0((undefined4 *)local_74,10,0);
      if (bVar6 || 0 < (int)local_50) {
        local_6c = local_78;
LAB_0040b74f:
        if (0 < (int)(uVar21 + uVar25)) {
          local_74._0_4_ = (undefined4 *)FUN_0040d2f0((undefined4 *)local_74,uVar21 + uVar25);
        }
        local_98 = (undefined4 *)local_74;
        if (local_54 != 0) {
          puVar16 = (undefined4 *)FUN_0040cc90(((undefined4 *)local_74)[1]);
          memcpy(puVar16 + 3,(undefined4 *)local_74 + 3,((undefined4 *)local_74)[4] * 4 + 8);
          local_98 = (undefined4 *)FUN_0040d2f0(puVar16,1);
        }
        local_20[0] = 1;
        puVar16 = (undefined4 *)local_74;
        local_90 = pbVar14;
        while( true ) {
          uVar21 = FUN_0040a860((int)puVar10,(int)local_7c);
          local_94 = uVar21 + 0x30;
          uVar8 = FUN_0040d470((int)puVar10,(int)puVar16);
          puVar17 = (undefined4 *)FUN_0040d4c0((int)local_7c,(int)local_98);
          if (puVar17[3] == 0) {
            uVar25 = FUN_0040d470((int)puVar10,(int)puVar17);
            FUN_0040cd70(puVar17);
            if ((uVar25 == 0 && local_a0 == 0) && (uVar25 = 0, (*param_3 & 1) == 0 && iVar15 == 0))
            {
              if (local_94 == 0x39) {
                pbVar23 = local_90 + 1;
                goto LAB_0040c3ca;
              }
              if ((int)uVar8 < 1) {
                local_88 = 0x10;
                if ((int)puVar10[4] < 2) {
                  local_88 = (uint)(puVar10[5] != 0) << 4;
                }
              }
              else {
                local_94 = uVar21 + 0x31;
                local_88 = 0x20;
              }
              *local_90 = (byte)local_94;
              pbVar23 = local_90 + 1;
              local_74._0_4_ = local_98;
              goto LAB_0040b950;
            }
          }
          else {
            FUN_0040cd70(puVar17);
            uVar25 = 1;
          }
          if (((int)uVar8 < 0) || ((uVar8 == 0 && local_a0 == 0 && ((*param_3 & 1) == 0)))) break;
          pbVar23 = local_90 + 1;
          if ((0 < (int)uVar25) && (iVar15 != 2)) {
            if (local_94 == 0x39) goto LAB_0040c3ca;
            local_88 = 0x20;
            *local_90 = (byte)local_94 + 1;
            local_74._0_4_ = local_98;
            goto LAB_0040b950;
          }
          *local_90 = (byte)local_94;
          if (local_20[0] == local_50) goto LAB_0040c26c;
          puVar10 = FUN_0040cde0(puVar10,10,0);
          if (puVar16 == local_98) {
            puVar16 = FUN_0040cde0(puVar16,10,0);
            local_98 = puVar16;
          }
          else {
            puVar16 = FUN_0040cde0(puVar16,10,0);
            local_98 = FUN_0040cde0(local_98,10,0);
          }
          local_20[0] = local_20[0] + 1;
          local_90 = pbVar23;
        }
        if (iVar15 == 0) {
          local_88 = 0;
          if (0 < (int)uVar25) goto LAB_0040c2c8;
        }
        else {
          if ((1 < (int)puVar10[4]) || (puVar10[5] != 0)) {
            if (iVar15 != 2) goto LAB_0040bef6;
            goto LAB_0040c31e;
          }
          if ((int)uVar25 < 1) {
            local_74._0_4_ = local_98;
            pbVar23 = local_90 + 1;
            goto LAB_0040bf43;
          }
LAB_0040c2c8:
          puVar10 = (undefined4 *)FUN_0040d2f0(puVar10,1);
          uVar8 = FUN_0040d470((int)puVar10,(int)local_7c);
          if (((int)uVar8 < 1) && ((uVar8 != 0 || ((local_94 & 1) == 0)))) {
            local_88 = 0x20;
            goto LAB_0040c314;
          }
          if (local_94 == 0x39) {
            pbVar23 = local_90 + 1;
            goto LAB_0040c3ca;
          }
          local_94 = uVar21 + 0x31;
          local_88 = 0x20;
        }
LAB_0040c314:
        if ((int)puVar10[4] < 2) {
          local_74._0_4_ = local_98;
          if (puVar10[5] == 0) {
            pbVar23 = local_90 + 1;
          }
          else {
            local_88 = 0x10;
            pbVar23 = local_90 + 1;
          }
          goto LAB_0040bf43;
        }
LAB_0040c31e:
        local_88 = 0x10;
        local_74._0_4_ = local_98;
        pbVar23 = local_90 + 1;
        goto LAB_0040bf43;
      }
    }
  }
  else {
    local_50 = uVar13;
    if ((0 < (int)uVar13) || (uVar8 = local_78, bVar6)) {
      local_6c = local_78 + 1;
      if (local_58 != 0) goto LAB_0040b74f;
LAB_0040ba80:
      local_20[0] = 1;
      pbVar22 = pbVar14;
      while( true ) {
        pbVar23 = pbVar22 + 1;
        local_94 = FUN_0040a860((int)puVar10,(int)local_7c);
        local_94 = local_94 + 0x30;
        *pbVar22 = (byte)local_94;
        if ((int)local_50 <= (int)local_20[0]) break;
        puVar10 = FUN_0040cde0(puVar10,10,0);
        local_20[0] = local_20[0] + 1;
        pbVar22 = pbVar23;
      }
      puVar16 = (undefined4 *)0x0;
      goto LAB_0040baeb;
    }
  }
  local_78 = uVar8;
  if (local_50 != 0) {
LAB_0040b9b0:
    FUN_0040cd70(local_7c);
    local_6c = -local_94;
    if ((undefined4 *)local_74 != (undefined4 *)0x0) {
      FUN_0040cd70((undefined4 *)local_74);
      local_88 = 0x10;
      pbVar23 = pbVar14;
      goto LAB_0040b21d;
    }
    goto LAB_0040bcf5;
  }
  local_7c = FUN_0040cde0(local_7c,5,0);
  uVar21 = FUN_0040d470((int)puVar10,(int)local_7c);
  if ((int)uVar21 < 1) goto LAB_0040b9b0;
  *pbVar14 = 0x31;
  pbVar23 = pbVar14 + 1;
  FUN_0040cd70(local_7c);
  local_88 = 0x20;
  local_6c = local_78 + 2;
  if ((undefined4 *)local_74 == (undefined4 *)0x0) goto LAB_0040b200;
  goto LAB_0040b57c;
LAB_0040b0d7:
  local_88 = 0x20;
  *pbVar22 = bVar7 + 1;
  local_6c = local_34 + 1;
  goto LAB_0040b200;
LAB_0040c26c:
  local_74._0_4_ = local_98;
LAB_0040baeb:
  if (iVar15 == 0) {
    puVar10 = (undefined4 *)FUN_0040d2f0(puVar10,1);
    uVar21 = FUN_0040d470((int)puVar10,(int)local_7c);
    pbVar22 = pbVar23;
    if ((0 < (int)uVar21) || ((uVar21 == 0 && ((local_94 & 1) != 0)))) goto LAB_0040bb48;
LAB_0040be34:
    local_88 = 0x10;
    if (1 < (int)puVar10[4]) goto LAB_0040b950;
    iVar18 = puVar10[5];
  }
  else {
    if (iVar15 == 2) goto LAB_0040be34;
    pbVar22 = pbVar23;
    if ((1 < (int)puVar10[4]) || (iVar18 = 0, puVar10[5] != 0)) goto LAB_0040bb48;
  }
  local_88 = (uint)(iVar18 != 0) << 4;
  goto LAB_0040b950;
LAB_0040bef6:
  while( true ) {
    uVar21 = FUN_0040d470((int)local_7c,(int)local_98);
    pbVar23 = local_90 + 1;
    if ((int)uVar21 < 1) break;
    *local_90 = (byte)local_94;
    puVar17 = FUN_0040cde0(local_98,10,0);
    if (puVar16 == local_98) {
      puVar16 = puVar17;
    }
    puVar10 = FUN_0040cde0(puVar10,10,0);
    local_94 = FUN_0040a860((int)puVar10,(int)local_7c);
    local_94 = local_94 + 0x30;
    local_98 = puVar17;
    local_90 = pbVar23;
  }
  if (local_94 == 0x39) {
LAB_0040c3ca:
    *local_90 = 0x39;
    pbVar22 = pbVar23;
    local_74._0_4_ = local_98;
LAB_0040bb48:
    do {
      pbVar23 = pbVar22;
      pbVar22 = pbVar23 + -1;
      if (pbVar23[-1] != 0x39) {
        local_88 = 0x20;
        *pbVar22 = pbVar23[-1] + 1;
        goto LAB_0040b950;
      }
    } while (pbVar22 != pbVar14);
    local_6c = local_6c + 1;
    *pbVar14 = 0x31;
    local_88 = 0x20;
  }
  else {
    local_94 = local_94 + 1;
    local_88 = 0x20;
    local_74._0_4_ = local_98;
LAB_0040bf43:
    *local_90 = (byte)local_94;
  }
LAB_0040b950:
  FUN_0040cd70(local_7c);
  if ((undefined4 *)local_74 != (undefined4 *)0x0) {
    if ((puVar16 != (undefined4 *)0x0) && (puVar16 != (undefined4 *)local_74)) {
      FUN_0040cd70(puVar16);
    }
LAB_0040b57c:
    FUN_0040cd70((undefined4 *)local_74);
  }
LAB_0040b200:
  if (pbVar14 < pbVar23) {
    do {
      if (pbVar23[-1] != 0x30) break;
      pbVar23 = pbVar23 + -1;
    } while (pbVar23 != pbVar14);
  }
LAB_0040b21d:
  FUN_0040cd70(puVar10);
  *pbVar23 = 0;
  *param_7 = local_6c;
  if (param_8 != (undefined4 *)0x0) {
    *param_8 = pbVar23;
  }
  *param_4 = *param_4 | local_88;
  return pbVar14;
}


// Function: FUN_0040c9e0

void __cdecl FUN_0040c9e0(int param_1,uint param_2)

{
  uint *puVar1;
  int iVar2;
  sbyte sVar3;
  int iVar4;
  uint uVar5;
  uint *puVar6;
  uint *puVar7;
  uint *puVar8;
  uint *puVar9;
  byte local_20;
  
  iVar2 = *(int *)(param_1 + 0x10);
  iVar4 = (int)param_2 >> 5;
  if (iVar4 < iVar2) {
    puVar1 = (uint *)(param_1 + 0x14);
    puVar6 = puVar1 + iVar2;
    puVar9 = puVar1 + iVar4;
    if ((param_2 & 0x1f) == 0) {
      puVar7 = puVar1;
      if (puVar6 <= puVar9) goto LAB_0040ca03;
      do {
        puVar8 = puVar9 + 1;
        *puVar7 = *puVar9;
        puVar9 = puVar8;
        puVar7 = puVar7 + 1;
      } while (puVar8 < puVar6);
      puVar6 = puVar1 + (iVar2 - iVar4);
    }
    else {
      puVar7 = puVar9 + 1;
      sVar3 = (sbyte)(param_2 & 0x1f);
      local_20 = 0x20 - sVar3;
      uVar5 = *puVar9 >> sVar3;
      puVar9 = puVar1;
      if (puVar7 < puVar6) {
        do {
          puVar8 = puVar7 + 1;
          *puVar9 = uVar5 | *puVar7 << (local_20 & 0x1f);
          uVar5 = *puVar7 >> sVar3;
          puVar7 = puVar8;
          puVar9 = puVar9 + 1;
        } while (puVar8 < puVar6);
        puVar6 = (uint *)(param_1 + 0x10 + (iVar2 - iVar4) * 4);
        *puVar6 = uVar5;
        if (uVar5 == 0) goto LAB_0040cae2;
      }
      else {
        *(uint *)(param_1 + 0x14) = uVar5;
        puVar6 = puVar1;
        if (uVar5 == 0) goto LAB_0040ca03;
      }
      puVar6 = puVar6 + 1;
    }
LAB_0040cae2:
    *(int *)(param_1 + 0x10) = (int)puVar6 - (int)puVar1 >> 2;
    if (puVar6 != puVar1) {
      return;
    }
  }
  else {
LAB_0040ca03:
    *(undefined4 *)(param_1 + 0x10) = 0;
  }
  *(undefined4 *)(param_1 + 0x14) = 0;
  return;
}


// Function: FUN_0040cb20

int __cdecl FUN_0040cb20(int param_1)

{
  uint *puVar1;
  uint uVar2;
  int iVar3;
  uint *puVar4;
  int iVar5;
  
  puVar4 = (uint *)(param_1 + 0x14);
  puVar1 = puVar4 + *(int *)(param_1 + 0x10);
  iVar5 = 0;
  while( true ) {
    if (puVar1 <= puVar4) {
      return iVar5;
    }
    if (*puVar4 != 0) break;
    puVar4 = puVar4 + 1;
    iVar5 = iVar5 + 0x20;
  }
  if (puVar1 <= puVar4) {
    return iVar5;
  }
  iVar3 = 0;
  for (uVar2 = *puVar4; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x80000000) {
    iVar3 = iVar3 + 1;
  }
  return iVar5 + iVar3;
}


// Function: FUN_0040cb80

/* WARNING: Removing unreachable block (ram,0x0040cc43) */
/* WARNING: Removing unreachable block (ram,0x0040cc30) */
/* WARNING: Removing unreachable block (ram,0x0040cc35) */

void FUN_0040cb80(void)

{
  int in_EAX;
  
  if (DAT_00419a08 != 2) {
    if (DAT_00419a08 != 0) {
      if (DAT_00419a08 == 1) {
        do {
          Sleep(1);
        } while (DAT_00419a08 == 1);
        if (DAT_00419a08 == 2) goto LAB_0040cc0b;
      }
      return;
    }
    LOCK();
    DAT_00419a08 = 1;
    UNLOCK();
    InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_00419a20);
    InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_00419a38);
    atexit(FUN_0040cc50);
    DAT_00419a08 = 2;
  }
LAB_0040cc0b:
  EnterCriticalSection((LPCRITICAL_SECTION)(&DAT_00419a20 + (-in_EAX & 0x18)));
  return;
}


// Function: FUN_0040cc50

void FUN_0040cc50(void)

{
  int iVar1;
  
  iVar1 = DAT_00419a08;
  LOCK();
  DAT_00419a08 = 3;
  UNLOCK();
  if (iVar1 != 2) {
    return;
  }
  DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_00419a20);
  DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_00419a38);
  return;
}


// Function: FUN_0040cc90

void __cdecl FUN_0040cc90(int param_1)

{
  int iVar1;
  undefined4 *puVar2;
  byte bVar3;
  uint uVar4;
  
  FUN_0040cb80();
  iVar1 = DAT_00419a08;
  bVar3 = (byte)param_1;
  if (param_1 < 10) {
    puVar2 = *(undefined4 **)(&DAT_004199e0 + param_1 * 4);
    if (puVar2 != (undefined4 *)0x0) {
      *(undefined4 *)(&DAT_004199e0 + param_1 * 4) = *puVar2;
      goto joined_r0x0040cd0f;
    }
    uVar4 = (4 << (bVar3 & 0x1f)) + 0x1b;
    if (0x120 < ((int)(PTR_DAT_00413178 + -0x4190e0) >> 3) + (uVar4 >> 3)) goto LAB_0040cce0;
    puVar2 = (undefined4 *)PTR_DAT_00413178;
    PTR_DAT_00413178 = PTR_DAT_00413178 + (uVar4 & 0xfffffff8);
  }
  else {
LAB_0040cce0:
    puVar2 = malloc((4 << (bVar3 & 0x1f)) + 0x1bU & 0xfffffff8);
    if (puVar2 == (undefined4 *)0x0) {
      return;
    }
  }
  iVar1 = DAT_00419a08;
  puVar2[1] = param_1;
  puVar2[2] = 1 << (bVar3 & 0x1f);
joined_r0x0040cd0f:
  if (iVar1 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00419a20);
  }
  puVar2[4] = 0;
  puVar2[3] = 0;
  return;
}


// Function: FUN_0040cd70

void __cdecl FUN_0040cd70(undefined4 *param_1)

{
  undefined4 uVar1;
  bool bVar2;
  
  if (param_1 != (undefined4 *)0x0) {
    if (9 < (int)param_1[1]) {
      free(param_1);
      return;
    }
    FUN_0040cb80();
    bVar2 = DAT_00419a08 == 2;
    uVar1 = *(undefined4 *)(&DAT_004199e0 + param_1[1] * 4);
    *(undefined4 **)(&DAT_004199e0 + param_1[1] * 4) = param_1;
    *param_1 = uVar1;
    if (bVar2) {
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00419a20);
    }
  }
  return;
}


// Function: FUN_0040cde0

undefined4 * __cdecl FUN_0040cde0(undefined4 *param_1,uint param_2,uint param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  undefined4 *puVar4;
  int iVar5;
  int iVar6;
  
  iVar5 = 0;
  iVar1 = param_1[4];
  iVar6 = (int)param_3 >> 0x1f;
  do {
    uVar2 = (uint)((ulonglong)(uint)param_1[iVar5 + 5] * (ulonglong)param_2);
    iVar3 = uVar2 + param_3;
    param_3 = (int)((ulonglong)(uint)param_1[iVar5 + 5] * (ulonglong)param_2 >> 0x20) +
              ((int)param_2 >> 0x1f) * param_1[iVar5 + 5] + iVar6 + (uint)CARRY4(uVar2,param_3);
    param_1[iVar5 + 5] = iVar3;
    iVar6 = 0;
    iVar5 = iVar5 + 1;
  } while (iVar5 < iVar1);
  puVar4 = param_1;
  if (param_3 != 0) {
    if (iVar1 < (int)param_1[2]) {
      param_1[iVar1 + 5] = param_3;
      param_1[4] = iVar1 + 1;
    }
    else {
      puVar4 = (undefined4 *)FUN_0040cc90(param_1[1] + 1);
      if (puVar4 != (undefined4 *)0x0) {
        memcpy(puVar4 + 3,param_1 + 3,param_1[4] * 4 + 8);
        FUN_0040cd70(param_1);
        puVar4[iVar1 + 5] = param_3;
        puVar4[4] = iVar1 + 1;
      }
    }
  }
  return puVar4;
}


// Function: FUN_0040cef0

void __cdecl FUN_0040cef0(undefined4 param_1)

{
  int iVar1;
  undefined4 *puVar2;
  
  FUN_0040cb80();
  if (DAT_004199e4 == (undefined4 *)0x0) {
    if (((int)(PTR_DAT_00413178 + -0x4190e0) >> 3) + 4U < 0x121) {
      puVar2 = (undefined4 *)PTR_DAT_00413178;
      PTR_DAT_00413178 = PTR_DAT_00413178 + 0x20;
    }
    else {
      puVar2 = malloc(0x20);
      if (puVar2 == (undefined4 *)0x0) {
        return;
      }
    }
    iVar1 = DAT_00419a08;
    puVar2[1] = 1;
    puVar2[2] = 2;
  }
  else {
    puVar2 = DAT_004199e4;
    DAT_004199e4 = (undefined4 *)*DAT_004199e4;
    iVar1 = DAT_00419a08;
  }
  if (iVar1 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00419a20);
  }
  puVar2[3] = 0;
  puVar2[4] = 1;
  puVar2[5] = param_1;
  return;
}


// Function: FUN_0040cfa0

int __cdecl FUN_0040cfa0(int param_1,int param_2)

{
  uint uVar1;
  longlong lVar2;
  int iVar3;
  uint *puVar4;
  uint *puVar5;
  uint *puVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint *puVar10;
  uint *puVar11;
  int iVar12;
  uint *puVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  int local_4c;
  
  iVar3 = param_1;
  iVar12 = *(int *)(param_2 + 0x10);
  local_4c = *(int *)(param_1 + 0x10);
  iVar16 = iVar12;
  if (iVar12 <= local_4c) {
    param_1 = param_2;
    param_2 = iVar3;
    iVar16 = local_4c;
    local_4c = iVar12;
  }
  iVar3 = *(int *)(param_2 + 4);
  iVar12 = iVar16 + local_4c;
  if (*(int *)(param_2 + 8) < iVar12) {
    iVar3 = iVar3 + 1;
  }
  iVar3 = FUN_0040cc90(iVar3);
  if (iVar3 == 0) {
    return 0;
  }
  puVar6 = (uint *)(iVar3 + 0x14);
  puVar13 = puVar6 + iVar12;
  if (puVar6 < puVar13) {
    puVar4 = (uint *)(iVar3 + 0x18);
    *puVar6 = 0;
    if (puVar4 < puVar13) {
      if ((~(uint)puVar6 + (int)puVar13 >> 2 & 1) != 0) {
        *puVar4 = 0;
        puVar4 = (uint *)(iVar3 + 0x1c);
        if (puVar13 <= puVar4) goto LAB_0040d054;
      }
      do {
        *puVar4 = 0;
        puVar5 = puVar4 + 2;
        puVar4[1] = 0;
        puVar4 = puVar5;
      } while (puVar5 < puVar13);
    }
  }
LAB_0040d054:
  puVar4 = (uint *)(param_2 + 0x14) + iVar16;
  puVar13 = (uint *)(param_1 + 0x14);
  puVar5 = puVar13 + local_4c;
  if (puVar13 < puVar5) {
    uVar14 = 0;
    if ((uint *)(param_2 + 0x15) <= puVar4) {
      uVar14 = (int)puVar4 + (-0x15 - param_2) & 0xfffffffc;
    }
    do {
      while( true ) {
        uVar1 = *puVar13;
        puVar13 = puVar13 + 1;
        if (uVar1 == 0) break;
        uVar15 = 0;
        puVar10 = (uint *)(param_2 + 0x14);
        puVar11 = puVar6;
        do {
          lVar2 = (ulonglong)*puVar10 * (ulonglong)uVar1;
          uVar7 = (uint)lVar2;
          puVar10 = puVar10 + 1;
          uVar8 = uVar7 + *puVar11;
          uVar9 = uVar8 + uVar15;
          uVar15 = (int)((ulonglong)lVar2 >> 0x20) + (uint)CARRY4(uVar7,*puVar11) +
                   (uint)CARRY4(uVar8,uVar15);
          *puVar11 = uVar9;
          puVar11 = puVar11 + 1;
        } while (puVar10 < puVar4);
        *(uint *)((int)puVar6 + uVar14 + 4) = uVar15;
        puVar6 = puVar6 + 1;
        if (puVar5 <= puVar13) goto LAB_0040d143;
      }
      puVar6 = puVar6 + 1;
    } while (puVar13 < puVar5);
  }
LAB_0040d143:
  if (0 < iVar12) {
    do {
      if (*(int *)(iVar3 + 0x10 + iVar12 * 4) != 0) break;
      iVar12 = iVar12 + -1;
    } while (iVar12 != 0);
  }
  *(int *)(iVar3 + 0x10) = iVar12;
  return iVar3;
}


// Function: FUN_0040d170

undefined4 * __cdecl FUN_0040d170(undefined4 *param_1,uint param_2)

{
  undefined4 *puVar1;
  uint uVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  uint uVar5;
  
  if (((param_2 & 3) == 0) ||
     (param_1 = FUN_0040cde0(param_1,*(uint *)(&DAT_004156fc + (param_2 & 3) * 4),0),
     param_1 != (undefined4 *)0x0)) {
    uVar5 = (int)param_2 >> 2;
    if (uVar5 != 0) {
      puVar4 = DAT_004190c0;
      if (DAT_004190c0 == (undefined4 *)0x0) {
        FUN_0040cb80();
        puVar4 = DAT_004190c0;
        if (DAT_004190c0 == (undefined4 *)0x0) {
          puVar4 = (undefined4 *)FUN_0040cc90(1);
          if (puVar4 == (undefined4 *)0x0) {
            DAT_004190c0 = (undefined4 *)0x0;
            return (undefined4 *)0x0;
          }
          puVar4[5] = 0x271;
          puVar4[4] = 1;
          DAT_004190c0 = puVar4;
          *puVar4 = 0;
        }
        if (DAT_00419a08 == 2) {
          LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00419a38);
        }
      }
      do {
        puVar1 = puVar4;
        uVar2 = uVar5 & 1;
        uVar5 = (int)uVar5 >> 1;
        if (uVar2 == 0) {
          puVar4 = (undefined4 *)*puVar1;
        }
        else {
          puVar3 = (undefined4 *)FUN_0040cfa0((int)param_1,(int)puVar1);
          if (puVar3 == (undefined4 *)0x0) goto LAB_0040d240;
          FUN_0040cd70(param_1);
          if (uVar5 == 0) {
            return puVar3;
          }
          puVar4 = (undefined4 *)*puVar1;
          param_1 = puVar3;
        }
        if (puVar4 == (undefined4 *)0x0) {
          FUN_0040cb80();
          puVar4 = (undefined4 *)*puVar1;
          if (puVar4 == (undefined4 *)0x0) {
            puVar4 = (undefined4 *)FUN_0040cfa0((int)puVar1,(int)puVar1);
            *puVar1 = puVar4;
            if (puVar4 == (undefined4 *)0x0) goto LAB_0040d240;
            *puVar4 = 0;
          }
          if (DAT_00419a08 == 2) {
            LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_00419a38);
          }
        }
      } while( true );
    }
  }
  else {
LAB_0040d240:
    param_1 = (undefined4 *)0x0;
  }
  return param_1;
}


// Function: FUN_0040d2f0

int __cdecl FUN_0040d2f0(undefined4 *param_1,uint param_2)

{
  sbyte sVar1;
  uint *puVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint *puVar8;
  uint *puVar9;
  uint *puVar10;
  uint *puVar11;
  int local_2c;
  
  iVar4 = param_1[1];
  iVar7 = (int)param_2 >> 5;
  local_2c = param_1[4] + iVar7;
  for (iVar6 = param_1[2]; iVar6 < local_2c + 1; iVar6 = iVar6 * 2) {
    iVar4 = iVar4 + 1;
  }
  iVar4 = FUN_0040cc90(iVar4);
  if (iVar4 != 0) {
    puVar11 = (uint *)(iVar4 + 0x14);
    if (0 < iVar7) {
      puVar10 = (uint *)(iVar4 + 0x14 + iVar7 * 4);
      puVar2 = puVar11;
      if (((int)puVar10 - (int)puVar11 & 4U) == 0) goto LAB_0040d380;
      *(undefined4 *)(iVar4 + 0x14) = 0;
      for (puVar2 = (uint *)(iVar4 + 0x18); puVar2 != puVar10; puVar2 = puVar2 + 2) {
LAB_0040d380:
        *puVar2 = 0;
        puVar2[1] = 0;
      }
      puVar11 = puVar11 + iVar7;
    }
    puVar10 = param_1 + 5;
    puVar2 = puVar10 + param_1[4];
    if ((param_2 & 0x1f) == 0) {
      do {
        puVar9 = puVar11 + 1;
        puVar8 = puVar10 + 1;
        *puVar11 = *puVar10;
        if (puVar2 <= puVar8) break;
        puVar11 = puVar11 + 2;
        puVar10 = puVar10 + 2;
        *puVar9 = *puVar8;
      } while (puVar10 < puVar2);
    }
    else {
      sVar1 = (sbyte)(param_2 & 0x1f);
      uVar3 = 0;
      puVar8 = puVar11;
      do {
        puVar9 = puVar10 + 1;
        *puVar8 = uVar3 | *puVar10 << sVar1;
        uVar3 = *puVar10 >> (0x20U - sVar1 & 0x1f);
        puVar8 = puVar8 + 1;
        puVar10 = puVar9;
      } while (puVar9 < puVar2);
      uVar5 = (int)puVar2 + (-0x15 - (int)param_1) & 0xfffffffc;
      if (puVar2 < (uint *)((int)param_1 + 0x15)) {
        uVar5 = 0;
      }
      iVar6 = local_2c + 1;
      if (uVar3 == 0) {
        iVar6 = local_2c;
      }
      *(uint *)((int)puVar11 + uVar5 + 4) = uVar3;
      local_2c = iVar6;
    }
    *(int *)(iVar4 + 0x10) = local_2c;
    FUN_0040cd70(param_1);
  }
  return iVar4;
}


// Function: FUN_0040d470

uint __cdecl FUN_0040d470(int param_1,int param_2)

{
  int iVar1;
  uint *puVar2;
  uint *puVar3;
  uint uVar4;
  
  iVar1 = *(int *)(param_2 + 0x10);
  uVar4 = *(int *)(param_1 + 0x10) - iVar1;
  if (uVar4 == 0) {
    puVar2 = (uint *)(param_1 + 0x14) + iVar1;
    puVar3 = (uint *)(param_2 + 0x14 + iVar1 * 4);
    do {
      puVar2 = puVar2 + -1;
      puVar3 = puVar3 + -1;
      if (*puVar2 != *puVar3) {
        return -(uint)(*puVar2 < *puVar3) | 1;
      }
    } while ((uint *)(param_1 + 0x14) < puVar2);
  }
  return uVar4;
}


// Function: FUN_0040d4c0

int __cdecl FUN_0040d4c0(int param_1,int param_2)

{
  int *piVar1;
  uint *puVar2;
  uint *puVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  uint *puVar7;
  uint *puVar9;
  int iVar10;
  int *piVar11;
  uint *puVar12;
  undefined4 uVar13;
  uint uVar14;
  int local_30;
  int local_2c;
  uint *puVar8;
  
  iVar6 = param_1;
  iVar5 = *(int *)(param_2 + 0x10);
  iVar10 = param_2;
  if (*(int *)(param_1 + 0x10) == iVar5) {
    puVar2 = (uint *)(param_1 + 0x14U) + iVar5;
    puVar9 = (uint *)(param_2 + 0x14 + iVar5 * 4);
    do {
      puVar2 = puVar2 + -1;
      puVar9 = puVar9 + -1;
      if (*puVar2 != *puVar9) {
        if (*puVar2 < *puVar9) {
          uVar13 = 1;
        }
        else {
          uVar13 = 0;
          iVar10 = iVar6;
          param_1 = param_2;
        }
        goto LAB_0040d51f;
      }
    } while ((uint *)(param_1 + 0x14U) < puVar2);
    local_30 = FUN_0040cc90(0);
    if (local_30 != 0) {
      *(undefined4 *)(local_30 + 0x10) = 1;
      *(undefined4 *)(local_30 + 0x14) = 0;
      return local_30;
    }
  }
  else {
    uVar13 = 1;
    if (-1 < *(int *)(param_1 + 0x10) - iVar5) {
      uVar13 = 0;
      param_1 = param_2;
      iVar10 = iVar6;
    }
LAB_0040d51f:
    local_30 = FUN_0040cc90(*(int *)(iVar10 + 4));
    if (local_30 != 0) {
      *(undefined4 *)(local_30 + 0xc) = uVar13;
      local_2c = *(int *)(iVar10 + 0x10);
      puVar2 = (uint *)(iVar10 + 0x14);
      puVar3 = puVar2 + local_2c;
      puVar9 = (uint *)(param_1 + 0x14) + *(int *)(param_1 + 0x10);
      piVar1 = (int *)(local_30 + 0x14);
      uVar14 = 0;
      puVar7 = (uint *)(param_1 + 0x14);
      piVar11 = piVar1;
      puVar12 = puVar2;
      do {
        puVar8 = puVar7 + 1;
        uVar4 = *puVar12 - *puVar7;
        iVar5 = uVar4 - uVar14;
        uVar14 = -(uint)(uVar4 < uVar14) - (uint)(*puVar12 < *puVar7) & 1;
        *piVar11 = iVar5;
        puVar7 = puVar8;
        piVar11 = piVar11 + 1;
        puVar12 = puVar12 + 1;
      } while (puVar8 < puVar9);
      uVar4 = (int)puVar9 + (-0x15 - param_1) & 0xfffffffc;
      if (puVar9 < (uint *)(param_1 + 0x15)) {
        uVar4 = 0;
      }
      iVar6 = uVar4 + (int)piVar1;
      puVar9 = (uint *)(iVar10 + 0x18 + uVar4);
      puVar7 = puVar9;
      if (puVar9 < puVar3) {
        do {
          puVar12 = puVar7 + 1;
          iVar5 = *puVar7 - uVar14;
          uVar14 = -(uint)(*puVar7 < uVar14) & 1;
          *(int *)((int)puVar7 + ((int)piVar1 - (int)puVar2)) = iVar5;
          puVar7 = puVar12;
        } while (puVar12 < puVar3);
        iVar6 = ((int)puVar3 + (-1 - (int)puVar9) & 0xfffffffcU) + iVar6 + 4;
      }
      if (iVar5 == 0) {
        iVar5 = local_2c * -4;
        do {
          local_2c = local_2c + -1;
        } while (*(int *)(iVar6 + iVar5 + local_2c * 4) == 0);
      }
      *(int *)(local_30 + 0x10) = local_2c;
    }
  }
  return local_30;
}


// Function: FUN_0040d730

float10 __cdecl FUN_0040d730(int param_1,int *param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  
  uVar1 = param_1 + 0x14;
  iVar2 = uVar1 + *(int *)(param_1 + 0x10) * 4;
  uVar6 = *(uint *)(iVar2 + -4);
  uVar3 = 0x1f;
  if (uVar6 != 0) {
    for (; uVar6 >> uVar3 == 0; uVar3 = uVar3 - 1) {
    }
  }
  uVar3 = uVar3 ^ 0x1f;
  *param_2 = 0x20 - uVar3;
  if (10 < (int)uVar3) {
    bVar5 = (byte)(uVar3 - 0xb);
    if (uVar1 < iVar2 - 4U) {
      uVar4 = *(uint *)(iVar2 + -8);
      if (uVar3 - 0xb != 0) {
        uVar6 = uVar6 << (bVar5 & 0x1f) | uVar4 >> (0x20 - bVar5 & 0x1f);
        uVar4 = uVar4 << (bVar5 & 0x1f);
        if (uVar1 < iVar2 - 8U) {
          return (float10)(double)(CONCAT44(uVar6,uVar4 | *(uint *)(iVar2 + -0xc) >>
                                                          (0x20 - bVar5 & 0x1f)) |
                                  0x3ff0000000000000);
        }
      }
    }
    else {
      if (uVar3 != 0xb) {
        return (float10)(double)((ulonglong)(uVar6 << (bVar5 & 0x1f)) << 0x20 | 0x3ff0000000000000);
      }
      uVar4 = 0;
    }
    return (float10)(double)(CONCAT44(uVar6,uVar4) | 0x3ff0000000000000);
  }
  bVar5 = 0xb - (char)uVar3;
  uVar4 = 0;
  if (uVar1 < iVar2 - 4U) {
    uVar4 = *(uint *)(iVar2 + -8) >> (bVar5 & 0x1f);
  }
  return (float10)(double)(CONCAT44(uVar6 >> (bVar5 & 0x1f),
                                    uVar6 << ((char)uVar3 + 0x15U & 0x1f) | uVar4) |
                          0x3ff0000000000000);
}


// Function: FUN_0040d870

int __cdecl FUN_0040d870(ulonglong param_1,int *param_2,int *param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  byte bVar5;
  int iVar6;
  undefined4 uVar7;
  uint uVar8;
  uint local_24;
  uint uStack_20;
  
  iVar1 = FUN_0040cc90(1);
  if (iVar1 == 0) {
    return 0;
  }
  uStack_20 = (uint)(param_1 >> 0x20);
  local_24 = (uint)param_1;
  uVar2 = uStack_20 & 0xfffff;
  uVar8 = uStack_20 >> 0x14 & 0x7ff;
  if (uVar8 != 0) {
    uVar2 = uVar2 | 0x100000;
    if (local_24 == 0) {
      *(undefined4 *)(iVar1 + 0x10) = 1;
      iVar3 = 0;
      for (uVar4 = uVar2; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        iVar3 = iVar3 + 1;
      }
      iVar6 = iVar3 + 0x20;
      *(uint *)(iVar1 + 0x14) = uVar2 >> ((byte)iVar3 & 0x1f);
      iVar3 = 0x35 - iVar6;
    }
    else {
      iVar6 = 0;
      for (uVar4 = local_24; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        iVar6 = iVar6 + 1;
      }
      if (iVar6 == 0) {
        *(uint *)(iVar1 + 0x18) = uVar2;
        iVar3 = 0x35;
        *(uint *)(iVar1 + 0x14) = local_24;
        *(undefined4 *)(iVar1 + 0x10) = 2;
      }
      else {
        bVar5 = (byte)iVar6;
        uVar4 = uVar2 >> (bVar5 & 0x1f);
        *(uint *)(iVar1 + 0x18) = uVar4;
        *(uint *)(iVar1 + 0x14) = local_24 >> (bVar5 & 0x1f) | uVar2 << (0x20 - bVar5 & 0x1f);
        iVar3 = 0x35 - iVar6;
        *(uint *)(iVar1 + 0x10) = 2 - (uint)(uVar4 == 0);
      }
    }
    *param_2 = (uVar8 - 0x433) + iVar6;
    *param_3 = iVar3;
    return iVar1;
  }
  if (local_24 == 0) {
    *(undefined4 *)(iVar1 + 0x10) = 1;
    iVar3 = 0x20;
    iVar6 = 0;
    for (uVar8 = uVar2; (uVar8 & 1) == 0; uVar8 = uVar8 >> 1 | 0x80000000) {
      iVar6 = iVar6 + 1;
    }
    uVar2 = uVar2 >> ((byte)iVar6 & 0x1f);
    iVar6 = iVar6 + -0x412;
    *(uint *)(iVar1 + 0x14) = uVar2;
    goto LAB_0040d919;
  }
  iVar6 = 0;
  for (uVar8 = local_24; (uVar8 & 1) == 0; uVar8 = uVar8 >> 1 | 0x80000000) {
    iVar6 = iVar6 + 1;
  }
  if (iVar6 == 0) {
    *(uint *)(iVar1 + 0x14) = local_24;
    *(uint *)(iVar1 + 0x18) = uVar2;
    if ((param_1 & 0xfffff00000000) != 0) {
      *(undefined4 *)(iVar1 + 0x10) = 2;
      iVar3 = 0x40;
      iVar6 = -0x432;
      goto LAB_0040d919;
    }
LAB_0040d95c:
    uVar7 = 1;
    iVar3 = 1;
  }
  else {
    bVar5 = (byte)iVar6;
    uVar8 = uVar2 >> (bVar5 & 0x1f);
    *(uint *)(iVar1 + 0x18) = uVar8;
    *(uint *)(iVar1 + 0x14) = uVar2 << (0x20 - bVar5 & 0x1f) | local_24 >> (bVar5 & 0x1f);
    if (uVar8 == 0) goto LAB_0040d95c;
    uVar7 = 2;
    iVar3 = 2;
  }
  *(undefined4 *)(iVar1 + 0x10) = uVar7;
  iVar6 = iVar6 + -0x432;
  uVar2 = *(uint *)(iVar1 + 0x10 + iVar3 * 4);
  iVar3 = iVar3 << 5;
LAB_0040d919:
  uVar8 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> uVar8 == 0; uVar8 = uVar8 - 1) {
    }
  }
  *param_2 = iVar6;
  *param_3 = iVar3 - (uVar8 ^ 0x1f);
  return iVar1;
}


// Function: FUN_0040da80

undefined4 * __cdecl FUN_0040da80(undefined4 *param_1)

{
  int *piVar1;
  int *piVar2;
  undefined4 *puVar3;
  int iVar4;
  
  iVar4 = param_1[4];
  piVar2 = param_1 + 5;
  do {
    if (*piVar2 != -1) {
      *piVar2 = *piVar2 + 1;
      return param_1;
    }
    piVar1 = piVar2 + 1;
    *piVar2 = 0;
    piVar2 = piVar1;
  } while (piVar1 < param_1 + 5 + iVar4);
  puVar3 = param_1;
  if ((int)param_1[2] <= iVar4) {
    puVar3 = (undefined4 *)FUN_0040cc90(param_1[1] + 1);
    memcpy(puVar3 + 3,param_1 + 3,param_1[4] * 4 + 8);
    FUN_0040cd70(param_1);
    iVar4 = puVar3[4];
  }
  puVar3[4] = iVar4 + 1;
  puVar3[iVar4 + 5] = 1;
  return puVar3;
}


// Function: FUN_0040db30

undefined4 __fastcall
FUN_0040db30(undefined4 *param_1,uint *param_2,ulonglong param_3,int param_4,int param_5,
            uint *param_6)

{
  uint uVar1;
  uint uVar2;
  uint *in_EAX;
  undefined4 *puVar3;
  int *piVar4;
  uint uVar5;
  uint uVar6;
  undefined4 uVar7;
  bool bVar8;
  uint local_38;
  uint local_34;
  uint local_24;
  uint local_20 [4];
  
  puVar3 = (undefined4 *)FUN_0040d870(param_3,(int *)local_20,(int *)&local_24);
  uVar2 = *in_EAX;
  uVar6 = local_24 - uVar2;
  local_20[0] = local_20[0] + uVar6;
  if ((int)uVar6 < 1) {
    uVar7 = 0;
    if (param_4 == 0) goto LAB_0040dc3c;
    if (uVar6 != 0) {
      uVar5 = uVar2 - local_24;
      local_24 = uVar6;
      puVar3 = (undefined4 *)FUN_0040d2f0(puVar3,uVar5);
      uVar6 = local_24;
    }
    local_24 = uVar6;
    local_38 = 0;
    local_34 = 0;
  }
  else {
    if (uVar2 == 0x35) {
      uVar7 = 0;
      if ((param_4 == 0) || (in_EAX[3] != 1)) goto LAB_0040dc3c;
LAB_0040dd90:
      local_24 = uVar6;
      local_38 = FUN_004115a0((int)puVar3,uVar6);
      FUN_0040c9e0((int)puVar3,local_24);
    }
    else {
      if (param_5 == 1) goto LAB_0040dd90;
      if (param_5 == 2) {
        local_24 = uVar6;
        local_38 = FUN_004115a0((int)puVar3,uVar6);
        FUN_0040c9e0((int)puVar3,local_24);
LAB_0040dbbe:
        puVar3 = FUN_0040da80(puVar3);
        uVar6 = 0;
        if ((uVar2 & 0x1f) != 0) {
          uVar6 = 0x20 - (uVar2 & 0x1f);
        }
        uVar5 = 0x1f;
        if (puVar3[puVar3[4] + 4] != 0) {
          for (; (uint)puVar3[puVar3[4] + 4] >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        if ((uVar5 ^ 0x1f) == uVar6) {
          local_34 = 0x20;
        }
        else {
          if (local_38 == 0) {
            local_38 = puVar3[5] & 1;
          }
          FUN_0040c9e0((int)puVar3,1);
          local_34 = 0x20;
          local_20[0] = local_20[0] + 1;
        }
        goto LAB_0040dc71;
      }
      uVar5 = uVar6 - 1;
      if (uVar5 == 0) {
        uVar7 = 0;
        if (param_4 == 0) goto LAB_0040dc3c;
        bVar8 = (bool)(*(byte *)(puVar3 + 5) >> 1 & 1);
      }
      else {
        bVar8 = ((uint)puVar3[((int)uVar5 >> 5) + 5] >> (uVar5 & 0x1f) & 1) != 0;
      }
      local_24 = uVar6;
      local_38 = FUN_004115a0((int)puVar3,uVar6);
      FUN_0040c9e0((int)puVar3,local_24);
      if (bVar8 != false) goto LAB_0040dbbe;
    }
    local_34 = (uint)(local_38 != 0) << 4;
  }
LAB_0040dc71:
  uVar6 = in_EAX[1];
  if ((int)local_20[0] < (int)uVar6) {
    uVar5 = uVar6 - local_20[0];
    local_20[0] = uVar6;
    if (((int)uVar2 < (int)uVar5) || (in_EAX[4] != 0)) {
      puVar3[4] = 0;
      *param_6 = 0x50;
      uVar6 = 0;
    }
    else {
      uVar1 = uVar5 - 1;
      if ((uVar5 != 1) && (local_38 == 0)) {
        local_38 = FUN_004115a0((int)puVar3,uVar1);
      }
      uVar7 = 0;
      uVar6 = local_24;
      if (local_38 == 0 && param_4 == 0) goto LAB_0040dc3c;
      uVar6 = puVar3[((int)uVar1 >> 5) + 5];
      FUN_0040c9e0((int)puVar3,uVar5);
      *param_6 = 2;
      if ((1 << ((byte)uVar1 & 0x1f) & uVar6) == 0) {
        uVar6 = 0x50;
        if (local_38 == 0) {
          uVar6 = local_34;
        }
      }
      else {
        puVar3 = FUN_0040da80(puVar3);
        uVar6 = 0x60;
      }
    }
  }
  else {
    uVar6 = local_34;
    if ((int)in_EAX[2] < (int)local_20[0]) {
      local_20[0] = in_EAX[2] + 1;
      *param_6 = 0xa3;
      piVar4 = _errno();
      *piVar4 = 0x22;
      puVar3[4] = 0;
      uVar6 = 0;
    }
  }
  uVar7 = 1;
  *param_2 = local_20[0];
  FUN_00411500(param_1,uVar2,(int)puVar3);
  *param_6 = *param_6 | uVar6;
  uVar6 = local_24;
LAB_0040dc3c:
  local_24 = uVar6;
  FUN_0040cd70(puVar3);
  return uVar7;
}


// Function: FUN_0040dec0

void __cdecl FUN_0040dec0(int param_1)

{
  int iVar1;
  int *piVar2;
  int *piVar3;
  
  iVar1 = *(int *)(param_1 + 0x10);
  piVar3 = (int *)(param_1 + 0x14);
  do {
    if (*piVar3 != 0) {
      *piVar3 = *piVar3 + -1;
      return;
    }
    piVar2 = piVar3 + 1;
    *piVar3 = -1;
    piVar3 = piVar2;
  } while (piVar2 < (int *)(param_1 + 0x14) + iVar1);
  return;
}


// Function: FUN_0040df10

undefined4 * __cdecl FUN_0040df10(undefined4 *param_1,uint param_2)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  uint uVar3;
  undefined4 *puVar4;
  int iVar5;
  undefined4 *puVar6;
  uint uVar7;
  
  iVar5 = (int)(param_2 + 0x1f) >> 5;
  if ((int)param_1[1] < iVar5) {
    FUN_0040cd70(param_1);
    param_1 = (undefined4 *)FUN_0040cc90(iVar5);
  }
  iVar5 = (int)param_2 >> 5;
  uVar7 = param_2 & 0x1f;
  if (uVar7 == 0) {
    param_1[4] = iVar5;
    puVar4 = param_1 + 5 + iVar5;
    if (puVar4 <= param_1 + 5) {
      return param_1;
    }
  }
  else {
    puVar6 = param_1 + 5;
    puVar4 = puVar6 + iVar5 + 1;
    param_1[4] = iVar5 + 1;
    if (puVar4 <= puVar6) goto LAB_0040dfb1;
  }
  puVar6 = param_1 + 5;
  *puVar6 = 0xffffffff;
  if (param_1 + 6 < puVar4) {
    puVar1 = param_1 + 6;
    if ((~(uint)puVar6 + (int)puVar4 >> 2 & 1) != 0) {
      puVar1 = param_1 + 7;
      param_1[6] = 0xffffffff;
      if (puVar4 <= puVar1) goto LAB_0040df94;
    }
    do {
      *puVar1 = 0xffffffff;
      puVar2 = puVar1 + 2;
      puVar1[1] = 0xffffffff;
      puVar1 = puVar2;
    } while (puVar2 < puVar4);
  }
LAB_0040df94:
  if (uVar7 == 0) {
    return param_1;
  }
  uVar3 = (int)puVar4 + (-1 - (int)puVar6) & 0xfffffffc;
  if (puVar4 < (undefined4 *)((int)param_1 + 0x15)) {
    uVar3 = 0;
  }
  puVar6 = (undefined4 *)((int)param_1 + uVar3 + 0x18);
LAB_0040dfb1:
  puVar6[-1] = (uint)puVar6[-1] >> (0x20U - (char)uVar7 & 0x1f);
  return param_1;
}


// Function: FUN_0040e000

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint __cdecl FUN_0040e000(byte *param_1,int *param_2,uint *param_3,uint *param_4,uint *param_5)

{
  byte *pbVar1;
  double dVar2;
  uint uVar3;
  bool bVar4;
  bool bVar5;
  bool bVar6;
  ulonglong uVar7;
  undefined4 *puVar8;
  lconv *plVar9;
  size_t sVar10;
  uint uVar11;
  byte *pbVar12;
  byte *pbVar13;
  undefined4 *puVar14;
  undefined4 *puVar15;
  undefined4 *puVar16;
  undefined4 *puVar17;
  uint uVar18;
  undefined4 *puVar19;
  int *piVar20;
  uint *puVar21;
  uint *puVar22;
  uint *puVar23;
  uint uVar24;
  byte bVar25;
  int iVar26;
  int iVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  byte *pbVar31;
  byte *pbVar32;
  int iVar33;
  uint uVar34;
  float10 fVar35;
  undefined8 local_b4;
  undefined8 local_ac;
  undefined4 *local_a0;
  uint local_9c;
  uint local_94;
  double local_8c;
  byte *local_84;
  byte *local_80;
  double local_7c;
  uint local_6c;
  uint local_68;
  uint local_54;
  uint local_50;
  uint local_4c;
  uint local_44;
  uint local_38;
  int local_34;
  uint local_30;
  uint local_2c;
  uint local_28;
  byte *local_24;
  undefined4 *local_20 [4];
  
  plVar9 = localeconv();
  pbVar31 = (byte *)plVar9->decimal_point;
  sVar10 = strlen((char *)pbVar31);
  local_30 = 0;
  local_20[0] = (undefined4 *)0x0;
  uVar3 = *param_3;
  pbVar12 = param_1;
LAB_0040e047:
  bVar25 = *pbVar12;
  switch(bVar25) {
  case 0:
switchD_0040e05b_caseD_0:
    if (param_2 != (int *)0x0) {
      *param_2 = (int)param_1;
    }
    return 6;
  default:
    local_6c = 0;
    local_24 = pbVar12;
    goto LAB_0040e070;
  case 9:
  case 10:
  case 0xb:
  case 0xc:
  case 0xd:
  case 0x20:
    goto switchD_0040e05b_caseD_9;
  case 0x2b:
    local_6c = 0;
    break;
  case 0x2d:
    local_6c = 1;
  }
  local_24 = pbVar12 + 1;
  bVar25 = pbVar12[1];
  if (bVar25 != 0) {
LAB_0040e070:
    bVar6 = false;
    if (bVar25 != 0x30) goto LAB_0040e081;
    if ((local_24[1] & 0xdf) != 0x58) goto LAB_0040e320;
    local_30 = FUN_00410280((int *)&local_24,param_3,param_4,(int *)local_20,local_6c);
    if (local_30 != 6) goto LAB_0040e557;
    local_24 = param_1;
    if (param_2 != (int *)0x0) {
      *param_2 = (int)param_1;
    }
    goto LAB_0040e582;
  }
  goto switchD_0040e05b_caseD_0;
switchD_0040e05b_caseD_9:
  pbVar12 = pbVar12 + 1;
  goto LAB_0040e047;
LAB_0040e320:
  do {
    local_24 = local_24 + 1;
    bVar25 = *local_24;
  } while (bVar25 == 0x30);
  if (bVar25 == 0) goto LAB_0040e557;
  bVar6 = true;
LAB_0040e081:
  pbVar12 = local_24;
  local_44 = param_3[4];
  uVar11 = (uint)(char)bVar25;
  if (uVar11 - 0x30 < 10) {
    uVar29 = 0;
    local_9c = 0;
    local_84 = (byte *)0x0;
    do {
      if ((int)local_84 < 9) {
        local_9c = (uVar11 - 0x30) + local_9c * 10;
      }
      else if ((int)local_84 < 0x10) {
        uVar29 = (uVar11 - 0x30) + uVar29 * 10;
      }
      local_84 = local_84 + 1;
      pbVar32 = local_24 + (int)local_84;
      bVar25 = local_24[(int)local_84];
      uVar11 = (uint)(char)bVar25;
    } while (uVar11 - 0x30 < 10);
    local_24 = pbVar32;
    if (*pbVar31 == bVar25) {
      bVar25 = pbVar31[1];
      if (bVar25 != 0) goto LAB_0040e5d4;
      local_24 = pbVar32 + 1;
      uVar11 = (uint)(char)pbVar32[1];
      goto LAB_0040eec1;
    }
    pbVar31 = local_84;
    if ((bVar25 & 0xdf) != 0x45) goto LAB_0040e15c;
    pbVar32 = (byte *)0x0;
    local_80 = (byte *)0x0;
    bVar4 = false;
    goto LAB_0040e366;
  }
  if (*pbVar31 == bVar25) {
    bVar25 = pbVar31[1];
    if (bVar25 != 0) {
      local_9c = 0;
      local_84 = (byte *)0x0;
      uVar29 = 0;
LAB_0040e5d4:
      iVar26 = 1;
LAB_0040e5ef:
      if (local_24[iVar26] == bVar25) goto LAB_0040e5e0;
      local_80 = (byte *)0x0;
      pbVar32 = (byte *)0x0;
      bVar4 = false;
      pbVar31 = local_84;
LAB_0040e608:
      if ((uVar11 & 0xffffffdf) == 0x45) goto LAB_0040e616;
      uVar24 = 0;
      goto LAB_0040e410;
    }
    pbVar31 = local_24 + 1;
    uVar11 = (uint)(char)local_24[1];
    local_9c = 0;
    uVar29 = 0;
    goto LAB_0040ec65;
  }
  if ((bVar25 & 0xdf) == 0x45) {
    uVar29 = 0;
    local_84 = (byte *)0x0;
    pbVar32 = (byte *)0x0;
    pbVar31 = (byte *)0x0;
    local_9c = 0;
    local_80 = (byte *)0x0;
    bVar4 = false;
LAB_0040e616:
    pbVar13 = (byte *)((uint)pbVar31 | (uint)pbVar32);
    goto LAB_0040e61a;
  }
  if (bVar6) goto LAB_0040e557;
LAB_0040e434:
  if (uVar11 == 0x69) {
LAB_0040fab1:
    iVar26 = FUN_00411490(&local_24,"nf");
    if (iVar26 != 0) {
      local_24 = local_24 + -1;
      iVar26 = FUN_00411490(&local_24,"inity");
      if (iVar26 == 0) {
        local_24 = local_24 + 1;
      }
      local_30 = 3;
LAB_0040e4d5:
      *param_4 = param_3[2] + 1;
      goto LAB_0040e557;
    }
  }
  else if ((int)uVar11 < 0x6a) {
    if (uVar11 == 0x49) goto LAB_0040fab1;
    if (uVar11 == 0x4e) goto LAB_0040e455;
  }
  else if (uVar11 == 0x6e) {
LAB_0040e455:
    iVar26 = FUN_00411490(&local_24,"an");
    if (iVar26 != 0) {
      local_30 = 4;
      *param_4 = param_3[2] + 1;
      if (*local_24 != 0x28) goto LAB_0040e557;
      local_30 = FUN_00410ec0(&local_24,param_3,param_5);
      goto LAB_0040e4d5;
    }
  }
LAB_0040e624:
  local_24 = param_1;
  local_30 = 6;
  goto LAB_0040e557;
LAB_0040e5e0:
  iVar26 = iVar26 + 1;
  bVar25 = pbVar31[iVar26];
  if (bVar25 == 0) goto LAB_0040ec50;
  goto LAB_0040e5ef;
LAB_0040ec50:
  pbVar31 = local_24 + iVar26;
  uVar11 = (uint)(char)*pbVar31;
  local_24 = pbVar31;
  if (local_84 == (byte *)0x0) {
LAB_0040ec65:
    local_24 = pbVar31;
    if (uVar11 == 0x30) {
      do {
        pbVar13 = local_24;
        local_24 = pbVar13 + 1;
        uVar11 = (uint)(char)*local_24;
      } while (uVar11 == 0x30);
      pbVar13 = pbVar13 + (1 - (int)pbVar31);
    }
    else {
      pbVar13 = (byte *)0x0;
    }
    if (uVar11 - 0x31 < 9) {
      uVar24 = uVar11 - 0x30;
      local_84 = (byte *)0x0;
      pbVar31 = (byte *)0x1;
      local_80 = pbVar13 + 1;
      pbVar12 = local_24;
      do {
        local_9c = uVar24 + local_9c * 10;
        pbVar13 = local_24;
        pbVar1 = (byte *)0x0;
LAB_0040eeed:
        while( true ) {
          do {
            pbVar32 = pbVar1;
            local_24 = pbVar13 + 1;
            uVar11 = (uint)(char)pbVar13[1];
            uVar24 = uVar11 - 0x30;
            if (9 < uVar24) {
              bVar4 = true;
              goto LAB_0040e608;
            }
            pbVar1 = pbVar32 + 1;
            pbVar13 = local_24;
          } while (uVar24 == 0);
          local_80 = local_80 + (int)pbVar1;
          pbVar13 = pbVar31;
          if (pbVar1 != (byte *)0x1) {
            pbVar13 = pbVar32 + (int)pbVar31;
            do {
              pbVar32 = pbVar31 + 1;
              if ((int)pbVar31 < 9) {
                local_9c = local_9c * 10;
              }
              else if ((int)pbVar32 < 0x11) {
                uVar29 = uVar29 * 10;
              }
              pbVar31 = pbVar32;
            } while (pbVar13 != pbVar32);
          }
LAB_0040fe41:
          pbVar31 = pbVar13 + 1;
          if ((int)pbVar13 < 9) break;
          pbVar13 = local_24;
          pbVar1 = (byte *)0x0;
          if ((int)pbVar31 < 0x11) {
            uVar29 = uVar24 + uVar29 * 10;
          }
        }
      } while( true );
    }
    if ((uVar11 & 0xffffffdf) == 0x45) {
      local_80 = (byte *)0x0;
      local_84 = (byte *)0x0;
      pbVar31 = (byte *)0x0;
      bVar4 = true;
      pbVar32 = pbVar13;
LAB_0040e61a:
      if (pbVar13 != (byte *)0x0 || bVar6) goto LAB_0040e366;
    }
    else if (bVar6 || pbVar13 != (byte *)0x0) goto LAB_0040e557;
    goto LAB_0040e624;
  }
LAB_0040eec1:
  uVar24 = uVar11 - 0x30;
  pbVar31 = local_84;
  if (uVar24 < 10) {
    if (uVar24 == 0) {
      local_80 = (byte *)0x0;
      pbVar13 = local_24;
      pbVar1 = (byte *)0x1;
      goto LAB_0040eeed;
    }
    local_80 = (byte *)0x1;
    pbVar13 = local_84;
    goto LAB_0040fe41;
  }
  if ((uVar11 & 0xffffffdf) == 0x45) {
    pbVar32 = (byte *)0x0;
    local_80 = (byte *)0x0;
    bVar4 = true;
LAB_0040e366:
    pbVar13 = local_24;
    param_1 = local_24;
    bVar25 = local_24[1];
    if (bVar25 == 0x2b) {
      bVar5 = false;
LAB_0040e3a1:
      bVar25 = local_24[2];
      local_24 = local_24 + 2;
    }
    else {
      if (bVar25 == 0x2d) {
        bVar5 = true;
        goto LAB_0040e3a1;
      }
      bVar5 = false;
      local_24 = local_24 + 1;
    }
    uVar11 = (uint)(char)bVar25;
    uVar24 = uVar11 - 0x30;
    if (uVar24 < 10) {
      if (uVar11 == 0x30) {
        do {
          local_24 = local_24 + 1;
          uVar11 = (uint)(char)*local_24;
        } while (uVar11 == 0x30);
        uVar24 = 0;
        if (8 < uVar11 - 0x31) goto LAB_0040e410;
        uVar24 = uVar11 - 0x30;
      }
      uVar11 = (uint)(char)local_24[1];
      pbVar13 = local_24 + 1;
      if (uVar11 - 0x30 < 10) {
        pbVar1 = local_24 + 2;
        do {
          pbVar13 = pbVar1;
          uVar24 = (uVar11 - 0x30) + uVar24 * 10;
          uVar11 = (uint)(char)*pbVar13;
          pbVar1 = pbVar13 + 1;
        } while (uVar11 - 0x30 < 10);
        local_8c._0_4_ = 19999;
        iVar26 = (int)pbVar13 - (int)local_24;
        local_24 = pbVar13;
        if (iVar26 < 9) goto LAB_0040fc05;
      }
      else {
LAB_0040fc05:
        local_24 = pbVar13;
        local_8c._0_4_ = 19999;
        if ((int)uVar24 < 20000) {
          local_8c._0_4_ = uVar24;
        }
      }
      uVar24 = -local_8c._0_4_;
      if (!bVar5) {
        uVar24 = local_8c._0_4_;
      }
    }
    else {
      local_24 = pbVar13;
      uVar24 = 0;
    }
LAB_0040e410:
    if (pbVar31 == (byte *)0x0) {
      if (bVar6 || pbVar32 != (byte *)0x0) goto LAB_0040e557;
      if (!bVar4) goto LAB_0040e434;
      goto LAB_0040e624;
    }
    local_68 = uVar24 - (int)local_80;
    uVar11 = param_3[3] & 3;
    if (uVar11 != 2) goto LAB_0040e19d;
    local_54 = 2 - local_6c;
    local_8c._0_4_ = uVar24;
LAB_0040e1bf:
    if (local_84 == (byte *)0x0) {
      local_84 = pbVar31;
    }
  }
  else {
LAB_0040e15c:
    uVar11 = param_3[3] & 3;
    local_84 = pbVar31;
    if (uVar11 != 2) {
      local_80 = (byte *)0x0;
      local_68 = 0;
      uVar24 = 0;
LAB_0040e19d:
      local_54 = local_6c + 1;
      local_8c._0_4_ = uVar24;
      if (uVar11 != 3) {
        local_54 = (uint)(uVar11 == 0);
      }
      goto LAB_0040e1bf;
    }
    local_80 = (byte *)0x0;
    local_54 = 2 - local_6c;
    local_68 = 0;
    local_8c._0_4_ = 0;
  }
  local_30 = 1;
  pbVar32 = (byte *)0x11;
  if ((int)pbVar31 < 0x12) {
    pbVar32 = pbVar31;
  }
  local_b4 = (double)(ulonglong)local_9c;
  local_b4 = (double)(longlong)local_b4;
  if (9 < (int)pbVar31) {
    local_b4 = (double)uVar29 + *(double *)("INFINITY" + (int)pbVar32 * 8 + 2) * local_b4;
  }
  uVar11 = local_68;
  if ((0x35 < (int)uVar3) || (0xf < (int)pbVar31)) goto LAB_0040e654;
  if (local_68 == 0) {
    uVar11 = 1;
LAB_0040e2db:
    iVar26 = FUN_0040db30(param_5,param_4,(ulonglong)local_b4,uVar11,local_54,&local_30);
    if (iVar26 != 0) goto LAB_0040e557;
    uVar11 = 0;
  }
  else if ((int)local_68 < 1) {
    if (-0x17 < (int)local_68) {
      local_b4 = local_b4 / (double)(&DAT_00415720)[(int)local_80 - local_8c._0_4_];
LAB_0040efe8:
      uVar11 = 0;
      goto LAB_0040e2db;
    }
  }
  else {
    if ((int)local_68 < 0x17) {
      if ((uint)local_b4 == 0) {
        iVar26 = 0;
        for (uVar11 = local_b4._4_4_ | 0x100000; (uVar11 & 1) == 0;
            uVar11 = uVar11 >> 1 | 0x80000000) {
          iVar26 = iVar26 + 1;
        }
        iVar26 = 0x15 - iVar26;
      }
      else {
        iVar26 = 0;
        for (uVar11 = (uint)local_b4; (uVar11 & 1) == 0; uVar11 = uVar11 >> 1 | 0x80000000) {
          iVar26 = iVar26 + 1;
        }
        iVar26 = 0x35 - iVar26;
      }
      local_b4 = local_b4 * (double)(&DAT_00415720)[local_68];
      uVar11 = (uint)(*(int *)(&DAT_00415940 + local_68 * 4) + iVar26 < 0x36);
      goto LAB_0040e2db;
    }
    if ((int)local_68 <= 0x25 - (int)pbVar31) {
      local_b4 = local_b4 * (double)(&DAT_00415720)[0xf - (int)pbVar31] *
                 (double)(&DAT_00415720)[local_68 - (0xf - (int)pbVar31)];
      goto LAB_0040efe8;
    }
  }
LAB_0040e654:
  pbVar32 = pbVar31 + (uVar11 - (int)pbVar32);
  if ((int)pbVar32 < 1) {
    if (pbVar32 == (byte *)0x0) {
      local_ac = local_b4;
      iVar26 = 0;
    }
    else {
      uVar11 = -(int)pbVar32;
      if ((uVar11 & 0xf) != 0) {
        local_b4 = local_b4 / (double)(&DAT_00415720)[uVar11 & 0xf];
        iVar26 = 0;
        local_ac = local_b4;
        if ((uVar11 & 0xfffffff0) == 0) goto LAB_0040e699;
      }
      uVar29 = (int)uVar11 >> 4;
      if ((int)(uVar11 & 0xfffffff0) < 0x100) {
        uVar11 = local_b4._4_4_ >> 0x14;
        local_b4 = (double)((ulonglong)local_b4 & 0x800fffffffffffff | 0x3ff0000000000000);
        iVar26 = (uVar11 & 0x7ff) - 0x3ff;
      }
      else {
        iVar26 = 0;
        uVar11 = uVar29;
        do {
          uVar11 = uVar11 - 0x10;
          uVar24 = local_b4._4_4_ >> 0x14;
          local_b4 = (double)((ulonglong)local_b4 & 0x800fffffffffffff | 0x3ff0000000000000);
          iVar26 = iVar26 + -0x3ff + (uVar24 & 0x7ff);
          local_b4 = local_b4 * _DAT_00415800;
        } while (0xf < (int)uVar11);
        uVar7 = (ulonglong)local_b4 >> 0x34;
        local_b4 = (double)((ulonglong)local_b4 & 0x800fffffffffffff | 0x3ff0000000000000);
        iVar26 = iVar26 + -0x3ff + ((uint)uVar7 & 0x7ff);
        local_ac = local_b4;
        uVar29 = uVar29 & 0xf;
        if (uVar29 == 0) goto LAB_0040e699;
      }
      iVar27 = 0;
      local_ac = local_b4;
      do {
        while (uVar11 = uVar29 & 1, uVar29 = (int)uVar29 >> 1, uVar11 == 0) {
          iVar27 = iVar27 + 1;
        }
        local_ac = local_ac * *(double *)(&UNK_004157e0 + iVar27 * 8);
        iVar27 = iVar27 + 1;
      } while (uVar29 != 0);
    }
  }
  else {
    if (((uint)pbVar32 & 0xf) != 0) {
      local_b4 = local_b4 * (double)(&DAT_00415720)[(uint)pbVar32 & 0xf];
      iVar26 = 0;
      local_ac = local_b4;
      if (((uint)pbVar32 & 0xfffffff0) == 0) goto LAB_0040e699;
    }
    uVar11 = (int)pbVar32 >> 4;
    if ((int)((uint)pbVar32 & 0xfffffff0) < 0x100) {
      uVar29 = local_b4._4_4_ >> 0x14;
      local_b4 = (double)((ulonglong)local_b4 & 0x800fffffffffffff | 0x3ff0000000000000);
      iVar26 = (uVar29 & 0x7ff) - 0x3ff;
    }
    else {
      iVar26 = 0;
      uVar29 = uVar11;
      do {
        uVar29 = uVar29 - 0x10;
        uVar24 = local_b4._4_4_ >> 0x14;
        local_b4 = (double)((ulonglong)local_b4 & 0x800fffffffffffff | 0x3ff0000000000000);
        iVar26 = iVar26 + -0x3ff + (uVar24 & 0x7ff);
        local_b4 = local_b4 * _DAT_00415840;
      } while (0xf < (int)uVar29);
      uVar7 = (ulonglong)local_b4 >> 0x34;
      local_b4 = (double)((ulonglong)local_b4 & 0x800fffffffffffff | 0x3ff0000000000000);
      iVar26 = iVar26 + -0x3ff + ((uint)uVar7 & 0x7ff);
      local_ac = local_b4;
      uVar11 = uVar11 & 0xf;
      if (uVar11 == 0) goto LAB_0040e699;
    }
    iVar27 = 0;
    do {
      while (uVar29 = uVar11 & 1, uVar11 = (int)uVar11 >> 1, uVar29 == 0) {
        iVar27 = iVar27 + 1;
      }
      local_ac = local_b4 * (double)(&DAT_00415820)[iVar27];
      iVar27 = iVar27 + 1;
      local_b4 = local_ac;
    } while (uVar11 != 0);
  }
LAB_0040e699:
  local_20[0] = (undefined4 *)FUN_0040d870((ulonglong)local_ac,(int *)&local_28,(int *)&local_2c);
  local_28 = iVar26 + local_28;
  uVar11 = local_2c - uVar3;
  if (0 < (int)uVar11) {
    FUN_0040c9e0((int)local_20[0],uVar11);
    local_28 = local_28 + uVar11;
    local_2c = uVar3;
  }
  local_4c = (local_28 + local_2c) - uVar3;
  if ((int)(param_3[2] + 1) < (int)local_4c) {
    local_94 = 0;
    goto LAB_0040f3dd;
  }
  uVar11 = param_3[1];
  if ((int)uVar11 <= (int)local_4c) {
    local_94 = 0;
    goto LAB_0040e7db;
  }
  uVar29 = local_28 - uVar11;
  if (0 < (int)uVar29) {
    local_20[0] = (undefined4 *)FUN_0040d2f0(local_20[0],uVar29);
    local_2c = local_2c + uVar29;
LAB_0040e7a0:
    if (local_44 == 0) {
      local_94 = 1;
      local_4c = uVar11;
      local_28 = uVar11;
LAB_0040e7db:
      puVar14 = (undefined4 *)FUN_004112e0((int)pbVar12,(int)local_84,(int)pbVar31,local_9c,sVar10);
      local_9c = 0;
      uVar29 = 0;
      if ((int)local_68 < 0) {
        uVar29 = (int)local_80 - local_8c._0_4_;
      }
      uVar24 = 0;
      if ((int)local_68 >= 0) {
        uVar24 = local_68;
      }
      do {
        local_a0 = (undefined4 *)FUN_0040cc90(puVar14[1]);
        memcpy(local_a0 + 3,puVar14 + 3,puVar14[4] * 4 + 8);
        puVar15 = (undefined4 *)FUN_0040cc90(local_20[0][1]);
        memcpy(puVar15 + 3,local_20[0] + 3,local_20[0][4] * 4 + 8);
        uVar18 = local_28;
        uVar34 = local_2c;
        iVar26 = local_2c - local_9c;
        iVar27 = local_9c + local_28;
        puVar16 = (undefined4 *)FUN_0040cef0(1);
        if (iVar27 < 0) {
          uVar30 = uVar24 - iVar27;
          uVar28 = uVar29;
        }
        else {
          uVar30 = uVar24;
          uVar28 = iVar27 + uVar29;
        }
        iVar33 = (uVar34 + uVar18) - uVar3;
        iVar27 = (uVar3 + 1) - iVar26;
        if (iVar33 < (int)uVar11) {
          iVar27 = (iVar33 - uVar11) + iVar27;
        }
        uVar34 = uVar28 + iVar27;
        uVar30 = uVar30 + iVar27;
        uVar18 = uVar30;
        if ((int)uVar34 <= (int)uVar30) {
          uVar18 = uVar34;
        }
        if ((int)uVar28 < (int)uVar18) {
          uVar18 = uVar28;
        }
        if (0 < (int)uVar18) {
          uVar34 = uVar34 - uVar18;
          uVar30 = uVar30 - uVar18;
          uVar28 = uVar28 - uVar18;
        }
        puVar17 = puVar15;
        if (0 < (int)uVar29) {
          puVar16 = FUN_0040d170(puVar16,uVar29);
          puVar17 = (undefined4 *)FUN_0040cfa0((int)puVar16,(int)puVar15);
          FUN_0040cd70(puVar15);
        }
        uVar18 = uVar34 - local_9c;
        if ((int)uVar18 < 1) {
          if (uVar18 != 0) {
            FUN_0040c9e0((int)puVar17,local_9c - uVar34);
          }
        }
        else {
          puVar17 = (undefined4 *)FUN_0040d2f0(puVar17,uVar18);
        }
        if (0 < (int)local_68) {
          local_a0 = FUN_0040d170(local_a0,uVar24);
        }
        if (0 < (int)uVar30) {
          local_a0 = (undefined4 *)FUN_0040d2f0(local_a0,uVar30);
        }
        if (0 < (int)uVar28) {
          puVar16 = (undefined4 *)FUN_0040d2f0(puVar16,uVar28);
        }
        puVar15 = (undefined4 *)FUN_0040d4c0((int)puVar17,(int)local_a0);
        if (((int)puVar15[4] < 2) && (puVar15[5] == 0)) goto LAB_0040f330;
        uVar34 = puVar15[3];
        puVar15[3] = 0;
        uVar18 = FUN_0040d470((int)puVar15,(int)puVar16);
        if ((0 < (int)uVar18) || (local_54 == 0)) {
          if ((int)uVar18 < 0) {
            if (uVar34 == 0) {
              local_30 = 0x21;
              if (((1 < iVar26) || (local_4c == uVar11)) || (local_94 != 0)) goto LAB_0040f330;
              puVar15 = (undefined4 *)FUN_0040d2f0(puVar15,1);
              uVar11 = FUN_0040d470((int)puVar15,(int)puVar16);
              if ((int)uVar11 < 1) goto LAB_0040f33c;
              local_30 = 0x11;
              local_94 = 0;
LAB_0040fd11:
              local_28 = local_28 - uVar3;
              local_2c = uVar3;
              local_20[0] = FUN_0040df10(local_20[0],uVar3);
              goto LAB_0040f330;
            }
          }
          else {
            if (uVar18 != 0) {
              fVar35 = FUN_004113d0((int)puVar15,(int)puVar16);
              if ((float10)_DAT_004159a0 < fVar35) {
                fVar35 = fVar35 * (float10)_DAT_004159a4;
                local_8c = (double)fVar35;
                local_7c = local_8c;
                if (uVar34 == 0) {
                  if (local_8c < _DAT_004159a8) {
                    iVar26 = (int)ROUND(local_8c);
                    dVar2 = (double)iVar26;
                    local_7c = local_8c - (double)iVar26;
                    if (local_54 == 1) {
                      local_80 = (byte *)0x1;
                      local_50 = 0x20;
joined_r0x0040fb62:
                      local_8c = dVar2;
                      if (0.0 < local_7c) {
LAB_0040f261:
                        iVar26 = iVar26 + 1;
                        local_50 = 0x30 - local_50;
                        local_8c = (double)iVar26;
                      }
                    }
                    else {
                      local_8c = dVar2;
                      if (local_54 != 2) {
                        local_50 = 0x20;
                        local_80 = (byte *)0x1;
                        goto LAB_0040f5d9;
                      }
                      local_80 = (byte *)0x1;
                      local_50 = 0x20;
                    }
                    goto LAB_0040f285;
                  }
                  local_9c = 0;
                  local_50 = 0x20;
                  local_80 = (byte *)0x1;
                  iVar26 = 0;
                }
                else if ((float10)_DAT_004159a8 <= fVar35) {
                  local_9c = 0;
                  iVar26 = 0;
                  local_50 = 0x10;
                  local_80 = (byte *)0x0;
                }
                else {
                  iVar26 = (int)ROUND(fVar35);
                  dVar2 = (double)iVar26;
                  local_7c = (double)(fVar35 - (float10)iVar26);
                  local_8c = dVar2;
                  if (local_54 == 1) {
                    local_80 = (byte *)0x0;
                    local_50 = 0x10;
                  }
                  else {
                    local_80 = (byte *)0x0;
                    local_50 = 0x10;
                    if (local_54 == 2) goto joined_r0x0040fb62;
LAB_0040f5d9:
                    if (_DAT_004159a4 <= (float)local_7c) goto LAB_0040f261;
                  }
LAB_0040f285:
                  local_9c = 0;
                }
              }
              else {
                if (uVar34 == 0) {
                  local_9c = 0;
                  goto LAB_0040eab7;
                }
                local_9c = 0;
                iVar26 = 0;
                local_8c = 1.0;
                local_50 = 0x20;
                local_7c = 1.0;
                local_80 = (byte *)0x0;
              }
              goto LAB_0040eae8;
            }
            if (uVar34 == 0) {
              local_30 = 0x21;
              if (iVar26 == 1) {
                local_30 = 1;
                if (local_4c != uVar11) goto LAB_0040fd11;
                local_30 = 0x21;
                if ((local_20[0][4] == 1) && (local_20[0][5] == 1)) {
                  local_44 = 1;
                }
                goto LAB_0040f330;
              }
            }
            else {
              if (local_94 != 0) {
                puVar23 = local_20[0] + 5;
                goto LAB_0040fd9d;
              }
              local_30 = 0x11;
            }
            if ((iVar26 < (int)uVar3) && (uVar29 = local_2c, local_94 == 0)) goto LAB_0040f34b;
            if ((*(byte *)(local_20[0] + 5) & 1) == 0) goto LAB_0040f330;
            if (uVar34 != 0) goto LAB_0041003d;
            if (iVar26 == 1) {
LAB_0040fe7e:
              local_20[0][4] = 0;
              local_30 = 0x50;
              local_28 = uVar11;
              goto LAB_0040f330;
            }
            FUN_0040dec0((int)local_20[0]);
          }
          local_30 = 0x11;
          goto LAB_0040f330;
        }
        uVar18 = local_54 & 1;
        local_9c = uVar18 ^ uVar34;
        if (uVar18 == uVar34) {
          local_30 = (-(uint)(uVar18 == 0) & 0x10) + 0x11;
          goto LAB_0040f330;
        }
        if (uVar34 != 0) {
          local_80 = (byte *)0x0;
          iVar26 = 0;
          local_8c = 1.0;
          local_30 = 0x21;
          local_7c = 1.0;
          local_50 = 0x20;
          goto LAB_0040eae8;
        }
        local_30 = 0x11;
        if (local_4c != uVar11) {
          iVar27 = 0;
          uVar34 = uVar3;
          if ((int)uVar3 < 0x20) {
            iVar27 = 0;
          }
          else {
            do {
              if (local_20[0][iVar27 + 5] != 0) goto LAB_0040eab7;
              uVar34 = uVar34 - 0x20;
              iVar27 = iVar27 + 1;
            } while (0x1f < (int)uVar34);
          }
          if (1 < (int)uVar34) {
            iVar33 = 0;
            uVar18 = local_20[0][iVar27 + 5];
            for (uVar30 = uVar18; (uVar30 & 1) == 0; uVar30 = uVar30 >> 1 | 0x80000000) {
              iVar33 = iVar33 + 1;
            }
            local_20[0][iVar27 + 5] = uVar18 >> ((byte)iVar33 & 0x1f);
            if (iVar33 < (int)(uVar34 - 1)) goto LAB_0040eab7;
          }
          local_28 = local_4c - 1;
          local_2c = uVar3;
          local_20[0] = FUN_0040df10(local_20[0],uVar3);
          goto LAB_0040f330;
        }
LAB_0040eab7:
        if ((iVar26 < 2) && (local_94 != 0)) {
          local_94 = 1;
          goto LAB_0040fe7e;
        }
        local_80 = (byte *)0x1;
        iVar26 = 0;
        local_8c = 1.0;
        local_50 = 0x10;
        local_7c = 1.0;
LAB_0040eae8:
        iVar27 = local_28 + local_2c;
        if ((local_94 == 0) && ((int)local_2c < (int)uVar3)) {
          uVar34 = uVar3 - local_2c;
          local_20[0] = (undefined4 *)FUN_0040d2f0(local_20[0],uVar34);
          local_28 = local_28 - uVar34;
          local_2c = uVar3;
        }
        puVar19 = (undefined4 *)FUN_0040d870((ulonglong)local_8c,(int *)&local_38,&local_34);
        if ((int)local_38 < 0) {
          FUN_0040c9e0((int)puVar19,-local_38);
        }
        else if (local_38 != 0) {
          puVar19 = (undefined4 *)FUN_0040d2f0(puVar19,local_38);
        }
        puVar8 = local_20[0];
        if (local_80 == (byte *)0x0) {
          local_20[0] = FUN_004100c0((int)local_20[0],(int)puVar19);
          iVar33 = local_20[0][4];
          if (iVar33 + -1 < (int)puVar8[4]) {
            uVar34 = 0x1f;
            if (local_20[0][iVar33 + 4] != 0) {
              for (; (uint)local_20[0][iVar33 + 4] >> uVar34 == 0; uVar34 = uVar34 - 1) {
              }
            }
            uVar18 = 0x1f;
            if (puVar8[iVar33 + 4] != 0) {
              for (; (uint)puVar8[iVar33 + 4] >> uVar18 == 0; uVar18 = uVar18 - 1) {
              }
            }
            pbVar31 = (byte *)local_94;
            if ((int)(uVar18 ^ 0x1f) <= (int)(uVar34 ^ 0x1f)) goto LAB_0040eb90;
          }
          if (local_94 != 0) {
            local_2c = local_2c + 1;
            pbVar31 = (byte *)(uint)(local_2c != uVar3);
            goto LAB_0040eb90;
          }
          FUN_0040c9e0((int)local_20[0],1);
          local_28 = local_28 + 1;
          local_4c = local_4c + 1;
          FUN_0040cd70(puVar19);
          FUN_0040cd70(puVar8);
          if (local_9c != 0) goto LAB_0040f33c;
LAB_0040f187:
          local_9c = FUN_0040cb20((int)local_20[0]);
          local_94 = 0;
        }
        else {
          local_20[0] = (undefined4 *)FUN_0040d4c0((int)local_20[0],(int)puVar19);
          pbVar31 = local_80;
          if (local_94 == 0) {
            iVar33 = puVar8[4];
            if (iVar33 + -1 < (int)local_20[0][4]) {
              uVar34 = 0x1f;
              if (local_20[0][iVar33 + 4] != 0) {
                for (; (uint)local_20[0][iVar33 + 4] >> uVar34 == 0; uVar34 = uVar34 - 1) {
                }
              }
              uVar18 = 0x1f;
              if (puVar8[iVar33 + 4] != 0) {
                for (; (uint)puVar8[iVar33 + 4] >> uVar18 == 0; uVar18 = uVar18 - 1) {
                }
              }
              pbVar31 = (byte *)local_94;
              if ((int)(uVar34 ^ 0x1f) <= (int)(uVar18 ^ 0x1f)) goto LAB_0040eb90;
            }
            if (local_4c != uVar11) {
              local_20[0] = (undefined4 *)FUN_0040d2f0(local_20[0],1);
              local_28 = local_28 - 1;
              local_4c = local_4c - 1;
              FUN_0040cd70(puVar19);
              FUN_0040cd70(puVar8);
              goto LAB_0040f187;
            }
            local_2c = local_2c - 1;
            pbVar31 = local_80;
          }
LAB_0040eb90:
          local_94 = (uint)pbVar31;
          FUN_0040cd70(puVar19);
          FUN_0040cd70(puVar8);
          if (local_9c != 0) goto LAB_0040f330;
          if ((local_2c + local_28 == iVar27) && (iVar26 != 0)) {
            local_8c = local_8c * _DAT_004159b0;
            if (-local_8c <= local_7c - (double)_DAT_004159a4) {
              if ((local_8c < local_7c - (double)_DAT_004159a4) &&
                 (local_7c < (double)_DAT_0041599c - local_8c)) goto LAB_0040f318;
            }
            else if (local_8c < local_7c) goto LAB_0040f318;
          }
          if (local_94 == 0) goto LAB_0040f187;
        }
        FUN_0040cd70(puVar17);
        FUN_0040cd70(local_a0);
        FUN_0040cd70(puVar16);
        FUN_0040cd70(puVar15);
      } while( true );
    }
    local_94 = 1;
    iVar26 = local_4c + 1;
    local_4c = uVar11;
    local_28 = uVar11;
    if ((int)uVar11 <= iVar26) goto LAB_0040e7db;
    local_20[0][4] = 0;
    local_20[0][5] = 0;
    *param_4 = uVar11;
    goto LAB_0040fa22;
  }
  if (uVar29 == 0) goto LAB_0040e7a0;
  local_2c = uVar29 + local_2c;
  if (0 < (int)local_2c) {
    FUN_0040c9e0((int)local_20[0],uVar11 - local_28);
    goto LAB_0040e7a0;
  }
  if (-2 < (int)local_2c) {
    local_2c = 1;
    local_20[0][4] = 1;
    local_20[0][5] = 1;
    goto LAB_0040e7a0;
  }
  local_20[0][4] = 0;
  local_20[0][5] = 0;
  *param_4 = uVar11;
  if (local_44 != 0) goto LAB_0040fa22;
  uVar11 = (uint)(0 < (int)local_20[0][4]) * 2 | 0x50;
  goto LAB_0040e538;
LAB_0040f318:
  local_30 = local_30 | local_50;
LAB_0040f330:
  if (local_94 == 0) {
LAB_0040f33c:
    uVar29 = local_2c;
    local_94 = 0;
LAB_0040f34b:
    uVar11 = uVar3 - uVar29;
    if (uVar11 != 0) {
      if ((int)uVar11 < 1) {
        FUN_0040c9e0((int)local_20[0],uVar29 - uVar3);
      }
      else {
        local_20[0] = (undefined4 *)FUN_0040d2f0(local_20[0],uVar11);
      }
      local_28 = local_28 - uVar11;
    }
  }
  goto LAB_0040f389;
  while (uVar29 = *puVar23, puVar23 = puVar23 + 1, uVar29 == 0xffffffff) {
LAB_0040fd9d:
    if (local_20[0] + 5 + ((int)local_2c >> 5) <= puVar23) {
      if (((local_2c & 0x1f) == 0) || ((-1 << (sbyte)(local_2c & 0x1f) | *puVar23) == 0xffffffff)) {
        local_20[0][4] = 1;
        local_20[0][5] = 1;
        local_2c = 1;
        local_30 = 0x21;
        local_28 = (uVar3 - 1) + uVar11;
        uVar29 = local_94;
        local_94 = 0;
        goto LAB_0040f34b;
      }
      break;
    }
  }
  local_30 = 0x11;
  if ((*(byte *)(local_20[0] + 5) & 1) != 0) {
LAB_0041003d:
    local_20[0] = FUN_0040da80(local_20[0]);
    uVar11 = 0x1f;
    if (local_20[0][local_20[0][4] + 4] != 0) {
      for (; (uint)local_20[0][local_20[0][4] + 4] >> uVar11 == 0; uVar11 = uVar11 - 1) {
      }
    }
    if ((-local_2c & 0x1f) != (uVar11 ^ 0x1f)) {
      local_2c = local_2c + 1;
    }
    local_30 = 0x21;
    goto LAB_0040f330;
  }
LAB_0040f389:
  *param_4 = local_28;
  FUN_0040cd70(puVar17);
  FUN_0040cd70(local_a0);
  FUN_0040cd70(puVar16);
  FUN_0040cd70(puVar14);
  FUN_0040cd70(puVar15);
  if ((int)param_3[2] < (int)local_28) {
LAB_0040f3dd:
    FUN_0040cd70(local_20[0]);
    local_20[0] = (undefined4 *)0x0;
    piVar20 = _errno();
    *piVar20 = 0x22;
    uVar11 = param_3[3] & 3;
    if (uVar11 == 2) {
      if (local_6c != 0) goto LAB_0040f756;
    }
    else if (uVar11 == 3) {
      if (local_6c == 0) goto LAB_0040f756;
    }
    else if (uVar11 != 1) {
LAB_0040f756:
      local_30 = 0x11;
      *param_4 = param_3[2];
      uVar11 = *param_3;
      puVar23 = param_5 + ((int)(uVar11 + 0x1f) >> 5);
      if (param_5 < puVar23) {
        *param_5 = 0xffffffff;
        if (param_5 + 1 < puVar23) {
          puVar21 = param_5 + 1;
          if ((~(uint)param_5 + (int)puVar23 >> 2 & 1) != 0) {
            puVar21 = param_5 + 2;
            param_5[1] = 0xffffffff;
            if (puVar23 <= puVar21) goto LAB_0040f7f4;
          }
          do {
            *puVar21 = 0xffffffff;
            puVar22 = puVar21 + 2;
            puVar21[1] = 0xffffffff;
            puVar21 = puVar22;
          } while (puVar22 < puVar23);
        }
      }
LAB_0040f7f4:
      uVar11 = uVar11 & 0x1f;
      if (uVar11 != 0) {
        puVar23[-1] = puVar23[-1] >> (0x20U - (char)uVar11 & 0x1f);
      }
      goto LAB_0040f47f;
    }
    local_30 = 0xa3;
    memset(param_5,0,((((int)uVar3 >> 5) + 1) - (uint)((uVar3 & 0x1f) == 0)) * 4);
    *param_4 = param_3[2] + 1;
  }
LAB_0040f47f:
  if (local_94 != 0) {
    if (local_44 == 0) {
      uVar11 = (uint)(0 < (int)local_20[0][4]) * 2 | local_30 & 0xfffffff8;
      uVar29 = local_30 & 0x30;
      local_30 = uVar11;
      if (uVar29 != 0) {
LAB_0040e538:
        local_30 = uVar11 | 0x40;
        piVar20 = _errno();
        *piVar20 = 0x22;
      }
    }
    else {
LAB_0040fa22:
      local_20[0][4] = 0;
      local_30 = 0x50;
      piVar20 = _errno();
      *piVar20 = 0x22;
    }
  }
LAB_0040e557:
  if (param_2 != (int *)0x0) {
    *param_2 = (int)local_24;
  }
  if (local_6c != 0) {
    local_30 = local_30 | 8;
  }
LAB_0040e582:
  if (local_20[0] != (undefined4 *)0x0) {
    FUN_00411500(param_5,uVar3,(int)local_20[0]);
    FUN_0040cd70(local_20[0]);
  }
  return local_30;
}


// Function: FUN_004100c0

undefined4 * __cdecl FUN_004100c0(int param_1,int param_2)

{
  undefined4 *puVar1;
  int iVar2;
  uint uVar3;
  undefined4 *puVar4;
  undefined4 *puVar5;
  undefined4 *puVar6;
  undefined4 *puVar7;
  uint uVar8;
  uint *puVar9;
  int iVar10;
  uint uVar11;
  uint *local_38;
  int local_30;
  
  iVar10 = param_1;
  if (*(int *)(param_2 + 0x10) <= *(int *)(param_1 + 0x10)) {
    iVar10 = param_2;
    param_2 = param_1;
  }
  puVar4 = (undefined4 *)FUN_0040cc90(*(int *)(param_2 + 4));
  local_30 = *(int *)(param_2 + 0x10);
  puVar4[4] = local_30;
  iVar2 = *(int *)(iVar10 + 0x10);
  uVar11 = 0;
  puVar5 = puVar4 + 5;
  puVar1 = puVar5 + iVar2;
  puVar6 = puVar5;
  puVar9 = (uint *)(param_2 + 0x14);
  local_38 = (uint *)(iVar10 + 0x14);
  do {
    uVar8 = *puVar9;
    puVar7 = puVar6 + 1;
    puVar9 = puVar9 + 1;
    uVar3 = *local_38;
    uVar11 = (uVar8 & 0xffff) + (uVar3 & 0xffff) + uVar11;
    *(short *)puVar6 = (short)uVar11;
    uVar11 = (uVar3 >> 0x10) + (uVar8 >> 0x10) + (uVar11 >> 0x10);
    *(short *)((int)puVar6 + 2) = (short)uVar11;
    uVar11 = uVar11 >> 0x10;
    puVar6 = puVar7;
    local_38 = local_38 + 1;
  } while (puVar7 < puVar1);
  uVar8 = (int)puVar1 + (-0x15 - (int)puVar4) & 0xfffffffc;
  if (puVar1 < (undefined4 *)((int)puVar4 + 0x15U)) {
    uVar8 = 0;
  }
  puVar6 = (undefined4 *)((int)puVar4 + uVar8 + 0x18);
  if (puVar6 < puVar1 + (local_30 - iVar2)) {
    do {
      uVar8 = *(uint *)((int)puVar6 + ((param_2 + 0x14) - (int)puVar5));
      puVar7 = puVar6 + 1;
      uVar11 = (uVar8 & 0xffff) + uVar11;
      *(short *)puVar6 = (short)uVar11;
      uVar11 = (uVar8 >> 0x10) + (uVar11 >> 0x10);
      *(short *)((int)puVar6 + 2) = (short)uVar11;
      uVar11 = uVar11 >> 0x10;
      puVar6 = puVar7;
    } while (puVar7 < puVar1 + (local_30 - iVar2));
  }
  puVar5 = puVar4;
  if (uVar11 != 0) {
    if (local_30 == puVar4[2]) {
      puVar5 = (undefined4 *)FUN_0040cc90(puVar4[1] + 1);
      memcpy(puVar5 + 3,puVar4 + 3,puVar4[4] * 4 + 8);
      FUN_0040cd70(puVar4);
      local_30 = puVar5[4];
    }
    puVar5[4] = local_30 + 1;
    puVar5[local_30 + 5] = 1;
  }
  return puVar5;
}


// Function: FUN_00410280

uint __cdecl FUN_00410280(int *param_1,uint *param_2,uint *param_3,int *param_4,uint param_5)

{
  undefined4 *puVar1;
  byte bVar2;
  byte bVar3;
  byte *pbVar4;
  uint uVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  uint uVar9;
  byte bVar10;
  lconv *plVar11;
  byte *pbVar12;
  uint uVar13;
  undefined4 *puVar14;
  int *piVar15;
  byte *pbVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  byte *pbVar22;
  byte *pbVar23;
  int iVar24;
  uint *local_3c;
  uint local_38;
  int local_34;
  uint *local_30;
  uint local_2c;
  
  plVar11 = localeconv();
  pbVar4 = (byte *)plVar11->decimal_point;
  *param_4 = 0;
  iVar17 = *param_1;
  bVar10 = *(byte *)(iVar17 + 2);
  if (bVar10 == 0x30) {
    pbVar23 = (byte *)(iVar17 + 3);
    do {
      pbVar22 = pbVar23;
      bVar10 = *pbVar22;
      pbVar23 = pbVar22 + 1;
    } while (bVar10 == 0x30);
    local_3c = (uint *)(pbVar22 + (-2 - iVar17));
  }
  else {
    local_3c = (uint *)0x0;
    pbVar22 = (byte *)(iVar17 + 2);
  }
  pbVar23 = pbVar22;
  if ((&DAT_00413180)[bVar10] == '\0') {
    bVar2 = *pbVar4;
    iVar17 = 0;
    pbVar12 = pbVar22;
    bVar3 = bVar2;
    if (bVar2 == 0) {
LAB_004102e7:
      if ((bVar10 & 0xdf) != 0x50) {
        if (local_3c == (uint *)0x0) {
          *param_1 = (int)(pbVar22 + -1);
          return 0;
        }
        *param_1 = (int)pbVar12;
        return 0;
      }
      local_38 = 0;
      bVar7 = true;
      pbVar22 = pbVar12;
    }
    else {
      do {
        if (pbVar22[iVar17] != bVar3) {
          if ((bVar10 & 0xdf) != 0x50) {
            if (local_3c == (uint *)0x0) {
              *param_1 = (int)(pbVar22 + -1);
              return 0;
            }
            goto LAB_00410e29;
          }
          local_38 = 0;
          bVar7 = true;
          goto LAB_004105f5;
        }
        iVar17 = iVar17 + 1;
        bVar3 = pbVar4[iVar17];
      } while (bVar3 != 0);
      pbVar12 = pbVar22 + iVar17;
      bVar10 = *pbVar12;
      if ((&DAT_00413180)[bVar10] == '\0') goto LAB_004102e7;
      pbVar22 = pbVar12;
      if (bVar10 != 0x30) {
LAB_004107ab:
        local_3c = (uint *)0x1;
        pbVar23 = pbVar22;
        goto LAB_00410380;
      }
      do {
        bVar10 = pbVar22[1];
        pbVar22 = pbVar22 + 1;
      } while (bVar10 == 0x30);
      if ((&DAT_00413180)[bVar10] != '\0') goto LAB_004107ab;
      pbVar23 = pbVar22;
      if (bVar10 != bVar2) {
        bVar7 = true;
        local_3c = (uint *)0x1;
        goto LAB_004103ab;
      }
      if ((bVar2 & 0xdf) != 0x50) {
LAB_00410e29:
        *param_1 = (int)pbVar22;
        return 0;
      }
      bVar7 = true;
      local_38 = ((int)pbVar12 - (int)pbVar22) * 4;
      local_3c = (uint *)0x1;
    }
LAB_004105f5:
    bVar10 = pbVar22[1];
    if (bVar10 != 0x2b) {
      if (bVar10 == 0x2d) {
        bVar6 = true;
        goto LAB_00410611;
      }
      bVar6 = false;
      uVar13 = (uint)(byte)(&DAT_00413180)[bVar10];
      pbVar12 = pbVar22 + 1;
      if (uVar13 != 0) goto LAB_00410627;
LAB_004107da:
      *param_1 = (int)pbVar22;
      if (local_3c == (uint *)0x0) {
        *param_1 = (int)(pbVar23 + -1);
      }
LAB_004103d0:
      if (bVar7) {
        return 0;
      }
      goto LAB_004103dc;
    }
    bVar6 = false;
LAB_00410611:
    pbVar12 = pbVar22 + 2;
    uVar13 = (uint)(byte)(&DAT_00413180)[pbVar22[2]];
    if (uVar13 == 0) goto LAB_004107da;
LAB_00410627:
    if (0x19 < uVar13) goto LAB_004107da;
    uVar20 = uVar13 - 0x10;
    pbVar16 = pbVar12 + 1;
    bVar10 = (&DAT_00413180)[pbVar12[1]];
    if (0x18 < (byte)(bVar10 - 1)) {
      local_2c = uVar20;
      if (bVar6) {
        local_2c = 0x10 - uVar13;
      }
      if (local_3c == (uint *)0x0) {
        *param_1 = (int)(pbVar23 + -1);
      }
      else {
        *param_1 = (int)pbVar16;
      }
      if (bVar7) {
        return 0;
      }
LAB_00410c9f:
      local_38 = local_38 + local_2c;
      goto LAB_004103dc;
    }
    bVar8 = false;
    do {
      pbVar16 = pbVar16 + 1;
      bVar8 = (bool)(bVar8 | 0x7ffffff < uVar20);
      iVar17 = (uint)bVar10 + uVar20 * 10;
      uVar20 = iVar17 - 0x10;
      bVar10 = (&DAT_00413180)[*pbVar16];
    } while ((byte)(bVar10 - 1) < 0x19);
    local_2c = 0x10 - iVar17;
    if (!bVar6) {
      local_2c = uVar20;
    }
    if (local_3c == (uint *)0x0) {
      pbVar16 = pbVar23 + -1;
    }
    *param_1 = (int)pbVar16;
    if (bVar7) {
      return 0;
    }
    if (!bVar8) goto LAB_00410c9f;
    uVar13 = param_2[3];
    if (bVar6) {
      if (uVar13 == 2) {
        if (param_5 != 0) goto LAB_00410893;
      }
      else if ((uVar13 != 3) || (param_5 == 0)) goto LAB_00410893;
      puVar14 = (undefined4 *)FUN_0040cc90(0);
      puVar14[4] = 1;
      puVar14[5] = 1;
      uVar13 = param_2[1];
      goto LAB_0041074c;
    }
    if (uVar13 != 2) {
      if (uVar13 == 3) {
        if (param_5 == 0) goto LAB_00410937;
        piVar15 = _errno();
        *piVar15 = 0x22;
        uVar13 = param_2[3];
        if (uVar13 == 2) goto LAB_00410937;
        if (uVar13 == 3) {
          return 0xa3;
        }
        goto LAB_004108fc;
      }
      if (uVar13 != 1) goto LAB_00410937;
      goto LAB_004108d8;
    }
    if (param_5 != 0) goto LAB_00410937;
    piVar15 = _errno();
    *piVar15 = 0x22;
    uVar13 = param_2[3];
    if (uVar13 == 2) {
      return 0xa3;
    }
    if (uVar13 == 3) goto LAB_00410937;
LAB_004108fc:
    param_5 = uVar13;
  }
  else {
    local_3c = (uint *)((int)local_3c + 1);
    pbVar12 = (byte *)0x0;
LAB_00410380:
    do {
      bVar10 = pbVar22[1];
      pbVar22 = pbVar22 + 1;
    } while ((&DAT_00413180)[bVar10] != '\0');
    if (bVar10 == *pbVar4) {
      if (pbVar12 == (byte *)0x0) {
        bVar10 = pbVar4[1];
        if (bVar10 == 0) {
          iVar17 = 1;
        }
        else {
          iVar17 = 1;
          do {
            if (pbVar22[iVar17] != bVar10) {
              bVar10 = *pbVar22;
              goto joined_r0x004105df;
            }
            iVar17 = iVar17 + 1;
            bVar10 = pbVar4[iVar17];
          } while (bVar10 != 0);
        }
        pbVar12 = pbVar22 + iVar17;
        bVar10 = *pbVar12;
        pbVar22 = pbVar12;
        if ((&DAT_00413180)[bVar10] != '\0') {
          do {
            bVar10 = pbVar22[1];
            pbVar22 = pbVar22 + 1;
          } while ((&DAT_00413180)[bVar10] != '\0');
          goto LAB_004103a3;
        }
        goto joined_r0x004105df;
      }
      local_38 = ((int)pbVar12 - (int)pbVar22) * 4;
      if ((bVar10 & 0xdf) == 0x50) goto LAB_004105ed;
      *param_1 = (int)pbVar22;
    }
    else {
      if (pbVar12 != (byte *)0x0) {
LAB_004103a3:
        bVar7 = false;
LAB_004103ab:
        local_38 = ((int)pbVar12 - (int)pbVar22) * 4;
        if ((bVar10 & 0xdf) == 0x50) goto LAB_004105f5;
        *param_1 = (int)pbVar22;
        goto LAB_004103d0;
      }
joined_r0x004105df:
      if ((bVar10 & 0xdf) == 0x50) {
        local_38 = 0;
LAB_004105ed:
        bVar7 = false;
        goto LAB_004105f5;
      }
      local_38 = 0;
      *param_1 = (int)pbVar22;
    }
LAB_004103dc:
    iVar17 = 0;
    for (pbVar12 = pbVar22 + (-1 - (int)pbVar23); 7 < (int)pbVar12;
        pbVar12 = (byte *)((int)pbVar12 >> 1)) {
      iVar17 = iVar17 + 1;
    }
    puVar14 = (undefined4 *)FUN_0040cc90(iVar17);
    local_30 = puVar14 + 5;
    if (pbVar4[1] == 0) {
      local_34 = 0;
    }
    else {
      iVar17 = 0;
      do {
        local_34 = iVar17 + 1;
        iVar18 = iVar17 + 2;
        iVar17 = local_34;
      } while (pbVar4[iVar18] != 0);
    }
    local_3c = local_30;
    if (pbVar23 < pbVar22) {
      uVar20 = 0;
      iVar17 = 0;
      do {
        while( true ) {
          bVar10 = pbVar22[-1];
          pbVar12 = pbVar22 + -1;
          if (bVar10 == pbVar4[local_34]) break;
          if (iVar17 == 0x20) {
            *local_3c = uVar20;
            bVar10 = pbVar22[-1];
            local_3c = local_3c + 1;
            uVar20 = 0;
            iVar18 = 4;
            iVar17 = 0;
          }
          else {
            iVar18 = iVar17 + 4;
          }
          uVar20 = uVar20 | ((byte)(&DAT_00413180)[bVar10] & 0xf) << ((byte)iVar17 & 0x1f);
          pbVar22 = pbVar12;
          iVar17 = iVar18;
          if (pbVar12 <= pbVar23) goto LAB_004104dc;
        }
        pbVar22 = pbVar12 + -local_34;
      } while (pbVar23 < pbVar22);
LAB_004104dc:
      uVar13 = 0x1f;
      if (uVar20 != 0) {
        for (; uVar20 >> uVar13 == 0; uVar13 = uVar13 - 1) {
        }
      }
      uVar13 = uVar13 ^ 0x1f;
    }
    else {
      uVar20 = 0;
      uVar13 = 0x20;
    }
    *local_3c = uVar20;
    iVar17 = (int)local_3c + (4 - (int)local_30) >> 2;
    puVar14[4] = iVar17;
    iVar17 = iVar17 * 0x20 - uVar13;
    uVar20 = *param_2;
    if ((int)uVar20 < iVar17) {
      uVar13 = iVar17 - uVar20;
      iVar17 = FUN_004115a0((int)puVar14,uVar13);
      uVar21 = 0;
      if (iVar17 != 0) {
        uVar5 = uVar13 - 1;
        uVar21 = 1;
        if ((1 << ((byte)uVar5 & 0x1f) & local_30[(int)uVar5 >> 5]) != 0) {
          if ((uVar5 == 0) || (iVar17 = FUN_004115a0((int)puVar14,uVar5), iVar17 == 0)) {
            uVar21 = 2;
          }
          else {
            uVar21 = 3;
          }
        }
      }
      FUN_0040c9e0((int)puVar14,uVar13);
      local_38 = local_38 + uVar13;
      if ((int)param_2[2] < (int)local_38) goto LAB_004108d0;
      uVar13 = param_2[1];
      if ((int)local_38 < (int)uVar13) {
        local_38 = uVar13 - local_38;
        if ((int)uVar20 <= (int)local_38) goto LAB_00410841;
        uVar13 = local_38 - 1;
        if (uVar21 == 0) goto LAB_0041053f;
        uVar21 = 1;
LAB_00410549:
        uVar20 = uVar20 - local_38;
        if ((1 << ((byte)uVar13 & 0x1f) & local_30[(int)uVar13 >> 5]) == 0) {
          FUN_0040c9e0((int)puVar14,local_38);
          uVar13 = 2;
          local_38 = param_2[1];
          goto LAB_00410a94;
        }
        FUN_0040c9e0((int)puVar14,local_38);
        local_38 = param_2[1];
        uVar13 = param_2[3];
        if (uVar13 != 2) {
          if (uVar13 != 3) {
            if (uVar13 != 1) {
              uVar13 = 0x12;
              goto LAB_004108b2;
            }
            param_5 = (*local_30 | uVar21) & 1;
          }
          if (param_5 == 0) {
            uVar13 = 2;
            goto LAB_00410ac6;
          }
LAB_00410d9f:
          puVar14 = FUN_0040da80(puVar14);
LAB_00410dac:
          uVar13 = 0x22;
          if ((*param_2 - 1 != uVar20) ||
             ((1 << ((byte)uVar20 & 0x1f) & puVar14[((int)uVar20 >> 5) + 5]) == 0))
          goto LAB_004108b2;
          goto LAB_00410d1d;
        }
        uVar13 = 2;
        if (param_5 != 1) goto LAB_00410d9f;
      }
      else {
        uVar13 = 1;
LAB_00410a94:
        if (uVar21 == 0) goto LAB_004108b2;
        uVar5 = param_2[3];
        if (uVar5 == 2) {
          uVar9 = 1 - param_5;
        }
        else {
          uVar9 = param_5;
          if (uVar5 != 3) {
            if ((uVar5 != 1) || ((uVar21 & 2) == 0)) goto LAB_00410ac6;
            uVar9 = (uVar21 | *local_30) & 1;
          }
        }
        if (uVar9 != 0) {
          iVar17 = puVar14[4];
          puVar14 = FUN_0040da80(puVar14);
          if (uVar13 == 2) goto LAB_00410dac;
          if (iVar17 < (int)puVar14[4]) {
LAB_00410cf7:
            FUN_0040c9e0((int)puVar14,1);
            local_38 = local_38 + 1;
            if ((int)param_2[2] < (int)local_38) goto LAB_004108d0;
          }
          else if ((uVar20 & 0x1f) != 0) {
            uVar13 = 0x1f;
            if (puVar14[iVar17 + 4] != 0) {
              for (; (uint)puVar14[iVar17 + 4] >> uVar13 == 0; uVar13 = uVar13 - 1) {
              }
            }
            if ((int)(uVar13 ^ 0x1f) < (int)(0x20 - (uVar20 & 0x1f))) goto LAB_00410cf7;
          }
LAB_00410d1d:
          uVar13 = 0x21;
          goto LAB_004108b2;
        }
      }
LAB_00410ac6:
      uVar13 = uVar13 | 0x10;
LAB_004108b2:
      *param_4 = (int)puVar14;
      *param_3 = local_38;
      return uVar13;
    }
    if (iVar17 < (int)uVar20) {
      puVar14 = (undefined4 *)FUN_0040d2f0(puVar14,uVar20 - iVar17);
      local_38 = local_38 - (uVar20 - iVar17);
      if ((int)local_38 <= (int)param_2[2]) {
        uVar13 = param_2[1];
        if ((int)uVar13 <= (int)local_38) goto LAB_004108ad;
        local_30 = puVar14 + 5;
        local_38 = uVar13 - local_38;
        goto joined_r0x00410839;
      }
    }
    else if ((int)local_38 <= (int)param_2[2]) {
      uVar13 = param_2[1];
      if ((int)uVar13 <= (int)local_38) {
LAB_004108ad:
        uVar13 = 1;
        goto LAB_004108b2;
      }
      local_38 = uVar13 - local_38;
joined_r0x00410839:
      if ((int)local_38 < (int)uVar20) {
        uVar13 = local_38 - 1;
LAB_0041053f:
        uVar21 = 0;
        if (uVar13 != 0) {
          uVar21 = FUN_004115a0((int)puVar14,uVar13);
        }
        goto LAB_00410549;
      }
      uVar21 = 0;
LAB_00410841:
      uVar5 = param_2[3];
      if (uVar5 == 2) {
        if (param_5 == 0) goto LAB_00410c43;
      }
      else if (uVar5 == 3) {
        if (param_5 != 0) goto LAB_00410c43;
      }
      else if ((uVar5 == 1) && (uVar20 == local_38)) {
        if ((uVar20 != 1) && (uVar21 == 0)) {
          iVar17 = FUN_004115a0((int)puVar14,uVar20 - 1);
          if (iVar17 == 0) goto LAB_0041088b;
          uVar13 = param_2[1];
        }
LAB_00410c43:
        puVar14[4] = 1;
        *local_30 = 1;
LAB_0041074c:
        *param_4 = (int)puVar14;
        *param_3 = uVar13;
        piVar15 = _errno();
        *piVar15 = 0x22;
        return 0x62;
      }
LAB_0041088b:
      FUN_0040cd70(puVar14);
LAB_00410893:
      piVar15 = _errno();
      *piVar15 = 0x22;
      return 0x50;
    }
LAB_004108d0:
    FUN_0040cd70(puVar14);
LAB_004108d8:
    piVar15 = _errno();
    *piVar15 = 0x22;
    uVar13 = param_2[3];
    if (uVar13 == 2) {
      if (param_5 == 0) {
        return 0xa3;
      }
      goto LAB_00410937;
    }
    if (uVar13 != 3) goto LAB_004108fc;
  }
  if (param_5 != 0) {
    return 0xa3;
  }
LAB_00410937:
  uVar13 = *param_2 & 0x1f;
  iVar19 = (int)*param_2 >> 5;
  iVar24 = (iVar19 + 1) - (uint)(uVar13 == 0);
  iVar17 = 0;
  iVar18 = iVar24;
  while (iVar18 = iVar18 >> 1, iVar18 != 0) {
    iVar17 = iVar17 + 1;
  }
  iVar17 = FUN_0040cc90(iVar17);
  *param_4 = iVar17;
  *(int *)(iVar17 + 0x10) = iVar24;
  if (iVar19 < 1) {
    iVar18 = 0;
  }
  else {
    puVar1 = (undefined4 *)(iVar17 + 0x14 + iVar19 * 4);
    puVar14 = (undefined4 *)(iVar17 + 0x14);
    if (((int)puVar1 - (int)puVar14 & 4U) == 0) goto LAB_004109a0;
    *puVar14 = 0xffffffff;
    for (puVar14 = (undefined4 *)(iVar17 + 0x18); iVar18 = iVar19, puVar1 != puVar14;
        puVar14 = puVar14 + 2) {
LAB_004109a0:
      *puVar14 = 0xffffffff;
      puVar14[1] = 0xffffffff;
    }
  }
  if (iVar19 < iVar24) {
    *(uint *)(iVar17 + 0x14 + iVar18 * 4) = 0xffffffff >> (0x20U - (char)uVar13 & 0x1f);
  }
  *param_3 = param_2[2];
  return 0x11;
}


// Function: FUN_00410ec0

undefined4 __cdecl FUN_00410ec0(undefined4 *param_1,uint *param_2,uint *param_3)

{
  byte *pbVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint *puVar7;
  uint *puVar8;
  char *pcVar9;
  char *pcVar10;
  uint *puVar11;
  int iVar12;
  uint *puVar13;
  int local_30;
  uint *local_2c;
  uint *local_28;
  uint *local_1c;
  
  uVar4 = *param_2 & 0x1f;
  puVar6 = param_3 + ((int)*param_2 >> 5);
  if (uVar4 == 0) {
    puVar11 = puVar6 + -1;
    local_1c = puVar6;
  }
  else {
    local_1c = puVar6 + 1;
    puVar11 = puVar6;
  }
  local_1c[-1] = 0;
  pcVar10 = (char *)*param_1;
  bVar3 = pcVar10[1];
  if (bVar3 == 0) {
    return 4;
  }
  do {
    if (0x20 < bVar3) {
      if (((bVar3 == 0x30) && ((pcVar10[2] & 0xdfU) == 0x58)) &&
         (uVar5 = (uint)(byte)pcVar10[3], 0x20 < (byte)pcVar10[3])) {
        pcVar9 = pcVar10 + 3;
        pcVar10 = pcVar10 + 2;
        goto LAB_00410f5f;
      }
      break;
    }
    bVar3 = pcVar10[2];
    pcVar10 = pcVar10 + 1;
  } while (bVar3 != 0);
  uVar5 = (uint)(byte)pcVar10[1];
  pcVar9 = pcVar10 + 1;
  if (uVar5 == 0) {
    return 4;
  }
LAB_00410f5f:
  local_28 = (uint *)0x0;
  local_30 = 0;
  iVar12 = 0;
  puVar6 = puVar11;
  puVar13 = puVar11;
  do {
    bVar3 = (&DAT_00413180)[uVar5];
    if (bVar3 == 0) {
      local_2c = puVar13;
      if (0x20 < uVar5) {
LAB_00411283:
        local_28 = puVar6;
        if ((uVar5 != 0x29) || (local_30 == 0)) goto LAB_004112ab;
        *param_1 = pcVar10 + 2;
        goto LAB_0041103f;
      }
      if (local_30 <= (int)local_28) {
LAB_004110fd:
        bVar3 = pcVar9[1];
        pcVar10 = pcVar9;
        while (bVar3 < 0x21) {
          if (bVar3 == 0) {
            return 4;
          }
          pbVar1 = (byte *)(pcVar10 + 2);
          pcVar10 = pcVar10 + 1;
          bVar3 = *pbVar1;
        }
        pcVar9 = pcVar10;
        if (((bVar3 != 0x30) || ((pcVar10[2] & 0xdfU) != 0x58)) ||
           (uVar5 = (uint)(byte)pcVar10[3], (byte)pcVar10[3] < 0x21)) goto LAB_00411168;
        bVar3 = (&DAT_00413180)[uVar5];
        pcVar9 = pcVar10 + 3;
        if (bVar3 != 0) goto LAB_00411150;
        pcVar10 = pcVar10 + 2;
        local_2c = puVar13;
        goto LAB_00411283;
      }
      if ((puVar13 < puVar6) && (iVar12 < 8)) {
        cVar2 = '\b' - (char)iVar12;
        local_2c._0_1_ = cVar2 * '\x04';
        uVar5 = *puVar13;
        puVar7 = puVar13;
        do {
          puVar8 = puVar7 + 1;
          *puVar7 = uVar5 | puVar7[1] << (cVar2 * -4 + 0x20U & 0x1f);
          uVar5 = puVar7[1] >> ((byte)local_2c & 0x1f);
          *puVar8 = uVar5;
          puVar7 = puVar8;
        } while (puVar8 < puVar6);
      }
      if (param_3 < puVar13) {
        puVar6 = puVar13 + -1;
        puVar13[-1] = 0;
        iVar12 = 0;
        local_28 = (uint *)local_30;
        puVar13 = puVar6;
        goto LAB_004110fd;
      }
      bVar3 = pcVar9[1];
      iVar12 = 8;
      pcVar10 = pcVar9;
    }
    else {
LAB_00411150:
      iVar12 = iVar12 + 1;
      local_30 = local_30 + 1;
      if (iVar12 < 9) {
        uVar5 = *puVar13 << 4;
LAB_00411161:
        *puVar13 = bVar3 & 0xf | uVar5;
      }
      else if (param_3 < puVar13) {
        puVar13[-1] = 0;
        uVar5 = 0;
        puVar13 = puVar13 + -1;
        iVar12 = 1;
        goto LAB_00411161;
      }
LAB_00411168:
      bVar3 = pcVar9[1];
      pcVar10 = pcVar9;
    }
    uVar5 = (uint)bVar3;
    pcVar9 = pcVar10 + 1;
    local_2c = puVar13;
  } while (uVar5 != 0);
LAB_00411034:
  local_28 = puVar6;
  if (local_30 == 0) {
    return 4;
  }
LAB_0041103f:
  if ((local_2c < local_28) && (iVar12 < 8)) {
    cVar2 = '\b' - (char)iVar12;
    local_30._0_1_ = cVar2 * -4 + 0x20;
    uVar5 = *local_2c;
    puVar6 = local_2c;
    do {
      puVar13 = puVar6 + 1;
      *puVar6 = uVar5 | puVar6[1] << ((byte)local_30 & 0x1f);
      uVar5 = puVar6[1] >> (cVar2 * '\x04' & 0x1fU);
      *puVar13 = uVar5;
      puVar6 = puVar13;
    } while (puVar13 < local_28);
  }
  puVar6 = local_2c;
  puVar13 = param_3;
  if (param_3 < local_2c) {
    do {
      puVar7 = puVar6 + 1;
      *puVar13 = *puVar6;
      puVar6 = puVar7;
      puVar13 = puVar13 + 1;
    } while (puVar7 <= puVar11);
    uVar4 = (int)puVar11 - (int)local_2c & 0xfffffffc;
    if ((int)puVar11 + 1U < (int)local_2c + 1U) {
      uVar4 = 0;
    }
    puVar6 = (uint *)((int)param_3 + uVar4 + 4);
    do {
      puVar13 = puVar6 + 1;
      *puVar6 = 0;
      puVar6 = puVar13;
    } while (puVar13 <= puVar11);
    uVar5 = local_1c[-1];
  }
  else {
    uVar5 = local_1c[-1];
    if (uVar4 != 0) {
      uVar5 = uVar5 & 0xffffffffU >> (0x20U - (char)uVar4 & 0x1f);
      local_1c[-1] = uVar5;
    }
  }
  while( true ) {
    if (uVar5 != 0) {
      return 5;
    }
    if (param_3 == puVar11) break;
    uVar5 = puVar11[-1];
    puVar11 = puVar11 + -1;
  }
  *param_3 = 1;
  return 5;
LAB_004112ab:
  while (pcVar9 = pcVar9 + 1, uVar5 != 0x29) {
    uVar5 = (uint)*pcVar9;
    if (uVar5 == 0) {
      return 4;
    }
  }
  *param_1 = pcVar9;
  puVar6 = local_28;
  goto LAB_00411034;
}


// Function: FUN_004112e0

void __cdecl FUN_004112e0(int param_1,int param_2,int param_3,undefined4 param_4,int param_5)

{
  char cVar1;
  int iVar2;
  undefined4 *puVar3;
  int iVar4;
  char *pcVar5;
  char *pcVar6;
  
  if (param_3 < 10) {
    iVar4 = 0;
  }
  else {
    iVar2 = 1;
    iVar4 = 0;
    do {
      iVar2 = iVar2 * 2;
      iVar4 = iVar4 + 1;
    } while (iVar2 < (param_3 + 8) / 9);
  }
  puVar3 = (undefined4 *)FUN_0040cc90(iVar4);
  puVar3[4] = 1;
  puVar3[5] = param_4;
  if (param_2 < 10) {
    pcVar6 = (char *)(param_1 + 9);
    param_2 = 9;
  }
  else {
    pcVar6 = (char *)(param_1 + 9);
    do {
      cVar1 = *pcVar6;
      pcVar6 = pcVar6 + 1;
      puVar3 = FUN_0040cde0(puVar3,10,(int)cVar1 - 0x30);
    } while (pcVar6 != (char *)(param_1 + param_2));
  }
  pcVar6 = pcVar6 + param_5;
  if (param_2 < param_3) {
    pcVar5 = pcVar6 + (param_3 - param_2);
    do {
      cVar1 = *pcVar6;
      pcVar6 = pcVar6 + 1;
      puVar3 = FUN_0040cde0(puVar3,10,(int)cVar1 - 0x30);
    } while (pcVar6 != pcVar5);
  }
  return;
}


// Function: FUN_004113d0

float10 __cdecl FUN_004113d0(int param_1,int param_2)

{
  double dVar1;
  double dVar2;
  float10 fVar3;
  undefined4 local_3c;
  int iStack_38;
  undefined4 local_34;
  int iStack_30;
  int local_14;
  int local_10 [2];
  
  fVar3 = FUN_0040d730(param_1,&local_14);
  dVar1 = (double)fVar3;
  local_3c = SUB84(dVar1,0);
  iStack_38 = (int)((ulonglong)dVar1 >> 0x20);
  fVar3 = FUN_0040d730(param_2,local_10);
  dVar2 = (double)fVar3;
  local_34 = SUB84(dVar2,0);
  local_10[0] = ((*(int *)(param_1 + 0x10) - *(int *)(param_2 + 0x10)) * 0x20 + local_14) -
                local_10[0];
  if (0 < local_10[0]) {
    return (float10)(double)CONCAT44(local_10[0] * 0x100000 + iStack_38,local_3c) / (float10)dVar2;
  }
  iStack_30 = (int)((ulonglong)dVar2 >> 0x20);
  return (float10)dVar1 / (float10)(double)CONCAT44(iStack_30 + local_10[0] * -0x100000,local_34);
}


// Function: FUN_00411490

undefined4 __cdecl FUN_00411490(undefined4 *param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  char *pcVar3;
  
  pcVar3 = (char *)*param_1;
  do {
    cVar1 = *param_2;
    param_2 = param_2 + 1;
    pcVar3 = pcVar3 + 1;
    if (cVar1 == 0) {
      *param_1 = pcVar3;
      return 1;
    }
    iVar2 = (int)*pcVar3;
    if (iVar2 - 0x41U < 0x1a) {
      iVar2 = iVar2 + 0x20;
    }
  } while (iVar2 == cVar1);
  return 0;
}


// Function: FUN_00411500

void __cdecl FUN_00411500(undefined4 *param_1,int param_2,int param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  undefined4 *puVar5;
  
  puVar3 = (undefined4 *)(param_3 + 0x14);
  puVar1 = param_1 + (param_2 + -1 >> 5) + 1;
  puVar4 = puVar3 + *(int *)(param_3 + 0x10);
  puVar5 = param_1;
  if (puVar3 < puVar4) {
    do {
      puVar2 = puVar3 + 1;
      *puVar5 = *puVar3;
      puVar3 = puVar2;
      puVar5 = puVar5 + 1;
    } while (puVar2 < puVar4);
    param_1 = (undefined4 *)((int)param_1 + ((int)puVar4 + (-0x15 - param_3) & 0xfffffffcU) + 4);
  }
  if (param_1 < puVar1) {
    *param_1 = 0;
    if (param_1 + 1 < puVar1) {
      puVar3 = param_1 + 1;
      if ((~(uint)param_1 + (int)puVar1 >> 2 & 1) != 0) {
        puVar3 = param_1 + 2;
        param_1[1] = 0;
        if (puVar1 <= puVar3) {
          return;
        }
      }
      do {
        *puVar3 = 0;
        puVar4 = puVar3 + 2;
        puVar3[1] = 0;
        puVar3 = puVar4;
      } while (puVar4 < puVar1);
    }
  }
  return;
}


// Function: FUN_004115a0

undefined4 __cdecl FUN_004115a0(int param_1,uint param_2)

{
  uint *puVar1;
  uint *puVar2;
  int iVar3;
  uint *puVar4;
  sbyte sVar5;
  int iVar6;
  
  iVar3 = *(int *)(param_1 + 0x10);
  puVar1 = (uint *)(param_1 + 0x14);
  iVar6 = (int)param_2 >> 5;
  if (iVar3 < iVar6) {
    puVar4 = puVar1 + iVar3;
  }
  else {
    puVar4 = puVar1 + iVar6;
    if (((iVar6 < iVar3) && ((param_2 & 0x1f) != 0)) &&
       (sVar5 = (sbyte)(param_2 & 0x1f), *puVar4 != (*puVar4 >> sVar5) << sVar5)) {
      return 1;
    }
  }
  do {
    if (puVar4 <= puVar1) {
      return 0;
    }
    puVar2 = puVar4 + -1;
    puVar4 = puVar4 + -1;
  } while (*puVar2 == 0);
  return 1;
}


// Function: FUN_00411620

int __cdecl FUN_00411620(int param_1,int param_2)

{
  int iVar1;
  
  iVar1 = 0;
  if (param_2 != 0) {
    do {
      if (*(short *)(param_1 + iVar1 * 2) == 0) {
        return iVar1;
      }
      iVar1 = iVar1 + 1;
    } while (param_2 != iVar1);
  }
  return param_2;
}


// Function: FUN_00411650

int __cdecl FUN_00411650(LPSTR param_1,WCHAR param_2,UINT param_3,int param_4)

{
  int iVar1;
  int *piVar2;
  WCHAR local_20 [8];
  BOOL local_10 [4];
  
  local_20[0] = param_2;
  if (param_3 == 0) {
    if (0xff < (ushort)param_2) {
LAB_004116d8:
      piVar2 = _errno();
      *piVar2 = 0x2a;
      return -1;
    }
    *param_1 = (CHAR)param_2;
    iVar1 = 1;
  }
  else {
    local_10[0] = 0;
    iVar1 = WideCharToMultiByte(param_3,0,local_20,1,param_1,param_4,(LPCSTR)0x0,local_10);
    if ((iVar1 == 0) || (local_10[0] != 0)) goto LAB_004116d8;
  }
  return iVar1;
}


// Function: FUN_004116f0

void __cdecl FUN_004116f0(LPSTR param_1,WCHAR param_2)

{
  int iVar1;
  UINT UVar2;
  CHAR local_11 [5];
  
  if (param_1 == (LPSTR)0x0) {
    param_1 = local_11;
  }
  iVar1 = FUN_004122e0();
  UVar2 = thunk_FUN_00412210();
  FUN_00411650(param_1,param_2,UVar2,iVar1);
  return;
}


// Function: FUN_00411870

undefined8 __cdecl FUN_00411870(char *param_1,undefined4 *param_2,uint param_3)

{
  char cVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  int *piVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  ulonglong uVar10;
  
  if (param_2 != (undefined4 *)0x0) {
    *param_2 = param_1;
  }
  if ((param_3 == 1) || (0x24 < param_3)) {
    piVar5 = _errno();
    *piVar5 = 0x21;
  }
  else {
    while (iVar2 = isspace((int)*param_1), iVar2 != 0) {
      param_1 = param_1 + 1;
    }
    cVar1 = *param_1;
    iVar2 = (int)cVar1;
    if ((iVar2 - 0x2bU & 0xfd) == 0) {
      iVar2 = (int)param_1[1];
      param_1 = param_1 + 1;
    }
    if (param_3 == 0) {
      param_3 = 10;
      if ((char)iVar2 == '0') {
        if ((param_1[1] & 0xdfU) == 0x58) goto LAB_004119eb;
        param_3 = 8;
      }
    }
    else if (((param_3 == 0x10) && ((char)iVar2 == '0')) && ((param_1[1] & 0xdfU) == 0x58)) {
LAB_004119eb:
      iVar2 = (int)param_1[2];
      param_3 = 0x10;
      param_1 = param_1 + 2;
    }
    iVar2 = isdigit(iVar2);
    if (iVar2 == 0) {
      iVar2 = isupper((int)*param_1);
      if (iVar2 == 0) {
        iVar2 = islower((int)*param_1);
        if (iVar2 == 0) goto LAB_00411a5b;
        uVar3 = (int)*param_1 - 0x57;
      }
      else {
        uVar3 = (int)*param_1 - 0x37;
      }
    }
    else {
      uVar3 = (int)*param_1 - 0x30;
    }
    if (uVar3 < param_3) {
      bVar9 = false;
      uVar6 = (int)uVar3 >> 0x1f;
LAB_00411960:
      uVar8 = uVar6;
      uVar7 = uVar3;
      param_1 = param_1 + 1;
      iVar2 = isdigit((int)*param_1);
      if (iVar2 == 0) {
        iVar2 = isupper((int)*param_1);
        if (iVar2 == 0) {
          iVar2 = islower((int)*param_1);
          if (iVar2 == 0) goto LAB_00411a20;
          uVar6 = (int)*param_1 - 0x57;
        }
        else {
          uVar6 = (int)*param_1 - 0x37;
        }
      }
      else {
        uVar6 = (int)*param_1 - 0x30;
      }
      if (uVar6 < param_3) {
        uVar10 = FUN_004127d0(0xffffffff,0xffffffff,param_3,(int)param_3 >> 0x1f);
        uVar3 = (uint)(uVar10 + 1 >> 0x20);
        if (uVar8 <= uVar3 && (uint)((uint)(uVar10 + 1) < uVar7) <= uVar3 - uVar8)
        goto LAB_00411930;
        goto LAB_004119bb;
      }
      goto LAB_00411a20;
    }
  }
LAB_00411a5b:
  uVar7 = 0;
  uVar8 = 0;
LAB_00411a5f:
  return CONCAT44(uVar8,uVar7);
LAB_00411930:
  uVar4 = (uint)((ulonglong)uVar7 * (ulonglong)param_3);
  uVar3 = uVar4 + uVar6;
  uVar6 = (int)((ulonglong)uVar7 * (ulonglong)param_3 >> 0x20) +
          ((int)param_3 >> 0x1f) * uVar7 + param_3 * uVar8 + ((int)uVar6 >> 0x1f) +
          (uint)CARRY4(uVar4,uVar6);
  if (uVar6 < uVar8 || uVar6 - uVar8 < (uint)(uVar3 < uVar7)) {
LAB_004119bb:
    bVar9 = true;
    uVar3 = uVar7;
    uVar6 = uVar8;
  }
  goto LAB_00411960;
LAB_00411a20:
  if (param_2 != (undefined4 *)0x0) {
    *param_2 = param_1;
  }
  if (bVar9) {
    piVar5 = _errno();
    uVar7 = 0xffffffff;
    *piVar5 = 0x22;
    uVar8 = uVar7;
  }
  else if (cVar1 == '-') {
    bVar9 = uVar7 != 0;
    uVar7 = -uVar7;
    uVar8 = -(uVar8 + bVar9);
  }
  goto LAB_00411a5f;
}


// Function: FUN_00411b10

undefined8 __cdecl FUN_00411b10(char *param_1,undefined4 *param_2,uint param_3)

{
  char cVar1;
  ulonglong uVar2;
  int iVar3;
  uint uVar4;
  int *piVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  longlong lVar10;
  
  if (param_2 != (undefined4 *)0x0) {
    *param_2 = param_1;
  }
  if ((param_3 == 1) || (0x24 < param_3)) {
    piVar5 = _errno();
    *piVar5 = 0x21;
    return 0;
  }
  while (iVar3 = isspace((int)*param_1), iVar3 != 0) {
    param_1 = param_1 + 1;
  }
  cVar1 = *param_1;
  iVar3 = (int)cVar1;
  if ((iVar3 - 0x2bU & 0xfd) == 0) {
    iVar3 = (int)param_1[1];
    param_1 = param_1 + 1;
  }
  if (param_3 == 0) {
    param_3 = 10;
    if ((char)iVar3 != '0') goto LAB_00411b89;
    if ((param_1[1] & 0xdfU) != 0x58) {
      param_3 = 8;
      goto LAB_00411b89;
    }
  }
  else if (((param_3 != 0x10) || ((char)iVar3 != '0')) || ((param_1[1] & 0xdfU) != 0x58))
  goto LAB_00411b89;
  iVar3 = (int)param_1[2];
  param_3 = 0x10;
  param_1 = param_1 + 2;
LAB_00411b89:
  iVar3 = isdigit(iVar3);
  if (iVar3 == 0) {
    iVar3 = isupper((int)*param_1);
    if (iVar3 == 0) {
      iVar3 = islower((int)*param_1);
      if (iVar3 == 0) {
        return 0;
      }
      uVar4 = (int)*param_1 - 0x57;
    }
    else {
      uVar4 = (int)*param_1 - 0x37;
    }
  }
  else {
    uVar4 = (int)*param_1 - 0x30;
  }
  if (param_3 <= uVar4) {
    return 0;
  }
  uVar8 = (int)uVar4 >> 0x1f;
  bVar9 = false;
  do {
    param_1 = param_1 + 1;
    iVar3 = isdigit((int)*param_1);
    if (iVar3 == 0) {
      iVar3 = isupper((int)*param_1);
      if (iVar3 == 0) {
        iVar3 = islower((int)*param_1);
        if (iVar3 == 0) {
LAB_00411cd0:
          if (param_2 != (undefined4 *)0x0) {
            *param_2 = param_1;
          }
          if (cVar1 == '-') {
            if ((0x80000000 < uVar8 || 0x80000000 - uVar8 < (uint)(uVar4 != 0)) || (bVar9)) {
              piVar5 = _errno();
              uVar8 = 0x80000000;
              *piVar5 = 0x22;
              uVar4 = 0;
            }
            else {
              bVar9 = uVar4 != 0;
              uVar4 = -uVar4;
              uVar8 = -(uint)bVar9 - uVar8;
            }
          }
          else if (((int)uVar8 < 0) || (bVar9)) {
            piVar5 = _errno();
            uVar8 = 0x7fffffff;
            *piVar5 = 0x22;
            uVar4 = 0xffffffff;
          }
          return CONCAT44(uVar8,uVar4);
        }
        uVar7 = (int)*param_1 - 0x57;
      }
      else {
        uVar7 = (int)*param_1 - 0x37;
      }
    }
    else {
      uVar7 = (int)*param_1 - 0x30;
    }
    if (param_3 <= uVar7) goto LAB_00411cd0;
    lVar10 = FUN_00412660(0xffffffff,0x7fffffff,param_3,(int)param_3 >> 0x1f);
    uVar6 = (uint)((ulonglong)(lVar10 + 2) >> 0x20);
    if (uVar6 < uVar8 || uVar6 - uVar8 < (uint)((uint)(lVar10 + 2) < uVar4)) {
      bVar9 = true;
    }
    else {
      iVar3 = ((int)param_3 >> 0x1f) * uVar4;
      uVar2 = (ulonglong)uVar4;
      uVar6 = (uint)(uVar2 * param_3);
      uVar4 = uVar7 + uVar6;
      uVar8 = ((int)uVar7 >> 0x1f) + (int)(uVar2 * param_3 >> 0x20) + iVar3 + param_3 * uVar8 +
              (uint)CARRY4(uVar7,uVar6);
    }
  } while( true );
}


// Function: FUN_00411e00

uint __cdecl FUN_00411e00(char *param_1,uint param_2)

{
  char *pcVar1;
  uint uVar2;
  
  uVar2 = 0;
  pcVar1 = param_1;
  if (param_2 != 0) {
    do {
      if (*pcVar1 == '\0') {
        return uVar2;
      }
      pcVar1 = pcVar1 + 1;
      uVar2 = (int)pcVar1 - (int)param_1;
    } while (uVar2 < param_2);
  }
  return uVar2;
}


// Function: FUN_00411e40

undefined4 __cdecl
FUN_00411e40(LPWSTR param_1,byte *param_2,int param_3,byte *param_4,UINT param_5,uint param_6)

{
  byte TestChar;
  uint uVar1;
  BOOL BVar2;
  int iVar3;
  int *piVar4;
  char cVar5;
  undefined4 local_10;
  
  if (param_2 == (byte *)0x0) {
    return 0;
  }
  if (param_3 == 0) {
    return 0xfffffffe;
  }
  local_10 = *(undefined4 *)param_4;
  TestChar = *param_2;
  param_4[0] = 0;
  param_4[1] = 0;
  param_4[2] = 0;
  param_4[3] = 0;
  if (TestChar == 0) {
    *param_1 = L'\0';
    return 0;
  }
  if (param_6 < 2) {
LAB_00411ef8:
    if (param_5 == 0) {
      *param_1 = (ushort)*param_2;
    }
    else {
      iVar3 = MultiByteToWideChar(param_5,8,(LPCSTR)param_2,1,param_1,1);
      if (iVar3 == 0) goto LAB_00411f9c;
    }
    return 1;
  }
  cVar5 = (char)local_10;
  if (cVar5 == '\0') {
    BVar2 = IsDBCSLeadByteEx(param_5,TestChar);
    if (BVar2 == 0) goto LAB_00411ef8;
    if (param_3 == 1) {
      *param_4 = *param_2;
      return 0xfffffffe;
    }
  }
  else {
    uVar1 = (uint)local_10 >> 0x10;
    local_10._2_2_ = (undefined2)uVar1;
    local_10._0_2_ = CONCAT11(TestChar,cVar5);
    param_2 = (byte *)&local_10;
  }
  iVar3 = MultiByteToWideChar(param_5,8,(LPCSTR)param_2,2,param_1,1);
  if (iVar3 != 0) {
    return 2;
  }
LAB_00411f9c:
  piVar4 = _errno();
  *piVar4 = 0x2a;
  return 0xffffffff;
}


// Function: FUN_00411fc0

void __cdecl FUN_00411fc0(LPWSTR param_1,byte *param_2,int param_3,byte *param_4)

{
  uint uVar1;
  UINT UVar2;
  WCHAR local_e;
  
  local_e = L'\0';
  if (param_1 == (LPWSTR)0x0) {
    param_1 = &local_e;
  }
  uVar1 = FUN_004122e0();
  UVar2 = thunk_FUN_00412210();
  if (param_4 == (byte *)0x0) {
    param_4 = &DAT_00419a68;
  }
  FUN_00411e40(param_1,param_2,param_3,param_4,UVar2,uVar1);
  return;
}


// Function: FUN_00412160

void __cdecl FUN_00412160(byte *param_1,int param_2,byte *param_3)

{
  uint uVar1;
  UINT UVar2;
  WCHAR local_e [3];
  
  local_e[0] = L'\0';
  uVar1 = FUN_004122e0();
  UVar2 = thunk_FUN_00412210();
  if (param_3 == (byte *)0x0) {
    param_3 = &DAT_00419a60;
  }
  FUN_00411e40(local_e,param_1,param_2,param_3,UVar2,uVar1);
  return;
}


// Function: FUN_004121c0

undefined4 FUN_004121c0(void)

{
  return *DAT_00419a6c;
}


// Function: FUN_004121d0

int FUN_004121d0(void)

{
  char *pcVar1;
  int iVar2;
  
  pcVar1 = setlocale(2,(char *)0x0);
  pcVar1 = strchr(pcVar1,0x2e);
  iVar2 = 0;
  if (pcVar1 != (char *)0x0) {
    iVar2 = atoi(pcVar1 + 1);
  }
  return iVar2;
}


// Function: FUN_00412210

void FUN_00412210(void)

{
  HMODULE hModule;
  code *pcVar1;
  
  hModule = GetModuleHandleA("msvcrt.dll");
  if (hModule != (HMODULE)0x0) {
    pcVar1 = GetProcAddress(hModule,"___lc_codepage_func");
    if (pcVar1 == (FARPROC)0x0) {
      DAT_00419a6c = GetProcAddress(hModule,"__lc_codepage");
      if (DAT_00419a6c == (FARPROC)0x0) goto LAB_00412258;
      pcVar1 = FUN_004121c0;
    }
    PTR_FUN_00413288 = pcVar1;
    (*pcVar1)();
    return;
  }
LAB_00412258:
  PTR_FUN_00413288 = FUN_004121d0;
  FUN_004121d0();
  return;
}


// Function: FUN_004122a0

int __cdecl FUN_004122a0(undefined4 *param_1,undefined4 *param_2)

{
  int iVar1;
  
  while( true ) {
    if (param_2 <= param_1) {
      return 0;
    }
    if (((code *)*param_1 != (code *)0x0) && (iVar1 = (*(code *)*param_1)(), iVar1 != 0)) break;
    param_1 = param_1 + 1;
  }
  return iVar1;
}


// Function: FUN_004122e0

undefined4 FUN_004122e0(void)

{
  undefined4 *puVar1;
  
  puVar1 = (undefined4 *)__p___mb_cur_max();
  return *puVar1;
}


// Function: FUN_004122f0

int __cdecl FUN_004122f0(int *param_1,int *param_2,int *param_3,int param_4,_startupinfo *param_5)

{
  int local_18;
  char **local_14;
  char **local_10 [3];
  
  local_18 = -1;
  local_14 = (char **)0x0;
  local_10[0] = (char **)0x0;
  __getmainargs(&local_18,&local_14,local_10,param_4,param_5);
  if (local_18 != -1) {
    if ((local_14 == (char **)0x0) || (local_10[0] == (char **)0x0)) {
      local_18 = -1;
    }
    else {
      *param_1 = local_18;
      *param_2 = (int)local_14;
      *param_3 = (int)local_10[0];
      local_18 = 0;
    }
  }
  return local_18;
}


// Function: FUN_00412380

void __cdecl FUN_00412380(uint param_1)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = FUN_004124a0(0);
  if (uVar1 <= param_1) {
    uVar1 = FUN_004124a0(0x13);
    if (param_1 <= uVar1) {
      iVar2 = FUN_004124a0(0);
      _lock(((int)(param_1 - iVar2) >> 5) + 0x10);
      *(uint *)(param_1 + 0xc) = *(uint *)(param_1 + 0xc) | 0x8000;
      return;
    }
  }
  EnterCriticalSection((LPCRITICAL_SECTION)(param_1 + 0x20));
  return;
}


// Function: FUN_004123f0

void __cdecl FUN_004123f0(uint param_1)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = FUN_004124a0(0);
  if (uVar1 <= param_1) {
    uVar1 = FUN_004124a0(0x13);
    if (param_1 <= uVar1) {
      *(uint *)(param_1 + 0xc) = *(uint *)(param_1 + 0xc) & 0xffff7fff;
      iVar2 = FUN_004124a0(0);
      _unlock(((int)(param_1 - iVar2) >> 5) + 0x10);
      return;
    }
  }
  LeaveCriticalSection((LPCRITICAL_SECTION)(param_1 + 0x20));
  return;
}


// Function: FUN_00412470

undefined4 __cdecl FUN_00412470(undefined4 param_1)

{
  undefined4 uVar1;
  
  uVar1 = DAT_00419a70;
  LOCK();
  DAT_00419a70 = param_1;
  UNLOCK();
  return uVar1;
}


// Function: FUN_00412480

undefined4 __cdecl FUN_00412480(int param_1)

{
  if (param_1 != 1) {
    return 2;
  }
  return 0xffffffff;
}


// Function: FUN_004124a0

int __cdecl FUN_004124a0(int param_1)

{
  int iVar1;
  
  iVar1 = __p__iob();
  return iVar1 + param_1 * 0x20;
}


// Function: FUN_00412660

undefined8 __cdecl FUN_00412660(uint param_1,uint param_2,uint param_3,uint param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  byte bVar5;
  int iVar6;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  bool bVar11;
  undefined4 local_2c;
  
  uVar9 = 0;
  local_2c = param_1;
  if ((int)param_2 < 0) {
    local_2c = -param_1;
    uVar9 = 0xffffffff;
    param_2 = -(param_2 + (param_1 != 0));
  }
  if ((int)param_4 < 0) {
    uVar9 = ~uVar9;
    bVar11 = param_3 != 0;
    param_3 = -param_3;
    param_4 = -(param_4 + bVar11);
    if (param_4 != 0) {
      if (param_2 < param_4) goto LAB_0041279b;
      uVar10 = 0x1f;
      if (param_4 != 0) {
        for (; param_4 >> uVar10 == 0; uVar10 = uVar10 - 1) {
        }
      }
      uVar10 = uVar10 ^ 0x1f;
      if (uVar10 == 0) {
        uVar10 = 0;
        if ((param_4 < param_2) || (iVar6 = 0, param_3 <= local_2c)) {
          iVar6 = 1;
        }
        goto LAB_004126be;
      }
      goto LAB_004126e6;
    }
  }
  else if (param_4 != 0) {
    if (param_2 < param_4) {
LAB_0041279b:
      uVar10 = 0;
      iVar6 = 0;
      goto LAB_004126be;
    }
    uVar10 = 0x1f;
    if (param_4 != 0) {
      for (; param_4 >> uVar10 == 0; uVar10 = uVar10 - 1) {
      }
    }
    uVar10 = uVar10 ^ 0x1f;
LAB_004126e6:
    bVar5 = (byte)uVar10;
    bVar7 = 0x20 - bVar5;
    uVar1 = (ulonglong)(param_4 << (bVar5 & 0x1f) | param_3 >> (bVar7 & 0x1f));
    uVar2 = CONCAT44(param_2 >> (bVar7 & 0x1f),
                     param_2 << (bVar5 & 0x1f) | local_2c >> (bVar7 & 0x1f));
    uVar3 = uVar2 / uVar1;
    iVar6 = (int)uVar3;
    uVar10 = (uint)(uVar2 % uVar1);
    lVar4 = (uVar3 & 0xffffffff) * (ulonglong)(param_3 << (bVar5 & 0x1f));
    uVar8 = (uint)((ulonglong)lVar4 >> 0x20);
    if ((uVar10 < uVar8) || ((local_2c << (bVar5 & 0x1f) < (uint)lVar4 && (uVar10 == uVar8)))) {
      iVar6 = iVar6 + -1;
    }
    uVar10 = 0;
    goto LAB_004126be;
  }
  if (param_2 < param_3) {
    uVar10 = 0;
    iVar6 = (int)(CONCAT44(param_2,local_2c) / (ulonglong)param_3);
  }
  else {
    if (param_3 == 0) {
      param_3 = 1 / 0;
    }
    uVar10 = param_2 / param_3;
    iVar6 = (int)(((ulonglong)param_2 % (ulonglong)param_3 << 0x20 | (ulonglong)local_2c) /
                 (ulonglong)param_3);
  }
LAB_004126be:
  if (uVar9 != 0) {
    bVar11 = iVar6 != 0;
    iVar6 = -iVar6;
    uVar10 = -(uVar10 + bVar11);
  }
  return CONCAT44(uVar10,iVar6);
}


// Function: FUN_004127d0

ulonglong __cdecl FUN_004127d0(uint param_1,uint param_2,uint param_3,uint param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  byte bVar5;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  
  if (param_4 != 0) {
    if (param_2 < param_4) {
      uVar6 = 0;
    }
    else {
      uVar6 = 0x1f;
      if (param_4 != 0) {
        for (; param_4 >> uVar6 == 0; uVar6 = uVar6 - 1) {
        }
      }
      if ((uVar6 ^ 0x1f) == 0) {
        if ((param_4 < param_2) || (uVar6 = 0, param_3 <= param_1)) {
          uVar6 = 1;
        }
      }
      else {
        bVar5 = (byte)(uVar6 ^ 0x1f);
        bVar7 = 0x20 - bVar5;
        uVar1 = (ulonglong)(param_4 << (bVar5 & 0x1f) | param_3 >> (bVar7 & 0x1f));
        uVar2 = CONCAT44(param_2 >> (bVar7 & 0x1f),
                         param_1 >> (bVar7 & 0x1f) | param_2 << (bVar5 & 0x1f));
        uVar3 = uVar2 / uVar1;
        uVar6 = (uint)uVar3;
        uVar8 = (uint)(uVar2 % uVar1);
        lVar4 = (uVar3 & 0xffffffff) * (ulonglong)(param_3 << (bVar5 & 0x1f));
        uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
        if ((uVar8 < uVar9) || ((param_1 << (bVar5 & 0x1f) < (uint)lVar4 && (uVar8 == uVar9)))) {
          uVar6 = uVar6 - 1;
        }
      }
    }
    return (ulonglong)uVar6;
  }
  if (param_3 <= param_2) {
    if (param_3 == 0) {
      param_3 = 1 / 0;
    }
    return CONCAT44(param_2 / param_3,
                    (int)(((ulonglong)param_2 % (ulonglong)param_3 << 0x20 | (ulonglong)param_1) /
                         (ulonglong)param_3));
  }
  return CONCAT44(param_2,param_1) / (ulonglong)param_3 & 0xffffffff;
}

