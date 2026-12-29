
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00107fc0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00107fc0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00107ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00107fb0)
            (FUN_00101290,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_001010f0

/* WARNING: Removing unreachable block (ram,0x00101103) */
/* WARNING: Removing unreachable block (ram,0x0010110f) */

void FUN_001010f0(void)

{
  return;
}


// Function: FUN_00101120

/* WARNING: Removing unreachable block (ram,0x00101144) */
/* WARNING: Removing unreachable block (ram,0x00101150) */

void FUN_00101120(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00108050 == '\0') {
    if (PTR___cxa_finalize_00107fd0 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00108048);
    }
    FUN_001010f0();
    DAT_00108050 = 1;
    return;
  }
  return;
}


// Function: _INIT_1

/* WARNING: Removing unreachable block (ram,0x0010122a) */
/* WARNING: Removing unreachable block (ram,0x00101271) */
/* WARNING: Removing unreachable block (ram,0x00101285) */

void _INIT_1(void)

{
  code *pcVar1;
  
  pcVar1 = (code *)FUN_001037a0(0xd1b4c31380bfd72);
  (*pcVar1)(4,0);
  syscall();
  syscall();
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_00101290

undefined4 FUN_00101290(int param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  int iVar2;
  int iVar3;
  code *pcVar4;
  undefined8 uVar5;
  undefined4 local_c;
  
  FUN_00101bb0(0);
  FUN_00101400();
  if (param_1 < 3) {
    pcVar4 = (code *)FUN_001037a0(0x1866879e4269a7a8);
    uVar1 = *(undefined8 *)PTR_stderr_00107fd8;
    uVar5 = FUN_00104f40(4);
    (*pcVar4)(uVar1,uVar5,*param_2);
    local_c = 1;
  }
  else {
    uVar1 = param_2[1];
    pcVar4 = (code *)FUN_001037a0(0xa9d7fbb51facc52d);
    iVar2 = (*pcVar4)(uVar1,0);
    uVar1 = param_2[2];
    pcVar4 = (code *)FUN_001037a0(0xa9d7fbb51facc52d);
    iVar3 = (*pcVar4)(uVar1,0x41,0x180);
    if ((iVar2 == -1) || (iVar3 == -1)) {
      pcVar4 = (code *)FUN_001037a0(0x1866879e4269a7a8);
      uVar1 = *(undefined8 *)PTR_stderr_00107fd8;
      uVar5 = FUN_00104f40(5);
      (*pcVar4)(uVar1,uVar5);
      local_c = 2;
    }
    else {
      local_c = FUN_001014a0(iVar2,iVar3);
      pcVar4 = (code *)FUN_001037a0(0xe4ce4fa99d9fc411);
      (*pcVar4)(iVar3);
      pcVar4 = (code *)FUN_001037a0(0xe4ce4fa99d9fc411);
      (*pcVar4)(iVar2);
    }
  }
  return local_c;
}


// Function: FUN_00101400

void FUN_00101400(void)

{
  code *pcVar1;
  undefined8 *puVar2;
  char *local_18;
  
  pcVar1 = (code *)FUN_001037a0(0xd1784e6f0d2623cc);
  (*pcVar1)();
  pcVar1 = (code *)FUN_001037a0(0x3e6148baec7ff292);
  puVar2 = (undefined8 *)(*pcVar1)(0);
  if (puVar2 == (undefined8 *)0x0) {
    FUN_00101d00();
  }
  for (local_18 = (char *)*puVar2; *local_18 != '\0'; local_18 = local_18 + 1) {
  }
  FUN_00103a90(*puVar2,(long)local_18 - (long)*puVar2);
  return;
}


// Function: FUN_001014a0

undefined4 FUN_001014a0(undefined4 param_1,undefined4 param_2)

{
  int iVar1;
  code *pcVar2;
  undefined8 uVar3;
  code *pcVar4;
  undefined8 uVar5;
  undefined1 local_528 [1032];
  undefined8 local_120;
  undefined1 local_118 [16];
  undefined8 local_108;
  undefined8 local_100;
  undefined8 local_f8;
  ulong local_f0;
  undefined8 local_e8;
  ulong local_e0;
  char *local_d8;
  undefined8 local_d0;
  byte local_c8 [64];
  undefined8 local_88;
  undefined8 local_80;
  int local_74;
  long local_70;
  undefined8 local_68;
  char *local_60;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  char *local_48;
  char *local_40;
  char *local_38;
  char *local_30;
  ulong local_28;
  ulong local_20;
  char *local_18;
  byte *local_10;
  
  local_54 = param_2;
  local_50 = param_1;
  local_60 = (char *)FUN_00104fa0(1);
  pcVar2 = (code *)FUN_001037a0(0x8e1f45ec8b7cd4ea);
  local_30 = local_60;
  for (local_38 = local_60; *local_38 != '\0'; local_38 = local_38 + 1) {
  }
  local_68 = (*pcVar2)(local_60,(long)local_38 - (long)local_60 & 0xffffffff);
  pcVar2 = (code *)FUN_001037a0(0xb4918233515085f3);
  local_70 = (*pcVar2)(local_68,0,0);
  if (local_70 == 0) {
    local_4c = 5;
  }
  else {
    pcVar2 = (code *)FUN_001037a0(0x40a6d2d8223840c5);
    local_74 = (*pcVar2)(local_70,0);
    pcVar2 = (code *)FUN_001037a0(0x9424183f49be4120);
    local_88 = (*pcVar2)((long)local_74);
    local_80 = local_88;
    pcVar2 = (code *)FUN_001037a0(0x40a6d2d8223840c5);
    (*pcVar2)(local_70,&local_88);
    local_d0 = 0x40;
    pcVar2 = (code *)FUN_001037a0(0x2ebabe20ba65db6a);
    uVar3 = FUN_00104f40(2);
    iVar1 = (*pcVar2)(0,uVar3,0,local_80,(long)local_74,local_c8,&local_d0);
    if (iVar1 == 0) {
      local_4c = 6;
    }
    else {
      local_d8 = (char *)FUN_00104f40(3);
      for (local_48 = local_d8; *local_48 != '\0'; local_48 = local_48 + 1) {
      }
      local_e0 = (long)local_48 - (long)local_d8;
      local_10 = local_c8;
      for (local_28 = 0; local_28 < local_e0; local_28 = local_28 + 1) {
        local_10[local_28] = local_10[local_28] ^ local_d8[local_28];
      }
      local_40 = local_d8;
      local_20 = local_e0;
      local_18 = local_d8;
      pcVar2 = (code *)FUN_001037a0(0x5e36334015b52bfb);
      local_e8 = (*pcVar2)(local_70,0);
      pcVar2 = (code *)FUN_001037a0(0x4537d85c80c3710b);
      (*pcVar2)(local_e8);
      pcVar2 = (code *)FUN_001037a0(0xe7f087ea1ce81b0a);
      (*pcVar2)(local_e8,4);
      local_f0 = 0;
      pcVar2 = (code *)FUN_001037a0(0x8eccc0a80da14d74);
      iVar1 = (*pcVar2)(local_e8,0,&local_f0,local_c8,local_d0);
      if (iVar1 < 1) {
        local_4c = 7;
      }
      else {
        pcVar2 = (code *)FUN_001037a0(0x9424183f49be4120);
        local_f8 = (*pcVar2)(local_f0);
        pcVar2 = (code *)FUN_001037a0(0x8eccc0a80da14d74);
        iVar1 = (*pcVar2)(local_e8,local_f8,&local_f0,local_c8,local_d0);
        if (iVar1 < 1) {
          local_4c = 7;
        }
        else {
          pcVar2 = (code *)FUN_001037a0(0x173fb264b51f1674);
          local_100 = (*pcVar2)(local_54,0);
          pcVar2 = (code *)FUN_001037a0(0xc2452b8278db0e88);
          pcVar4 = (code *)FUN_001037a0(0xf1909c3d50be3d40);
          uVar3 = (*pcVar4)();
          local_108 = (*pcVar2)(uVar3);
          pcVar2 = (code *)FUN_001037a0(0x18f8535d03f03d1e);
          (*pcVar2)(local_108,0x100);
          pcVar2 = (code *)FUN_001037a0(0xd3514dc02b74e669);
          (*pcVar2)(local_108,local_100);
          pcVar2 = (code *)FUN_001037a0(0x594f0aba82c44c93);
          (*pcVar2)(local_108,local_f8,local_f0 & 0xffffffff);
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_108,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0x594f0aba82c44c93);
          (*pcVar2)(local_100,"\n",1);
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_100,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0x9fc7d7293ac04040);
          (*pcVar2)(local_118,0x10);
          pcVar2 = (code *)FUN_001037a0(0x594f0aba82c44c93);
          (*pcVar2)(local_108,local_118,0x10);
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_108,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0x594f0aba82c44c93);
          (*pcVar2)(local_100,"\n",1);
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_100,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0xc2452b8278db0e88);
          pcVar4 = (code *)FUN_001037a0(0xc9cb0d18122eeb6a);
          uVar3 = (*pcVar4)();
          local_120 = (*pcVar2)(uVar3);
          pcVar2 = (code *)FUN_001037a0(0xc123ebe72bbc9cb1);
          uVar3 = local_120;
          pcVar4 = (code *)FUN_001037a0(0x99b5a44827fc7ee8);
          uVar5 = (*pcVar4)();
          (*pcVar2)(uVar3,uVar5,local_c8,local_118,1);
          pcVar2 = (code *)FUN_001037a0(0xd3514dc02b74e669);
          (*pcVar2)(local_120,local_108);
          while( true ) {
            pcVar2 = (code *)FUN_001037a0(0x80556406c1e22604);
            iVar1 = (*pcVar2)(local_50,local_528,0x400);
            if (iVar1 == 0) break;
            if (iVar1 < 0) {
              return 8;
            }
            pcVar2 = (code *)FUN_001037a0(0x594f0aba82c44c93);
            (*pcVar2)(local_120,local_528,iVar1);
          }
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_120,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_108,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0xb9ec891335347a5b);
          (*pcVar2)(local_120);
          pcVar2 = (code *)FUN_001037a0(0xb9ec891335347a5b);
          (*pcVar2)(local_108);
          pcVar2 = (code *)FUN_001037a0(0x594f0aba82c44c93);
          (*pcVar2)(local_100,"\n",1);
          pcVar2 = (code *)FUN_001037a0(0x17ab2f6b7d2eda26);
          (*pcVar2)(local_100,0xb,0);
          pcVar2 = (code *)FUN_001037a0(0xb9ec891335347a5b);
          (*pcVar2)(local_100);
          local_4c = 0;
        }
      }
    }
  }
  return local_4c;
}


// Function: _INIT_0

void _INIT_0(void)

{
  FUN_00101bb0(1);
  return;
}


// Function: FUN_00101bb0

int FUN_00101bb0(void)

{
  int iVar1;
  bool bVar2;
  
  LOCK();
  bVar2 = DAT_00108460 == 0;
  if (bVar2) {
    DAT_00108460 = 1;
  }
  UNLOCK();
  if (bVar2) {
    FUN_00101c50("libc.so.6");
    FUN_00101c50("libcrypto.so.3");
    iVar1 = DAT_00108460;
    LOCK();
    DAT_00108460 = 2;
    UNLOCK();
  }
  else {
    do {
      iVar1 = DAT_00108460;
    } while (DAT_00108460 != 2);
  }
  return iVar1;
}


// Function: FUN_00101c50

void FUN_00101c50(undefined8 param_1)

{
  FILE *__stream;
  int iVar1;
  undefined8 uVar2;
  undefined8 local_20;
  long local_18;
  undefined8 local_10;
  
  local_18 = dlopen(param_1,0x1002);
  if (local_18 == 0) {
    FUN_00101d00();
  }
  local_20 = 0;
  iVar1 = dlinfo(local_18,2,&local_20);
  if (iVar1 == 0) {
    local_10 = local_20;
  }
  else {
    __stream = *(FILE **)PTR_stderr_00107fd8;
    uVar2 = dlerror();
    fprintf(__stream,"dlinfo(RTLD_DI_LINKMAP): %s\n",uVar2);
    local_10 = 0;
  }
  FUN_00101d10(local_10);
  return;
}


// Function: FUN_00101d00

void FUN_00101d00(void)

{
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101d10

/* WARNING: Restarted to delay deadcode elimination for space: stack */

void FUN_00101d10(long param_1)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  ulong uVar33;
  ulong uVar34;
  ulong uVar35;
  ulong uVar36;
  ulong uVar37;
  ulong uVar38;
  ulong uVar39;
  byte bVar40;
  int iVar41;
  uint *puVar42;
  ulong *__s;
  char *local_668;
  char *local_658;
  long local_640;
  ulong local_620;
  long local_608;
  long local_600;
  long local_5f8;
  undefined8 local_5f0;
  long local_5e8;
  long local_5e0;
  long *local_5d8;
  ulong local_5d0;
  size_t local_5c8;
  ulong *local_5c0;
  int local_5b4;
  ulong local_5b0;
  int local_5a8;
  uint local_5a4;
  ulong local_598;
  undefined8 local_590;
  size_t local_588;
  ulong *local_580;
  ulong local_578;
  ulong local_570;
  ulong local_568;
  ulong local_560;
  ulong local_558;
  ulong local_550;
  uint *local_548;
  ulong *local_540;
  size_t local_538;
  ulong local_530;
  ulong local_528;
  ulong *local_520;
  undefined8 *local_518;
  ulong local_510;
  size_t local_508;
  ulong *local_500;
  ulong local_4f8;
  ulong local_4f0;
  ulong local_4e8;
  ulong local_4e0;
  ulong local_4d8;
  ulong local_4d0;
  ulong local_4c8;
  ulong local_4c0;
  ulong local_4b8;
  ulong local_4b0;
  ulong local_4a8;
  ulong local_4a0;
  ulong local_498;
  ulong local_490;
  ulong local_488;
  ulong local_480;
  ulong local_478;
  ulong local_470;
  ulong local_468;
  ulong local_460;
  ulong local_458;
  ulong local_450;
  ulong local_448;
  ulong local_440;
  ulong local_438;
  ulong local_430;
  ulong local_428;
  ulong local_420;
  ulong local_418;
  ulong local_410;
  ulong local_408;
  ulong *local_400;
  ulong local_3f8;
  ulong *local_3f0;
  ulong local_3e8;
  ulong *local_3e0;
  ulong local_3d8;
  ulong *local_3d0;
  ulong local_3c8;
  ulong *local_3c0;
  ulong local_3b8;
  ulong *local_3b0;
  ulong local_3a8;
  ulong *local_3a0;
  ulong local_398;
  ulong *local_390;
  ulong local_388;
  ulong *local_380;
  ulong local_378;
  ulong *local_370;
  ulong local_368;
  ulong *local_360;
  ulong local_358;
  ulong *local_350;
  ulong local_348;
  ulong *local_340;
  ulong local_338;
  ulong *local_330;
  ulong local_328;
  ulong *local_320;
  ulong local_318;
  ulong *local_310;
  ulong local_308;
  ulong *local_300;
  ulong local_2f8;
  ulong *local_2f0;
  ulong local_2e8;
  ulong *local_2e0;
  ulong local_2d8;
  ulong *local_2d0;
  ulong local_2c8;
  ulong *local_2c0;
  ulong local_2b8;
  ulong *local_2b0;
  ulong local_2a8;
  ulong *local_2a0;
  ulong local_298;
  ulong *local_290;
  ulong local_288;
  ulong *local_280;
  ulong local_278;
  ulong *local_270;
  ulong local_268;
  ulong *local_260;
  ulong local_258;
  ulong *local_250;
  ulong local_248;
  ulong *local_240;
  ulong local_238;
  ulong *local_230;
  uint local_224;
  uint *local_220;
  uint local_214;
  ulong *local_210;
  undefined1 local_208 [16];
  ulong *local_1f8;
  ulong *local_1f0;
  undefined1 local_1e8 [16];
  ulong *local_1d8;
  ulong *local_1d0;
  undefined1 local_1c8 [16];
  ulong *local_1b8;
  ulong *local_1b0;
  undefined1 local_1a8 [16];
  ulong *local_198;
  ulong *local_190;
  undefined1 local_188 [16];
  ulong *local_178;
  ulong *local_170;
  undefined1 local_168 [16];
  ulong *local_158;
  ulong *local_150;
  undefined1 local_148 [16];
  ulong *local_138;
  ulong *local_130;
  undefined1 local_128 [16];
  ulong *local_118;
  ulong *local_110;
  undefined1 local_108 [16];
  ulong *local_f8;
  ulong *local_f0;
  undefined1 local_e8 [16];
  ulong *local_d8;
  ulong *local_d0;
  undefined1 local_c8 [16];
  ulong *local_b8;
  ulong *local_b0;
  undefined1 local_a8 [16];
  ulong *local_98;
  ulong *local_90;
  undefined1 local_88 [16];
  ulong *local_78;
  ulong *local_70;
  undefined1 local_68 [16];
  ulong *local_58;
  ulong *local_50;
  undefined1 local_48 [16];
  ulong *local_38;
  ulong *local_30;
  undefined1 local_28 [16];
  ulong *local_18;
  ulong *local_10;
  
  local_5e0 = param_1;
  iVar41 = FUN_001034a0(param_1,&local_608);
  if (iVar41 == -1) {
    if ((*(long *)(local_5e0 + 8) == 0) || (**(char **)(local_5e0 + 8) == '\0')) {
      local_658 = "(unnamed)";
    }
    else {
      local_658 = *(char **)(local_5e0 + 8);
    }
    fprintf(*(FILE **)PTR_stderr_00107fd8,"Could not locate DT_SYMTAB/DT_STRTAB for: %s\n",local_658
           );
  }
  else if (iVar41 == -2) {
    if ((*(long *)(local_5e0 + 8) == 0) || (**(char **)(local_5e0 + 8) == '\0')) {
      local_668 = "(unnamed)";
    }
    else {
      local_668 = *(char **)(local_5e0 + 8);
    }
    fprintf(*(FILE **)PTR_stderr_00107fd8,
            "No DT_HASH or DT_GNU_HASH for: %s (can\'t count dynsyms reliably)\n",local_668);
  }
  else {
    local_5d8 = &local_608;
    if (local_5f8 == 0) {
      local_5d0 = FUN_001035f0(local_5f0);
    }
    else {
      if (local_5f8 == 0) {
        local_598 = 0;
      }
      else {
        local_5a4 = *(uint *)(local_5f8 + 4);
        local_598 = (ulong)local_5a4;
      }
      local_5d0 = local_598;
    }
    uVar33 = local_5d0;
    for (local_620 = 0; local_620 < uVar33; local_620 = local_620 + 1) {
      puVar42 = (uint *)(local_608 + local_620 * 0x18);
      __s = (ulong *)(local_600 + (ulong)*puVar42);
      if ((((__s != (ulong *)0x0) && ((byte)*__s != 0)) &&
          (bVar40 = (byte)puVar42[1] & 0xf, bVar40 != 3)) && (bVar40 != 4)) {
        local_640 = 0;
        if (*(short *)((long)puVar42 + 6) != 0) {
          local_640 = local_5e8 + *(long *)(puVar42 + 2);
        }
        if ((local_640 != 0) && (bVar40 == 2)) {
          local_5c8 = strlen((char *)__s);
          local_590 = 0;
          local_518 = &DAT_00106240;
          local_1f0 = &local_410;
          local_1f8 = &local_418;
          auVar1._8_8_ = 0;
          auVar1._0_8_ = DAT_00106250;
          auVar17._8_8_ = 0;
          auVar17._0_8_ = DAT_00106248;
          local_208 = auVar1 * auVar17;
          local_410 = local_208._0_8_;
          local_418 = local_208._8_8_;
          local_510 = local_410 ^ local_208._8_8_;
          local_538 = local_5c8;
          local_520 = __s;
          if (local_5c8 < 0x11) {
            if (local_5c8 < 4) {
              if (local_5c8 == 0) {
                local_530 = 0;
                local_528 = 0;
              }
              else {
                local_528 = (ulong)(byte)*__s << 0x2d |
                            (ulong)*(byte *)((long)__s + (local_5c8 - 1));
                local_530 = (ulong)*(byte *)((long)__s + (local_5c8 >> 1));
              }
            }
            else {
              local_510 = local_5c8 ^ local_510;
              if (local_5c8 < 8) {
                local_548 = (uint *)((long)__s + (local_5c8 - 4));
                local_214 = (uint)*__s;
                local_528 = (ulong)local_214;
                local_224 = *local_548;
                local_530 = (ulong)local_224;
                local_220 = local_548;
                local_210 = __s;
              }
              else {
                local_540 = (ulong *)((long)__s + (local_5c8 - 8));
                local_528 = *__s;
                local_530 = *local_540;
                local_408 = local_530;
                local_400 = local_540;
                local_3f8 = local_528;
                local_3f0 = __s;
              }
            }
          }
          else {
            uVar34 = local_510;
            uVar35 = local_510;
            uVar36 = local_510;
            uVar37 = local_510;
            uVar38 = local_510;
            uVar39 = local_510;
            if (0x70 < local_5c8) {
              do {
                local_550 = uVar39;
                local_558 = uVar38;
                local_560 = uVar37;
                local_568 = uVar36;
                local_570 = uVar35;
                local_578 = uVar34;
                local_310 = local_520;
                local_318 = *local_520;
                local_320 = local_520 + 1;
                local_328 = *local_320;
                local_f0 = &local_490;
                local_f8 = &local_498;
                auVar2._8_8_ = 0;
                auVar2._0_8_ = local_318 ^ DAT_00106240;
                auVar18._8_8_ = 0;
                auVar18._0_8_ = local_328 ^ local_510;
                local_108 = auVar2 * auVar18;
                local_490 = local_108._0_8_;
                local_498 = local_108._8_8_;
                local_510 = local_490 ^ local_108._8_8_;
                local_330 = local_520 + 2;
                local_338 = *local_330;
                local_340 = local_520 + 3;
                local_348 = *local_340;
                local_d0 = &local_4a0;
                local_d8 = &local_4a8;
                auVar3._8_8_ = 0;
                auVar3._0_8_ = local_338 ^ DAT_00106248;
                auVar19._8_8_ = 0;
                auVar19._0_8_ = local_348 ^ local_550;
                local_e8 = auVar3 * auVar19;
                local_4a0 = local_e8._0_8_;
                local_4a8 = local_e8._8_8_;
                local_550 = local_4a0 ^ local_e8._8_8_;
                local_350 = local_520 + 4;
                local_358 = *local_350;
                local_360 = local_520 + 5;
                local_368 = *local_360;
                local_b0 = &local_4b0;
                local_b8 = &local_4b8;
                auVar4._8_8_ = 0;
                auVar4._0_8_ = local_358 ^ DAT_00106250;
                auVar20._8_8_ = 0;
                auVar20._0_8_ = local_368 ^ local_558;
                local_c8 = auVar4 * auVar20;
                local_4b0 = local_c8._0_8_;
                local_4b8 = local_c8._8_8_;
                local_370 = local_520 + 6;
                local_378 = *local_370;
                local_380 = local_520 + 7;
                local_388 = *local_380;
                local_90 = &local_4c0;
                local_98 = &local_4c8;
                auVar5._8_8_ = 0;
                auVar5._0_8_ = local_378 ^ DAT_00106258;
                auVar21._8_8_ = 0;
                auVar21._0_8_ = local_388 ^ local_560;
                local_a8 = auVar5 * auVar21;
                local_4c0 = local_a8._0_8_;
                local_4c8 = local_a8._8_8_;
                local_560 = local_4c0 ^ local_a8._8_8_;
                local_390 = local_520 + 8;
                local_398 = *local_390;
                local_3a0 = local_520 + 9;
                local_3a8 = *local_3a0;
                local_70 = &local_4d0;
                local_78 = &local_4d8;
                auVar6._8_8_ = 0;
                auVar6._0_8_ = local_398 ^ DAT_00106260;
                auVar22._8_8_ = 0;
                auVar22._0_8_ = local_3a8 ^ local_568;
                local_88 = auVar6 * auVar22;
                local_4d0 = local_88._0_8_;
                local_4d8 = local_88._8_8_;
                local_3b0 = local_520 + 10;
                local_3b8 = *local_3b0;
                local_3c0 = local_520 + 0xb;
                local_3c8 = *local_3c0;
                local_50 = &local_4e0;
                local_58 = &local_4e8;
                auVar7._8_8_ = 0;
                auVar7._0_8_ = local_3b8 ^ DAT_00106268;
                auVar23._8_8_ = 0;
                auVar23._0_8_ = local_3c8 ^ local_570;
                local_68 = auVar7 * auVar23;
                local_4e0 = local_68._0_8_;
                local_4e8 = local_68._8_8_;
                local_570 = local_4e0 ^ local_68._8_8_;
                local_3d0 = local_520 + 0xc;
                local_3d8 = *local_3d0;
                local_3e0 = local_520 + 0xd;
                local_3e8 = *local_3e0;
                local_30 = &local_4f0;
                local_38 = &local_4f8;
                auVar8._8_8_ = 0;
                auVar8._0_8_ = local_3d8 ^ DAT_00106270;
                auVar24._8_8_ = 0;
                auVar24._0_8_ = local_3e8 ^ local_578;
                local_48 = auVar8 * auVar24;
                local_4f0 = local_48._0_8_;
                local_4f8 = local_48._8_8_;
                local_578 = local_4f0 ^ local_48._8_8_;
                local_520 = local_520 + 0xe;
                local_538 = local_538 - 0x70;
                uVar34 = local_578;
                uVar35 = local_570;
                uVar36 = local_4d0 ^ local_88._8_8_;
                uVar37 = local_560;
                uVar38 = local_4b0 ^ local_c8._8_8_;
                uVar39 = local_550;
              } while (0x70 < local_538);
              local_568 = local_570 ^ local_4d0 ^ local_88._8_8_;
              local_558 = local_568 ^ local_560 ^ local_4b0 ^ local_c8._8_8_;
              local_510 = local_558 ^ local_578 ^ local_550 ^ local_510;
            }
            if (0x10 < local_538) {
              local_250 = local_520;
              local_258 = *local_520;
              local_260 = local_520 + 1;
              local_268 = *local_260;
              local_1b0 = &local_430;
              local_1b8 = &local_438;
              auVar9._8_8_ = 0;
              auVar9._0_8_ = local_258 ^ DAT_00106250;
              auVar25._8_8_ = 0;
              auVar25._0_8_ = local_268 ^ local_510;
              local_1c8 = auVar9 * auVar25;
              local_430 = local_1c8._0_8_;
              local_438 = local_1c8._8_8_;
              local_510 = local_430 ^ local_1c8._8_8_;
              if (0x20 < local_538) {
                local_270 = local_520 + 2;
                local_278 = *local_270;
                local_280 = local_520 + 3;
                local_288 = *local_280;
                local_190 = &local_440;
                local_198 = &local_448;
                auVar10._8_8_ = 0;
                auVar10._0_8_ = local_278 ^ DAT_00106250;
                auVar26._8_8_ = 0;
                auVar26._0_8_ = local_288 ^ local_510;
                local_1a8 = auVar10 * auVar26;
                local_440 = local_1a8._0_8_;
                local_448 = local_1a8._8_8_;
                local_510 = local_440 ^ local_1a8._8_8_;
                if (0x30 < local_538) {
                  local_290 = local_520 + 4;
                  local_298 = *local_290;
                  local_2a0 = local_520 + 5;
                  local_2a8 = *local_2a0;
                  local_170 = &local_450;
                  local_178 = &local_458;
                  auVar11._8_8_ = 0;
                  auVar11._0_8_ = local_298 ^ DAT_00106248;
                  auVar27._8_8_ = 0;
                  auVar27._0_8_ = local_2a8 ^ local_510;
                  local_188 = auVar11 * auVar27;
                  local_450 = local_188._0_8_;
                  local_458 = local_188._8_8_;
                  local_510 = local_450 ^ local_188._8_8_;
                  if (0x40 < local_538) {
                    local_2b0 = local_520 + 6;
                    local_2b8 = *local_2b0;
                    local_2c0 = local_520 + 7;
                    local_2c8 = *local_2c0;
                    local_150 = &local_460;
                    local_158 = &local_468;
                    auVar12._8_8_ = 0;
                    auVar12._0_8_ = local_2b8 ^ DAT_00106248;
                    auVar28._8_8_ = 0;
                    auVar28._0_8_ = local_2c8 ^ local_510;
                    local_168 = auVar12 * auVar28;
                    local_460 = local_168._0_8_;
                    local_468 = local_168._8_8_;
                    local_510 = local_460 ^ local_168._8_8_;
                    if (0x50 < local_538) {
                      local_2d0 = local_520 + 8;
                      local_2d8 = *local_2d0;
                      local_2e0 = local_520 + 9;
                      local_2e8 = *local_2e0;
                      local_130 = &local_470;
                      local_138 = &local_478;
                      auVar13._8_8_ = 0;
                      auVar13._0_8_ = local_2d8 ^ DAT_00106250;
                      auVar29._8_8_ = 0;
                      auVar29._0_8_ = local_2e8 ^ local_510;
                      local_148 = auVar13 * auVar29;
                      local_470 = local_148._0_8_;
                      local_478 = local_148._8_8_;
                      local_510 = local_470 ^ local_148._8_8_;
                      if (0x60 < local_538) {
                        local_2f0 = local_520 + 10;
                        local_2f8 = *local_2f0;
                        local_300 = local_520 + 0xb;
                        local_308 = *local_300;
                        local_110 = &local_480;
                        local_118 = &local_488;
                        auVar14._8_8_ = 0;
                        auVar14._0_8_ = local_2f8 ^ DAT_00106248;
                        auVar30._8_8_ = 0;
                        auVar30._0_8_ = local_308 ^ local_510;
                        local_128 = auVar14 * auVar30;
                        local_480 = local_128._0_8_;
                        local_488 = local_128._8_8_;
                        local_510 = local_480 ^ local_128._8_8_;
                      }
                    }
                  }
                }
              }
            }
            local_230 = (ulong *)((long)local_520 + (local_538 - 0x10));
            local_238 = *local_230;
            local_528 = local_238 ^ local_538;
            local_240 = (ulong *)((long)local_520 + (local_538 - 8));
            local_530 = *local_240;
            local_248 = local_530;
          }
          local_10 = &local_528;
          local_18 = &local_530;
          auVar15._8_8_ = 0;
          auVar15._0_8_ = local_528 ^ DAT_00106248;
          auVar31._8_8_ = 0;
          auVar31._0_8_ = local_530 ^ local_510;
          local_28 = auVar15 * auVar31;
          local_528 = local_28._0_8_;
          local_530 = local_28._8_8_;
          local_1d0 = &local_420;
          local_1d8 = &local_428;
          auVar16._8_8_ = 0;
          auVar16._0_8_ = local_528 ^ DAT_00106278;
          auVar32._8_8_ = 0;
          auVar32._0_8_ = local_28._8_8_ ^ DAT_00106248 ^ local_538;
          local_1e8 = auVar16 * auVar32;
          local_420 = local_1e8._0_8_;
          local_428 = local_1e8._8_8_;
          local_5b0 = local_420 ^ local_1e8._8_8_;
          for (local_5b4 = 0; local_5b4 < 0x26; local_5b4 = local_5b4 + 1) {
            if (*(ulong *)(&DAT_00106110 + (long)local_5b4 * 8) == local_5b0) {
              local_5a8 = 1;
              goto LAB_0010345c;
            }
          }
          local_5a8 = 0;
LAB_0010345c:
          local_5c0 = __s;
          local_588 = local_5c8;
          local_580 = __s;
          local_508 = local_5c8;
          local_500 = __s;
          if (local_5a8 != 0) {
            FUN_00103710(local_5b0,local_640);
          }
        }
      }
    }
  }
  return;
}


// Function: FUN_001034a0

undefined4 FUN_001034a0(long *param_1,long *param_2)

{
  long lVar1;
  bool bVar2;
  long *local_28;
  undefined4 local_c;
  
  memset(param_2,0,0x28);
  param_2[4] = *param_1;
  local_28 = (long *)param_1[2];
  while( true ) {
    bVar2 = false;
    if (local_28 != (long *)0x0) {
      bVar2 = *local_28 != 0;
    }
    if (!bVar2) break;
    lVar1 = *local_28;
    if (lVar1 == 4) {
      param_2[2] = local_28[1];
    }
    else if (lVar1 == 5) {
      param_2[1] = local_28[1];
    }
    else if (lVar1 == 6) {
      *param_2 = local_28[1];
    }
    else if (lVar1 == 0x6ffffef5) {
      param_2[3] = local_28[1];
    }
    local_28 = local_28 + 2;
  }
  if ((*param_2 == 0) || (param_2[1] == 0)) {
    local_c = 0xffffffff;
  }
  else if ((param_2[2] == 0) && (param_2[3] == 0)) {
    local_c = 0xfffffffe;
  }
  else {
    local_c = 0;
  }
  return local_c;
}


// Function: FUN_001035f0

uint FUN_001035f0(uint *param_1)

{
  uint uVar1;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  
  if (param_1 == (uint *)0x0) {
    uVar1 = 0;
  }
  else {
    uVar1 = param_1[1];
    local_44 = 0;
    for (local_48 = 0; local_48 < *param_1; local_48 = local_48 + 1) {
      local_4c = param_1[(ulong)param_1[2] * 2 + (ulong)local_48 + 4];
      if ((local_4c != 0) && (uVar1 <= local_4c)) {
        local_50 = local_4c - uVar1;
        while( true ) {
          if (local_44 < local_4c) {
            local_44 = local_4c;
          }
          if ((param_1[(ulong)param_1[2] * 2 + (ulong)*param_1 + (ulong)local_50 + 4] & 1) != 0)
          break;
          local_4c = local_4c + 1;
          local_50 = local_50 + 1;
        }
      }
    }
    if (uVar1 <= local_44) {
      uVar1 = local_44 + 1;
    }
  }
  return uVar1;
}


// Function: FUN_00103710

code * FUN_00103710(long param_1,undefined8 param_2)

{
  uint uVar1;
  uint uStack_48;
  uint local_20;
  
  uVar1 = (uint)param_1 & 0x3f;
  local_20 = uVar1;
  do {
    if (*(long *)(&DAT_00108068 + (long)(int)local_20 * 0x10) == 0) {
      *(long *)(&DAT_00108060 + (long)(int)local_20 * 0x10) = param_1;
      *(undefined8 *)(&DAT_00108068 + (long)(int)local_20 * 0x10) = param_2;
      return (code *)(&DAT_00108060 + (long)(int)local_20 * 0x10);
    }
    local_20 = local_20 + 1 & 0x3f;
  } while (local_20 != uVar1);
  FUN_00101d00();
  uVar1 = (uint)param_1 & 0x3f;
  uStack_48 = uVar1;
  do {
    if (*(long *)(&DAT_00108060 + (long)(int)uStack_48 * 0x10) == param_1) {
      return *(code **)(&DAT_00108068 + (long)(int)uStack_48 * 0x10);
    }
    uStack_48 = uStack_48 + 1 & 0x3f;
  } while (uStack_48 != uVar1);
  return FUN_00101d00;
}


// Function: FUN_001037a0

code * FUN_001037a0(long param_1)

{
  uint uVar1;
  uint local_20;
  
  uVar1 = (uint)param_1 & 0x3f;
  local_20 = uVar1;
  do {
    if (*(long *)(&DAT_00108060 + (long)(int)local_20 * 0x10) == param_1) {
      return *(code **)(&DAT_00108068 + (long)(int)local_20 * 0x10);
    }
    local_20 = local_20 + 1 & 0x3f;
  } while (local_20 != uVar1);
  return FUN_00101d00;
}


// Function: FUN_00103820

void FUN_00103820(void *param_1,long param_2,uint param_3)

{
  undefined1 uVar1;
  byte local_29;
  uint local_20;
  
  local_29 = 0;
  if ((param_3 != 0) && (param_3 < 0x101)) {
    *(undefined4 *)((long)param_1 + 0x200) = 1;
    *(undefined4 *)((long)param_1 + 0x204) = 1;
    *(undefined1 *)((long)param_1 + 0x208) = 0;
    *(undefined1 *)((long)param_1 + 0x209) = 0;
    memcpy(param_1,&DAT_00106280,0x100);
    for (local_20 = 0; local_20 < 0x100; local_20 = local_20 + 1) {
      local_29 = local_29 +
                 *(char *)((long)param_1 + (ulong)local_20) +
                 *(char *)(param_2 + (ulong)local_20 % (ulong)param_3);
      uVar1 = *(undefined1 *)((long)param_1 + (ulong)local_20);
      *(undefined1 *)((long)param_1 + (ulong)local_20) =
           *(undefined1 *)((long)param_1 + (ulong)local_29);
      *(undefined1 *)((long)param_1 + (ulong)local_29) = uVar1;
    }
    memcpy((void *)((long)param_1 + 0x100),param_1,0x100);
    return;
  }
                    /* WARNING: Subroutine does not return */
  __assert_fail("key_len > 0 && key_len <= 256","estr.c",0x44,
                "void rc4_ks(rc4_ctx *, const uint8_t *, uint32_t)");
}


// Function: FUN_00103950

void FUN_00103950(long param_1,long param_2,long param_3,int param_4)

{
  undefined1 uVar1;
  uint uVar2;
  long lVar3;
  undefined1 local_49;
  undefined4 local_28;
  
  uVar2 = *(uint *)(param_1 + 0x204);
  lVar3 = param_1 + 0x100;
  local_49 = *(byte *)(param_1 + 0x209);
  for (local_28 = uVar2; local_28 < param_4 + uVar2; local_28 = local_28 + 1) {
    local_49 = local_49 + *(char *)(lVar3 + (ulong)(local_28 & 0xff));
    uVar1 = *(undefined1 *)(lVar3 + (ulong)(local_28 & 0xff));
    *(undefined1 *)(lVar3 + (ulong)(local_28 & 0xff)) = *(undefined1 *)(lVar3 + (ulong)local_49);
    *(undefined1 *)(lVar3 + (ulong)local_49) = uVar1;
    *(byte *)((param_3 - (ulong)uVar2) + (ulong)local_28) =
         *(byte *)((param_2 - (ulong)uVar2) + (ulong)local_28) ^
         *(byte *)(lVar3 + (ulong)(byte)(*(char *)(lVar3 + (ulong)(local_28 & 0xff)) +
                                        *(char *)(lVar3 + (ulong)local_49)));
  }
  *(uint *)(param_1 + 0x204) = local_28;
  *(byte *)(param_1 + 0x209) = local_49;
  return;
}


// Function: FUN_00103a90

/* WARNING: Heritage AFTER dead removal. Example location: r0x00106388 : 0x00103f4f */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: ram */
/* WARNING: Restarted to delay deadcode elimination for space: stack */
/* WARNING: Exceeded maximum restarts with more pending */

void FUN_00103a90(ulong *param_1,ulong param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  ulong local_578;
  ulong local_570;
  ulong local_568;
  ulong local_560;
  ulong local_558;
  ulong local_550;
  ulong local_538;
  ulong local_530;
  ulong local_528;
  ulong *local_520;
  ulong local_510;
  ulong local_200;
  ulong local_1e0;
  ulong local_1c0;
  ulong local_1a0;
  ulong local_180;
  ulong local_160;
  ulong local_140;
  ulong local_120;
  ulong local_100;
  ulong local_e0;
  ulong local_c0;
  ulong local_a0;
  ulong local_80;
  ulong local_60;
  ulong local_40;
  ulong local_20;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = DAT_00106390 ^ 0x5555aaaa5555aaaa;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = DAT_00106388;
  local_200 = SUB168(auVar1 * auVar17,8);
  local_578 = SUB168(auVar1 * auVar17,0) ^ local_200 ^ 0x5555aaaa5555aaaa;
  local_538 = param_2;
  local_510 = local_578;
  if (param_2 < 0x11) {
    if (param_2 < 4) {
      if (param_2 == 0) {
        local_530 = 0;
        local_528 = 0;
      }
      else {
        local_528 = (ulong)(byte)*param_1 << 0x2d | (ulong)*(byte *)((long)param_1 + (param_2 - 1));
        local_530 = (ulong)*(byte *)((long)param_1 + (param_2 >> 1));
      }
    }
    else {
      local_510 = param_2 ^ local_578;
      if (param_2 < 8) {
        local_528 = (ulong)(uint)*param_1;
        local_530 = (ulong)*(uint *)((long)param_1 + (param_2 - 4));
      }
      else {
        local_528 = *param_1;
        local_530 = *(ulong *)((long)param_1 + (param_2 - 8));
      }
    }
  }
  else {
    local_570 = local_578;
    local_568 = local_578;
    local_560 = local_578;
    local_558 = local_578;
    local_550 = local_578;
    local_520 = param_1;
    if (0x70 < param_2) {
      do {
        auVar2._8_8_ = 0;
        auVar2._0_8_ = *local_520 ^ DAT_00106380;
        auVar18._8_8_ = 0;
        auVar18._0_8_ = local_520[1] ^ local_510;
        local_100 = SUB168(auVar2 * auVar18,8);
        local_510 = SUB168(auVar2 * auVar18,0) ^ local_100;
        auVar3._8_8_ = 0;
        auVar3._0_8_ = local_520[2] ^ DAT_00106388;
        auVar19._8_8_ = 0;
        auVar19._0_8_ = local_520[3] ^ local_550;
        local_e0 = SUB168(auVar3 * auVar19,8);
        local_550 = SUB168(auVar3 * auVar19,0) ^ local_e0;
        auVar4._8_8_ = 0;
        auVar4._0_8_ = local_520[4] ^ DAT_00106390;
        auVar20._8_8_ = 0;
        auVar20._0_8_ = local_520[5] ^ local_558;
        local_c0 = SUB168(auVar4 * auVar20,8);
        local_558 = SUB168(auVar4 * auVar20,0) ^ local_c0;
        auVar5._8_8_ = 0;
        auVar5._0_8_ = local_520[6] ^ DAT_00106398;
        auVar21._8_8_ = 0;
        auVar21._0_8_ = local_520[7] ^ local_560;
        local_a0 = SUB168(auVar5 * auVar21,8);
        local_560 = SUB168(auVar5 * auVar21,0) ^ local_a0;
        auVar6._8_8_ = 0;
        auVar6._0_8_ = local_520[8] ^ DAT_001063a0;
        auVar22._8_8_ = 0;
        auVar22._0_8_ = local_520[9] ^ local_568;
        local_80 = SUB168(auVar6 * auVar22,8);
        local_568 = SUB168(auVar6 * auVar22,0) ^ local_80;
        auVar7._8_8_ = 0;
        auVar7._0_8_ = local_520[10] ^ DAT_001063a8;
        auVar23._8_8_ = 0;
        auVar23._0_8_ = local_520[0xb] ^ local_570;
        local_60 = SUB168(auVar7 * auVar23,8);
        local_570 = SUB168(auVar7 * auVar23,0) ^ local_60;
        auVar8._8_8_ = 0;
        auVar8._0_8_ = local_520[0xc] ^ DAT_001063b0;
        auVar24._8_8_ = 0;
        auVar24._0_8_ = local_520[0xd] ^ local_578;
        local_40 = SUB168(auVar8 * auVar24,8);
        local_578 = SUB168(auVar8 * auVar24,0) ^ local_40;
        local_520 = local_520 + 0xe;
        local_538 = local_538 - 0x70;
      } while (0x70 < local_538);
      local_510 = local_570 ^ local_568 ^ local_560 ^ local_558 ^ local_578 ^ local_550 ^ local_510;
    }
    if (0x10 < local_538) {
      auVar9._8_8_ = 0;
      auVar9._0_8_ = *local_520 ^ DAT_00106390;
      auVar25._8_8_ = 0;
      auVar25._0_8_ = local_520[1] ^ local_510;
      local_1c0 = SUB168(auVar9 * auVar25,8);
      local_510 = SUB168(auVar9 * auVar25,0) ^ local_1c0;
      if (0x20 < local_538) {
        auVar10._8_8_ = 0;
        auVar10._0_8_ = local_520[2] ^ DAT_00106390;
        auVar26._8_8_ = 0;
        auVar26._0_8_ = local_520[3] ^ local_510;
        local_1a0 = SUB168(auVar10 * auVar26,8);
        local_510 = SUB168(auVar10 * auVar26,0) ^ local_1a0;
        if (0x30 < local_538) {
          auVar11._8_8_ = 0;
          auVar11._0_8_ = local_520[4] ^ DAT_00106388;
          auVar27._8_8_ = 0;
          auVar27._0_8_ = local_520[5] ^ local_510;
          local_180 = SUB168(auVar11 * auVar27,8);
          local_510 = SUB168(auVar11 * auVar27,0) ^ local_180;
          if (0x40 < local_538) {
            auVar12._8_8_ = 0;
            auVar12._0_8_ = local_520[6] ^ DAT_00106388;
            auVar28._8_8_ = 0;
            auVar28._0_8_ = local_520[7] ^ local_510;
            local_160 = SUB168(auVar12 * auVar28,8);
            local_510 = SUB168(auVar12 * auVar28,0) ^ local_160;
            if (0x50 < local_538) {
              auVar13._8_8_ = 0;
              auVar13._0_8_ = local_520[8] ^ DAT_00106390;
              auVar29._8_8_ = 0;
              auVar29._0_8_ = local_520[9] ^ local_510;
              local_140 = SUB168(auVar13 * auVar29,8);
              local_510 = SUB168(auVar13 * auVar29,0) ^ local_140;
              if (0x60 < local_538) {
                auVar14._8_8_ = 0;
                auVar14._0_8_ = local_520[10] ^ DAT_00106388;
                auVar30._8_8_ = 0;
                auVar30._0_8_ = local_520[0xb] ^ local_510;
                local_120 = SUB168(auVar14 * auVar30,8);
                local_510 = SUB168(auVar14 * auVar30,0) ^ local_120;
              }
            }
          }
        }
      }
    }
    local_528 = *(ulong *)((long)local_520 + (local_538 - 0x10)) ^ local_538;
    local_530 = *(ulong *)((long)local_520 + (local_538 - 8));
  }
  auVar15._8_8_ = 0;
  auVar15._0_8_ = local_528 ^ DAT_00106388;
  auVar31._8_8_ = 0;
  auVar31._0_8_ = local_530 ^ local_510;
  local_20 = SUB168(auVar15 * auVar31,8);
  auVar16._8_8_ = 0;
  auVar16._0_8_ = SUB168(auVar15 * auVar31,0) ^ DAT_001063b8;
  auVar32._8_8_ = 0;
  auVar32._0_8_ = local_20 ^ DAT_00106388 ^ local_538;
  local_1e0 = SUB168(auVar16 * auVar32,8);
  _DAT_00108468 = SUB168(auVar16 * auVar32,0) ^ local_1e0;
  return;
}


// Function: FUN_00104ee0

void FUN_00104ee0(undefined8 param_1,undefined8 param_2,ulong param_3)

{
  undefined1 local_22c [524];
  ulong local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_20 = param_3;
  local_18 = param_2;
  local_10 = param_1;
  FUN_00103820(local_22c,&DAT_00108468,8);
  FUN_00103950(local_22c,local_10,local_18,local_20 & 0xffffffff);
  return;
}


// Function: FUN_00104f40

undefined * FUN_00104f40(long param_1)

{
  FUN_00104ee0((&PTR_DAT_00107d70)[param_1 * 2],&DAT_00108470,
               *(undefined8 *)(&DAT_00107d78 + param_1 * 0x10));
  (&DAT_00108470)[*(long *)(&DAT_00107d78 + param_1 * 0x10)] = 0;
  return &DAT_00108470;
}


// Function: FUN_00104fa0

long FUN_00104fa0(long param_1)

{
  code *pcVar1;
  long lVar2;
  long lVar3;
  
  lVar3 = param_1 * 0x10;
  lVar2 = *(long *)(&DAT_00107d78 + lVar3);
  pcVar1 = (code *)FUN_001037a0(0x9424183f49be4120);
  lVar2 = (*pcVar1)(lVar2 + 1);
  FUN_00104ee0((&PTR_DAT_00107d70)[param_1 * 2],lVar2,*(undefined8 *)(&DAT_00107d78 + lVar3));
  *(undefined1 *)(lVar2 + *(long *)(&DAT_00107d78 + lVar3)) = 0;
  return lVar2;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

