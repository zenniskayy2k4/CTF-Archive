
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00109fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00109fe0)();
  }
  return;
}


// Function: FUN_00102020

void FUN_00102020(void)

{
  (*(code *)PTR_00109ed8)();
  return;
}


// Function: FUN_00102400

undefined4 FUN_00102400(int param_1,undefined8 *param_2)

{
  byte bVar1;
  uint uVar2;
  char cVar3;
  int iVar4;
  undefined4 uVar5;
  FILE *__s;
  size_t sVar6;
  undefined **ppuVar7;
  void *pvVar8;
  ulong uVar9;
  byte bVar10;
  long lVar11;
  char *pcVar12;
  ulong uVar13;
  ulong uVar14;
  void **ppvVar15;
  undefined2 *puVar16;
  undefined *puVar17;
  ulong uVar18;
  uint *puVar19;
  ulong uVar20;
  ulong uVar21;
  long in_FS_OFFSET;
  byte bVar22;
  FILE *local_1b0;
  undefined **local_198;
  ulong local_190;
  uint local_184;
  ulong local_180;
  char *local_178;
  void *local_170;
  void *local_168;
  ulong local_160;
  undefined2 local_148 [64];
  uint local_c8 [34];
  long local_40;
  
  bVar22 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  if (param_1 == 1) {
    cVar3 = FUN_00103920(local_c8,4);
    uVar2 = local_c8[0];
    uVar5 = 1;
    if (cVar3 == '\0') {
      __fprintf_chk(stderr,1,"short input\n");
    }
    else if (local_c8[0] - 1 < 0x10000) {
      uVar14 = (ulong)local_c8[0];
      pvVar8 = malloc(uVar14);
      if (pvVar8 == (void *)0x0) {
        __fprintf_chk(stderr,1,&DAT_0010754e);
      }
      else {
        cVar3 = FUN_00103920(pvVar8,uVar14);
        if (cVar3 == '\0') {
          free(pvVar8);
          __fprintf_chk(stderr,1,"short input\n");
        }
        else {
          uVar5 = FUN_00105330(pvVar8,uVar2);
          free(pvVar8);
        }
      }
    }
    else {
      __fprintf_chk(stderr,1,"invalid code length\n");
    }
    goto LAB_0010268c;
  }
  pcVar12 = (char *)param_2[1];
  iVar4 = strcmp(pcVar12,"--asm");
  if (iVar4 == 0) {
    local_178 = "-";
    local_180 = 0;
    cVar3 = FUN_00103480(param_1,param_2,&local_180,&local_178);
    if (cVar3 == '\0') goto LAB_0010267e;
    local_170 = (void *)0x0;
    cVar3 = FUN_00103700(local_180,&local_170);
    pvVar8 = local_170;
    if (cVar3 == '\0') {
LAB_001029df:
      uVar5 = 1;
      __fprintf_chk(stderr,1,"failed to read asm source\n");
      goto LAB_0010268c;
    }
    ppvVar15 = &local_168;
    for (lVar11 = 6; lVar11 != 0; lVar11 = lVar11 + -1) {
      *(undefined4 *)ppvVar15 = 0;
      ppvVar15 = (void **)((long)ppvVar15 + (ulong)bVar22 * -8 + 4);
    }
    cVar3 = FUN_00104010(local_170,&local_168);
    free(pvVar8);
    pcVar12 = local_178;
    if (cVar3 == '\0') {
LAB_00102a7e:
      uVar5 = 1;
      free(local_168);
      goto LAB_0010268c;
    }
    iVar4 = strcmp(local_178,"-");
    if (iVar4 == 0) {
      cVar3 = FUN_00103890(local_168,local_160);
LAB_00102666:
      free(local_168);
      uVar5 = 0;
      if (cVar3 != '\0') goto LAB_0010268c;
    }
    else {
      __s = fopen(pcVar12,"wb");
      if (__s != (FILE *)0x0) {
        sVar6 = fwrite(local_168,1,local_160,__s);
        cVar3 = local_160 == sVar6;
        fclose(__s);
        goto LAB_00102666;
      }
      free(local_168);
    }
    pcVar12 = "failed to write output\n";
  }
  else {
    iVar4 = strcmp(pcVar12,"--disasm");
    if (iVar4 == 0) {
      local_178 = "-";
      local_180 = 0;
      cVar3 = FUN_00103480(param_1,param_2,&local_180,&local_178);
      if (cVar3 == '\0') goto LAB_0010267e;
      ppvVar15 = &local_168;
      for (lVar11 = 6; lVar11 != 0; lVar11 = lVar11 + -1) {
        *(undefined4 *)ppvVar15 = 0;
        ppvVar15 = (void **)((long)ppvVar15 + (ulong)bVar22 * -8 + 4);
      }
      cVar3 = FUN_001033e0(local_180,&local_168);
      pcVar12 = local_178;
      if (cVar3 == '\0') {
LAB_00102b8b:
        uVar5 = 1;
        __fprintf_chk(stderr,1,"failed to read blob\n");
        goto LAB_0010268c;
      }
      local_1b0 = stdout;
      iVar4 = strcmp(local_178,"-");
      if ((iVar4 == 0) || (local_1b0 = fopen(pcVar12,"w"), local_1b0 != (FILE *)0x0)) {
        local_170 = (void *)0x0;
        local_184 = 0;
        if (3 < local_160) {
          cVar3 = FUN_00103570(local_168,local_160,&local_170,&local_184);
          local_190 = 0;
          uVar14 = local_160;
          if (cVar3 != '\0') {
            while (pvVar8 = local_170, uVar21 = (ulong)local_184, local_190 < uVar21) {
              lVar11 = 0;
              cVar3 = *(char *)((long)local_170 + local_190);
              uVar9 = local_190 + 1;
              ppuVar7 = &PTR_DAT_00109a80;
              do {
                if (cVar3 == *(char *)(ppuVar7 + 1)) {
                  bVar22 = 0;
                  uVar14 = 0x80;
                  local_148[0]._0_1_ = 0;
                  puVar16 = local_148;
                  uVar20 = 0x80;
                  local_198 = &PTR_DAT_00109a80 + lVar11 * 3;
                  goto LAB_00102926;
                }
                lVar11 = lVar11 + 1;
                ppuVar7 = ppuVar7 + 3;
              } while (lVar11 != 0x19);
              local_148[0]._0_1_ = 0;
              local_198 = (undefined **)0x0;
LAB_00102bc0:
              local_c8[0] = local_c8[0] & 0xffffff00;
              uVar20 = 0x80;
              puVar19 = local_c8;
              for (uVar21 = local_190; uVar21 < uVar9; uVar21 = uVar21 + 1) {
                pcVar12 = " ";
                if (uVar21 == local_190) {
                  pcVar12 = "";
                }
                uVar18 = uVar20;
                iVar4 = __snprintf_chk(puVar19,uVar20,1,0xffffffffffffffff,"%s%02x",pcVar12,
                                       *(undefined1 *)((long)pvVar8 + uVar21),uVar14);
                if ((iVar4 < 0) || (uVar14 = (ulong)iVar4, uVar20 <= uVar14)) goto LAB_001029ab;
                puVar19 = (uint *)((long)puVar19 + uVar14);
                uVar20 = uVar20 - uVar14;
                uVar14 = uVar18;
              }
              if (local_198 == (undefined **)0x0) {
                uVar14 = 1;
                __fprintf_chk(local_1b0,1,"%04zx: %-18s DB 0x%02x\n",local_190,local_c8,cVar3);
                local_190 = uVar9;
              }
              else if (*(char *)((long)local_198 + 9) == '\0') {
                uVar14 = 1;
                __fprintf_chk(local_1b0,1,"%04zx: %-18s %s\n",local_190,local_c8,*local_198);
                local_190 = uVar9;
              }
              else {
                uVar14 = 1;
                __fprintf_chk(local_1b0,1,"%04zx: %-18s %s %s\n",local_190,local_c8,*local_198,
                              local_148,local_198);
                local_190 = uVar9;
              }
            }
            if (local_1b0 != stdout) {
              fclose(local_1b0);
            }
            free(local_168);
            uVar5 = 0;
            goto LAB_0010268c;
          }
        }
LAB_001029ab:
        if (local_1b0 != stdout) {
          fclose(local_1b0);
        }
        free(local_168);
        pcVar12 = "failed to disassemble blob\n";
      }
      else {
        free(local_168);
        pcVar12 = "failed to open output file\n";
      }
    }
    else {
      iVar4 = strcmp(pcVar12,"--run");
      if (iVar4 == 0) {
        if (param_1 != 3) {
LAB_0010267e:
          uVar5 = 1;
          FUN_00103170(*param_2);
          goto LAB_0010268c;
        }
        ppvVar15 = &local_168;
        for (lVar11 = 6; lVar11 != 0; lVar11 = lVar11 + -1) {
          *(undefined4 *)ppvVar15 = 0;
          ppvVar15 = (void **)((long)ppvVar15 + (ulong)bVar22 * -8 + 4);
        }
        cVar3 = FUN_001033e0(param_2[2],&local_168);
        if (cVar3 == '\0') goto LAB_00102b8b;
        local_170 = (void *)0x0;
        local_178 = (char *)((ulong)local_178 & 0xffffffff00000000);
        if ((3 < local_160) &&
           (cVar3 = FUN_00103570(local_168,local_160,&local_170,&local_178), cVar3 != '\0')) {
          pvVar8 = local_168;
          uVar5 = local_178._0_4_;
LAB_00102b3e:
          uVar5 = FUN_00105330(local_170,uVar5);
          free(pvVar8);
          goto LAB_0010268c;
        }
        free(local_168);
        pcVar12 = "invalid blob format\n";
      }
      else {
        iVar4 = strcmp(pcVar12,"--run-asm");
        if ((iVar4 != 0) || (param_1 != 3)) goto LAB_0010267e;
        local_178 = (char *)0x0;
        cVar3 = FUN_00103700(param_2[2],&local_178);
        pcVar12 = local_178;
        if (cVar3 == '\0') goto LAB_001029df;
        ppvVar15 = &local_168;
        for (lVar11 = 6; lVar11 != 0; lVar11 = lVar11 + -1) {
          *(undefined4 *)ppvVar15 = 0;
          ppvVar15 = (void **)((long)ppvVar15 + (ulong)bVar22 * -8 + 4);
        }
        cVar3 = FUN_00104010(local_178,&local_168);
        if (cVar3 == '\0') {
          free(pcVar12);
          goto LAB_00102a7e;
        }
        free(pcVar12);
        local_170 = (void *)0x0;
        local_180 = local_180 & 0xffffffff00000000;
        if ((3 < local_160) &&
           (cVar3 = FUN_00103570(local_168,local_160,&local_170,&local_180), cVar3 != '\0')) {
          pvVar8 = local_168;
          uVar5 = (undefined4)local_180;
          goto LAB_00102b3e;
        }
        free(local_168);
        pcVar12 = "internal asm blob error\n";
      }
    }
  }
  uVar5 = 1;
  __fprintf_chk(stderr,1,pcVar12);
LAB_0010268c:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
LAB_00102926:
  if ((byte)(&DAT_00109a89)[lVar11 * 0x18] <= bVar22) goto LAB_00102bc0;
  if ((bVar22 != 0) && (1 < uVar20)) {
    *puVar16 = 0x20;
    uVar20 = uVar20 - 1;
    puVar16 = (undefined2 *)((long)puVar16 + 1);
  }
  uVar18 = 0;
  iVar4 = 0;
  if ((*(uint *)(&DAT_00109a8c + ((ulong)bVar22 + lVar11 * 6) * 4) & 0xfffffffd) == 1) {
    while( true ) {
      if (uVar21 <= uVar9) goto LAB_001029ab;
      uVar13 = uVar9 + 1;
      uVar18 = uVar18 | (ulong)(*(byte *)((long)pvVar8 + uVar9) & 0x7f) << ((byte)iVar4 & 0x3f);
      if (-1 < (char)*(byte *)((long)pvVar8 + uVar9)) break;
      iVar4 = iVar4 + 7;
      uVar9 = uVar13;
      if (iVar4 == 0x46) goto LAB_001029ab;
    }
    puVar17 = &DAT_00107667;
  }
  else {
    do {
      if (uVar21 <= uVar9) goto LAB_001029ab;
      uVar13 = uVar9 + 1;
      bVar1 = *(byte *)((long)pvVar8 + uVar9);
      bVar10 = (byte)iVar4;
      iVar4 = iVar4 + 7;
      uVar18 = uVar18 | (ulong)(bVar1 & 0x7f) << (bVar10 & 0x3f);
      if (-1 < (char)bVar1) {
        if ((iVar4 < 0x40) && ((bVar1 & 0x40) != 0)) {
          uVar18 = uVar18 | -(1L << ((byte)iVar4 & 0x3f));
        }
        break;
      }
      uVar9 = uVar13;
    } while (iVar4 != 0x46);
    puVar17 = &DAT_0010766b;
  }
  uVar14 = uVar20;
  iVar4 = __snprintf_chk(puVar16,uVar20,1,0xffffffffffffffff,puVar17,uVar18);
  if ((iVar4 < 0) || (uVar9 = (ulong)iVar4, uVar20 <= uVar9)) goto LAB_001029ab;
  puVar16 = (undefined2 *)((long)puVar16 + uVar9);
  uVar20 = uVar20 - uVar9;
  bVar22 = bVar22 + 1;
  uVar9 = uVar13;
  goto LAB_00102926;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00109fd0)
            (FUN_00102400,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00102e20

/* WARNING: Removing unreachable block (ram,0x00102e33) */
/* WARNING: Removing unreachable block (ram,0x00102e3f) */

void FUN_00102e20(void)

{
  return;
}


// Function: FUN_00102e50

/* WARNING: Removing unreachable block (ram,0x00102e74) */
/* WARNING: Removing unreachable block (ram,0x00102e80) */

void FUN_00102e50(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_0010a048 == '\0') {
    if (PTR___cxa_finalize_00109ff0 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_0010a008);
    }
    FUN_00102e20();
    DAT_0010a048 = 1;
    return;
  }
  return;
}


// Function: FUN_00102ee0

void FUN_00102ee0(void)

{
  long in_FS_OFFSET;
  
  if (*(long *)(in_FS_OFFSET + 0x28) == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00102f20

void FUN_00102f20(ulong param_1,long param_2)

{
  byte *pbVar1;
  long lVar2;
  long lVar3;
  byte bVar4;
  long in_FS_OFFSET;
  
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = 0;
  do {
    pbVar1 = (byte *)(param_2 + lVar3);
    lVar3 = lVar3 + 1;
    bVar4 = (byte)param_1 & 0x7f;
    param_1 = param_1 >> 7;
    if (param_1 == 0) {
      *pbVar1 = bVar4;
      break;
    }
    *(byte *)(param_2 + -1 + lVar3) = bVar4 | 0x80;
  } while (lVar3 != 10);
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00102f90

void FUN_00102f90(ulong param_1,long param_2)

{
  byte *pbVar1;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  long lVar5;
  byte bVar6;
  long in_FS_OFFSET;
  
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  lVar5 = 0;
  while( true ) {
    pbVar1 = (byte *)(param_2 + lVar5);
    lVar5 = lVar5 + 1;
    bVar6 = (byte)param_1 & 0x7f;
    uVar3 = param_1 & 0x40;
    uVar4 = param_1 & 0x40;
    param_1 = (long)param_1 >> 7;
    if (((param_1 == 0) && (uVar3 == 0)) || ((param_1 == 0xffffffffffffffff && (uVar4 != 0))))
    break;
    *(byte *)(param_2 + -1 + lVar5) = bVar6 | 0x80;
    if (lVar5 == 10) {
LAB_00102fcf:
      if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return;
    }
  }
  *pbVar1 = bVar6;
  goto LAB_00102fcf;
}


// Function: FUN_00103000

void FUN_00103000(void)

{
  long in_FS_OFFSET;
  char *local_28;
  undefined8 local_20;
  char local_18 [8];
  undefined8 local_10;
  
  local_10 = *(undefined8 *)(in_FS_OFFSET + 0x28);
  local_28 = local_18;
  local_20 = 0;
  builtin_strncpy(local_18,"/bin/sh",8);
  execve(local_28,&local_28,(char **)0x0);
                    /* WARNING: Subroutine does not return */
  _exit(1);
}


// Function: FUN_00103050

void * FUN_00103050(char *param_1)

{
  long lVar1;
  size_t sVar2;
  void *__dest;
  void *pvVar3;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  sVar2 = strlen(param_1);
  __dest = malloc(sVar2 + 1);
  pvVar3 = (void *)0x0;
  if (__dest != (void *)0x0) {
    pvVar3 = memcpy(__dest,param_1,sVar2 + 1);
  }
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return pvVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_001030c0

byte * FUN_001030c0(byte *param_1)

{
  byte bVar1;
  long lVar2;
  ushort **ppuVar3;
  size_t sVar4;
  byte *pbVar5;
  ushort *puVar6;
  long in_FS_OFFSET;
  
  bVar1 = *param_1;
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  if (bVar1 != 0) {
    ppuVar3 = __ctype_b_loc();
    puVar6 = *ppuVar3;
    do {
      if ((*(byte *)((long)puVar6 + (ulong)bVar1 * 2 + 1) & 0x20) == 0) {
        sVar4 = strlen((char *)param_1);
        pbVar5 = param_1 + (sVar4 - 1);
        if (param_1 <= pbVar5) goto LAB_00103137;
        break;
      }
      bVar1 = param_1[1];
      param_1 = param_1 + 1;
    } while (bVar1 != 0);
  }
LAB_00103142:
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_1;
LAB_00103137:
  if ((*(byte *)((long)puVar6 + (ulong)*pbVar5 * 2 + 1) & 0x20) == 0) goto LAB_00103142;
  *pbVar5 = 0;
  pbVar5 = pbVar5 + -1;
  if (pbVar5 < param_1) goto LAB_00103142;
  puVar6 = *ppuVar3;
  goto LAB_00103137;
}


// Function: FUN_00103170

void FUN_00103170(undefined8 param_1)

{
  long lVar1;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  __fprintf_chk(stderr,1,
                "Usage:\n  %s                       # run vm, read [u32 len|code|data] from stdin\n  %s --run <blob>          # run vm with blob file; runtime data from stdin\n  %s --run-asm <src.nvm>   # assemble source and run; runtime data from stdin\n  %s --asm <src.nvm> [-o out.bin]\n  %s --disasm <blob> [-o out.txt]\n"
                ,param_1,param_1,param_1,param_1);
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_001031d0

void FUN_001031d0(void)

{
  long in_FS_OFFSET;
  
  if (*(long *)(in_FS_OFFSET + 0x28) == *(long *)(in_FS_OFFSET + 0x28)) {
    __dprintf_chk(1,1,&DAT_001073dc);
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103250

undefined8 FUN_00103250(undefined8 *param_1,void *param_2,size_t param_3)

{
  ulong uVar1;
  long lVar2;
  void *__ptr;
  long lVar3;
  undefined8 uVar4;
  ulong __size;
  long in_FS_OFFSET;
  
  __size = param_1[2];
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = param_1[1];
  __ptr = (void *)*param_1;
  uVar1 = lVar3 + param_3;
  if (__size < uVar1) {
    if ((__size != 0) || ((__size = 0x100, 0x100 < uVar1 && (__size = 0x200, 0x200 < uVar1)))) {
      do {
        __size = __size * 2;
      } while (__size < uVar1);
    }
    __ptr = realloc(__ptr,__size);
    if (__ptr == (void *)0x0) {
      uVar4 = 0;
      goto LAB_001032ce;
    }
    param_1[2] = __size;
    *param_1 = __ptr;
    lVar3 = param_1[1];
  }
  memcpy((void *)((long)__ptr + lVar3),param_2,param_3);
  param_1[1] = param_1[1] + param_3;
  uVar4 = 1;
LAB_001032ce:
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}


// Function: FUN_00103320

undefined8 FUN_00103320(FILE *param_1,undefined8 param_2)

{
  int iVar1;
  size_t sVar2;
  undefined4 extraout_var;
  undefined8 uVar3;
  long in_FS_OFFSET;
  undefined1 local_1038 [4104];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  do {
    sVar2 = fread(local_1038,1,0x1000,param_1);
    if (sVar2 == 0) break;
    uVar3 = FUN_00103250(param_2,local_1038,sVar2);
    if ((char)uVar3 == '\0') goto LAB_0010338a;
  } while (0xfff < sVar2);
  iVar1 = ferror(param_1);
  uVar3 = CONCAT71((int7)(CONCAT44(extraout_var,iVar1) >> 8),iVar1 == 0);
LAB_0010338a:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}


// Function: FUN_001033e0

undefined1  [16] FUN_001033e0(char *param_1,undefined8 param_2)

{
  long lVar1;
  uint uVar2;
  FILE *__stream;
  ulong uVar3;
  long in_FS_OFFSET;
  undefined1 auVar4 [16];
  undefined8 uStack_28;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*param_1 == '-') && (param_1[1] == '\0')) {
    if (stdin != 0) {
      if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
        auVar4 = FUN_00103320();
        return auVar4;
      }
      goto LAB_0010347b;
    }
LAB_00103476:
    uVar3 = 0;
  }
  else {
    __stream = fopen(param_1,"rb");
    if (__stream == (FILE *)0x0) goto LAB_00103476;
    uVar2 = FUN_00103320(__stream,param_2);
    uVar3 = (ulong)uVar2;
    fclose(__stream);
  }
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    auVar4._8_8_ = uStack_28;
    auVar4._0_8_ = uVar3;
    return auVar4;
  }
LAB_0010347b:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103480

bool FUN_00103480(int param_1,long param_2,long *param_3,undefined8 *param_4)

{
  long lVar1;
  char *__s1;
  int iVar2;
  long lVar3;
  int iVar4;
  long in_FS_OFFSET;
  bool bVar5;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  *param_3 = 0;
  *param_4 = &DAT_001073e4;
  if (2 < param_1) {
    iVar4 = 2;
    do {
      while( true ) {
        lVar3 = (long)iVar4;
        __s1 = *(char **)(param_2 + lVar3 * 8);
        if (((*__s1 == '-') && (__s1[1] == 'o')) && (__s1[2] == '\0')) break;
        iVar2 = strcmp(__s1,"--output");
        if (iVar2 == 0) break;
        if (*param_3 != 0) {
LAB_00103564:
          bVar5 = false;
          goto LAB_00103546;
        }
        iVar4 = iVar4 + 1;
        *param_3 = (long)__s1;
        if (param_1 <= iVar4) goto LAB_0010353b;
      }
      if (param_1 <= iVar4 + 1) goto LAB_00103564;
      iVar4 = iVar4 + 2;
      *param_4 = *(undefined8 *)(param_2 + 8 + lVar3 * 8);
    } while (iVar4 < param_1);
  }
LAB_0010353b:
  bVar5 = *param_3 != 0;
LAB_00103546:
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return bVar5;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103570

undefined8 FUN_00103570(int *param_1,ulong param_2,undefined8 *param_3,int *param_4)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  
  uVar3 = 0;
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = *param_1;
  if ((iVar1 - 1U < 0x10000) && (iVar1 + 4 <= param_2)) {
    *param_4 = iVar1;
    uVar3 = 1;
    *param_3 = param_1 + 1;
  }
  if (lVar2 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_001035d0

undefined8 FUN_001035d0(undefined8 *param_1,long param_2,char *param_3,undefined8 *param_4)

{
  long lVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != 0) {
    lVar4 = 0;
    do {
      iVar2 = strcmp((char *)*param_1,param_3);
      if (iVar2 == 0) {
        *param_4 = param_1[1];
        uVar3 = 1;
        goto LAB_00103642;
      }
      lVar4 = lVar4 + 1;
      param_1 = param_1 + 2;
    } while (lVar4 != param_2);
  }
  uVar3 = 0;
LAB_00103642:
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103670

undefined8 FUN_00103670(char *param_1,ulonglong *param_2)

{
  int *piVar1;
  ulonglong uVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  char *local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  piVar1 = __errno_location();
  *piVar1 = 0;
  local_38 = (char *)0x0;
  uVar2 = strtoull(param_1,&local_38,0);
  uVar3 = 0;
  if (((*piVar1 == 0) && (local_38 != (char *)0x0)) && (*local_38 == '\0')) {
    *param_2 = uVar2;
    uVar3 = 1;
  }
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103700

undefined4 FUN_00103700(char *param_1,undefined8 *param_2)

{
  undefined4 uVar1;
  FILE *__stream;
  long lVar2;
  void **ppvVar3;
  long in_FS_OFFSET;
  byte bVar4;
  undefined1 local_49;
  void *local_48 [3];
  long local_30;
  
  bVar4 = 0;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*param_1 == '-') && (param_1[1] == '\0')) {
    if (stdin == 0) goto LAB_001037df;
    ppvVar3 = local_48;
    for (lVar2 = 6; lVar2 != 0; lVar2 = lVar2 + -1) {
      *(undefined4 *)ppvVar3 = 0;
      ppvVar3 = (void **)((long)ppvVar3 + 4);
    }
    uVar1 = FUN_00103320(stdin,local_48);
  }
  else {
    __stream = fopen(param_1,"rb");
    if (__stream == (FILE *)0x0) {
LAB_001037df:
      uVar1 = 0;
      goto LAB_001037c0;
    }
    ppvVar3 = local_48;
    for (lVar2 = 6; lVar2 != 0; lVar2 = lVar2 + -1) {
      *(undefined4 *)ppvVar3 = 0;
      ppvVar3 = (void **)((long)ppvVar3 + (ulong)bVar4 * -8 + 4);
    }
    uVar1 = FUN_00103320(__stream,local_48);
    fclose(__stream);
  }
  if ((char)uVar1 != '\0') {
    local_49 = 0;
    uVar1 = FUN_00103250(local_48,&local_49,1);
    if ((char)uVar1 != '\0') {
      *param_2 = local_48[0];
      goto LAB_001037c0;
    }
  }
  free(local_48[0]);
LAB_001037c0:
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar1;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103800

undefined8 FUN_00103800(char *param_1,longlong *param_2)

{
  int *piVar1;
  longlong lVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  char *local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  piVar1 = __errno_location();
  *piVar1 = 0;
  local_38 = (char *)0x0;
  lVar2 = strtoll(param_1,&local_38,0);
  uVar3 = 0;
  if (((*piVar1 == 0) && (local_38 != (char *)0x0)) && (*local_38 == '\0')) {
    *param_2 = lVar2;
    uVar3 = 1;
  }
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103890

undefined8 FUN_00103890(long param_1,ulong param_2)

{
  long lVar1;
  ssize_t sVar2;
  undefined8 uVar3;
  int *piVar4;
  ulong uVar5;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != 0) {
    uVar5 = 0;
    do {
      sVar2 = write(1,(void *)(param_1 + uVar5),param_2 - uVar5);
      if (sVar2 < 0) {
        piVar4 = __errno_location();
        if (*piVar4 != 4) {
          uVar3 = 0;
          goto LAB_001038f4;
        }
      }
      else {
        uVar5 = uVar5 + sVar2;
      }
    } while (uVar5 < param_2);
  }
  uVar3 = 1;
LAB_001038f4:
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103920

undefined8 FUN_00103920(long param_1,ulong param_2)

{
  long lVar1;
  ssize_t sVar2;
  undefined8 uVar3;
  int *piVar4;
  ulong uVar5;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != 0) {
    uVar5 = 0;
    do {
      sVar2 = read(0,(void *)(param_1 + uVar5),param_2 - uVar5);
      if (sVar2 < 0) {
        piVar4 = __errno_location();
        if (*piVar4 != 4) goto LAB_00103982;
      }
      else {
        if (sVar2 == 0) {
LAB_00103982:
          uVar3 = 0;
          goto LAB_00103984;
        }
        uVar5 = uVar5 + sVar2;
      }
    } while (uVar5 < param_2);
  }
  uVar3 = 1;
LAB_00103984:
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_001039b0

void FUN_001039b0(undefined8 param_1)

{
  __dprintf_chk(2,1,"trap: %s\n",param_1);
                    /* WARNING: Subroutine does not return */
  _exit(1);
}


// Function: FUN_001039f0

void FUN_001039f0(long param_1,int *param_2)

{
  long lVar1;
  long lVar2;
  undefined8 *puVar3;
  int iVar4;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = 0;
  if (param_2 != (int *)0x0) {
    iVar4 = 0x10;
    while (*param_2 != iVar4) {
      lVar2 = lVar2 + 1;
      if (lVar2 == 9) {
        if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
          free(param_2);
          return;
        }
        goto LAB_00103adb;
      }
      iVar4 = *(int *)(&DAT_001078a0 + lVar2 * 4);
    }
    puVar3 = *(undefined8 **)(param_1 + 0x10298);
    if (puVar3 == (undefined8 *)0x0) {
      puVar3 = malloc(0x10);
      if (puVar3 == (undefined8 *)0x0) {
                    /* WARNING: Subroutine does not return */
        FUN_001039b0(&DAT_001073f9);
      }
    }
    else {
      *(undefined8 *)(param_1 + 0x10298) = puVar3[1];
    }
    *puVar3 = param_2;
    lVar2 = (long)(int)lVar2 + 0x2048;
    puVar3[1] = *(undefined8 *)(param_1 + 8 + lVar2 * 8);
    *(undefined8 **)(param_1 + 8 + lVar2 * 8) = puVar3;
  }
  if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00103adb:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103ae0

uint * FUN_00103ae0(long param_1,uint param_2)

{
  long lVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  long lVar4;
  uint *puVar5;
  uint uVar6;
  long in_FS_OFFSET;
  
  uVar6 = 0x10;
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = 0;
  do {
    if (param_2 <= uVar6) {
      param_2 = *(uint *)(&DAT_001078a0 + (long)(int)lVar4 * 4);
      lVar4 = (long)(int)lVar4 + 0x2048;
      puVar2 = *(undefined8 **)(param_1 + 8 + lVar4 * 8);
      if (puVar2 == (undefined8 *)0x0) {
        puVar5 = malloc((ulong)param_2 + 8);
        if (puVar5 == (uint *)0x0) {
LAB_00103bb4:
                    /* WARNING: Subroutine does not return */
          FUN_001039b0(&DAT_001073f9);
        }
LAB_00103b32:
        *puVar5 = param_2;
        puVar5[1] = 0;
      }
      else {
        *(undefined8 *)(param_1 + 8 + lVar4 * 8) = puVar2[1];
        uVar3 = *(undefined8 *)(param_1 + 0x10298);
        puVar5 = (uint *)*puVar2;
        *puVar2 = 0;
        puVar2[1] = uVar3;
        *(undefined8 **)(param_1 + 0x10298) = puVar2;
      }
      if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
        return puVar5;
      }
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    lVar4 = lVar4 + 1;
    if (lVar4 == 9) {
      puVar5 = malloc((ulong)(param_2 + 8));
      if (puVar5 != (uint *)0x0) goto LAB_00103b32;
      goto LAB_00103bb4;
    }
    uVar6 = *(uint *)(&DAT_001078a0 + lVar4 * 4);
  } while( true );
}


// Function: FUN_00103bd0

void FUN_00103bd0(ulong *param_1)

{
  int iVar1;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  ulong *puVar5;
  int *piVar6;
  int *piVar7;
  long in_FS_OFFSET;
  
  uVar4 = param_1[0x1000];
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  if ((int)uVar4 != 0) {
    puVar5 = param_1;
    do {
      uVar3 = *puVar5;
      if (((uVar3 != 0) && ((uVar3 & 1) == 0)) && (*(int *)(uVar3 + 4) == 0)) {
        *(undefined4 *)(uVar3 + 4) = 1;
      }
      puVar5 = puVar5 + 1;
    } while (puVar5 != param_1 + (ulong)((int)uVar4 - 1) + 1);
  }
  puVar5 = param_1 + 0x1001;
  do {
    uVar4 = *puVar5;
    if (((uVar4 != 0) && ((uVar4 & 1) == 0)) && (*(int *)(uVar4 + 4) == 0)) {
      *(undefined4 *)(uVar4 + 4) = 1;
    }
    puVar5 = puVar5 + 1;
  } while (param_1 + 0x1041 != puVar5);
  piVar7 = (int *)param_1[0x2047];
  puVar5 = param_1 + 0x2047;
  while (piVar6 = piVar7, piVar7 != (int *)0x0) {
    while (piVar7 = *(int **)(piVar6 + 2), piVar6[1] != 0) {
      piVar6[1] = 0;
      puVar5 = (ulong *)(piVar6 + 2);
      piVar6 = piVar7;
      if (piVar7 == (int *)0x0) goto LAB_00103c95;
    }
    iVar1 = *piVar6;
    *puVar5 = (ulong)piVar7;
    if (((iVar1 == 2) || (iVar1 == 3)) || (iVar1 == 1)) {
      FUN_001039f0(param_1,*(undefined8 *)(piVar6 + 6));
      piVar7 = (int *)*puVar5;
    }
    if ((int)param_1[0x2048] != 0) {
      *(int *)(param_1 + 0x2048) = (int)param_1[0x2048] + -1;
    }
  }
LAB_00103c95:
  *(undefined4 *)((long)param_1 + 0x10244) = 0;
  if (lVar2 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: FUN_00103d10

undefined1 (*) [16] FUN_00103d10(long param_1,undefined4 param_2)

{
  long lVar1;
  undefined8 uVar2;
  uint uVar3;
  undefined1 (*pauVar4) [16];
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(uint *)(param_1 + 0x10240) < 0x2000) {
    uVar3 = *(uint *)(param_1 + 0x10230) + 0x20;
    if (uVar3 < 0x400001) {
      pauVar4 = (undefined1 (*) [16])
                ((ulong)*(uint *)(param_1 + 0x10230) + *(long *)(param_1 + 0x10228));
      *(uint *)(param_1 + 0x10230) = uVar3;
      *pauVar4 = (undefined1  [16])0x0;
      pauVar4[1] = (undefined1  [16])0x0;
      uVar2 = *(undefined8 *)(param_1 + 0x10238);
      *(undefined4 *)*pauVar4 = param_2;
      *(undefined8 *)(*pauVar4 + 8) = uVar2;
      *(int *)(param_1 + 0x10240) = *(int *)(param_1 + 0x10240) + 1;
      uVar3 = *(int *)(param_1 + 0x10244) + 1;
      *(undefined1 (**) [16])(param_1 + 0x10238) = pauVar4;
      *(uint *)(param_1 + 0x10244) = uVar3;
      if (0x7f < uVar3) {
        *(undefined4 *)(*pauVar4 + 4) = 1;
        FUN_00103bd0();
      }
      if (lVar1 == *(long *)(in_FS_OFFSET + 0x28)) {
        return pauVar4;
      }
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_001039b0("limit exceeded");
}


// Function: FUN_00103de0

undefined8 FUN_00103de0(undefined8 *param_1,long param_2,char *param_3,undefined4 *param_4)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  long in_FS_OFFSET;
  ulong local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 != 0) {
    lVar3 = 0;
    do {
      iVar1 = strcmp((char *)*param_1,param_3);
      if (iVar1 == 0) {
        *param_4 = *(undefined4 *)(param_1 + 1);
        uVar2 = 1;
        goto LAB_00103e47;
      }
      lVar3 = lVar3 + 1;
      param_1 = param_1 + 2;
    } while (param_2 != lVar3);
  }
  local_48 = 0;
  if (*param_3 != '-') {
    uVar2 = FUN_00103670(param_3,&local_48);
    if (((char)uVar2 != '\0') && (local_48 < 0x40)) {
      *param_4 = (int)local_48;
      goto LAB_00103e47;
    }
  }
  uVar2 = 0;
LAB_00103e47:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar2;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103eb0

ulong FUN_00103eb0(long param_1)

{
  byte bVar1;
  long lVar2;
  ulong uVar3;
  int iVar4;
  ulong uVar5;
  long in_FS_OFFSET;
  
  iVar4 = 0;
  uVar5 = 0;
  lVar2 = *(long *)(in_FS_OFFSET + 0x28);
  uVar3 = (ulong)*(uint *)(param_1 + 0x1021c);
  while( true ) {
    if (*(uint *)(param_1 + 0x10218) <= (uint)uVar3) {
                    /* WARNING: Subroutine does not return */
      FUN_001039b0("bad bytecode");
    }
    *(uint *)(param_1 + 0x1021c) = (uint)uVar3 + 1;
    bVar1 = *(byte *)(*(long *)(param_1 + 0x10210) + uVar3);
    uVar5 = uVar5 | (ulong)(bVar1 & 0x7f) << ((byte)iVar4 & 0x3f);
    if (-1 < (char)bVar1) break;
    iVar4 = iVar4 + 7;
    uVar3 = uVar3 + 1;
    if (iVar4 == 0x46) {
                    /* WARNING: Subroutine does not return */
      FUN_001039b0("bad leb128");
    }
  }
  if (lVar2 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar5;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00103f50

ulong FUN_00103f50(long param_1)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  byte bVar4;
  int iVar5;
  byte *pbVar6;
  ulong uVar7;
  long in_FS_OFFSET;
  
  uVar2 = *(uint *)(param_1 + 0x1021c);
  lVar3 = *(long *)(in_FS_OFFSET + 0x28);
  if (uVar2 < *(uint *)(param_1 + 0x10218)) {
    iVar5 = 0;
    pbVar6 = (byte *)((ulong)uVar2 + *(long *)(param_1 + 0x10210));
    uVar7 = 0;
    do {
      uVar2 = uVar2 + 1;
      *(uint *)(param_1 + 0x1021c) = uVar2;
      bVar1 = *pbVar6;
      bVar4 = (byte)iVar5;
      iVar5 = iVar5 + 7;
      uVar7 = uVar7 | (ulong)(bVar1 & 0x7f) << (bVar4 & 0x3f);
      if (-1 < (char)bVar1) {
        if ((iVar5 < 0x40) && ((bVar1 & 0x40) != 0)) {
          uVar7 = uVar7 | -1L << ((byte)iVar5 & 0x3f);
        }
        if (lVar3 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
          __stack_chk_fail();
        }
        return uVar7;
      }
      if (iVar5 == 0x46) {
                    /* WARNING: Subroutine does not return */
        FUN_001039b0("bad leb128");
      }
      pbVar6 = pbVar6 + 1;
    } while (uVar2 != *(uint *)(param_1 + 0x10218));
  }
                    /* WARNING: Subroutine does not return */
  FUN_001039b0("bad bytecode");
}


// Function: FUN_00104010

/* WARNING: Removing unreachable block (ram,0x001042d8) */

char FUN_00104010(undefined8 param_1,undefined8 param_2)

{
  byte *pbVar1;
  uint uVar2;
  ulong uVar3;
  char cVar4;
  char cVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  char *__ptr;
  char *pcVar9;
  byte *__s;
  size_t sVar10;
  ushort **ppuVar11;
  ushort *puVar12;
  undefined8 *puVar13;
  long lVar14;
  uint *__ptr_00;
  undefined4 *__ptr_01;
  long lVar15;
  void *pvVar16;
  undefined8 uVar17;
  undefined4 uVar18;
  char *pcVar19;
  uint uVar20;
  ulong uVar21;
  void *pvVar22;
  long *plVar23;
  int iVar24;
  void **ppvVar25;
  byte bVar26;
  void *pvVar27;
  uint uVar28;
  undefined **ppuVar29;
  void *pvVar30;
  char *pcVar31;
  long in_FS_OFFSET;
  bool bVar32;
  byte bVar33;
  ulong local_130;
  long *local_128;
  undefined4 *local_120;
  void *local_118;
  long local_110;
  long *local_100;
  ulong local_f8;
  undefined8 *local_f0;
  void *local_e8;
  long local_e0;
  void *local_d8;
  undefined8 *local_c8;
  undefined4 local_b4;
  ulong local_b0;
  ulong local_a8;
  void *local_a0;
  void *local_98;
  undefined4 local_90;
  undefined4 uStack_8c;
  char *local_78 [5];
  undefined4 local_4a [2];
  long local_40;
  
  bVar33 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  __ptr = (char *)FUN_00103050();
  if (__ptr == (char *)0x0) {
    local_c8 = (undefined8 *)0x0;
    local_100 = (long *)0x0;
    local_f0 = (undefined8 *)0x0;
    local_e0 = 0;
    local_f8 = 0;
  }
  else {
    cVar5 = *__ptr;
    if (cVar5 == '\0') {
      local_f0 = (undefined8 *)0x0;
      local_100 = (long *)0x0;
      local_c8 = (undefined8 *)0x0;
      local_f8 = 0;
      local_e0 = 0;
    }
    else {
      iVar7 = 2;
      local_110 = 0;
      local_e0 = 0;
      local_c8 = (undefined8 *)0x0;
      local_130 = 0;
      local_f8 = 0;
      local_f0 = (undefined8 *)0x0;
      local_118 = (void *)0x0;
      local_e8 = (void *)0x0;
      local_100 = (long *)0x0;
      pcVar19 = __ptr;
      do {
        iVar24 = iVar7 + -1;
        pcVar9 = pcVar19;
        do {
          pcVar31 = pcVar9;
          if (cVar5 == '\n') {
            *pcVar31 = '\0';
            break;
          }
          cVar5 = pcVar31[1];
          pcVar9 = pcVar31 + 1;
        } while (cVar5 != '\0');
        pcVar9 = strchr(pcVar19,0x3b);
        if (pcVar9 != (char *)0x0) {
          *pcVar9 = '\0';
        }
        __s = (byte *)FUN_001030c0(pcVar19);
        uVar21 = (ulong)*__s;
        if (*__s != 0) {
          sVar10 = strlen((char *)__s);
          if (__s[sVar10 - 1] == 0x3a) {
            __s[sVar10 - 1] = 0;
            pcVar19 = (char *)FUN_001030c0(__s);
            if (*pcVar19 == '\0') {
              __fprintf_chk(stderr,1,"asm error line %u: empty label\n",iVar24);
            }
            else {
              local_98 = (void *)0x0;
              cVar5 = FUN_001035d0(local_c8,local_e0,pcVar19,&local_98);
              if (cVar5 == '\0') {
                puVar13 = local_c8;
                if (local_e0 == local_110) {
                  local_110 = local_e0 * 2;
                  if (local_e0 == 0) {
                    local_110 = 0x10;
                  }
                  puVar13 = realloc(local_c8,local_110 << 4);
                  if (puVar13 == (undefined8 *)0x0) goto LAB_001044fa;
                }
                lVar15 = FUN_00103050(pcVar19);
                lVar14 = local_e0 * 2;
                puVar13[lVar14] = lVar15;
                local_c8 = puVar13;
                if (lVar15 != 0) {
                  local_e0 = local_e0 + 1;
                  (puVar13 + lVar14)[1] = local_e8;
                  goto LAB_001042b0;
                }
              }
              else {
                __fprintf_chk(stderr,1,"asm error line %u: duplicate label \'%s\'\n",iVar24,pcVar19)
                ;
              }
            }
          }
          else {
            ppuVar11 = __ctype_b_loc();
            lVar14 = 0;
            puVar12 = *ppuVar11;
            do {
              while ((*(byte *)((long)puVar12 + uVar21 * 2 + 1) & 0x20) == 0) {
                if (lVar14 == 4) {
                  __fprintf_chk(stderr,1,"asm error line %u: too many tokens\n",iVar24);
                  goto LAB_001044fa;
                }
                bVar26 = *__s;
                local_78[lVar14] = (char *)__s;
                lVar14 = lVar14 + 1;
                uVar3 = (ulong)bVar26;
                do {
                  pbVar1 = __s;
                  if (bVar26 == 0) goto LAB_001042f0;
                  __s = pbVar1 + 1;
                  bVar26 = *__s;
                  uVar21 = (ulong)bVar26;
                  lVar15 = uVar3 * 2;
                  uVar3 = uVar21;
                } while ((*(byte *)((long)puVar12 + lVar15 + 1) & 0x20) == 0);
                *pbVar1 = 0;
                if (bVar26 == 0) goto LAB_001042f0;
                puVar12 = *ppuVar11;
              }
              pbVar1 = __s + 1;
              uVar21 = (ulong)*pbVar1;
              __s = __s + 1;
            } while (*pbVar1 != 0);
            if (lVar14 == 0) goto LAB_001042b0;
LAB_001042f0:
            pcVar19 = local_78[0];
            iVar6 = strcasecmp(local_78[0],"GLOBAL");
            pcVar9 = local_78[1];
            if (iVar6 == 0) {
              if (lVar14 == 2) {
                if (local_f8 != 0) {
                  uVar21 = 0;
                  do {
                    iVar6 = strcmp((char *)local_f0[uVar21 * 2],pcVar9);
                    if (iVar6 == 0) {
                      __fprintf_chk(stderr,1,"asm error line %u: duplicate GLOBAL \'%s\'\n",iVar24,
                                    pcVar9);
                      goto LAB_001044fa;
                    }
                    uVar21 = uVar21 + 1;
                  } while (local_f8 != uVar21);
                  if (0x3f < local_f8) {
                    __fprintf_chk(stderr,1,"asm error line %u: too many globals\n",iVar24);
                    goto LAB_001044fa;
                  }
                }
                puVar13 = local_f0;
                if (local_f8 == local_130) {
                  local_130 = local_f8 * 2;
                  if (local_f8 == 0) {
                    local_130 = 0x10;
                  }
                  puVar13 = realloc(local_f0,local_130 << 4);
                  if (puVar13 == (undefined8 *)0x0) goto LAB_001044fa;
                }
                lVar14 = FUN_00103050(pcVar9);
                puVar13[local_f8 * 2] = lVar14;
                local_f0 = puVar13;
                if (lVar14 != 0) {
                  *(int *)(puVar13 + local_f8 * 2 + 1) = (int)local_f8;
                  local_f8 = local_f8 + 1;
                  goto LAB_001042b0;
                }
              }
              else {
                __fprintf_chk(stderr,1,"asm error line %u: GLOBAL expects one name\n",iVar24);
              }
            }
            else {
              lVar15 = 0;
              ppuVar29 = &PTR_DAT_00109a80;
              while( true ) {
                pcVar9 = *ppuVar29;
                iVar6 = strcasecmp(pcVar19,pcVar9);
                if (iVar6 == 0) break;
                lVar15 = lVar15 + 1;
                ppuVar29 = ppuVar29 + 3;
                if (lVar15 == 0x19) {
                  __fprintf_chk(stderr,1,"asm error line %u: unknown mnemonic \'%s\'\n",iVar24,
                                pcVar19);
                  goto LAB_001044fa;
                }
              }
              bVar26 = (&DAT_00109a89)[lVar15 * 0x18];
              if (lVar14 - 1U == (ulong)bVar26) {
                local_128 = local_100;
                if (local_118 == local_e8) {
                  pvVar30 = (void *)((long)local_118 * 2);
                  bVar32 = local_118 != (void *)0x0;
                  local_118 = (void *)0x40;
                  if (bVar32) {
                    local_118 = pvVar30;
                  }
                  local_128 = realloc(local_100,(long)local_118 << 5);
                  if (local_128 == (long *)0x0) goto LAB_001044fa;
                }
                lVar14 = 0;
                plVar23 = local_128 + (long)local_e8 * 4;
                *(int *)(plVar23 + 3) = iVar24;
                *plVar23 = (long)(&PTR_DAT_00109a80 + lVar15 * 3);
                plVar23[1] = 0;
                plVar23[2] = 0;
                if (bVar26 != 0) {
                  do {
                    pcVar19 = local_78[lVar14 + 1];
                    sVar10 = strlen(pcVar19);
                    pvVar30 = malloc(sVar10 + 1);
                    if (pvVar30 == (void *)0x0) {
                      plVar23[(long)(int)lVar14 + 1] = 0;
                      local_100 = local_128;
                      goto LAB_001044fa;
                    }
                    pvVar30 = memcpy(pvVar30,pcVar19,sVar10 + 1);
                    plVar23[lVar14 + 1] = (long)pvVar30;
                    lVar14 = lVar14 + 1;
                  } while ((byte)lVar14 < bVar26);
                }
                local_100 = local_128;
                local_e8 = (void *)((long)local_e8 + 1);
                goto LAB_001042b0;
              }
              __fprintf_chk(stderr,1,"asm error line %u: wrong operand count for %s\n",iVar24,pcVar9
                           );
            }
          }
LAB_001044fa:
          free(__ptr);
          cVar5 = '\0';
          if (local_e8 != (void *)0x0) goto LAB_00104517;
          goto LAB_00104544;
        }
LAB_001042b0:
        cVar5 = pcVar31[1];
        iVar7 = iVar7 + 1;
        pcVar19 = pcVar31 + 1;
      } while (cVar5 != '\0');
      if (local_e8 != (void *)0x0) {
        __ptr_00 = calloc((size_t)local_e8,4);
        __ptr_01 = calloc((size_t)local_e8,4);
        cVar5 = __ptr_00 == (uint *)0x0 || __ptr_01 == (undefined4 *)0x0;
        if (__ptr_00 != (uint *)0x0 && __ptr_01 != (undefined4 *)0x0) {
          local_d8 = (void *)0x0;
          plVar23 = local_100;
          do {
            lVar14 = *plVar23;
            uVar28 = 1;
            for (bVar26 = 0; bVar26 < *(byte *)(lVar14 + 9); bVar26 = bVar26 + 1) {
              local_a0 = (void *)0x0;
              uVar21 = (ulong)bVar26;
              local_98 = (void *)0x0;
              uVar20 = *(uint *)(lVar14 + 0xc + uVar21 * 4);
              local_a8 = local_a8 & 0xffffffff00000000;
              if (uVar20 == 3) {
                cVar4 = FUN_00103de0(local_f0,local_f8,plVar23[uVar21 + 1],&local_a8);
                if (cVar4 == '\0') {
                  uVar18 = (undefined4)plVar23[3];
                  pcVar19 = "asm error line %u: invalid global operand\n";
                  goto LAB_00104a04;
                }
                iVar7 = FUN_00102f20(local_a8 & 0xffffffff,local_4a);
                lVar14 = *plVar23;
                uVar28 = uVar28 + iVar7;
              }
              else if (uVar20 < 4) {
                if (uVar20 == 1) {
                  if ((*(char *)plVar23[uVar21 + 1] == '-') ||
                     (cVar4 = FUN_00103670((char *)plVar23[uVar21 + 1],&local_a0), cVar4 == '\0')) {
                    uVar18 = (undefined4)plVar23[3];
                    pcVar19 = "asm error line %u: invalid unsigned operand\n";
                    goto LAB_00104a04;
                  }
                  iVar7 = FUN_00102f20(local_a0,local_4a);
                  lVar14 = *plVar23;
                  uVar28 = uVar28 + iVar7;
                }
                else if (uVar20 == 2) {
                  cVar4 = FUN_00103800(plVar23[uVar21 + 1],&local_98);
                  if (cVar4 == '\0') {
                    uVar18 = (undefined4)plVar23[3];
                    pcVar19 = "asm error line %u: invalid signed operand\n";
                    goto LAB_00104a04;
                  }
                  iVar7 = FUN_00102f90(local_98,local_4a);
                  lVar14 = *plVar23;
                  uVar28 = uVar28 + iVar7;
                }
              }
              else if (uVar20 == 4) {
                uVar28 = uVar28 + 1;
              }
            }
            plVar23 = plVar23 + 4;
            __ptr_00[(long)local_d8] = uVar28;
            local_d8 = (void *)((long)local_d8 + 1);
          } while (local_d8 != local_e8);
          local_128._0_4_ = 0x14;
LAB_00104a77:
          *__ptr_01 = 0;
          uVar28 = *__ptr_00;
          pvVar30 = (void *)0x0;
          while (pvVar22 = (void *)((long)pvVar30 + 1), local_e8 != pvVar22) {
            __ptr_01[(long)pvVar22] = uVar28;
            bVar32 = CARRY4(uVar28,__ptr_00[(long)pvVar22]);
            uVar28 = uVar28 + __ptr_00[(long)pvVar22];
            pvVar30 = pvVar22;
            if (bVar32) {
              pcVar19 = "asm error: program too large\n";
              goto LAB_00104cc7;
            }
          }
          pvVar27 = (void *)0x0;
          uVar20 = 1;
          bVar32 = false;
          bVar26 = 0;
LAB_00104b17:
          plVar23 = local_100 + (long)pvVar27 * 4;
          if (*(byte *)(*plVar23 + 9) <= bVar26) {
            if (__ptr_00[(long)pvVar27] != uVar20) {
              __ptr_00[(long)pvVar27] = uVar20;
              bVar32 = true;
            }
            pvVar27 = (void *)((long)pvVar27 + 1);
            if (pvVar22 <= pvVar27) goto LAB_00104eb8;
            bVar26 = 0;
            uVar20 = 1;
            goto LAB_00104b17;
          }
          uVar21 = (ulong)bVar26;
          local_a8 = 0;
          local_a0 = (void *)0x0;
          local_b0 = local_b0 & 0xffffffff00000000;
          uVar8 = *(uint *)(*plVar23 + 0xc + uVar21 * 4);
          if (uVar8 == 3) {
            cVar4 = FUN_00103de0(local_f0,local_f8,plVar23[uVar21 + 1],&local_b0);
            if (cVar4 == '\0') {
              uVar18 = (undefined4)plVar23[3];
              pcVar19 = "asm error line %u: invalid global operand\n";
              goto LAB_00104a04;
            }
            iVar7 = FUN_00102f20(local_b0 & 0xffffffff,local_4a);
            uVar20 = uVar20 + iVar7;
LAB_00104b10:
            bVar26 = bVar26 + 1;
            goto LAB_00104b17;
          }
          if (3 < uVar8) {
            if (uVar8 == 4) {
              lVar14 = plVar23[uVar21 + 1];
              local_98 = (void *)0x0;
              cVar4 = FUN_001035d0(local_c8,local_e0,lVar14,&local_98);
              if (cVar4 == '\0') {
                cVar4 = FUN_00103800(lVar14,&local_a0);
                if (cVar4 != '\0') goto LAB_00104afe;
                uVar18 = (undefined4)plVar23[3];
                pcVar19 = "asm error line %u: invalid jump operand\n";
                goto LAB_00104a04;
              }
              uVar8 = uVar28;
              if (local_98 != pvVar22) {
                uVar8 = __ptr_01[(long)local_98];
              }
              uVar2 = __ptr_01[(long)pvVar27];
              lVar14 = 1;
              while (lVar15 = FUN_00102f90((((ulong)uVar8 - (ulong)uVar2) + -1) - lVar14,local_4a),
                    lVar15 != lVar14) {
                lVar14 = lVar14 + 1;
                if (lVar14 == 0xb) {
                  uVar18 = (undefined4)plVar23[3];
                  pcVar19 = "asm error line %u: jump target too far\n";
                  goto LAB_00104a04;
                }
              }
              uVar20 = uVar20 + (int)lVar14;
            }
            goto LAB_00104b10;
          }
          if (uVar8 != 1) {
            if (uVar8 == 2) {
              cVar4 = FUN_00103800(plVar23[uVar21 + 1],&local_a0);
              if (cVar4 == '\0') {
                uVar18 = (undefined4)plVar23[3];
                pcVar19 = "asm error line %u: invalid signed operand\n";
                goto LAB_00104a04;
              }
LAB_00104afe:
              iVar7 = FUN_00102f90(local_a0,local_4a);
              uVar20 = uVar20 + iVar7;
            }
            goto LAB_00104b10;
          }
          if ((*(char *)plVar23[uVar21 + 1] != '-') &&
             (cVar4 = FUN_00103670((char *)plVar23[uVar21 + 1],&local_a8), cVar4 != '\0')) {
            iVar7 = FUN_00102f20(local_a8,local_4a);
            uVar20 = uVar20 + iVar7;
            goto LAB_00104b10;
          }
          uVar18 = (undefined4)plVar23[3];
          pcVar19 = "asm error line %u: invalid unsigned operand\n";
LAB_00104a04:
          __fprintf_chk(stderr,1,pcVar19,uVar18);
          free(__ptr_00);
          free(__ptr_01);
          goto LAB_00104a19;
        }
        goto LAB_00104c71;
      }
    }
    __fprintf_chk(stderr,1,"asm error: empty program\n");
  }
  free(__ptr);
  cVar5 = '\0';
  goto LAB_00104544;
LAB_00104eb8:
  if (!bVar32) {
    *__ptr_01 = 0;
    uVar28 = *__ptr_00;
    pvVar27 = (void *)0x0;
    goto LAB_00104fc1;
  }
  local_128._0_4_ = (int)local_128 + -1;
  if ((int)local_128 == 0) goto code_r0x00104ed2;
  goto LAB_00104a77;
LAB_00104fc1:
  pvVar16 = (void *)((long)pvVar27 + 1);
  if (pvVar30 != pvVar27) goto LAB_00104fb3;
  if (0xffff < uVar28 - 1) {
    __fprintf_chk(stderr,1,"asm error: bytecode length out of range\n");
    goto LAB_00104c71;
  }
  pvVar30 = (void *)0x0;
  ppvVar25 = &local_98;
  for (lVar14 = 6; lVar14 != 0; lVar14 = lVar14 + -1) {
    *(undefined4 *)ppvVar25 = 0;
    ppvVar25 = (void **)((long)ppvVar25 + (ulong)bVar33 * -8 + 4);
  }
  plVar23 = local_100;
LAB_00105035:
  lVar14 = *plVar23;
  local_a0 = (void *)CONCAT71(local_a0._1_7_,*(undefined1 *)(lVar14 + 8));
  cVar5 = FUN_00103250(&local_98,&local_a0,1);
  if (cVar5 != '\0') {
    bVar33 = 0;
LAB_001050b8:
    if (*(byte *)(lVar14 + 9) <= bVar33) goto LAB_00105224;
    local_b0 = 0;
    uVar21 = (ulong)bVar33;
    local_a8 = 0;
    uVar20 = *(uint *)(lVar14 + 0xc + uVar21 * 4);
    local_b4 = 0;
    if (uVar20 == 3) {
      cVar5 = FUN_00103de0(local_f0,local_f8,plVar23[uVar21 + 1],&local_b4);
      pvVar27 = local_98;
      if (cVar5 == '\0') goto LAB_00104c6c;
      uVar17 = FUN_00102f20(local_b4);
    }
    else {
      if (uVar20 < 4) {
        if (uVar20 == 1) {
          pvVar27 = local_98;
          if ((*(char *)plVar23[uVar21 + 1] != '-') &&
             (cVar5 = FUN_00103670((char *)plVar23[uVar21 + 1],&local_b0), pvVar27 = local_98,
             cVar5 != '\0')) {
            uVar17 = FUN_00102f20(local_b0);
            goto LAB_001050a4;
          }
          goto LAB_00104c6c;
        }
        if (uVar20 == 2) {
          cVar5 = FUN_00103800(plVar23[uVar21 + 1],&local_a8);
          goto joined_r0x0010507d;
        }
        goto LAB_001050b4;
      }
      if (uVar20 != 4) goto LAB_001050b4;
      lVar15 = plVar23[uVar21 + 1];
      local_a0 = (void *)0x0;
      cVar5 = FUN_001035d0(local_c8,local_e0,lVar15,&local_a0);
      if (cVar5 == '\0') {
        cVar5 = FUN_00103800(lVar15,&local_a8);
joined_r0x0010507d:
        pvVar27 = local_98;
        if (cVar5 != '\0') {
          uVar17 = FUN_00102f90(local_a8);
          goto LAB_001050a4;
        }
        goto LAB_00104c6c;
      }
      uVar20 = uVar28;
      if (local_a0 != pvVar22) {
        uVar20 = __ptr_01[(long)local_a0];
      }
      uVar17 = FUN_00102f90((ulong)uVar20 -
                            (ulong)(__ptr_00[(long)pvVar30] + __ptr_01[(long)pvVar30]));
    }
LAB_001050a4:
    local_120 = local_4a;
    cVar5 = FUN_00103250(&local_98,local_120,uVar17);
    pvVar27 = local_98;
    if (cVar5 == '\0') goto LAB_00104c6c;
LAB_001050b4:
    bVar33 = bVar33 + 1;
    goto LAB_001050b8;
  }
  cVar5 = '\0';
  pvVar27 = local_98;
  goto LAB_0010529d;
LAB_00104fb3:
  __ptr_01[(long)pvVar16] = uVar28;
  bVar32 = CARRY4(uVar28,__ptr_00[(long)pvVar16]);
  uVar28 = uVar28 + __ptr_00[(long)pvVar16];
  pvVar27 = pvVar16;
  if (bVar32) goto LAB_001052ee;
  goto LAB_00104fc1;
LAB_001052ee:
  __fprintf_chk(stderr,1,"asm error: program too large\n");
LAB_00104c71:
  free(__ptr_00);
  free(__ptr_01);
  cVar5 = '\0';
  goto LAB_00104a19;
LAB_00105224:
  pvVar30 = (void *)((long)pvVar30 + 1);
  plVar23 = plVar23 + 4;
  if (pvVar22 <= pvVar30) goto code_r0x00105239;
  goto LAB_00105035;
code_r0x00105239:
  local_4a[0] = local_90;
  cVar5 = FUN_00103250(param_2,local_4a,4);
  pvVar27 = local_98;
  if ((cVar5 == '\0') ||
     (cVar5 = FUN_00103250(param_2,local_98,CONCAT44(uStack_8c,local_90)), cVar5 == '\0')) {
LAB_00104c6c:
    free(pvVar27);
    goto LAB_00104c71;
  }
LAB_0010529d:
  free(pvVar27);
  free(__ptr_00);
  free(__ptr_01);
  goto LAB_00104a19;
code_r0x00104ed2:
  pcVar19 = "asm error: jump-size convergence failed\n";
LAB_00104cc7:
  __fprintf_chk(stderr,1,pcVar19);
  free(__ptr_00);
  free(__ptr_01);
LAB_00104a19:
  free(__ptr);
LAB_00104517:
  pvVar30 = (void *)0x0;
  do {
    pvVar22 = (void *)((long)pvVar30 + 1);
    free((void *)local_100[(long)pvVar30 * 4 + 1]);
    free((void *)local_100[(long)pvVar30 * 4 + 2]);
    pvVar30 = pvVar22;
  } while (pvVar22 < local_e8);
LAB_00104544:
  free(local_100);
  puVar13 = local_f0;
  if (local_f8 != 0) {
    do {
      pvVar30 = (void *)*puVar13;
      puVar13 = puVar13 + 2;
      free(pvVar30);
    } while (local_f0 + local_f8 * 2 != puVar13);
  }
  free(local_f0);
  puVar13 = local_c8;
  if (local_e0 != 0) {
    do {
      pvVar30 = (void *)*puVar13;
      puVar13 = puVar13 + 2;
      free(pvVar30);
    } while (local_c8 + local_e0 * 2 != puVar13);
  }
  free(local_c8);
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return cVar5;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00105330

undefined8 FUN_00105330(void *param_1,uint param_2)

{
  undefined4 uVar1;
  undefined8 *__ptr;
  code *pcVar2;
  undefined1 *puVar3;
  char cVar4;
  int iVar5;
  uint uVar6;
  void *pvVar7;
  ulong uVar8;
  uint *puVar9;
  ulong uVar10;
  undefined4 *puVar11;
  bool bVar12;
  uint uVar13;
  uint uVar14;
  long lVar15;
  ulong uVar16;
  void **ppvVar17;
  undefined1 *puVar18;
  ulong *puVar19;
  int *piVar20;
  long in_FS_OFFSET;
  byte bVar21;
  ulong auStack_102e8 [87];
  undefined1 auStack_10030 [32072];
  uint local_82e8;
  ulong local_82e0 [64];
  ulong auStack_80e0 [4096];
  uint local_e0;
  void *local_d8;
  uint local_d0;
  uint local_cc;
  ulong local_c8;
  void *local_c0;
  void *local_a0 [10];
  void *local_50;
  char local_48;
  long local_40;
  
  bVar21 = 0;
  puVar3 = &stack0xffffffffffffffd0;
  do {
    puVar18 = puVar3;
    *(undefined8 *)(puVar18 + -0x1000) = *(undefined8 *)(puVar18 + -0x1000);
    puVar3 = puVar18 + -0x1000;
  } while (puVar18 + -0x1000 != auStack_10030);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *(undefined8 *)(puVar18 + -0x12d0) = 0x105388;
  memset(auStack_102e8,0,0x102a8);
  *(undefined8 *)(puVar18 + -0x12d0) = 0x1053a7;
  local_c0 = mmap((void *)0x0,0x400000,3,0x22,-1,0);
  if (local_c0 == (void *)0xffffffffffffffff) {
LAB_00105ff8:
                    /* WARNING: Subroutine does not return */
    *(undefined8 *)(puVar18 + -0x12d0) = 0x106004;
    FUN_001039b0(&DAT_001073f9);
  }
  puVar19 = local_82e0;
  for (lVar15 = 0x40; lVar15 != 0; lVar15 = lVar15 + -1) {
    *puVar19 = 0;
    puVar19 = puVar19 + (ulong)bVar21 * -2 + 1;
  }
  *(undefined8 *)(puVar18 + -0x12d0) = 0x1053d7;
  local_d8 = malloc((ulong)param_2);
  if (local_d8 == (void *)0x0) goto LAB_00105ff8;
  *(undefined8 *)(puVar18 + -0x12d0) = 0x1053f5;
  pvVar7 = memcpy(local_d8,param_1,(ulong)param_2);
  local_cc = 0;
  local_d0 = param_2;
  if (local_48 == '\0') {
    do {
      uVar16 = local_c8 + 1;
      bVar12 = 2000000 < local_c8;
      uVar13 = local_82e8;
      local_c8 = uVar16;
      if (bVar12) goto LAB_00105c26;
      uVar8 = (ulong)local_cc;
      uVar10 = (ulong)local_d0;
      if (local_d0 <= local_cc) {
                    /* WARNING: Subroutine does not return */
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105fd4;
        FUN_001039b0("bad bytecode");
      }
      local_cc = local_cc + 1;
      bVar21 = *(byte *)((long)local_d8 + uVar8);
      if (0x60 < bVar21) {
        if (bVar21 != 0xff) {
switchD_00105487_caseD_5:
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105fa2;
          FUN_001039b0("bad opcode");
        }
        local_48 = '\x01';
        break;
      }
      switch(bVar21) {
      case 1:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105ef8;
        lVar15 = FUN_00103f50(auStack_102e8);
        uVar10 = lVar15 * 2 + 1;
        goto joined_r0x00105a38;
      case 2:
        if (local_82e8 == 0) {
LAB_00105fbc:
          local_82e8 = uVar13;
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105fc8;
          FUN_001039b0("stack underflow");
        }
        uVar8 = auStack_102e8[local_82e8 - 1];
        goto joined_r0x0010560e;
      case 3:
        if (local_82e8 < 2) goto LAB_00105fbc;
        uVar16 = auStack_102e8[local_82e8 - 1];
        auStack_102e8[local_82e8 - 1] = auStack_102e8[local_82e8 - 2];
        auStack_102e8[local_82e8 - 2] = uVar16;
        break;
      case 4:
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        break;
      default:
        goto switchD_00105487_caseD_5;
      case 0x10:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) {
LAB_00105fa2:
          local_82e8 = uVar13;
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105fae;
          FUN_001039b0("type error");
        }
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        lVar15 = ((long)auStack_102e8[uVar16] >> 1) + ((long)auStack_102e8[uVar6] >> 1);
        goto joined_r0x00105bad;
      case 0x11:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) goto LAB_00105fa2;
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        lVar15 = ((long)auStack_102e8[uVar16] >> 1) - ((long)auStack_102e8[uVar6] >> 1);
        goto joined_r0x00105bad;
      case 0x12:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) goto LAB_00105fa2;
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        uVar8 = auStack_102e8[uVar16] ^ auStack_102e8[uVar6];
        goto joined_r0x00105bad;
      case 0x13:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) goto LAB_00105fa2;
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        uVar8 = ((long)auStack_102e8[uVar16] >> 1) <<
                ((byte)((long)auStack_102e8[uVar6] >> 1) & 0x3f);
        goto joined_r0x00105c9b;
      case 0x14:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) goto LAB_00105fa2;
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        uVar8 = (ulong)((long)auStack_102e8[uVar16] >> 1) >>
                ((byte)((long)auStack_102e8[uVar6] >> 1) & 0x3f);
joined_r0x00105c9b:
        uVar13 = local_82e8 - 2;
        if (0xfff < local_82e8 - 2) goto LAB_00105c26;
        local_82e8 = local_82e8 - 1;
        auStack_102e8[uVar16] = uVar8 * 2 + 1;
        break;
      case 0x15:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) goto LAB_00105fa2;
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        uVar8 = auStack_102e8[uVar16] & auStack_102e8[uVar6];
        goto joined_r0x00105bad;
      case 0x16:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar6 = local_82e8 - 1;
        uVar13 = uVar6;
        if ((auStack_102e8[uVar6] & 1) == 0) goto LAB_00105fa2;
        if (uVar6 == 0) goto LAB_00105fbc;
        uVar16 = (ulong)(local_82e8 - 2);
        uVar13 = local_82e8 - 2;
        if ((auStack_102e8[uVar16] & 1) == 0) goto LAB_00105fa2;
        uVar8 = auStack_102e8[uVar16] | auStack_102e8[uVar6];
joined_r0x00105bad:
        lVar15 = (long)uVar8 >> 1;
joined_r0x00105bad:
        uVar13 = local_82e8 - 2;
        if (0xfff < local_82e8 - 2) {
LAB_00105c26:
          local_82e8 = uVar13;
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105c32;
          FUN_001039b0("limit exceeded");
        }
        local_82e8 = local_82e8 - 1;
        auStack_102e8[uVar16] = lVar15 * 2 + 1;
        break;
      case 0x20:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105ae8;
        uVar16 = FUN_00103eb0(auStack_102e8);
        uVar13 = local_82e8;
        if (0x10000 < uVar16) goto LAB_00105c26;
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105b04;
        uVar8 = FUN_00103d10(auStack_102e8,1);
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105b12;
        puVar11 = (undefined4 *)FUN_00103ae0(auStack_102e8,uVar16 & 0xffffffff);
        *(undefined4 **)(uVar8 + 0x18) = puVar11;
        uVar1 = *puVar11;
        *(undefined4 *)(uVar8 + 0x10) = 0;
        *(undefined4 *)(uVar8 + 0x14) = uVar1;
        uVar16 = (ulong)local_82e8;
        uVar13 = local_82e8;
        if (0xfff < local_82e8) goto LAB_00105c26;
        local_82e8 = local_82e8 + 1;
        auStack_102e8[uVar16] = uVar8;
        break;
      case 0x21:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105a5c;
        uVar16 = FUN_00103eb0(auStack_102e8);
        uVar13 = local_82e8;
        if (0x10000 < uVar16) goto LAB_00105c26;
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        piVar20 = (int *)auStack_102e8[local_82e8];
        uVar13 = local_82e8;
        if (((piVar20 == (int *)0x0) || (((ulong)piVar20 & 1) != 0)) || (*piVar20 != 1))
        goto LAB_00105fa2;
        if ((uint)piVar20[5] < (uint)uVar16) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x10602d;
          FUN_001039b0("read out of range");
        }
        if ((uint)uVar16 != 0) {
          lVar15 = *(long *)(piVar20 + 6);
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105aca;
          cVar4 = FUN_00103920(lVar15 + 8,uVar16);
          if (cVar4 == '\0') {
LAB_00105ad2:
                    /* WARNING: Subroutine does not return */
            *(undefined8 *)(puVar18 + -0x12d0) = 0x105ade;
            FUN_001039b0("short read");
          }
        }
LAB_001056bd:
        piVar20[4] = (int)uVar16;
        break;
      case 0x22:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105998;
        uVar16 = FUN_00103eb0(auStack_102e8);
        *(undefined8 *)(puVar18 + -0x12d0) = 0x1059a3;
        uVar8 = FUN_00103eb0(auStack_102e8);
        uVar13 = local_82e8;
        if (0xffffffff < (uVar16 | uVar8)) goto LAB_00105c26;
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        piVar20 = (int *)auStack_102e8[local_82e8];
        uVar13 = local_82e8;
        if (((piVar20 == (int *)0x0) || (((ulong)piVar20 & 1) != 0)) || (*piVar20 != 1))
        goto LAB_00105fa2;
        if ((ulong)(uint)piVar20[4] < uVar16 + uVar8) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105fec;
          FUN_001039b0("slice out of range");
        }
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105a16;
        uVar10 = FUN_00103d10(auStack_102e8,2);
        *(int *)(uVar10 + 0x14) = (int)uVar16;
        *(int *)(uVar10 + 0x10) = (int)uVar8;
        *(undefined8 *)(uVar10 + 0x18) = *(undefined8 *)(piVar20 + 6);
joined_r0x00105a38:
        uVar13 = local_82e8;
        if (0xfff < local_82e8) goto LAB_00105c26;
        uVar16 = (ulong)local_82e8;
        local_82e8 = local_82e8 + 1;
        auStack_102e8[uVar16] = uVar10;
        break;
      case 0x23:
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        piVar20 = (int *)auStack_102e8[local_82e8];
        uVar13 = local_82e8;
        if ((piVar20 == (int *)0x0) || (((ulong)piVar20 & 1) != 0)) goto LAB_00105fa2;
        if (*piVar20 == 1) {
          iVar5 = piVar20[4];
          lVar15 = *(long *)(piVar20 + 6) + 8;
        }
        else {
          if (*piVar20 != 2) goto LAB_00105fa2;
          iVar5 = piVar20[4];
          lVar15 = *(long *)(piVar20 + 6) + 8 + (ulong)(uint)piVar20[5];
        }
        if (iVar5 != 0) {
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105972;
          cVar4 = FUN_00103890(lVar15,iVar5);
          if (cVar4 == '\0') {
                    /* WARNING: Subroutine does not return */
            *(undefined8 *)(puVar18 + -0x12d0) = 0x105986;
            FUN_001039b0("write failed");
          }
        }
        break;
      case 0x24:
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar13 = local_82e8 - 1;
        piVar20 = (int *)auStack_102e8[uVar13];
        if ((piVar20 == (int *)0x0) || (((ulong)piVar20 & 1) != 0)) goto LAB_00105fa2;
        if (*piVar20 == 1) {
          uVar16 = (ulong)(uint)piVar20[4] * 2 | 1;
        }
        else {
          if (*piVar20 != 2) goto LAB_00105fa2;
          uVar16 = (ulong)(uint)piVar20[4] * 2 + 1;
        }
        if (0xfff < uVar13) goto LAB_00105c26;
        auStack_102e8[uVar13] = uVar16;
        break;
      case 0x25:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105632;
        uVar16 = FUN_00103eb0(auStack_102e8);
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105641;
        uVar8 = FUN_00103eb0(auStack_102e8);
        uVar13 = local_82e8;
        if (0xffffffff < (uVar16 | uVar8)) goto LAB_00105c26;
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        piVar20 = (int *)auStack_102e8[local_82e8];
        uVar13 = local_82e8;
        if (((piVar20 == (int *)0x0) || (((ulong)piVar20 & 1) != 0)) || (*piVar20 != 1))
        goto LAB_00105fa2;
        if ((ulong)(uint)piVar20[5] < uVar16 + uVar8) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105fe0;
          FUN_001039b0("write out of range");
        }
        if (uVar8 != 0) {
          lVar15 = *(long *)(piVar20 + 6);
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105f3d;
          cVar4 = FUN_00103920(lVar15 + 8 + uVar16,uVar8);
          if (cVar4 == '\0') goto LAB_00105ad2;
        }
        uVar13 = (int)uVar8 + (int)uVar16;
        uVar16 = (ulong)uVar13;
        if ((uint)piVar20[4] < uVar13) goto LAB_001056bd;
        break;
      case 0x30:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x1055f1;
        uVar16 = FUN_00103eb0(auStack_102e8);
        if (0x3f < uVar16) {
LAB_00105fec:
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x105ff8;
          FUN_001039b0("global index out of range");
        }
        uVar8 = local_82e0[uVar16];
        uVar16 = local_c8;
joined_r0x0010560e:
        uVar13 = local_82e8;
        local_c8 = uVar16;
        if (0xfff < local_82e8) goto LAB_00105c26;
        uVar16 = (ulong)local_82e8;
        local_82e8 = local_82e8 + 1;
        auStack_102e8[uVar16] = uVar8;
        break;
      case 0x31:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x1055b3;
        uVar16 = FUN_00103eb0(auStack_102e8);
        if (0x3f < uVar16) goto LAB_00105fec;
        uVar13 = local_82e8;
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        local_82e0[uVar16] = auStack_102e8[local_82e8];
        break;
      case 0x40:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x10583a;
        uVar16 = FUN_00103eb0(auStack_102e8);
        if ((0xffffffff < uVar16) || (1 < uVar16)) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x106015;
          FUN_001039b0("bad builtin id");
        }
        *(undefined8 *)(puVar18 + -0x12d0) = 0x10585d;
        uVar8 = FUN_00103d10(auStack_102e8,3);
        *(undefined4 *)(uVar8 + 0x14) = 0;
        *(undefined4 *)(uVar8 + 0x10) =
             *(undefined4 *)(&DAT_00109a68 + (uVar16 & 0xffffffff) * 0x10);
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105894;
        puVar9 = (uint *)FUN_00103ae0(auStack_102e8);
        *(uint **)(uVar8 + 0x18) = puVar9;
        uVar13 = *puVar9;
        *(undefined8 *)(puVar18 + -0x12d0) = 0x1058a5;
        memset(puVar9 + 2,0,(ulong)uVar13);
        *(undefined **)(*(long *)(uVar8 + 0x18) + 8) =
             (&PTR_FUN_00109a60)[(uVar16 & 0xffffffff) * 2];
        *(int *)(*(long *)(uVar8 + 0x18) + 0x10) = (int)uVar16;
        uVar16 = (ulong)local_82e8;
        uVar13 = local_82e8;
        if (0xfff < local_82e8) goto LAB_00105c26;
        local_82e8 = local_82e8 + 1;
        auStack_102e8[uVar16] = uVar8;
        break;
      case 0x41:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105739;
        uVar16 = FUN_00103eb0(auStack_102e8);
        uVar13 = local_82e8;
        if (0x1000 < uVar16) goto LAB_00105c26;
        if (local_82e8 == 0) goto LAB_00105fbc;
        uVar13 = local_82e8 - 1;
        uVar8 = (ulong)uVar13;
        piVar20 = (int *)auStack_102e8[uVar8];
        if ((piVar20 == (int *)0x0 || ((ulong)piVar20 & 1) != 0) || (*piVar20 != 3))
        goto LAB_00105fa2;
        uVar6 = (uint)uVar16;
        if (uVar6 != piVar20[4]) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x106039;
          local_82e8 = uVar13;
          FUN_001039b0("arity mismatch");
        }
        if (uVar13 < uVar6) goto LAB_00105fbc;
        uVar14 = uVar13;
        if (uVar6 != 0) {
          bVar12 = false;
          do {
            iVar5 = (int)uVar8;
            if (iVar5 == 0) {
              if (bVar12) {
                local_82e8 = 0;
                uVar13 = local_82e8;
              }
              goto LAB_00105fbc;
            }
            uVar14 = iVar5 - 1;
            uVar8 = (ulong)uVar14;
            auStack_80e0[(uVar6 - local_82e8) + iVar5] = auStack_102e8[uVar8];
            bVar12 = true;
          } while (uVar14 != uVar13 - uVar6);
        }
        local_82e8 = uVar14;
        pcVar2 = *(code **)(*(long *)(piVar20 + 6) + 8);
        local_e0 = uVar6;
        if (pcVar2 == (code *)0x0) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x106021;
          FUN_001039b0("bad call target");
        }
        *(undefined8 *)(puVar18 + -0x12d0) = 0x1057fd;
        (*pcVar2)(auStack_102e8);
        local_e0 = 0;
        uVar13 = local_82e8;
        if (0xfff < local_82e8) goto LAB_00105c26;
        auStack_102e8[local_82e8] = 0;
        local_82e8 = local_82e8 + 1;
        break;
      case 0x50:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x1058ee;
        lVar15 = FUN_00103f50(auStack_102e8);
        uVar16 = (ulong)local_cc + lVar15;
joined_r0x0010559a:
        if (uVar10 <= uVar16) {
                    /* WARNING: Subroutine does not return */
          *(undefined8 *)(puVar18 + -0x12d0) = 0x10590f;
          FUN_001039b0("bad jump");
        }
        local_cc = (uint)uVar16;
        break;
      case 0x51:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105556;
        lVar15 = FUN_00103f50(auStack_102e8);
        uVar13 = local_82e8;
        if (local_82e8 == 0) goto LAB_00105fbc;
        local_82e8 = local_82e8 - 1;
        uVar16 = auStack_102e8[local_82e8];
        if ((uVar16 & 1) != 0) {
          uVar16 = uVar16 >> 1;
        }
        if (uVar16 == 0) {
          uVar16 = lVar15 + (ulong)local_cc;
          goto joined_r0x0010559a;
        }
        break;
      case 0x60:
        *(undefined8 *)(puVar18 + -0x12d0) = 0x105492;
        FUN_00103bd0(auStack_102e8);
      }
    } while (local_48 == '\0');
    pvVar7 = local_d8;
    if (local_d8 == (void *)0x0) goto LAB_001054b4;
  }
  *(undefined8 *)(puVar18 + -0x12d0) = 0x1054a9;
  free(pvVar7);
  local_d8 = (void *)0x0;
LAB_001054b4:
  if ((long)local_c0 - 1U < 0xfffffffffffffffe) {
    *(undefined8 *)(puVar18 + -0x12d0) = 0x105f86;
    munmap(local_c0,0x400000);
    local_c0 = (void *)0x0;
  }
  while (pvVar7 = local_50, local_50 != (void *)0x0) {
    local_50 = *(void **)((long)local_50 + 8);
    *(undefined8 *)(puVar18 + -0x12d0) = 0x1054dd;
    free(pvVar7);
  }
  ppvVar17 = local_a0;
  do {
    while (__ptr = *ppvVar17, __ptr != (undefined8 *)0x0) {
      pvVar7 = (void *)*__ptr;
      *ppvVar17 = (void *)__ptr[1];
      if (pvVar7 != (void *)0x0) {
        *(undefined8 *)(puVar18 + -0x12d0) = 0x10550e;
        free(pvVar7);
      }
      *(undefined8 *)(puVar18 + -0x12d0) = 0x105516;
      free(__ptr);
    }
    ppvVar17 = ppvVar17 + 1;
  } while (&local_50 != ppvVar17);
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  *(undefined8 *)(puVar18 + -0x12d0) = 0x106009;
  __stack_chk_fail();
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}



                             //
                             // .text
                             // SHT_PROGBITS  [0x2400 - 0x6038]
                             // ram:00102400-ram:00106038
                             //
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00102400()
             undefined         <UNASSIGNED>   <RETURN>
             undefined         Stack[-0x30]:1 local_30                                XREF[1]:     0010269f(*)  
             undefined8        Stack[-0x40]:8 local_40                                XREF[2]:     00102437(W), 
                                                                                                   0010268c(R)  
             undefined4        Stack[-0xc8]:4 local_c8                                XREF[4]:     00102a02(*), 
                                                                                                   00102a1b(R), 
                                                                                                   00102bc0(*), 
                                                                                                   00102bcd(W)  
             undefined2        Stack[-0x148   local_148                               XREF[5]:     001028f3(W), 
                                                                                                   00102901(*), 
                                                                                                   00102942(*), 
                                                                                                   00102bae(W), 
                                                                                                   00102cfb(*)  
             undefined8        Stack[-0x160   local_160                               XREF[4]:     001024f5(R), 
                                                                                                   0010260c(R), 
                                                                                                   00102727(R), 
                                                                                                   00102839(R)  
             undefined8        Stack[-0x168   local_168                               XREF[13]:    001024cf(*), 
                                                                                                   001024db(*), 
                                                                                                   001024fc(R), 
                                                                                                   001025cc(*), 
                                                                                                   001025e1(*), 
                                                                                                   00102613(R), 
                                                                                                   001026f3(*), 
                                                                                                   00102708(*), 
                                                                                                   00102743(R), 
                                                                                                   001027bc(*), 
                                                                                                   001027d4(*), 
                                                                                                   00102808(R), 
                                                                                                   00102a7e(R)  
             undefined8        Stack[-0x170   local_170                               XREF[11]:    00102503(W), 
                                                                                                   00102525(*), 
                                                                                                   001025aa(*), 
                                                                                                   001025b1(W), 
                                                                                                   001025d8(R), 
                                                                                                   0010272e(W), 
                                                                                                   00102757(*), 
                                                                                                   00102840(W), 
                                                                                                   0010286d(*), 
                                                                                                   001028ae(R), 
                                                                                                   00102b3e(R)  
             undefined8        Stack[-0x178   local_178                               XREF[12]:    0010250e(W), 
                                                                                                   0010251e(*), 
                                                                                                   00102570(*), 
                                                                                                   00102584(W), 
                                                                                                   00102602(R), 
                                                                                                   001026d1(*), 
                                                                                                   001026d8(W), 
                                                                                                   001026ff(R), 
                                                                                                   00102789(*), 
                                                                                                   0010279d(W), 
                                                                                                   001027e8(R), 
                                                                                                   00102b38(R)  
             undefined8        Stack[-0x180   local_180                               XREF[9]:     0010257d(*), 
                                                                                                   0010258b(W), 
                                                                                                   001025a3(R), 
                                                                                                   00102739(W), 
                                                                                                   00102750(*), 
                                                                                                   00102796(*), 
                                                                                                   001027a4(W), 
                                                                                                   001027cd(R), 
                                                                                                   00102cef(R)  
             undefined4        Stack[-0x184   local_184                               XREF[3]:     0010284b(W), 
                                                                                                   00102866(*), 
                                                                                                   00102893(R)  
             undefined8        Stack[-0x190   local_190                               XREF[9]:     00102879(W), 
                                                                                                   0010289a(R), 
                                                                                                   001028a7(R), 
                                                                                                   00102bd4(R), 
                                                                                                   00102bee(R), 
                                                                                                   00102c74(R), 
                                                                                                   00102c95(W), 
                                                                                                   00102d02(R), 
                                                                                                   00102d39(R)  
             undefined8        Stack[-0x198   local_198                               XREF[5]:     00102915(W), 
                                                                                                   00102926(R), 
                                                                                                   00102bb5(W), 
                                                                                                   00102c4b(R), 
                                                                                                   00102c59(R)  
             undefined8        Stack[-0x1a0   local_1a0                               XREF[6]:     0010291c(W), 
                                                                                                   0010295d(R), 
                                                                                                   00102bdb(W), 
                                                                                                   00102c6d(R), 
                                                                                                   00102d11(R), 
                                                                                                   00102d32(R)  
             undefined8        Stack[-0x1a8   local_1a8                               XREF[2]:     00102adc(W), 
                                                                                                   00102ae8(R)  
             undefined8        Stack[-0x1b0   local_1b0                               XREF[9]:     001027fc(W), 
                                                                                                   00102829(W), 
                                                                                                   001029ab(R), 
                                                                                                   001029bb(R), 
                                                                                                   00102c84(R), 
                                                                                                   00102d1f(R), 
                                                                                                   00102d51(R), 
                                                                                                   00102d67(R), 
                                                                                                   00102dd8(R)  
             undefined8        Stack[-0x1b8   local_1b8                               XREF[5]:     0010280f(W), 
                                                                                                   0010285f(R), 
                                                                                                   001029c7(R), 
                                                                                                   00102d7e(R), 
                                                                                                   00102dc0(R)  
             undefined1        Stack[-0x1b9   local_1b9                               XREF[2]:     001028c8(W), 
                                                                                                   00102d49(R)  
             undefined4        Stack[-0x1c0   local_1c0                               XREF[2]:     0010288c(W), 
                                                                                                   00102d75(R)  
                             FUN_00102400                                    XREF[4]:     entry:00102e08(*), 001078e8, 
                                                                                          00107ef8(*), 
                                                                                          _elfSectionHeaders::00000410(*)  
        00102400 f3 0f 1e fa     ENDBR64
        00102404 55              PUSH       RBP
        00102405 31 c9           XOR        ECX,ECX
        00102407 ba 02 00        MOV        EDX,0x2
                 00 00
        0010240c 48 89 e5        MOV        RBP,RSP
        0010240f 41 57           PUSH       R15
        00102411 41 56           PUSH       R14
        00102413 41 55           PUSH       R13
        00102415 41 54           PUSH       R12
        00102417 41 89 fc        MOV        R12D,EDI
        0010241a 53              PUSH       RBX
        0010241b 48 89 f3        MOV        RBX,RSI
        0010241e 31 f6           XOR        ESI,ESI
        00102420 48 81 ec        SUB        RSP,0x198
                 98 01 00 00
        00102427 48 8b 3d        MOV        RDI,qword ptr [stdin]
                 02 7c 00 00
        0010242e 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00102437 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        0010243b 31 c0           XOR        EAX,EAX
        0010243d e8 5e ff        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00102442 48 8b 3d        MOV        RDI,qword ptr [stdout]
                 d7 7b 00 00
        00102449 31 c9           XOR        ECX,ECX
        0010244b 31 f6           XOR        ESI,ESI
        0010244d ba 02 00        MOV        EDX,0x2
                 00 00
        00102452 e8 49 ff        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        00102457 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 e2 7b 00 00
        0010245e 31 c9           XOR        ECX,ECX
        00102460 31 f6           XOR        ESI,ESI
        00102462 ba 02 00        MOV        EDX,0x2
                 00 00
        00102467 e8 34 ff        CALL       <EXTERNAL>::setvbuf                              int setvbuf(FILE * __stream, cha
                 ff ff
        0010246c 41 83 fc 01     CMP        R12D,0x1
        00102470 0f 84 8c        JZ         LAB_00102a02
                 05 00 00
        00102476 4c 8b 6b 08     MOV        R13,qword ptr [RBX + 0x8]
        0010247a 48 8d 35        LEA        RSI,[s_--asm_00107553]                           = "--asm"
                 d2 50 00 00
        00102481 4c 89 ef        MOV        RDI,R13
        00102484 e8 b7 fe        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00102489 41 89 c7        MOV        R15D,EAX
        0010248c 85 c0           TEST       EAX,EAX
        0010248e 0f 84 d5        JZ         LAB_00102569
                 00 00 00
        00102494 48 8d 35        LEA        RSI,[s_--disasm_0010758f]                        = "--disasm"
                 f4 50 00 00
        0010249b 4c 89 ef        MOV        RDI,R13
        0010249e e8 9d fe        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        001024a3 41 89 c7        MOV        R15D,EAX
        001024a6 85 c0           TEST       EAX,EAX
        001024a8 0f 84 d4        JZ         LAB_00102782
                 02 00 00
        001024ae 48 8d 35        LEA        RSI,[s_--run_00107629]                           = "--run"
                 74 51 00 00
        001024b5 4c 89 ef        MOV        RDI,R13
        001024b8 e8 83 fe        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        001024bd 85 c0           TEST       EAX,EAX
        001024bf 0f 85 ec        JNZ        LAB_001026b1
                 01 00 00
        001024c5 41 83 fc 03     CMP        R12D,0x3
        001024c9 0f 85 af        JNZ        LAB_0010267e
                 01 00 00
        001024cf 48 8d bd        LEA        RDI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001024d6 b9 06 00        MOV        ECX,0x6
                 00 00
        001024db 48 8d b5        LEA        RSI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001024e2 f3 ab           STOSD.REP  RDI
        001024e4 48 8b 7b 10     MOV        RDI,qword ptr [RBX + 0x10]
        001024e8 e8 f3 0e        CALL       FUN_001033e0                                     undefined FUN_001033e0()
                 00 00
        001024ed 84 c0           TEST       AL,AL
        001024ef 0f 84 96        JZ         LAB_00102b8b
                 06 00 00
        001024f5 48 8b b5        MOV        RSI,qword ptr [RBP + local_160]
                 a8 fe ff ff
        001024fc 4c 8b a5        MOV        R12,qword ptr [RBP + local_168]
                 a0 fe ff ff
        00102503 48 c7 85        MOV        qword ptr [RBP + local_170],0x0
                 98 fe ff 
                 ff 00 00 
        0010250e c7 85 90        MOV        dword ptr [RBP + local_178],0x0
                 fe ff ff 
                 00 00 00 00
        00102518 48 83 fe 03     CMP        RSI,0x3
        0010251c 76 1e           JBE        LAB_0010253c
        0010251e 48 8d 8d        LEA        RCX=>local_178,[RBP + -0x170]
                 90 fe ff ff
        00102525 48 8d 95        LEA        RDX=>local_170,[RBP + -0x168]
                 98 fe ff ff
        0010252c 4c 89 e7        MOV        RDI,R12
        0010252f e8 3c 10        CALL       FUN_00103570                                     undefined FUN_00103570()
                 00 00
        00102534 84 c0           TEST       AL,AL
        00102536 0f 85 fc        JNZ        LAB_00102b38
                 05 00 00
                             LAB_0010253c                                    XREF[1]:     0010251c(j)  
        0010253c 4c 89 e7        MOV        RDI,R12
        0010253f e8 ec fc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102544 48 8d 15        LEA        RDX,[s_invalid_blob_format_0010762f]             = "invalid blob format\n"
                 e4 50 00 00
                             LAB_0010254b                                    XREF[4]:     00102679(j), 0010277d(j), 
                                                                                          001029da(j), 00102dd3(j)  
        0010254b 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 ee 7a 00 00
        00102552 be 01 00        MOV        ESI,0x1
                 00 00
        00102557 31 c0           XOR        EAX,EAX
        00102559 41 bf 01        MOV        R15D,0x1
                 00 00 00
        0010255f e8 7c fe        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102564 e9 23 01        JMP        LAB_0010268c
                 00 00
                             LAB_00102569                                    XREF[1]:     0010248e(j)  
        00102569 4c 8d 2d        LEA        R13,[DAT_001073e4]                               = 2Dh    -
                 74 4e 00 00
        00102570 48 8d 8d        LEA        RCX=>local_178,[RBP + -0x170]
                 90 fe ff ff
        00102577 48 89 de        MOV        RSI,RBX
        0010257a 44 89 e7        MOV        EDI,R12D
        0010257d 48 8d 95        LEA        RDX=>local_180,[RBP + -0x178]
                 88 fe ff ff
        00102584 4c 89 ad        MOV        qword ptr [RBP + local_178],R13=>DAT_001073e4    = 2Dh    -
                 90 fe ff ff
        0010258b 48 c7 85        MOV        qword ptr [RBP + local_180],0x0
                 88 fe ff 
                 ff 00 00 
        00102596 e8 e5 0e        CALL       FUN_00103480                                     undefined FUN_00103480()
                 00 00
        0010259b 84 c0           TEST       AL,AL
        0010259d 0f 84 db        JZ         LAB_0010267e
                 00 00 00
        001025a3 48 8b bd        MOV        RDI,qword ptr [RBP + local_180]
                 88 fe ff ff
        001025aa 48 8d b5        LEA        RSI=>local_170,[RBP + -0x168]
                 98 fe ff ff
        001025b1 48 c7 85        MOV        qword ptr [RBP + local_170],0x0
                 98 fe ff 
                 ff 00 00 
        001025bc e8 3f 11        CALL       FUN_00103700                                     undefined FUN_00103700()
                 00 00
        001025c1 84 c0           TEST       AL,AL
        001025c3 0f 84 16        JZ         LAB_001029df
                 04 00 00
        001025c9 44 89 f8        MOV        EAX,R15D
        001025cc 48 8d bd        LEA        RDI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001025d3 b9 06 00        MOV        ECX,0x6
                 00 00
        001025d8 4c 8b a5        MOV        R12,qword ptr [RBP + local_170]
                 98 fe ff ff
        001025df f3 ab           STOSD.REP  RDI
        001025e1 48 8d b5        LEA        RSI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001025e8 4c 89 e7        MOV        RDI,R12
        001025eb e8 20 1a        CALL       FUN_00104010                                     undefined FUN_00104010()
                 00 00
        001025f0 4c 89 e7        MOV        RDI,R12
        001025f3 89 c3           MOV        EBX,EAX
        001025f5 e8 36 fc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001025fa 84 db           TEST       BL,BL
        001025fc 0f 84 7c        JZ         LAB_00102a7e
                 04 00 00
        00102602 4c 8b a5        MOV        R12,qword ptr [RBP + local_178]
                 90 fe ff ff
        00102609 4c 89 ee        MOV        RSI=>DAT_001073e4,R13                            = 2Dh    -
        0010260c 48 8b 9d        MOV        RBX,qword ptr [RBP + local_160]
                 a8 fe ff ff
        00102613 4c 8b b5        MOV        R14,qword ptr [RBP + local_168]
                 a0 fe ff ff
        0010261a 4c 89 e7        MOV        RDI=>DAT_001073e4,R12                            = 2Dh    -
        0010261d e8 1e fd        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00102622 85 c0           TEST       EAX,EAX
        00102624 0f 84 96        JZ         LAB_00102cc0
                 06 00 00
        0010262a 4c 89 e7        MOV        RDI=>DAT_001073e4,R12                            = 2Dh    -
        0010262d 48 8d 35        LEA        RSI,[DAT_00107574]                               = 77h    w
                 40 4f 00 00
        00102634 e8 77 fd        CALL       <EXTERNAL>::fopen                                FILE * fopen(char * __filename, 
                 ff ff
        00102639 49 89 c4        MOV        R12,RAX
        0010263c 48 85 c0        TEST       RAX,RAX
        0010263f 0f 84 4f        JZ         LAB_00102d94
                 07 00 00
        00102645 48 89 da        MOV        RDX,RBX
        00102648 4c 89 f7        MOV        RDI,R14
        0010264b 48 89 c1        MOV        RCX,RAX
        0010264e be 01 00        MOV        ESI,0x1
                 00 00
        00102653 e8 78 fd        CALL       <EXTERNAL>::fwrite                               size_t fwrite(void * __ptr, size
                 ff ff
        00102658 4c 89 e7        MOV        RDI,R12
        0010265b 48 39 c3        CMP        RBX,RAX
        0010265e 0f 94 c3        SETZ       BL
        00102661 e8 3a fc        CALL       <EXTERNAL>::fclose                               int fclose(FILE * __stream)
                 ff ff
                             LAB_00102666                                    XREF[1]:     00102ccd(j)  
        00102666 4c 89 f7        MOV        RDI,R14
        00102669 e8 c2 fb        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        0010266e 84 db           TEST       BL,BL
        00102670 75 1a           JNZ        LAB_0010268c
                             LAB_00102672                                    XREF[1]:     00102d9c(j)  
        00102672 48 8d 15        LEA        RDX,[s_failed_to_write_output_00107577]          = "failed to write output\n"
                 fe 4e 00 00
        00102679 e9 cd fe        JMP        LAB_0010254b
                 ff ff
                             LAB_0010267e                                    XREF[5]:     001024c9(j), 0010259d(j), 
                                                                                          001026c5(j), 001026cb(j), 
                                                                                          001027b6(j)  
        0010267e 48 8b 3b        MOV        RDI,qword ptr [RBX]
        00102681 41 bf 01        MOV        R15D,0x1
                 00 00 00
        00102687 e8 e4 0a        CALL       FUN_00103170                                     undefined FUN_00103170()
                 00 00
                             LAB_0010268c                                    XREF[8]:     00102564(j), 00102670(j), 
                                                                                          001029fd(j), 00102a74(j), 
                                                                                          00102a90(j), 00102b55(j), 
                                                                                          00102ba9(j), 00102d8a(j)  
        0010268c 48 8b 45 c8     MOV        RAX,qword ptr [RBP + local_40]
        00102690 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00102699 0f 85 f0        JNZ        LAB_00102d8f
                 06 00 00
        0010269f 48 8d 65 d8     LEA        RSP=>local_30,[RBP + -0x28]
        001026a3 44 89 f8        MOV        EAX,R15D
        001026a6 5b              POP        RBX
        001026a7 41 5c           POP        R12
        001026a9 41 5d           POP        R13
        001026ab 41 5e           POP        R14
        001026ad 41 5f           POP        R15
        001026af 5d              POP        RBP
        001026b0 c3              RET
                             LAB_001026b1                                    XREF[1]:     001024bf(j)  
        001026b1 4c 89 ef        MOV        RDI,R13
        001026b4 48 8d 35        LEA        RSI,[s_--run-asm_00107644]                       = "--run-asm"
                 89 4f 00 00
        001026bb e8 80 fc        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        001026c0 41 89 c5        MOV        R13D,EAX
        001026c3 85 c0           TEST       EAX,EAX
        001026c5 75 b7           JNZ        LAB_0010267e
        001026c7 41 83 fc 03     CMP        R12D,0x3
        001026cb 75 b1           JNZ        LAB_0010267e
        001026cd 48 8b 7b 10     MOV        RDI,qword ptr [RBX + 0x10]
        001026d1 48 8d b5        LEA        RSI=>local_178,[RBP + -0x170]
                 90 fe ff ff
        001026d8 48 c7 85        MOV        qword ptr [RBP + local_178],0x0
                 90 fe ff 
                 ff 00 00 
        001026e3 e8 18 10        CALL       FUN_00103700                                     undefined FUN_00103700()
                 00 00
        001026e8 84 c0           TEST       AL,AL
        001026ea 0f 84 ef        JZ         LAB_001029df
                 02 00 00
        001026f0 44 89 e8        MOV        EAX,R13D
        001026f3 48 8d bd        LEA        RDI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001026fa b9 06 00        MOV        ECX,0x6
                 00 00
        001026ff 4c 8b a5        MOV        R12,qword ptr [RBP + local_178]
                 90 fe ff ff
        00102706 f3 ab           STOSD.REP  RDI
        00102708 48 8d b5        LEA        RSI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        0010270f 4c 89 e7        MOV        RDI,R12
        00102712 e8 f9 18        CALL       FUN_00104010                                     undefined FUN_00104010()
                 00 00
        00102717 4c 89 e7        MOV        RDI,R12
        0010271a 84 c0           TEST       AL,AL
        0010271c 0f 84 57        JZ         LAB_00102a79
                 03 00 00
        00102722 e8 09 fb        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102727 48 8b b5        MOV        RSI,qword ptr [RBP + local_160]
                 a8 fe ff ff
        0010272e 48 c7 85        MOV        qword ptr [RBP + local_170],0x0
                 98 fe ff 
                 ff 00 00 
        00102739 c7 85 88        MOV        dword ptr [RBP + local_180],0x0
                 fe ff ff 
                 00 00 00 00
        00102743 4c 8b a5        MOV        R12,qword ptr [RBP + local_168]
                 a0 fe ff ff
        0010274a 48 83 fe 03     CMP        RSI,0x3
        0010274e 76 1e           JBE        LAB_0010276e
        00102750 48 8d 8d        LEA        RCX=>local_180,[RBP + -0x178]
                 88 fe ff ff
        00102757 48 8d 95        LEA        RDX=>local_170,[RBP + -0x168]
                 98 fe ff ff
        0010275e 4c 89 e7        MOV        RDI,R12
        00102761 e8 0a 0e        CALL       FUN_00103570                                     undefined FUN_00103570()
                 00 00
        00102766 84 c0           TEST       AL,AL
        00102768 0f 85 81        JNZ        LAB_00102cef
                 05 00 00
                             LAB_0010276e                                    XREF[1]:     0010274e(j)  
        0010276e 4c 89 e7        MOV        RDI,R12
        00102771 e8 ba fa        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102776 48 8d 15        LEA        RDX,[s_internal_asm_blob_error_0010764e]         = "internal asm blob error\n"
                 d1 4e 00 00
        0010277d e9 c9 fd        JMP        LAB_0010254b
                 ff ff
                             LAB_00102782                                    XREF[1]:     001024a8(j)  
        00102782 4c 8d 2d        LEA        R13,[DAT_001073e4]                               = 2Dh    -
                 5b 4c 00 00
        00102789 48 8d 8d        LEA        RCX=>local_178,[RBP + -0x170]
                 90 fe ff ff
        00102790 48 89 de        MOV        RSI,RBX
        00102793 44 89 e7        MOV        EDI,R12D
        00102796 48 8d 95        LEA        RDX=>local_180,[RBP + -0x178]
                 88 fe ff ff
        0010279d 4c 89 ad        MOV        qword ptr [RBP + local_178],R13=>DAT_001073e4    = 2Dh    -
                 90 fe ff ff
        001027a4 48 c7 85        MOV        qword ptr [RBP + local_180],0x0
                 88 fe ff 
                 ff 00 00 
        001027af e8 cc 0c        CALL       FUN_00103480                                     undefined FUN_00103480()
                 00 00
        001027b4 84 c0           TEST       AL,AL
        001027b6 0f 84 c2        JZ         LAB_0010267e
                 fe ff ff
        001027bc 48 8d bd        LEA        RDI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001027c3 b9 06 00        MOV        ECX,0x6
                 00 00
        001027c8 44 89 f8        MOV        EAX,R15D
        001027cb f3 ab           STOSD.REP  RDI
        001027cd 48 8b bd        MOV        RDI,qword ptr [RBP + local_180]
                 88 fe ff ff
        001027d4 48 8d b5        LEA        RSI=>local_168,[RBP + -0x160]
                 a0 fe ff ff
        001027db e8 00 0c        CALL       FUN_001033e0                                     undefined FUN_001033e0()
                 00 00
        001027e0 84 c0           TEST       AL,AL
        001027e2 0f 84 a3        JZ         LAB_00102b8b
                 03 00 00
        001027e8 4c 8b a5        MOV        R12,qword ptr [RBP + local_178]
                 90 fe ff ff
        001027ef 48 8b 05        MOV        RAX,qword ptr [stdout]
                 2a 78 00 00
        001027f6 4c 89 ee        MOV        RSI=>DAT_001073e4,R13                            = 2Dh    -
        001027f9 4c 89 e7        MOV        RDI=>DAT_001073e4,R12                            = 2Dh    -
        001027fc 48 89 85        MOV        qword ptr [RBP + local_1b0],RAX
                 58 fe ff ff
        00102803 e8 38 fb        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00102808 48 8b 9d        MOV        RBX,qword ptr [RBP + local_168]
                 a0 fe ff ff
        0010280f 48 89 9d        MOV        qword ptr [RBP + local_1b8],RBX
                 50 fe ff ff
        00102816 85 c0           TEST       EAX,EAX
        00102818 74 1f           JZ         LAB_00102839
        0010281a 48 8d 35        LEA        RSI,[s_w_00107463+14]                            = "w"
                 50 4c 00 00
        00102821 4c 89 e7        MOV        RDI=>DAT_001073e4,R12                            = 2Dh    -
        00102824 e8 87 fb        CALL       <EXTERNAL>::fopen                                FILE * fopen(char * __filename, 
                 ff ff
        00102829 48 89 85        MOV        qword ptr [RBP + local_1b0],RAX
                 58 fe ff ff
        00102830 48 85 c0        TEST       RAX,RAX
        00102833 0f 84 87        JZ         LAB_00102dc0
                 05 00 00
                             LAB_00102839                                    XREF[1]:     00102818(j)  
        00102839 48 8b b5        MOV        RSI,qword ptr [RBP + local_160]
                 a8 fe ff ff
        00102840 48 c7 85        MOV        qword ptr [RBP + local_170],0x0
                 98 fe ff 
                 ff 00 00 
        0010284b c7 85 84        MOV        dword ptr [RBP + local_184],0x0
                 fe ff ff 
                 00 00 00 00
        00102855 48 83 fe 03     CMP        RSI,0x3
        00102859 0f 86 4c        JBE        LAB_001029ab
                 01 00 00
        0010285f 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b8]
                 50 fe ff ff
        00102866 48 8d 8d        LEA        RCX=>local_184,[RBP + -0x17c]
                 84 fe ff ff
        0010286d 48 8d 95        LEA        RDX=>local_170,[RBP + -0x168]
                 98 fe ff ff
        00102874 e8 f7 0c        CALL       FUN_00103570                                     undefined FUN_00103570()
                 00 00
        00102879 48 c7 85        MOV        qword ptr [RBP + local_190],0x0
                 78 fe ff 
                 ff 00 00 
        00102884 84 c0           TEST       AL,AL
        00102886 0f 84 1f        JZ         LAB_001029ab
                 01 00 00
        0010288c 44 89 bd        MOV        dword ptr [RBP + local_1c0],R15D
                 48 fe ff ff
                             LAB_00102893                                    XREF[1]:     00102c9c(j)  
        00102893 44 8b bd        MOV        R15D,dword ptr [RBP + local_184]
                 84 fe ff ff
        0010289a 4c 3b bd        CMP        R15,qword ptr [RBP + local_190]
                 78 fe ff ff
        001028a1 0f 86 c0        JBE        LAB_00102d67
                 04 00 00
        001028a7 48 8b 85        MOV        RAX,qword ptr [RBP + local_190]
                 78 fe ff ff
        001028ae 4c 8b a5        MOV        R12,qword ptr [RBP + local_170]
                 98 fe ff ff
        001028b5 45 31 ed        XOR        R13D,R13D
        001028b8 41 0f b6        MOVZX      EDX,byte ptr [R12 + RAX*0x1]
                 14 04
        001028bd 48 8d 58 01     LEA        RBX,[RAX + 0x1]
        001028c1 48 8d 05        LEA        RAX,[PTR_DAT_00109a80]                           = 0010766f
                 b8 71 00 00
        001028c8 88 95 4f        MOV        byte ptr [RBP + local_1b9],DL
                 fe ff ff
        001028ce eb 12           JMP        LAB_001028e2
                             LAB_001028d0                                    XREF[1]:     001028e5(j)  
        001028d0 49 83 c5 01     ADD        R13,0x1
        001028d4 48 83 c0 18     ADD        RAX,0x18
        001028d8 49 83 fd 19     CMP        R13,0x19
        001028dc 0f 84 cc        JZ         LAB_00102bae
                 02 00 00
                             LAB_001028e2                                    XREF[1]:     001028ce(j)  
        001028e2 3a 50 08        CMP        DL,byte ptr [RAX + 0x8]=>DAT_00109a88            = 01h
                                                                                             = 02h
        001028e5 75 e9           JNZ        LAB_001028d0
        001028e7 49 6b c5 18     IMUL       RAX,R13,0x18
        001028eb 45 31 db        XOR        R11D,R11D
        001028ee be 80 00        MOV        ESI,0x80
                 00 00
        001028f3 c6 85 c0        MOV        byte ptr [RBP + local_148],0x0
                 fe ff ff 00
        001028fa 48 8d 15        LEA        RDX,[PTR_DAT_00109a80]                           = 0010766f
                 7f 71 00 00
        00102901 4c 8d b5        LEA        R14=>local_148,[RBP + -0x140]
                 c0 fe ff ff
        00102908 4d 6b ed 06     IMUL       R13,R13,0x6
        0010290c 4c 89 f7        MOV        RDI,R14
        0010290f 49 89 f6        MOV        R14,RSI
        00102912 48 01 d0        ADD        RAX,RDX
        00102915 48 89 85        MOV        qword ptr [RBP + local_198],RAX=>PTR_DAT_00109   = 0010766f
                 70 fe ff ff                                                                 = 00107674
        0010291c 4c 89 ad        MOV        qword ptr [RBP + local_1a0],R13
                 68 fe ff ff
        00102923 45 89 dd        MOV        R13D,R11D
                             LAB_00102926                                    XREF[1]:     00102b0c(j)  
        00102926 48 8b 85        MOV        RAX,qword ptr [RBP + local_198]
                 70 fe ff ff
        0010292d 44 3a 68 09     CMP        R13B,byte ptr [RAX + 0x9]=>DAT_00109a89          = 01h
        00102931 0f 83 89        JNC        LAB_00102bc0
                 02 00 00
        00102937 45 84 ed        TEST       R13B,R13B
        0010293a 74 13           JZ         LAB_0010294f
        0010293c 49 83 fe 01     CMP        R14,0x1
        00102940 76 0d           JBE        LAB_0010294f
        00102942 66 c7 07        MOV        word ptr [RDI]=>local_148,0x20
                 20 00
        00102947 49 83 ee 01     SUB        R14,0x1
        0010294b 48 83 c7 01     ADD        RDI,0x1
                             LAB_0010294f                                    XREF[2]:     0010293a(j), 00102940(j)  
        0010294f 48 8d 0d        LEA        RCX,[PTR_DAT_00109a80]                           = 0010766f
                 2a 71 00 00
        00102956 41 0f b6 c5     MOVZX      EAX,R13B
        0010295a 45 31 c9        XOR        R9D,R9D
        0010295d 48 03 85        ADD        RAX,qword ptr [RBP + local_1a0]
                 68 fe ff ff
        00102964 8b 44 81 0c     MOV        EAX,dword ptr [RCX + RAX*0x4 + 0xc]=>DAT_00109   = 02h
        00102968 31 c9           XOR        ECX,ECX
        0010296a 83 e0 fd        AND        EAX,0xfffffffd
        0010296d 83 e8 01        SUB        EAX,0x1
        00102970 0f 85 22        JNZ        LAB_00102a98
                 01 00 00
        00102976 66 2e 0f        NOP        word ptr CS:[RAX + RAX*0x1]
                 1f 84 00 
                 00 00 00 00
                             LAB_00102980                                    XREF[1]:     001029a9(j)  
        00102980 49 39 df        CMP        R15,RBX
        00102983 76 26           JBE        LAB_001029ab
        00102985 48 83 c3 01     ADD        RBX,0x1
        00102989 41 0f b6        MOVZX      EDX,byte ptr [R12 + RBX*0x1 + -0x1]
                 54 1c ff
        0010298f 48 89 d0        MOV        RAX,RDX
        00102992 83 e0 7f        AND        EAX,0x7f
        00102995 48 d3 e0        SHL        RAX,CL
        00102998 49 09 c1        OR         R9,RAX
        0010299b 84 d2           TEST       DL,DL
        0010299d 0f 89 b7        JNS        LAB_00102b5a
                 01 00 00
        001029a3 83 c1 07        ADD        ECX,0x7
        001029a6 83 f9 46        CMP        ECX,0x46
        001029a9 75 d5           JNZ        LAB_00102980
                             LAB_001029ab                                    XREF[8]:     00102859(j), 00102886(j), 
                                                                                          00102983(j), 00102a9b(j), 
                                                                                          00102af1(j), 00102afc(j), 
                                                                                          00102c2b(j), 00102c36(j)  
        001029ab 48 8b 85        MOV        RAX,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        001029b2 48 3b 05        CMP        RAX,qword ptr [stdout]
                 67 76 00 00
        001029b9 74 0c           JZ         LAB_001029c7
        001029bb 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        001029c2 e8 d9 f8        CALL       <EXTERNAL>::fclose                               int fclose(FILE * __stream)
                 ff ff
                             LAB_001029c7                                    XREF[1]:     001029b9(j)  
        001029c7 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b8]
                 50 fe ff ff
        001029ce e8 5d f8        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001029d3 48 8d 15        LEA        RDX,[s_failed_to_disassemble_blob_0010760d]      = "failed to disassemble blob\n"
                 33 4c 00 00
        001029da e9 6c fb        JMP        LAB_0010254b
                 ff ff
                             LAB_001029df                                    XREF[2]:     001025c3(j), 001026ea(j)  
        001029df 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 5a 76 00 00
        001029e6 48 8d 15        LEA        RDX,[s_failed_to_read_asm_source_00107559]       = "failed to read asm source\n"
                 6c 4b 00 00
        001029ed be 01 00        MOV        ESI,0x1
                 00 00
        001029f2 41 bf 01        MOV        R15D,0x1
                 00 00 00
        001029f8 e8 e3 f9        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        001029fd e9 8a fc        JMP        LAB_0010268c
                 ff ff
                             LAB_00102a02                                    XREF[1]:     00102470(j)  
        00102a02 48 8d bd        LEA        RDI=>local_c8,[RBP + -0xc0]
                 40 ff ff ff
        00102a09 be 04 00        MOV        ESI,0x4
                 00 00
        00102a0e e8 0d 0f        CALL       FUN_00103920                                     undefined FUN_00103920()
                 00 00
        00102a13 84 c0           TEST       AL,AL
        00102a15 0f 84 b7        JZ         LAB_00102cd2
                 02 00 00
        00102a1b 44 8b b5        MOV        R14D,dword ptr [RBP + local_c8]
                 40 ff ff ff
        00102a22 41 8d 46 ff     LEA        EAX,[R14 + -0x1]
        00102a26 3d ff ff        CMP        EAX,0xffff
                 00 00
        00102a2b 0f 87 70        JA         LAB_00102ca1
                 02 00 00
        00102a31 45 89 f7        MOV        R15D,R14D
        00102a34 4c 89 ff        MOV        RDI,R15
        00102a37 e8 34 f9        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        00102a3c 49 89 c5        MOV        R13,RAX
        00102a3f 48 85 c0        TEST       RAX,RAX
        00102a42 0f 84 59        JZ         LAB_00102da1
                 03 00 00
        00102a48 4c 89 fe        MOV        RSI,R15
        00102a4b 48 89 c7        MOV        RDI,RAX
        00102a4e e8 cd 0e        CALL       FUN_00103920                                     undefined FUN_00103920()
                 00 00
        00102a53 84 c0           TEST       AL,AL
        00102a55 0f 84 b6        JZ         LAB_00102b11
                 00 00 00
        00102a5b 4c 89 ef        MOV        RDI,R13
        00102a5e 44 89 f6        MOV        ESI,R14D
        00102a61 e8 ca 28        CALL       FUN_00105330                                     undefined FUN_00105330()
                 00 00
        00102a66 4c 89 ef        MOV        RDI,R13
        00102a69 41 89 c4        MOV        R12D,EAX
        00102a6c e8 bf f7        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_00102a71                                    XREF[4]:     00102b33(j), 00102cbb(j), 
                                                                                          00102cea(j), 00102dbb(j)  
        00102a71 45 89 e7        MOV        R15D,R12D
        00102a74 e9 13 fc        JMP        LAB_0010268c
                 ff ff
                             LAB_00102a79                                    XREF[1]:     0010271c(j)  
        00102a79 e8 b2 f7        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_00102a7e                                    XREF[1]:     001025fc(j)  
        00102a7e 48 8b bd        MOV        RDI,qword ptr [RBP + local_168]
                 a0 fe ff ff
        00102a85 41 bf 01        MOV        R15D,0x1
                 00 00 00
        00102a8b e8 a0 f7        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102a90 e9 f7 fb        JMP        LAB_0010268c
                 ff ff
        00102a95 0f              ??         0Fh
        00102a96 1f              ??         1Fh
        00102a97 00              ??         00h
                             LAB_00102a98                                    XREF[2]:     00102970(j), 00102ac5(j)  
        00102a98 49 39 df        CMP        R15,RBX
        00102a9b 0f 86 0a        JBE        LAB_001029ab
                 ff ff ff
        00102aa1 48 83 c3 01     ADD        RBX,0x1
        00102aa5 41 0f b6        MOVZX      EDX,byte ptr [R12 + RBX*0x1 + -0x1]
                 54 1c ff
        00102aab 48 89 d0        MOV        RAX,RDX
        00102aae 83 e0 7f        AND        EAX,0x7f
        00102ab1 48 d3 e0        SHL        RAX,CL
        00102ab4 83 c1 07        ADD        ECX,0x7
        00102ab7 49 09 c1        OR         R9,RAX
        00102aba 84 d2           TEST       DL,DL
        00102abc 0f 89 a4        JNS        LAB_00102b66
                 00 00 00
        00102ac2 83 f9 46        CMP        ECX,0x46
        00102ac5 75 d1           JNZ        LAB_00102a98
                             LAB_00102ac7                                    XREF[3]:     00102b69(j), 00102b72(j), 
                                                                                          00102b86(j)  
        00102ac7 4c 8d 05        LEA        R8,[DAT_0010766b]                                = 25h    %
                 9d 4b 00 00
                             LAB_00102ace                                    XREF[1]:     00102b61(j)  
        00102ace 48 83 c9 ff     OR         RCX,-0x1
        00102ad2 31 c0           XOR        EAX,EAX
        00102ad4 ba 01 00        MOV        EDX,0x1
                 00 00
        00102ad9 4c 89 f6        MOV        RSI,R14
        00102adc 48 89 bd        MOV        qword ptr [RBP + local_1a8],RDI
                 60 fe ff ff
        00102ae3 e8 38 f7        CALL       <EXTERNAL>::__snprintf_chk                       undefined __snprintf_chk()
                 ff ff
        00102ae8 48 8b bd        MOV        RDI,qword ptr [RBP + local_1a8]
                 60 fe ff ff
        00102aef 85 c0           TEST       EAX,EAX
        00102af1 0f 88 b4        JS         LAB_001029ab
                 fe ff ff
        00102af7 48 98           CDQE
        00102af9 49 39 c6        CMP        R14,RAX
        00102afc 0f 86 a9        JBE        LAB_001029ab
                 fe ff ff
        00102b02 48 01 c7        ADD        RDI,RAX
        00102b05 49 29 c6        SUB        R14,RAX
        00102b08 41 83 c5 01     ADD        R13D,0x1
        00102b0c e9 15 fe        JMP        LAB_00102926
                 ff ff
                             LAB_00102b11                                    XREF[1]:     00102a55(j)  
        00102b11 4c 89 ef        MOV        RDI,R13
        00102b14 e8 17 f7        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102b19 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 20 75 00 00
        00102b20 48 8d 15        LEA        RDX,[s_short_input_0010752c]                     = "short input\n"
                 05 4a 00 00
        00102b27 31 c0           XOR        EAX,EAX
        00102b29 be 01 00        MOV        ESI,0x1
                 00 00
        00102b2e e8 ad f8        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102b33 e9 39 ff        JMP        LAB_00102a71
                 ff ff
                             LAB_00102b38                                    XREF[1]:     00102536(j)  
        00102b38 8b b5 90        MOV        ESI,dword ptr [RBP + local_178]
                 fe ff ff
                             LAB_00102b3e                                    XREF[1]:     00102cf5(j)  
        00102b3e 48 8b bd        MOV        RDI,qword ptr [RBP + local_170]
                 98 fe ff ff
        00102b45 e8 e6 27        CALL       FUN_00105330                                     undefined FUN_00105330()
                 00 00
        00102b4a 4c 89 e7        MOV        RDI,R12
        00102b4d 41 89 c7        MOV        R15D,EAX
        00102b50 e8 db f6        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102b55 e9 32 fb        JMP        LAB_0010268c
                 ff ff
                             LAB_00102b5a                                    XREF[1]:     0010299d(j)  
        00102b5a 4c 8d 05        LEA        R8,[DAT_00107667]                                = 25h    %
                 06 4b 00 00
        00102b61 e9 68 ff        JMP        LAB_00102ace
                 ff ff
                             LAB_00102b66                                    XREF[1]:     00102abc(j)  
        00102b66 83 f9 3f        CMP        ECX,0x3f
        00102b69 0f 8f 58        JG         LAB_00102ac7
                 ff ff ff
        00102b6f 80 e2 40        AND        DL,0x40
        00102b72 0f 84 4f        JZ         LAB_00102ac7
                 ff ff ff
        00102b78 b8 01 00        MOV        EAX,0x1
                 00 00
        00102b7d 48 d3 e0        SHL        RAX,CL
        00102b80 48 f7 d8        NEG        RAX
        00102b83 49 09 c1        OR         R9,RAX
        00102b86 e9 3c ff        JMP        LAB_00102ac7
                 ff ff
                             LAB_00102b8b                                    XREF[2]:     001024ef(j), 001027e2(j)  
        00102b8b 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 ae 74 00 00
        00102b92 48 8d 15        LEA        RDX,[s_failed_to_read_blob_00107598]             = "failed to read blob\n"
                 ff 49 00 00
        00102b99 be 01 00        MOV        ESI,0x1
                 00 00
        00102b9e 41 bf 01        MOV        R15D,0x1
                 00 00 00
        00102ba4 e8 37 f8        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102ba9 e9 de fa        JMP        LAB_0010268c
                 ff ff
                             LAB_00102bae                                    XREF[1]:     001028dc(j)  
        00102bae c6 85 c0        MOV        byte ptr [RBP + local_148],0x0
                 fe ff ff 00
        00102bb5 48 c7 85        MOV        qword ptr [RBP + local_198],0x0
                 70 fe ff 
                 ff 00 00 
                             LAB_00102bc0                                    XREF[1]:     00102931(j)  
        00102bc0 48 8d 85        LEA        RAX=>local_c8,[RBP + -0xc0]
                 40 ff ff ff
        00102bc7 41 bd 80        MOV        R13D,0x80
                 00 00 00
        00102bcd c6 85 40        MOV        byte ptr [RBP + local_c8],0x0
                 ff ff ff 00
        00102bd4 4c 8b b5        MOV        R14,qword ptr [RBP + local_190]
                 78 fe ff ff
        00102bdb 48 89 85        MOV        qword ptr [RBP + local_1a0],RAX
                 68 fe ff ff
        00102be2 49 95           XCHG       RAX,R13
        00102be4 49 89 c7        MOV        R15,RAX
        00102be7 eb 5d           JMP        LAB_00102c46
                             LAB_00102be9                                    XREF[1]:     00102c49(j)  
        00102be9 43 0f b6        MOVZX      EAX,byte ptr [R12 + R14*0x1]
                 04 34
        00102bee 4c 3b b5        CMP        R14,qword ptr [RBP + local_190]
                 78 fe ff ff
        00102bf5 48 8d 15        LEA        RDX,[s__00107598+20]                             = ""
                 b0 49 00 00
        00102bfc 56              PUSH       RSI
        00102bfd 4c 8d 0d        LEA        R9,[DAT_0010752a]                                = 20h     
                 26 49 00 00
        00102c04 4c 8d 05        LEA        R8,[s_%s%02x_001075c9]                           = "%s%02x"
                 be 49 00 00
        00102c0b 4c 89 ef        MOV        RDI,R13
        00102c0e 4c 89 fe        MOV        RSI,R15
        00102c11 50              PUSH       RAX
        00102c12 4c 0f 44 ca     CMOVZ      R9=>s__00107598+20,RDX                           = ""
        00102c16 48 83 c9 ff     OR         RCX,-0x1
        00102c1a ba 01 00        MOV        EDX,0x1
                 00 00
        00102c1f 31 c0           XOR        EAX,EAX
        00102c21 e8 fa f5        CALL       <EXTERNAL>::__snprintf_chk                       undefined __snprintf_chk()
                 ff ff
        00102c26 5f              POP        RDI
        00102c27 41 58           POP        R8
        00102c29 85 c0           TEST       EAX,EAX
        00102c2b 0f 88 7a        JS         LAB_001029ab
                 fd ff ff
        00102c31 48 98           CDQE
        00102c33 49 39 c7        CMP        R15,RAX
        00102c36 0f 86 6f        JBE        LAB_001029ab
                 fd ff ff
        00102c3c 49 01 c5        ADD        R13,RAX
        00102c3f 49 29 c7        SUB        R15,RAX
        00102c42 49 83 c6 01     ADD        R14,0x1
                             LAB_00102c46                                    XREF[1]:     00102be7(j)  
        00102c46 49 39 de        CMP        R14,RBX
        00102c49 72 9e           JC         LAB_00102be9
        00102c4b 48 83 bd        CMP        qword ptr [RBP + local_198],0x0
                 70 fe ff 
                 ff 00
        00102c53 0f 84 d9        JZ         LAB_00102d32
                 00 00 00
        00102c59 48 8b 85        MOV        RAX,qword ptr [RBP + local_198]
                 70 fe ff ff
        00102c60 80 78 09 00     CMP        byte ptr [RAX + 0x9]=>DAT_00109a89,0x0           = 01h
        00102c64 4c 8b 08        MOV        R9=>DAT_0010766f,qword ptr [RAX]=>PTR_DAT_0010   = 50h    P
                                                                                             = 0010766f
        00102c67 0f 85 8d        JNZ        LAB_00102cfa
                 00 00 00
        00102c6d 4c 8b 85        MOV        R8,qword ptr [RBP + local_1a0]
                 68 fe ff ff
        00102c74 48 8b 8d        MOV        RCX,qword ptr [RBP + local_190]
                 78 fe ff ff
        00102c7b 31 c0           XOR        EAX,EAX
        00102c7d 48 8d 15        LEA        RDX,[s_%04zx:_%-18s_%s_001075e8]                 = "%04zx: %-18s %s\n"
                 64 49 00 00
        00102c84 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        00102c8b be 01 00        MOV        ESI,0x1
                 00 00
        00102c90 e8 4b f7        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
                             LAB_00102c95                                    XREF[2]:     00102d2d(j), 00102d62(j)  
        00102c95 48 89 9d        MOV        qword ptr [RBP + local_190],RBX
                 78 fe ff ff
        00102c9c e9 f2 fb        JMP        LAB_00102893
                 ff ff
                             LAB_00102ca1                                    XREF[1]:     00102a2b(j)  
        00102ca1 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 98 73 00 00
        00102ca8 48 8d 15        LEA        RDX,[s_invalid_code_length_00107539]             = "invalid code length\n"
                 8a 48 00 00
        00102caf be 01 00        MOV        ESI,0x1
                 00 00
        00102cb4 31 c0           XOR        EAX,EAX
        00102cb6 e8 25 f7        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102cbb e9 b1 fd        JMP        LAB_00102a71
                 ff ff
                             LAB_00102cc0                                    XREF[1]:     00102624(j)  
        00102cc0 48 89 de        MOV        RSI,RBX
        00102cc3 4c 89 f7        MOV        RDI,R14
        00102cc6 e8 c5 0b        CALL       FUN_00103890                                     undefined FUN_00103890()
                 00 00
        00102ccb 89 c3           MOV        EBX,EAX
        00102ccd e9 94 f9        JMP        LAB_00102666
                 ff ff
                             LAB_00102cd2                                    XREF[1]:     00102a15(j)  
        00102cd2 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 67 73 00 00
        00102cd9 48 8d 15        LEA        RDX,[s_short_input_0010752c]                     = "short input\n"
                 4c 48 00 00
        00102ce0 be 01 00        MOV        ESI,0x1
                 00 00
        00102ce5 e8 f6 f6        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102cea e9 82 fd        JMP        LAB_00102a71
                 ff ff
                             LAB_00102cef                                    XREF[1]:     00102768(j)  
        00102cef 8b b5 88        MOV        ESI,dword ptr [RBP + local_180]
                 fe ff ff
        00102cf5 e9 44 fe        JMP        LAB_00102b3e
                 ff ff
                             LAB_00102cfa                                    XREF[1]:     00102c67(j)  
        00102cfa 50              PUSH       RAX=>PTR_DAT_00109a80                            = 0010766f
        00102cfb 48 8d 85        LEA        RAX=>local_148,[RBP + -0x140]
                 c0 fe ff ff
        00102d02 48 8b 8d        MOV        RCX,qword ptr [RBP + local_190]
                 78 fe ff ff
        00102d09 48 8d 15        LEA        RDX,[s_%04zx:_%-18s_%s_%s_001075f9]              = "%04zx: %-18s %s %s\n"
                 e9 48 00 00
        00102d10 50              PUSH       RAX
        00102d11 4c 8b 85        MOV        R8,qword ptr [RBP + local_1a0]
                 68 fe ff ff
        00102d18 be 01 00        MOV        ESI,0x1
                 00 00
        00102d1d 31 c0           XOR        EAX,EAX
        00102d1f 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        00102d26 e8 b5 f6        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102d2b 5a              POP        RDX
        00102d2c 59              POP        RCX=>PTR_DAT_00109a80                            = 0010766f
        00102d2d e9 63 ff        JMP        LAB_00102c95
                 ff ff
                             LAB_00102d32                                    XREF[1]:     00102c53(j)  
        00102d32 4c 8b 85        MOV        R8,qword ptr [RBP + local_1a0]
                 68 fe ff ff
        00102d39 48 8b 8d        MOV        RCX,qword ptr [RBP + local_190]
                 78 fe ff ff
        00102d40 31 c0           XOR        EAX,EAX
        00102d42 48 8d 15        LEA        RDX,[s_%04zx:_%-18s_DB_0x%02x_001075d0]          = "%04zx: %-18s DB 0x%02x\n"
                 87 48 00 00
        00102d49 44 0f b6        MOVZX      R9D,byte ptr [RBP + local_1b9]
                 8d 4f fe 
                 ff ff
        00102d51 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        00102d58 be 01 00        MOV        ESI,0x1
                 00 00
        00102d5d e8 7e f6        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102d62 e9 2e ff        JMP        LAB_00102c95
                 ff ff
                             LAB_00102d67                                    XREF[1]:     001028a1(j)  
        00102d67 48 8b 85        MOV        RAX,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        00102d6e 48 3b 05        CMP        RAX,qword ptr [stdout]
                 ab 72 00 00
        00102d75 44 8b bd        MOV        R15D,dword ptr [RBP + local_1c0]
                 48 fe ff ff
        00102d7c 75 5a           JNZ        LAB_00102dd8
                             LAB_00102d7e                                    XREF[1]:     00102de4(j)  
        00102d7e 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b8]
                 50 fe ff ff
        00102d85 e8 a6 f4        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102d8a e9 fd f8        JMP        LAB_0010268c
                 ff ff
                             LAB_00102d8f                                    XREF[1]:     00102699(j)  
        00102d8f e8 2c f5        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00102d94                                    XREF[1]:     0010263f(j)  
        00102d94 4c 89 f7        MOV        RDI,R14
        00102d97 e8 94 f4        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102d9c e9 d1 f8        JMP        LAB_00102672
                 ff ff
                             LAB_00102da1                                    XREF[1]:     00102a42(j)  
        00102da1 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 98 72 00 00
        00102da8 48 8d 15        LEA        RDX,[DAT_0010754e]                               = 6Fh    o
                 9f 47 00 00
        00102daf be 01 00        MOV        ESI,0x1
                 00 00
        00102db4 31 c0           XOR        EAX,EAX
        00102db6 e8 25 f6        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00102dbb e9 b1 fc        JMP        LAB_00102a71
                 ff ff
                             LAB_00102dc0                                    XREF[1]:     00102833(j)  
        00102dc0 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b8]
                 50 fe ff ff
        00102dc7 e8 64 f4        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00102dcc 48 8d 15        LEA        RDX,[s_failed_to_open_output_file_001075ad]      = "failed to open output file\n"
                 da 47 00 00
        00102dd3 e9 73 f7        JMP        LAB_0010254b
                 ff ff
                             LAB_00102dd8                                    XREF[1]:     00102d7c(j)  
        00102dd8 48 8b bd        MOV        RDI,qword ptr [RBP + local_1b0]
                 58 fe ff ff
        00102ddf e8 bc f4        CALL       <EXTERNAL>::fclose                               int fclose(FILE * __stream)
                 ff ff
        00102de4 eb 98           JMP        LAB_00102d7e
        00102de6 66              ??         66h    f
        00102de7 2e              ??         2Eh    .
        00102de8 0f              ??         0Fh
        00102de9 1f              ??         1Fh
        00102dea 84              ??         84h
        00102deb 00              ??         00h
        00102dec 00              ??         00h
        00102ded 00              ??         00h
        00102dee 00              ??         00h
        00102def 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined processEntry entry()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     00102e02(*)  
                             entry                                           XREF[4]:     Entry Point(*), 00100018(*), 
                                                                                          001078f0, 00107a00(*)  
        00102df0 f3 0f 1e fa     ENDBR64
        00102df4 31 ed           XOR        EBP,EBP
        00102df6 49 89 d1        MOV        R9,RDX
        00102df9 5e              POP        RSI
        00102dfa 48 89 e2        MOV        RDX,RSP
        00102dfd 48 83 e4 f0     AND        RSP,-0x10
        00102e01 50              PUSH       RAX
        00102e02 54              PUSH       RSP=>local_10
        00102e03 45 31 c0        XOR        R8D,R8D
        00102e06 31 c9           XOR        ECX,ECX
        00102e08 48 8d 3d        LEA        RDI,[FUN_00102400]
                 f1 f5 ff ff
        00102e0f ff 15 bb        CALL       qword ptr [-><EXTERNAL>::__libc_start_main]      undefined __libc_start_main()
                 71 00 00                                                                    = 0010b018
        00102e15 f4              HLT
        00102e16 66              ??         66h    f
        00102e17 2e              ??         2Eh    .
        00102e18 0f              ??         0Fh
        00102e19 1f              ??         1Fh
        00102e1a 84              ??         84h
        00102e1b 00              ??         00h
        00102e1c 00              ??         00h
        00102e1d 00              ??         00h
        00102e1e 00              ??         00h
        00102e1f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00102e20()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00102e20                                    XREF[1]:     _FINI_0:00102eb7(c)  
        00102e20 48 8d 3d        LEA        RDI,[0x10a018]
                 f1 71 00 00
        00102e27 48 8d 05        LEA        RAX,[0x10a018]
                 ea 71 00 00
        00102e2e 48 39 f8        CMP        RAX,RDI
        00102e31 74 15           JZ         LAB_00102e48
        00102e33 48 8b 05        MOV        RAX=><EXTERNAL>::_ITM_deregisterTMCloneTable,q   = ??
                 9e 71 00 00                                                                 = 0010b028
        00102e3a 48 85 c0        TEST       RAX,RAX
        00102e3d 74 09           JZ         LAB_00102e48
        00102e3f ff e0           JMP        RAX=><EXTERNAL>::_ITM_deregisterTMCloneTable     undefined _ITM_deregisterTMClone
                             -- Flow Override: CALL_RETURN (COMPUTED_CALL_TERMINATOR)
        00102e41 0f              ??         0Fh
        00102e42 1f              ??         1Fh
        00102e43 80              ??         80h
        00102e44 00              ??         00h
        00102e45 00              ??         00h
        00102e46 00              ??         00h
        00102e47 00              ??         00h
                             LAB_00102e48                                    XREF[2]:     00102e31(j), 00102e3d(j)  
        00102e48 c3              RET
        00102e49 0f              ??         0Fh
        00102e4a 1f              ??         1Fh
        00102e4b 80              ??         80h
        00102e4c 00              ??         00h
        00102e4d 00              ??         00h
        00102e4e 00              ??         00h
        00102e4f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00102e50()
             undefined         <UNASSIGNED>   <RETURN>
                             FUN_00102e50                                    XREF[2]:     _INIT_0:00102ed0(T), 
                                                                                          _INIT_0:00102ed4(c)  
        00102e50 48 8d 3d        LEA        RDI,[0x10a018]
                 c1 71 00 00
        00102e57 48 8d 35        LEA        RSI,[0x10a018]
                 ba 71 00 00
        00102e5e 48 29 fe        SUB        RSI,RDI
        00102e61 48 89 f0        MOV        RAX,RSI
        00102e64 48 c1 ee 3f     SHR        RSI,0x3f
        00102e68 48 c1 f8 03     SAR        RAX,0x3
        00102e6c 48 01 c6        ADD        RSI,RAX
        00102e6f 48 d1 fe        SAR        RSI,0x1
        00102e72 74 14           JZ         LAB_00102e88
        00102e74 48 8b 05        MOV        RAX=><EXTERNAL>::_ITM_registerTMCloneTable,qwo   = ??
                 6d 71 00 00                                                                 = 0010b100
        00102e7b 48 85 c0        TEST       RAX,RAX
        00102e7e 74 08           JZ         LAB_00102e88
        00102e80 ff e0           JMP        RAX=><EXTERNAL>::_ITM_registerTMCloneTable       undefined _ITM_registerTMCloneTa
                             -- Flow Override: CALL_RETURN (COMPUTED_CALL_TERMINATOR)
        00102e82 66              ??         66h    f
        00102e83 0f              ??         0Fh
        00102e84 1f              ??         1Fh
        00102e85 44              ??         44h    D
        00102e86 00              ??         00h
        00102e87 00              ??         00h
                             LAB_00102e88                                    XREF[2]:     00102e72(j), 00102e7e(j)  
        00102e88 c3              RET
        00102e89 0f              ??         0Fh
        00102e8a 1f              ??         1Fh
        00102e8b 80              ??         80h
        00102e8c 00              ??         00h
        00102e8d 00              ??         00h
        00102e8e 00              ??         00h
        00102e8f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined _FINI_0()
             undefined         <UNASSIGNED>   <RETURN>
                             _FINI_0                                         XREF[2]:     Entry Point(*), 00109a58(*)  
        00102e90 f3 0f 1e fa     ENDBR64
        00102e94 80 3d ad        CMP        byte ptr [DAT_0010a048],0x0
                 71 00 00 00
        00102e9b 75 2b           JNZ        LAB_00102ec8
        00102e9d 55              PUSH       RBP
        00102e9e 48 83 3d        CMP        qword ptr [-><EXTERNAL>::__cxa_finalize],0x0     = 0010b110
                 4a 71 00 
                 00 00
        00102ea6 48 89 e5        MOV        RBP,RSP
        00102ea9 74 0c           JZ         LAB_00102eb7
        00102eab 48 8b 3d        MOV        RDI,qword ptr [PTR_LOOP_0010a008]                = 0010a008
                 56 71 00 00
        00102eb2 e8 59 f3        CALL       <EXTERNAL>::__cxa_finalize                       undefined __cxa_finalize()
                 ff ff
                             LAB_00102eb7                                    XREF[1]:     00102ea9(j)  
        00102eb7 e8 64 ff        CALL       FUN_00102e20                                     undefined FUN_00102e20()
                 ff ff
        00102ebc c6 05 85        MOV        byte ptr [DAT_0010a048],0x1
                 71 00 00 01
        00102ec3 5d              POP        RBP
        00102ec4 c3              RET
        00102ec5 0f              ??         0Fh
        00102ec6 1f              ??         1Fh
        00102ec7 00              ??         00h
                             LAB_00102ec8                                    XREF[1]:     00102e9b(j)  
        00102ec8 c3              RET
        00102ec9 0f              ??         0Fh
        00102eca 1f              ??         1Fh
        00102ecb 80              ??         80h
        00102ecc 00              ??         00h
        00102ecd 00              ??         00h
        00102ece 00              ??         00h
        00102ecf 00              ??         00h
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                             thunk undefined _INIT_0()
                               Thunked-Function: FUN_00102e50
             undefined         <UNASSIGNED>   <RETURN>
                             _INIT_0                                         XREF[2]:     Entry Point(*), 00109a50(*)  
        00102ed0 f3 0f 1e fa     ENDBR64
        00102ed4 e9 77 ff        JMP        FUN_00102e50                                     undefined FUN_00102e50()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00102ed9 0f              ??         0Fh
        00102eda 1f              ??         1Fh
        00102edb 80              ??         80h
        00102edc 00              ??         00h
        00102edd 00              ??         00h
        00102ede 00              ??         00h
        00102edf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00102ee0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00102ef5(W), 
                                                                                                   00102efb(R)  
                             FUN_00102ee0                                    XREF[2]:     001078f8, 00107a70(*)  
        00102ee0 f3 0f 1e fa     ENDBR64
        00102ee4 55              PUSH       RBP
        00102ee5 48 89 e5        MOV        RBP,RSP
        00102ee8 48 83 ec 10     SUB        RSP,0x10
        00102eec 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00102ef5 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00102ef9 31 c0           XOR        EAX,EAX
        00102efb 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00102eff 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00102f08 75 02           JNZ        LAB_00102f0c
        00102f0a c9              LEAVE
        00102f0b c3              RET
                             LAB_00102f0c                                    XREF[1]:     00102f08(j)  
        00102f0c e8 af f3        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00102f11 66              ??         66h    f
        00102f12 66              ??         66h    f
        00102f13 2e              ??         2Eh    .
        00102f14 0f              ??         0Fh
        00102f15 1f              ??         1Fh
        00102f16 84              ??         84h
        00102f17 00              ??         00h
        00102f18 00              ??         00h
        00102f19 00              ??         00h
        00102f1a 00              ??         00h
        00102f1b 00              ??         00h
        00102f1c 0f              ??         0Fh
        00102f1d 1f              ??         1Fh
        00102f1e 40              ??         40h    @
        00102f1f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00102f20()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00102f31(W), 
                                                                                                   00102f55(R)  
                             FUN_00102f20                                    XREF[8]:     FUN_00104010:001048d9(c), 
                                                                                          FUN_00104010:001049d5(c), 
                                                                                          FUN_00104010:00104ba8(c), 
                                                                                          FUN_00104010:00104dfd(c), 
                                                                                          FUN_00104010:00105133(c), 
                                                                                          FUN_00104010:0010521a(c), 
                                                                                          00107900, 00107a90(*)  
        00102f20 55              PUSH       RBP
        00102f21 48 89 e5        MOV        RBP,RSP
        00102f24 48 83 ec 10     SUB        RSP,0x10
        00102f28 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00102f31 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00102f35 31 c0           XOR        EAX,EAX
        00102f37 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 84 00 00 
                 00 00 00
                             LAB_00102f40                                    XREF[1]:     00102f7b(j)  
        00102f40 89 fa           MOV        EDX,EDI
        00102f42 48 8d 0c 06     LEA        RCX,[RSI + RAX*0x1]
        00102f46 48 83 c0 01     ADD        RAX,0x1
        00102f4a 83 e2 7f        AND        EDX,0x7f
        00102f4d 48 c1 ef 07     SHR        RDI,0x7
        00102f51 75 1d           JNZ        LAB_00102f70
        00102f53 88 11           MOV        byte ptr [RCX],DL
                             LAB_00102f55                                    XREF[1]:     00102f7d(j)  
        00102f55 48 8b 55 f8     MOV        RDX,qword ptr [RBP + local_10]
        00102f59 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00102f62 75 1b           JNZ        LAB_00102f7f
        00102f64 c9              LEAVE
        00102f65 c3              RET
        00102f66 66              ??         66h    f
        00102f67 2e              ??         2Eh    .
        00102f68 0f              ??         0Fh
        00102f69 1f              ??         1Fh
        00102f6a 84              ??         84h
        00102f6b 00              ??         00h
        00102f6c 00              ??         00h
        00102f6d 00              ??         00h
        00102f6e 00              ??         00h
        00102f6f 00              ??         00h
                             LAB_00102f70                                    XREF[1]:     00102f51(j)  
        00102f70 83 ca 80        OR         EDX,0xffffff80
        00102f73 88 54 06 ff     MOV        byte ptr [RSI + RAX*0x1 + -0x1],DL
        00102f77 48 83 f8 0a     CMP        RAX,0xa
        00102f7b 75 c3           JNZ        LAB_00102f40
        00102f7d eb d6           JMP        LAB_00102f55
                             LAB_00102f7f                                    XREF[1]:     00102f62(j)  
        00102f7f e8 3c f3        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00102f84 66              ??         66h    f
        00102f85 66              ??         66h    f
        00102f86 2e              ??         2Eh    .
        00102f87 0f              ??         0Fh
        00102f88 1f              ??         1Fh
        00102f89 84              ??         84h
        00102f8a 00              ??         00h
        00102f8b 00              ??         00h
        00102f8c 00              ??         00h
        00102f8d 00              ??         00h
        00102f8e 00              ??         00h
        00102f8f 90              ??         90h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00102f90()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00102fa1(W), 
                                                                                                   00102fcf(R)  
                             FUN_00102f90                                    XREF[7]:     FUN_00104010:00104857(c), 
                                                                                          FUN_00104010:00104b09(c), 
                                                                                          FUN_00104010:00104d85(c), 
                                                                                          FUN_00104010:00105095(c), 
                                                                                          FUN_00104010:001051ce(c), 
                                                                                          00107908, 00107ab4(*)  
        00102f90 55              PUSH       RBP
        00102f91 48 89 e5        MOV        RBP,RSP
        00102f94 48 83 ec 10     SUB        RSP,0x10
        00102f98 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00102fa1 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00102fa5 31 c0           XOR        EAX,EAX
        00102fa7 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 84 00 00 
                 00 00 00
                             LAB_00102fb0                                    XREF[1]:     00102ff5(j)  
        00102fb0 89 fa           MOV        EDX,EDI
        00102fb2 89 f9           MOV        ECX,EDI
        00102fb4 4c 8d 04 06     LEA        R8,[RSI + RAX*0x1]
        00102fb8 48 83 c0 01     ADD        RAX,0x1
        00102fbc 83 e2 7f        AND        EDX,0x7f
        00102fbf 83 e1 40        AND        ECX,0x40
        00102fc2 48 c1 ff 07     SAR        RDI,0x7
        00102fc6 75 18           JNZ        LAB_00102fe0
        00102fc8 84 c9           TEST       CL,CL
        00102fca 75 14           JNZ        LAB_00102fe0
                             LAB_00102fcc                                    XREF[1]:     00102fe8(j)  
        00102fcc 41 88 10        MOV        byte ptr [R8],DL
                             LAB_00102fcf                                    XREF[1]:     00102ff7(j)  
        00102fcf 48 8b 55 f8     MOV        RDX,qword ptr [RBP + local_10]
        00102fd3 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00102fdc 75 1b           JNZ        LAB_00102ff9
        00102fde c9              LEAVE
        00102fdf c3              RET
                             LAB_00102fe0                                    XREF[2]:     00102fc6(j), 00102fca(j)  
        00102fe0 48 83 ff ff     CMP        RDI,-0x1
        00102fe4 75 04           JNZ        LAB_00102fea
        00102fe6 84 c9           TEST       CL,CL
        00102fe8 75 e2           JNZ        LAB_00102fcc
                             LAB_00102fea                                    XREF[1]:     00102fe4(j)  
        00102fea 83 ca 80        OR         EDX,0xffffff80
        00102fed 88 54 06 ff     MOV        byte ptr [RSI + RAX*0x1 + -0x1],DL
        00102ff1 48 83 f8 0a     CMP        RAX,0xa
        00102ff5 75 b9           JNZ        LAB_00102fb0
        00102ff7 eb d6           JMP        LAB_00102fcf
                             LAB_00102ff9                                    XREF[1]:     00102fdc(j)  
        00102ff9 e8 c2 f2        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00102ffe 66              ??         66h    f
        00102fff 90              ??         90h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103000()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     00103017(W)  
             undefined8        Stack[-0x18]:8 local_18                                XREF[2]:     00103025(*), 
                                                                                                   00103039(W)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[1]:     0010302d(W)  
             undefined8        Stack[-0x28]:8 local_28                                XREF[2]:     00103029(*), 
                                                                                                   00103035(W)  
                             FUN_00103000                                    XREF[3]:     00107910, 00107ad8(*), 
                                                                                          0010a010(*)  
        00103000 f3 0f 1e fa     ENDBR64
        00103004 55              PUSH       RBP
        00103005 31 d2           XOR        EDX,EDX
        00103007 48 89 e5        MOV        RBP,RSP
        0010300a 48 83 ec 20     SUB        RSP,0x20
        0010300e 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103017 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        0010301b 48 b8 2f        MOV        RAX,0x68732f6e69622f
                 62 69 6e 
                 2f 73 68 00
        00103025 48 8d 7d f0     LEA        RDI=>local_18,[RBP + -0x10]
        00103029 48 8d 75 e0     LEA        RSI=>local_28,[RBP + -0x20]
        0010302d 48 c7 45        MOV        qword ptr [RBP + local_20],0x0
                 e8 00 00 
                 00 00
        00103035 48 89 7d e0     MOV        qword ptr [RBP + local_28],RDI
        00103039 48 89 45 f0     MOV        qword ptr [RBP + local_18],RAX
        0010303d e8 ce f2        CALL       <EXTERNAL>::execve                               int execve(char * __path, char *
                 ff ff
        00103042 bf 01 00        MOV        EDI,0x1
                 00 00
        00103047 e8 14 f2        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        0010304c 0f              ??         0Fh
        0010304d 1f              ??         1Fh
        0010304e 40              ??         40h    @
        0010304f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103050()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00103068(W), 
                                                                                                   00103098(R)  
                             FUN_00103050                                    XREF[5]:     FUN_00104010:0010403a(c), 
                                                                                          FUN_00104010:00104274(c), 
                                                                                          FUN_00104010:00104668(c), 
                                                                                          00107918, 00107af4(*)  
        00103050 55              PUSH       RBP
        00103051 48 89 e5        MOV        RBP,RSP
        00103054 41 55           PUSH       R13
        00103056 41 54           PUSH       R12
        00103058 49 89 fc        MOV        R12,RDI
        0010305b 48 83 ec 10     SUB        RSP,0x10
        0010305f 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103068 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        0010306c 31 c0           XOR        EAX,EAX
        0010306e e8 3d f2        CALL       <EXTERNAL>::strlen                               size_t strlen(char * __s)
                 ff ff
        00103073 4c 8d 68 01     LEA        R13,[RAX + 0x1]
        00103077 4c 89 ef        MOV        RDI,R13
        0010307a e8 f1 f2        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        0010307f 49 89 c0        MOV        R8,RAX
        00103082 48 85 c0        TEST       RAX,RAX
        00103085 74 11           JZ         LAB_00103098
        00103087 4c 89 ea        MOV        RDX,R13
        0010308a 4c 89 e6        MOV        RSI,R12
        0010308d 48 89 c7        MOV        RDI,RAX
        00103090 e8 cb f2        CALL       <EXTERNAL>::memcpy                               void * memcpy(void * __dest, voi
                 ff ff
        00103095 49 89 c0        MOV        R8,RAX
                             LAB_00103098                                    XREF[1]:     00103085(j)  
        00103098 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0010309c 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001030a5 75 0d           JNZ        LAB_001030b4
        001030a7 48 83 c4 10     ADD        RSP,0x10
        001030ab 4c 89 c0        MOV        RAX,R8
        001030ae 41 5c           POP        R12
        001030b0 41 5d           POP        R13
        001030b2 5d              POP        RBP
        001030b3 c3              RET
                             LAB_001030b4                                    XREF[1]:     001030a5(j)  
        001030b4 e8 07 f2        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001030b9 0f              ??         0Fh
        001030ba 1f              ??         1Fh
        001030bb 80              ??         80h
        001030bc 00              ??         00h
        001030bd 00              ??         00h
        001030be 00              ??         00h
        001030bf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_001030c0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     001030de(W), 
                                                                                                   00103142(R)  
                             FUN_001030c0                                    XREF[4]:     FUN_00104010:00104125(c), 
                                                                                          FUN_00104010:001041da(c), 
                                                                                          00107920, 00107b1c(*)  
        001030c0 55              PUSH       RBP
        001030c1 48 89 e5        MOV        RBP,RSP
        001030c4 41 56           PUSH       R14
        001030c6 41 55           PUSH       R13
        001030c8 41 54           PUSH       R12
        001030ca 49 89 fc        MOV        R12,RDI
        001030cd 53              PUSH       RBX
        001030ce 48 83 ec 10     SUB        RSP,0x10
        001030d2 0f b6 1f        MOVZX      EBX,byte ptr [RDI]
        001030d5 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001030de 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        001030e2 31 c0           XOR        EAX,EAX
        001030e4 84 db           TEST       BL,BL
        001030e6 74 5a           JZ         LAB_00103142
        001030e8 e8 03 f3        CALL       <EXTERNAL>::__ctype_b_loc                        ushort * * __ctype_b_loc(void)
                 ff ff
        001030ed 4c 8b 28        MOV        R13,qword ptr [RAX]
        001030f0 49 89 c6        MOV        R14,RAX
        001030f3 eb 11           JMP        LAB_00103106
        001030f5 0f              ??         0Fh
        001030f6 1f              ??         1Fh
        001030f7 00              ??         00h
                             LAB_001030f8                                    XREF[1]:     0010310c(j)  
        001030f8 41 0f b6        MOVZX      EBX,byte ptr [R12 + 0x1]
                 5c 24 01
        001030fe 49 83 c4 01     ADD        R12,0x1
        00103102 84 db           TEST       BL,BL
        00103104 74 3c           JZ         LAB_00103142
                             LAB_00103106                                    XREF[1]:     001030f3(j)  
        00103106 41 f6 44        TEST       byte ptr [R13 + RBX*0x2 + 0x1],0x20
                 5d 01 20
        0010310c 75 ea           JNZ        LAB_001030f8
        0010310e 4c 89 e7        MOV        RDI,R12
        00103111 e8 9a f1        CALL       <EXTERNAL>::strlen                               size_t strlen(char * __s)
                 ff ff
        00103116 49 8d 44        LEA        RAX,[R12 + RAX*0x1 + -0x1]
                 04 ff
        0010311b 49 39 c4        CMP        R12,RAX
        0010311e 76 17           JBE        LAB_00103137
        00103120 eb 20           JMP        LAB_00103142
        00103122 66              ??         66h    f
        00103123 0f              ??         0Fh
        00103124 1f              ??         1Fh
        00103125 44              ??         44h    D
        00103126 00              ??         00h
        00103127 00              ??         00h
                             LAB_00103128                                    XREF[1]:     00103140(j)  
        00103128 c6 00 00        MOV        byte ptr [RAX],0x0
        0010312b 48 83 e8 01     SUB        RAX,0x1
        0010312f 49 39 c4        CMP        R12,RAX
        00103132 77 0e           JA         LAB_00103142
        00103134 4d 8b 2e        MOV        R13,qword ptr [R14]
                             LAB_00103137                                    XREF[1]:     0010311e(j)  
        00103137 0f b6 10        MOVZX      EDX,byte ptr [RAX]
        0010313a 41 f6 44        TEST       byte ptr [R13 + RDX*0x2 + 0x1],0x20
                 55 01 20
        00103140 75 e6           JNZ        LAB_00103128
                             LAB_00103142                                    XREF[4]:     001030e6(j), 00103104(j), 
                                                                                          00103120(j), 00103132(j)  
        00103142 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        00103146 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0010314f 75 10           JNZ        LAB_00103161
        00103151 48 83 c4 10     ADD        RSP,0x10
        00103155 4c 89 e0        MOV        RAX,R12
        00103158 5b              POP        RBX
        00103159 41 5c           POP        R12
        0010315b 41 5d           POP        R13
        0010315d 41 5e           POP        R14
        0010315f 5d              POP        RBP
        00103160 c3              RET
                             LAB_00103161                                    XREF[1]:     0010314f(j)  
        00103161 e8 5a f1        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103166 66              ??         66h    f
        00103167 2e              ??         2Eh    .
        00103168 0f              ??         0Fh
        00103169 1f              ??         1Fh
        0010316a 84              ??         84h
        0010316b 00              ??         00h
        0010316c 00              ??         00h
        0010316d 00              ??         00h
        0010316e 00              ??         00h
        0010316f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103170()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00103196(W), 
                                                                                                   001031ac(R)  
                             FUN_00103170                                    XREF[3]:     FUN_00102400:00102687(c), 
                                                                                          00107928, 00107b48(*)  
        00103170 55              PUSH       RBP
        00103171 48 89 f9        MOV        RCX,RDI
        00103174 49 89 f9        MOV        R9,RDI
        00103177 49 89 f8        MOV        R8,RDI
        0010317a 48 8d 15        LEA        RDX,[s_Usage:_%s_#_run_vm,_read_[u32_le_001070   = "Usage:\n  %s                 
                 87 3e 00 00
        00103181 be 01 00        MOV        ESI,0x1
                 00 00
        00103186 48 89 e5        MOV        RBP,RSP
        00103189 48 83 ec 10     SUB        RSP,0x10
        0010318d 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103196 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        0010319a 31 c0           XOR        EAX,EAX
        0010319c 57              PUSH       RDI
        0010319d 57              PUSH       RDI
        0010319e 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 9b 6e 00 00
        001031a5 e8 36 f2        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        001031aa 58              POP        RAX
        001031ab 5a              POP        RDX
        001031ac 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        001031b0 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001031b9 75 02           JNZ        LAB_001031bd
        001031bb c9              LEAVE
        001031bc c3              RET
                             LAB_001031bd                                    XREF[1]:     001031b9(j)  
        001031bd e8 fe f0        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001031c2 66              ??         66h    f
        001031c3 66              ??         66h    f
        001031c4 2e              ??         2Eh    .
        001031c5 0f              ??         0Fh
        001031c6 1f              ??         1Fh
        001031c7 84              ??         84h
        001031c8 00              ??         00h
        001031c9 00              ??         00h
        001031ca 00              ??         00h
        001031cb 00              ??         00h
        001031cc 00              ??         00h
        001031cd 0f              ??         0Fh
        001031ce 1f              ??         1Fh
        001031cf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_001031d0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     001031e7(W), 
                                                                                                   001031fb(R)  
                             FUN_001031d0                                    XREF[3]:     00107930, 00107b68(*), 
                                                                                          00109a60(*)  
        001031d0 f3 0f 1e fa     ENDBR64
        001031d4 55              PUSH       RBP
        001031d5 31 c9           XOR        ECX,ECX
        001031d7 48 89 e5        MOV        RBP,RSP
        001031da 48 83 ec 10     SUB        RSP,0x10
        001031de 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001031e7 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        001031eb 31 c0           XOR        EAX,EAX
        001031ed 85 f6           TEST       ESI,ESI
        001031ef 7e 0a           JLE        LAB_001031fb
        001031f1 8b 87 08        MOV        EAX,dword ptr [RDI + 0x10208]
                 02 01 00
        001031f7 85 c0           TEST       EAX,EAX
        001031f9 75 2d           JNZ        LAB_00103228
                             LAB_001031fb                                    XREF[2]:     001031ef(j), 0010323b(j)  
        001031fb 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        001031ff 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103208 75 33           JNZ        LAB_0010323d
        0010320a c9              LEAVE
        0010320b 48 8d 15        LEA        RDX,[DAT_001073dc]                               = 25h    %
                 ca 41 00 00
        00103212 be 01 00        MOV        ESI,0x1
                 00 00
        00103217 31 c0           XOR        EAX,EAX
        00103219 bf 01 00        MOV        EDI,0x1
                 00 00
        0010321e e9 9d f1        JMP        <EXTERNAL>::__dprintf_chk                        undefined __dprintf_chk()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103223 0f              ??         0Fh
        00103224 1f              ??         1Fh
        00103225 44              ??         44h    D
        00103226 00              ??         00h
        00103227 00              ??         00h
                             LAB_00103228                                    XREF[1]:     001031f9(j)  
        00103228 48 8b 87        MOV        RAX,qword ptr [RDI + 0x8208]
                 08 82 00 00
        0010322f 48 89 c2        MOV        RDX,RAX
        00103232 48 d1 fa        SAR        RDX,0x1
        00103235 a8 01           TEST       AL,0x1
        00103237 48 0f 45 ca     CMOVNZ     RCX,RDX
        0010323b eb be           JMP        LAB_001031fb
                             LAB_0010323d                                    XREF[1]:     00103208(j)  
        0010323d e8 7e f0        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103242 66              ??         66h    f
        00103243 66              ??         66h    f
        00103244 2e              ??         2Eh    .
        00103245 0f              ??         0Fh
        00103246 1f              ??         1Fh
        00103247 84              ??         84h
        00103248 00              ??         00h
        00103249 00              ??         00h
        0010324a 00              ??         00h
        0010324b 00              ??         00h
        0010324c 00              ??         00h
        0010324d 0f              ??         0Fh
        0010324e 1f              ??         1Fh
        0010324f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103250()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     00103275(W), 
                                                                                                   001032ce(R)  
                             FUN_00103250                                    XREF[8]:     FUN_00103320:001033b9(c), 
                                                                                          FUN_00103700:001037ad(c), 
                                                                                          FUN_00104010:00105053(c), 
                                                                                          FUN_00104010:001050a7(c), 
                                                                                          FUN_00104010:0010526e(c), 
                                                                                          FUN_00104010:0010528b(c), 
                                                                                          00107938, 00107b88(*)  
        00103250 55              PUSH       RBP
        00103251 48 89 e5        MOV        RBP,RSP
        00103254 41 56           PUSH       R14
        00103256 49 89 f6        MOV        R14,RSI
        00103259 41 55           PUSH       R13
        0010325b 49 89 d5        MOV        R13,RDX
        0010325e 41 54           PUSH       R12
        00103260 49 89 fc        MOV        R12,RDI
        00103263 53              PUSH       RBX
        00103264 48 83 ec 10     SUB        RSP,0x10
        00103268 48 8b 5f 10     MOV        RBX,qword ptr [RDI + 0x10]
        0010326c 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103275 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        00103279 48 8b 47 08     MOV        RAX,qword ptr [RDI + 0x8]
        0010327d 48 8b 3f        MOV        RDI,qword ptr [RDI]
        00103280 48 8d 0c 10     LEA        RCX,[RAX + RDX*0x1]
        00103284 48 39 d9        CMP        RCX,RBX
        00103287 76 2d           JBE        LAB_001032b6
        00103289 48 85 db        TEST       RBX,RBX
        0010328c 74 62           JZ         LAB_001032f0
        0010328e 66 90           NOP
                             LAB_00103290                                    XREF[2]:     00103296(j), 00103304(j)  
        00103290 48 01 db        ADD        RBX,RBX
        00103293 48 39 d9        CMP        RCX,RBX
        00103296 77 f8           JA         LAB_00103290
                             LAB_00103298                                    XREF[2]:     001032fc(j), 00103306(j)  
        00103298 48 89 de        MOV        RSI,RBX
        0010329b e8 e0 f0        CALL       <EXTERNAL>::realloc                              void * realloc(void * __ptr, siz
                 ff ff
        001032a0 48 89 c7        MOV        RDI,RAX
        001032a3 48 85 c0        TEST       RAX,RAX
        001032a6 74 65           JZ         LAB_0010330d
        001032a8 49 89 5c        MOV        qword ptr [R12 + 0x10],RBX
                 24 10
        001032ad 49 89 04 24     MOV        qword ptr [R12],RAX
        001032b1 49 8b 44        MOV        RAX,qword ptr [R12 + 0x8]
                 24 08
                             LAB_001032b6                                    XREF[1]:     00103287(j)  
        001032b6 48 01 c7        ADD        RDI,RAX
        001032b9 4c 89 ea        MOV        RDX,R13
        001032bc 4c 89 f6        MOV        RSI,R14
        001032bf e8 9c f0        CALL       <EXTERNAL>::memcpy                               void * memcpy(void * __dest, voi
                 ff ff
        001032c4 4d 01 6c        ADD        qword ptr [R12 + 0x8],R13
                 24 08
        001032c9 b8 01 00        MOV        EAX,0x1
                 00 00
                             LAB_001032ce                                    XREF[1]:     0010330f(j)  
        001032ce 48 8b 55 d8     MOV        RDX,qword ptr [RBP + local_30]
        001032d2 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        001032db 75 2b           JNZ        LAB_00103308
        001032dd 48 83 c4 10     ADD        RSP,0x10
        001032e1 5b              POP        RBX
        001032e2 41 5c           POP        R12
        001032e4 41 5d           POP        R13
        001032e6 41 5e           POP        R14
        001032e8 5d              POP        RBP
        001032e9 c3              RET
        001032ea 66              ??         66h    f
        001032eb 0f              ??         0Fh
        001032ec 1f              ??         1Fh
        001032ed 44              ??         44h    D
        001032ee 00              ??         00h
        001032ef 00              ??         00h
                             LAB_001032f0                                    XREF[1]:     0010328c(j)  
        001032f0 bb 00 01        MOV        EBX,0x100
                 00 00
        001032f5 48 81 f9        CMP        RCX,0x100
                 00 01 00 00
        001032fc 76 9a           JBE        LAB_00103298
        001032fe 48 01 db        ADD        RBX,RBX
        00103301 48 39 d9        CMP        RCX,RBX
        00103304 77 8a           JA         LAB_00103290
        00103306 eb 90           JMP        LAB_00103298
                             LAB_00103308                                    XREF[1]:     001032db(j)  
        00103308 e8 b3 ef        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0010330d                                    XREF[1]:     001032a6(j)  
        0010330d 31 c0           XOR        EAX,EAX
        0010330f eb bd           JMP        LAB_001032ce
        00103311 66              ??         66h    f
        00103312 66              ??         66h    f
        00103313 2e              ??         2Eh    .
        00103314 0f              ??         0Fh
        00103315 1f              ??         1Fh
        00103316 84              ??         84h
        00103317 00              ??         00h
        00103318 00              ??         00h
        00103319 00              ??         00h
        0010331a 00              ??         00h
        0010331b 00              ??         00h
        0010331c 0f              ??         0Fh
        0010331d 1f              ??         1Fh
        0010331e 40              ??         40h    @
        0010331f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103320()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     00103344(W), 
                                                                                                   0010338a(R)  
             undefined8        Stack[-0x102   local_1028                              XREF[1]:     00103332(*)  
             undefined         Stack[-0x103   local_1038                              XREF[1]:     00103350(*)  
                             FUN_00103320                                    XREF[6]:     FUN_001033e0:0010341d(c), 
                                                                                          FUN_001033e0:00103471(c), 
                                                                                          FUN_00103700:00103755(c), 
                                                                                          FUN_00103700:00103790(c), 
                                                                                          00107940, 00107bb8(*)  
        00103320 55              PUSH       RBP
        00103321 48 89 e5        MOV        RBP,RSP
        00103324 41 56           PUSH       R14
        00103326 41 55           PUSH       R13
        00103328 41 54           PUSH       R12
        0010332a 53              PUSH       RBX
        0010332b 48 81 ec        SUB        RSP,0x1000
                 00 10 00 00
        00103332 48 83 0c        OR         qword ptr [RSP]=>local_1028,0x0
                 24 00
        00103337 48 83 ec 10     SUB        RSP,0x10
        0010333b 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103344 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        00103348 31 c0           XOR        EAX,EAX
        0010334a 49 89 fe        MOV        R14,RDI
        0010334d 49 89 f5        MOV        R13,RSI
        00103350 4c 8d a5        LEA        R12=>local_1038,[RBP + -0x1030]
                 d0 ef ff ff
        00103357 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 84 00 00 
                 00 00 00
                             LAB_00103360                                    XREF[1]:     001033c9(j)  
        00103360 4c 89 f1        MOV        RCX,R14
        00103363 ba 00 10        MOV        EDX,0x1000
                 00 00
        00103368 be 01 00        MOV        ESI,0x1
                 00 00
        0010336d 4c 89 e7        MOV        RDI,R12
        00103370 e8 0b ef        CALL       <EXTERNAL>::fread                                size_t fread(void * __ptr, size_
                 ff ff
        00103375 48 89 c3        MOV        RBX,RAX
        00103378 48 85 c0        TEST       RAX,RAX
        0010337b 75 33           JNZ        LAB_001033b0
                             LAB_0010337d                                    XREF[1]:     001033cb(j)  
        0010337d 4c 89 f7        MOV        RDI,R14
        00103380 e8 eb ee        CALL       <EXTERNAL>::ferror                               int ferror(FILE * __stream)
                 ff ff
        00103385 85 c0           TEST       EAX,EAX
        00103387 0f 94 c0        SETZ       AL
                             LAB_0010338a                                    XREF[1]:     001033c0(j)  
        0010338a 48 8b 55 d8     MOV        RDX,qword ptr [RBP + local_30]
        0010338e 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00103397 75 34           JNZ        LAB_001033cd
        00103399 48 81 c4        ADD        RSP,0x1010
                 10 10 00 00
        001033a0 5b              POP        RBX
        001033a1 41 5c           POP        R12
        001033a3 41 5d           POP        R13
        001033a5 41 5e           POP        R14
        001033a7 5d              POP        RBP
        001033a8 c3              RET
        001033a9 0f              ??         0Fh
        001033aa 1f              ??         1Fh
        001033ab 80              ??         80h
        001033ac 00              ??         00h
        001033ad 00              ??         00h
        001033ae 00              ??         00h
        001033af 00              ??         00h
                             LAB_001033b0                                    XREF[1]:     0010337b(j)  
        001033b0 48 89 c2        MOV        RDX,RAX
        001033b3 4c 89 e6        MOV        RSI,R12
        001033b6 4c 89 ef        MOV        RDI,R13
        001033b9 e8 92 fe        CALL       FUN_00103250                                     undefined FUN_00103250()
                 ff ff
        001033be 84 c0           TEST       AL,AL
        001033c0 74 c8           JZ         LAB_0010338a
        001033c2 48 81 fb        CMP        RBX,0xfff
                 ff 0f 00 00
        001033c9 77 95           JA         LAB_00103360
        001033cb eb b0           JMP        LAB_0010337d
                             LAB_001033cd                                    XREF[1]:     00103397(j)  
        001033cd e8 ee ee        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001033d2 66              ??         66h    f
        001033d3 66              ??         66h    f
        001033d4 2e              ??         2Eh    .
        001033d5 0f              ??         0Fh
        001033d6 1f              ??         1Fh
        001033d7 84              ??         84h
        001033d8 00              ??         00h
        001033d9 00              ??         00h
        001033da 00              ??         00h
        001033db 00              ??         00h
        001033dc 00              ??         00h
        001033dd 0f              ??         0Fh
        001033de 1f              ??         1Fh
        001033df 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_001033e0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x20]:8 local_20                                XREF[3]:     001033f8(W), 
                                                                                                   0010342d(R), 
                                                                                                   00103459(R)  
                             FUN_001033e0                                    XREF[4]:     FUN_00102400:001024e8(c), 
                                                                                          FUN_00102400:001027db(c), 
                                                                                          00107948, 00107be4(*)  
        001033e0 55              PUSH       RBP
        001033e1 48 89 e5        MOV        RBP,RSP
        001033e4 41 55           PUSH       R13
        001033e6 41 54           PUSH       R12
        001033e8 49 89 f4        MOV        R12,RSI
        001033eb 48 83 ec 10     SUB        RSP,0x10
        001033ef 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001033f8 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        001033fc 31 c0           XOR        EAX,EAX
        001033fe 80 3f 2d        CMP        byte ptr [RDI],0x2d
        00103401 74 44           JZ         LAB_00103447
                             LAB_00103403                                    XREF[1]:     0010344b(j)  
        00103403 48 8d 35        LEA        RSI,[DAT_001073e1]                               = 72h    r
                 d7 3f 00 00
        0010340a e8 a1 ef        CALL       <EXTERNAL>::fopen                                FILE * fopen(char * __filename, 
                 ff ff
        0010340f 49 89 c5        MOV        R13,RAX
        00103412 48 85 c0        TEST       RAX,RAX
        00103415 74 5f           JZ         LAB_00103476
        00103417 4c 89 e6        MOV        RSI,R12
        0010341a 48 89 c7        MOV        RDI,RAX
        0010341d e8 fe fe        CALL       FUN_00103320                                     undefined FUN_00103320()
                 ff ff
        00103422 4c 89 ef        MOV        RDI,R13
        00103425 41 89 c4        MOV        R12D,EAX
        00103428 e8 73 ee        CALL       <EXTERNAL>::fclose                               int fclose(FILE * __stream)
                 ff ff
                             LAB_0010342d                                    XREF[1]:     00103479(j)  
        0010342d 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00103431 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0010343a 75 3f           JNZ        LAB_0010347b
        0010343c 5a              POP        RDX
        0010343d 44 89 e0        MOV        EAX,R12D
        00103440 59              POP        RCX
        00103441 41 5c           POP        R12
        00103443 41 5d           POP        R13
        00103445 5d              POP        RBP
        00103446 c3              RET
                             LAB_00103447                                    XREF[1]:     00103401(j)  
        00103447 80 7f 01 00     CMP        byte ptr [RDI + 0x1],0x0
        0010344b 75 b6           JNZ        LAB_00103403
        0010344d 48 8b 3d        MOV        RDI,qword ptr [stdin]
                 dc 6b 00 00
        00103454 48 85 ff        TEST       RDI,RDI
        00103457 74 1d           JZ         LAB_00103476
        00103459 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        0010345d 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103466 75 13           JNZ        LAB_0010347b
        00103468 41 58           POP        R8
        0010346a 41 59           POP        R9
        0010346c 41 5c           POP        R12
        0010346e 41 5d           POP        R13
        00103470 5d              POP        RBP
        00103471 e9 aa fe        JMP        FUN_00103320                                     undefined FUN_00103320()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00103476                                    XREF[2]:     00103415(j), 00103457(j)  
        00103476 45 31 e4        XOR        R12D,R12D
        00103479 eb b2           JMP        LAB_0010342d
                             LAB_0010347b                                    XREF[2]:     0010343a(j), 00103466(j)  
        0010347b e8 40 ee        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103480()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x40]:8 local_40                                XREF[2]:     001034a2(W), 
                                                                                                   00103546(R)  
             undefined8        Stack[-0x50]:8 local_50                                XREF[2]:     00103495(W), 
                                                                                                   001034ed(R)  
             undefined8        Stack[-0x58]:8 local_58                                XREF[3]:     00103491(W), 
                                                                                                   00103526(R), 
                                                                                                   0010353b(R)  
                             FUN_00103480                                    XREF[4]:     FUN_00102400:00102596(c), 
                                                                                          FUN_00102400:001027af(c), 
                                                                                          00107950, 00107c14(*)  
        00103480 55              PUSH       RBP
        00103481 48 89 e5        MOV        RBP,RSP
        00103484 41 57           PUSH       R15
        00103486 41 56           PUSH       R14
        00103488 41 55           PUSH       R13
        0010348a 41 54           PUSH       R12
        0010348c 53              PUSH       RBX
        0010348d 48 83 ec 28     SUB        RSP,0x28
        00103491 48 89 55 b0     MOV        qword ptr [RBP + local_58],RDX
        00103495 48 89 4d b8     MOV        qword ptr [RBP + local_50],RCX
        00103499 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001034a2 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        001034a6 31 c0           XOR        EAX,EAX
        001034a8 48 8d 05        LEA        RAX,[DAT_001073e4]                               = 2Dh    -
                 35 3f 00 00
        001034af 48 c7 02        MOV        qword ptr [RDX],0x0
                 00 00 00 00
        001034b6 48 89 01        MOV        qword ptr [RCX],RAX=>DAT_001073e4                = 2Dh    -
        001034b9 83 ff 02        CMP        EDI,0x2
        001034bc 7e 7d           JLE        LAB_0010353b
        001034be 41 89 fe        MOV        R14D,EDI
        001034c1 49 89 f5        MOV        R13,RSI
        001034c4 bb 02 00        MOV        EBX,0x2
                 00 00
        001034c9 eb 31           JMP        LAB_001034fc
        001034cb 0f              ??         0Fh
        001034cc 1f              ??         1Fh
        001034cd 44              ??         44h    D
        001034ce 00              ??         00h
        001034cf 00              ??         00h
                             LAB_001034d0                                    XREF[1]:     00103511(j)  
        001034d0 41 80 7c        CMP        byte ptr [R12 + 0x1],0x6f
                 24 01 6f
        001034d6 75 3b           JNZ        LAB_00103513
        001034d8 41 80 7c        CMP        byte ptr [R12 + 0x2],0x0
                 24 02 00
        001034de 75 33           JNZ        LAB_00103513
                             LAB_001034e0                                    XREF[1]:     00103524(j)  
        001034e0 83 c3 01        ADD        EBX,0x1
        001034e3 44 39 f3        CMP        EBX,R14D
        001034e6 7d 7c           JGE        LAB_00103564
        001034e8 4b 8b 44        MOV        RAX,qword ptr [R13 + R15*0x1 + 0x8]
                 3d 08
        001034ed 48 8b 4d b8     MOV        RCX,qword ptr [RBP + local_50]
        001034f1 83 c3 01        ADD        EBX,0x1
        001034f4 48 89 01        MOV        qword ptr [RCX],RAX
        001034f7 41 39 de        CMP        R14D,EBX
        001034fa 7e 3f           JLE        LAB_0010353b
                             LAB_001034fc                                    XREF[2]:     001034c9(j), 00103539(j)  
        001034fc 48 63 c3        MOVSXD     RAX,EBX
        001034ff 4d 8b 64        MOV        R12,qword ptr [R13 + RAX*0x8]
                 c5 00
        00103504 4c 8d 3c        LEA        R15,[RAX*0x8]
                 c5 00 00 
                 00 00
        0010350c 41 80 3c        CMP        byte ptr [R12],0x2d
                 24 2d
        00103511 74 bd           JZ         LAB_001034d0
                             LAB_00103513                                    XREF[2]:     001034d6(j), 001034de(j)  
        00103513 48 8d 35        LEA        RSI,[s_--output_001073e6]                        = "--output"
                 cc 3e 00 00
        0010351a 4c 89 e7        MOV        RDI,R12
        0010351d e8 1e ee        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00103522 85 c0           TEST       EAX,EAX
        00103524 74 ba           JZ         LAB_001034e0
        00103526 48 8b 45 b0     MOV        RAX,qword ptr [RBP + local_58]
        0010352a 48 83 38 00     CMP        qword ptr [RAX],0x0
        0010352e 75 34           JNZ        LAB_00103564
        00103530 83 c3 01        ADD        EBX,0x1
        00103533 4c 89 20        MOV        qword ptr [RAX],R12
        00103536 41 39 de        CMP        R14D,EBX
        00103539 7f c1           JG         LAB_001034fc
                             LAB_0010353b                                    XREF[2]:     001034bc(j), 001034fa(j)  
        0010353b 48 8b 45 b0     MOV        RAX,qword ptr [RBP + local_58]
        0010353f 48 83 38 00     CMP        qword ptr [RAX],0x0
        00103543 0f 95 c0        SETNZ      AL
                             LAB_00103546                                    XREF[1]:     00103566(j)  
        00103546 48 8b 55 c8     MOV        RDX,qword ptr [RBP + local_40]
        0010354a 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00103553 75 13           JNZ        LAB_00103568
        00103555 48 83 c4 28     ADD        RSP,0x28
        00103559 5b              POP        RBX
        0010355a 41 5c           POP        R12
        0010355c 41 5d           POP        R13
        0010355e 41 5e           POP        R14
        00103560 41 5f           POP        R15
        00103562 5d              POP        RBP
        00103563 c3              RET
                             LAB_00103564                                    XREF[2]:     001034e6(j), 0010352e(j)  
        00103564 31 c0           XOR        EAX,EAX
        00103566 eb de           JMP        LAB_00103546
                             LAB_00103568                                    XREF[1]:     00103553(j)  
        00103568 e8 53 ed        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        0010356d 0f              ??         0Fh
        0010356e 1f              ??         1Fh
        0010356f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103570()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00103587(W), 
                                                                                                   001035b2(R)  
                             FUN_00103570                                    XREF[5]:     FUN_00102400:0010252f(c), 
                                                                                          FUN_00102400:00102761(c), 
                                                                                          FUN_00102400:00102874(c), 
                                                                                          00107958, 00107c40(*)  
        00103570 55              PUSH       RBP
        00103571 48 89 f8        MOV        RAX,RDI
        00103574 45 31 c0        XOR        R8D,R8D
        00103577 48 89 e5        MOV        RBP,RSP
        0010357a 48 83 ec 10     SUB        RSP,0x10
        0010357e 64 48 8b        MOV        RDI,qword ptr FS:[0x28]
                 3c 25 28 
                 00 00 00
        00103587 48 89 7d f8     MOV        qword ptr [RBP + local_10],RDI
        0010358b 8b 38           MOV        EDI,dword ptr [RAX]
        0010358d 44 8d 4f ff     LEA        R9D,[RDI + -0x1]
        00103591 41 81 f9        CMP        R9D,0xffff
                 ff ff 00 00
        00103598 77 18           JA         LAB_001035b2
        0010359a 44 8d 4f 04     LEA        R9D,[RDI + 0x4]
        0010359e 49 39 f1        CMP        R9,RSI
        001035a1 77 0f           JA         LAB_001035b2
        001035a3 48 83 c0 04     ADD        RAX,0x4
        001035a7 89 39           MOV        dword ptr [RCX],EDI
        001035a9 41 b8 01        MOV        R8D,0x1
                 00 00 00
        001035af 48 89 02        MOV        qword ptr [RDX],RAX
                             LAB_001035b2                                    XREF[2]:     00103598(j), 001035a1(j)  
        001035b2 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        001035b6 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001035bf 75 05           JNZ        LAB_001035c6
        001035c1 c9              LEAVE
        001035c2 44 89 c0        MOV        EAX,R8D
        001035c5 c3              RET
                             LAB_001035c6                                    XREF[1]:     001035bf(j)  
        001035c6 e8 f5 ec        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001035cb 0f              ??         0Fh
        001035cc 1f              ??         1Fh
        001035cd 44              ??         44h    D
        001035ce 00              ??         00h
        001035cf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_001035d0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x40]:8 local_40                                XREF[2]:     001035ea(W), 
                                                                                                   00103642(R)  
                             FUN_001035d0                                    XREF[5]:     FUN_00104010:0010420e(c), 
                                                                                          FUN_00104010:00104d20(c), 
                                                                                          FUN_00104010:00105175(c), 
                                                                                          00107960, 00107c64(*)  
        001035d0 55              PUSH       RBP
        001035d1 48 89 e5        MOV        RBP,RSP
        001035d4 41 57           PUSH       R15
        001035d6 41 56           PUSH       R14
        001035d8 41 55           PUSH       R13
        001035da 41 54           PUSH       R12
        001035dc 53              PUSH       RBX
        001035dd 48 83 ec 18     SUB        RSP,0x18
        001035e1 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001035ea 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        001035ee 31 c0           XOR        EAX,EAX
        001035f0 48 85 f6        TEST       RSI,RSI
        001035f3 74 4b           JZ         LAB_00103640
        001035f5 49 89 f4        MOV        R12,RSI
        001035f8 49 89 d5        MOV        R13,RDX
        001035fb 49 89 ce        MOV        R14,RCX
        001035fe 48 89 fb        MOV        RBX,RDI
        00103601 45 31 ff        XOR        R15D,R15D
        00103604 eb 17           JMP        LAB_0010361d
        00103606 66              ??         66h    f
        00103607 2e              ??         2Eh    .
        00103608 0f              ??         0Fh
        00103609 1f              ??         1Fh
        0010360a 84              ??         84h
        0010360b 00              ??         00h
        0010360c 00              ??         00h
        0010360d 00              ??         00h
        0010360e 00              ??         00h
        0010360f 00              ??         00h
                             LAB_00103610                                    XREF[1]:     0010362a(j)  
        00103610 49 83 c7 01     ADD        R15,0x1
        00103614 48 83 c3 10     ADD        RBX,0x10
        00103618 4d 39 e7        CMP        R15,R12
        0010361b 74 23           JZ         LAB_00103640
                             LAB_0010361d                                    XREF[1]:     00103604(j)  
        0010361d 48 8b 3b        MOV        RDI,qword ptr [RBX]
        00103620 4c 89 ee        MOV        RSI,R13
        00103623 e8 18 ed        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00103628 85 c0           TEST       EAX,EAX
        0010362a 75 e4           JNZ        LAB_00103610
        0010362c 48 8b 43 08     MOV        RAX,qword ptr [RBX + 0x8]
        00103630 49 89 06        MOV        qword ptr [R14],RAX
        00103633 b8 01 00        MOV        EAX,0x1
                 00 00
        00103638 eb 08           JMP        LAB_00103642
        0010363a 66              ??         66h    f
        0010363b 0f              ??         0Fh
        0010363c 1f              ??         1Fh
        0010363d 44              ??         44h    D
        0010363e 00              ??         00h
        0010363f 00              ??         00h
                             LAB_00103640                                    XREF[2]:     001035f3(j), 0010361b(j)  
        00103640 31 c0           XOR        EAX,EAX
                             LAB_00103642                                    XREF[1]:     00103638(j)  
        00103642 48 8b 55 c8     MOV        RDX,qword ptr [RBP + local_40]
        00103646 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        0010364f 75 0f           JNZ        LAB_00103660
        00103651 48 83 c4 18     ADD        RSP,0x18
        00103655 5b              POP        RBX
        00103656 41 5c           POP        R12
        00103658 41 5d           POP        R13
        0010365a 41 5e           POP        R14
        0010365c 41 5f           POP        R15
        0010365e 5d              POP        RBP
        0010365f c3              RET
                             LAB_00103660                                    XREF[1]:     0010364f(j)  
        00103660 e8 5b ec        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103665 66              ??         66h    f
        00103666 66              ??         66h    f
        00103667 2e              ??         2Eh    .
        00103668 0f              ??         0Fh
        00103669 1f              ??         1Fh
        0010366a 84              ??         84h
        0010366b 00              ??         00h
        0010366c 00              ??         00h
        0010366d 00              ??         00h
        0010366e 00              ??         00h
        0010366f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103670()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     0010368c(W), 
                                                                                                   001036d7(R)  
             undefined8        Stack[-0x38]:8 local_38                                XREF[3]:     00103699(*), 
                                                                                                   001036a9(W), 
                                                                                                   001036bf(R)  
                             FUN_00103670                                    XREF[6]:     FUN_00103de0:00103e7d(c), 
                                                                                          FUN_00104010:001048c1(c), 
                                                                                          FUN_00104010:00104b90(c), 
                                                                                          FUN_00104010:00105114(c), 
                                                                                          00107968, 00107c90(*)  
        00103670 55              PUSH       RBP
        00103671 48 89 e5        MOV        RBP,RSP
        00103674 41 55           PUSH       R13
        00103676 49 89 f5        MOV        R13,RSI
        00103679 41 54           PUSH       R12
        0010367b 49 89 fc        MOV        R12,RDI
        0010367e 53              PUSH       RBX
        0010367f 48 83 ec 18     SUB        RSP,0x18
        00103683 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0010368c 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        00103690 31 c0           XOR        EAX,EAX
        00103692 e8 b9 eb        CALL       <EXTERNAL>::__errno_location                     int * __errno_location(void)
                 ff ff
        00103697 31 d2           XOR        EDX,EDX
        00103699 48 8d 75 d0     LEA        RSI=>local_38,[RBP + -0x30]
        0010369d 4c 89 e7        MOV        RDI,R12
        001036a0 c7 00 00        MOV        dword ptr [RAX],0x0
                 00 00 00
        001036a6 48 89 c3        MOV        RBX,RAX
        001036a9 48 c7 45        MOV        qword ptr [RBP + local_38],0x0
                 d0 00 00 
                 00 00
        001036b1 e8 6a ec        CALL       <EXTERNAL>::strtoull                             ulonglong strtoull(char * __nptr
                 ff ff
        001036b6 8b 13           MOV        EDX,dword ptr [RBX]
        001036b8 45 31 c0        XOR        R8D,R8D
        001036bb 85 d2           TEST       EDX,EDX
        001036bd 75 18           JNZ        LAB_001036d7
        001036bf 48 8b 55 d0     MOV        RDX,qword ptr [RBP + local_38]
        001036c3 48 85 d2        TEST       RDX,RDX
        001036c6 74 0f           JZ         LAB_001036d7
        001036c8 80 3a 00        CMP        byte ptr [RDX],0x0
        001036cb 75 0a           JNZ        LAB_001036d7
        001036cd 49 89 45 00     MOV        qword ptr [R13],RAX
        001036d1 41 b8 01        MOV        R8D,0x1
                 00 00 00
                             LAB_001036d7                                    XREF[3]:     001036bd(j), 001036c6(j), 
                                                                                          001036cb(j)  
        001036d7 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        001036db 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001036e4 75 0e           JNZ        LAB_001036f4
        001036e6 48 83 c4 18     ADD        RSP,0x18
        001036ea 44 89 c0        MOV        EAX,R8D
        001036ed 5b              POP        RBX
        001036ee 41 5c           POP        R12
        001036f0 41 5d           POP        R13
        001036f2 5d              POP        RBP
        001036f3 c3              RET
                             LAB_001036f4                                    XREF[1]:     001036e4(j)  
        001036f4 e8 c7 eb        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001036f9 0f              ??         0Fh
        001036fa 1f              ??         1Fh
        001036fb 80              ??         80h
        001036fc 00              ??         00h
        001036fd 00              ??         00h
        001036fe 00              ??         00h
        001036ff 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103700()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     0010371b(W), 
                                                                                                   001037c0(R)  
             undefined8        Stack[-0x48]:8 local_48                                XREF[7]:     00103740(*), 
                                                                                                   00103744(*), 
                                                                                                   0010377b(*), 
                                                                                                   00103784(*), 
                                                                                                   001037b9(R), 
                                                                                                   001037e4(*), 
                                                                                                   001037e4(R)  
             undefined         Stack[-0x49]:1 local_49                                XREF[2]:     0010379d(*), 
                                                                                                   001037a9(W)  
                             FUN_00103700                                    XREF[4]:     FUN_00102400:001025bc(c), 
                                                                                          FUN_00102400:001026e3(c), 
                                                                                          00107970, 00107cbc(*)  
        00103700 55              PUSH       RBP
        00103701 48 89 e5        MOV        RBP,RSP
        00103704 41 56           PUSH       R14
        00103706 41 55           PUSH       R13
        00103708 41 54           PUSH       R12
        0010370a 53              PUSH       RBX
        0010370b 48 89 f3        MOV        RBX,RSI
        0010370e 48 83 ec 30     SUB        RSP,0x30
        00103712 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0010371b 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        0010371f 31 c0           XOR        EAX,EAX
        00103721 80 3f 2d        CMP        byte ptr [RDI],0x2d
        00103724 74 41           JZ         LAB_00103767
                             LAB_00103726                                    XREF[1]:     0010376d(j)  
        00103726 48 8d 35        LEA        RSI,[DAT_001073e1]                               = 72h    r
                 b4 3c 00 00
        0010372d e8 7e ec        CALL       <EXTERNAL>::fopen                                FILE * fopen(char * __filename, 
                 ff ff
        00103732 49 89 c6        MOV        R14,RAX
        00103735 48 85 c0        TEST       RAX,RAX
        00103738 0f 84 a1        JZ         LAB_001037df
                 00 00 00
        0010373e 31 c0           XOR        EAX,EAX
        00103740 48 8d 7d c0     LEA        RDI=>local_48,[RBP + -0x40]
        00103744 4c 8d 6d c0     LEA        R13=>local_48,[RBP + -0x40]
        00103748 b9 06 00        MOV        ECX,0x6
                 00 00
        0010374d f3 ab           STOSD.REP  RDI
        0010374f 4c 89 ee        MOV        RSI,R13
        00103752 4c 89 f7        MOV        RDI,R14
        00103755 e8 c6 fb        CALL       FUN_00103320                                     undefined FUN_00103320()
                 ff ff
        0010375a 4c 89 f7        MOV        RDI,R14
        0010375d 41 89 c4        MOV        R12D,EAX
        00103760 e8 3b eb        CALL       <EXTERNAL>::fclose                               int fclose(FILE * __stream)
                 ff ff
        00103765 eb 31           JMP        LAB_00103798
                             LAB_00103767                                    XREF[1]:     00103724(j)  
        00103767 0f b6 47 01     MOVZX      EAX,byte ptr [RDI + 0x1]
        0010376b 85 c0           TEST       EAX,EAX
        0010376d 75 b7           JNZ        LAB_00103726
        0010376f 4c 8b 05        MOV        R8,qword ptr [stdin]
                 ba 68 00 00
        00103776 4d 85 c0        TEST       R8,R8
        00103779 74 64           JZ         LAB_001037df
        0010377b 48 8d 7d c0     LEA        RDI=>local_48,[RBP + -0x40]
        0010377f b9 06 00        MOV        ECX,0x6
                 00 00
        00103784 4c 8d 6d c0     LEA        R13=>local_48,[RBP + -0x40]
        00103788 f3 ab           STOSD.REP  RDI
        0010378a 4c 89 ee        MOV        RSI,R13
        0010378d 4c 89 c7        MOV        RDI,R8
        00103790 e8 8b fb        CALL       FUN_00103320                                     undefined FUN_00103320()
                 ff ff
        00103795 41 89 c4        MOV        R12D,EAX
                             LAB_00103798                                    XREF[1]:     00103765(j)  
        00103798 45 84 e4        TEST       R12B,R12B
        0010379b 74 47           JZ         LAB_001037e4
        0010379d 48 8d 75 bf     LEA        RSI=>local_49,[RBP + -0x41]
        001037a1 ba 01 00        MOV        EDX,0x1
                 00 00
        001037a6 4c 89 ef        MOV        RDI,R13
        001037a9 c6 45 bf 00     MOV        byte ptr [RBP + local_49],0x0
        001037ad e8 9e fa        CALL       FUN_00103250                                     undefined FUN_00103250()
                 ff ff
        001037b2 41 89 c4        MOV        R12D,EAX
        001037b5 84 c0           TEST       AL,AL
        001037b7 74 2b           JZ         LAB_001037e4
        001037b9 48 8b 45 c0     MOV        RAX,qword ptr [RBP + local_48]
        001037bd 48 89 03        MOV        qword ptr [RBX],RAX
                             LAB_001037c0                                    XREF[2]:     001037e2(j), 001037ed(j)  
        001037c0 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        001037c4 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001037cd 75 20           JNZ        LAB_001037ef
        001037cf 48 83 c4 30     ADD        RSP,0x30
        001037d3 44 89 e0        MOV        EAX,R12D
        001037d6 5b              POP        RBX
        001037d7 41 5c           POP        R12
        001037d9 41 5d           POP        R13
        001037db 41 5e           POP        R14
        001037dd 5d              POP        RBP
        001037de c3              RET
                             LAB_001037df                                    XREF[2]:     00103738(j), 00103779(j)  
        001037df 45 31 e4        XOR        R12D,R12D
        001037e2 eb dc           JMP        LAB_001037c0
                             LAB_001037e4                                    XREF[2]:     0010379b(j), 001037b7(j)  
        001037e4 48 8b 7d c0     MOV        RDI=>local_48,qword ptr [RBP + local_48]
        001037e8 e8 43 ea        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001037ed eb d1           JMP        LAB_001037c0
                             LAB_001037ef                                    XREF[1]:     001037cd(j)  
        001037ef e8 cc ea        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001037f4 66              ??         66h    f
        001037f5 66              ??         66h    f
        001037f6 2e              ??         2Eh    .
        001037f7 0f              ??         0Fh
        001037f8 1f              ??         1Fh
        001037f9 84              ??         84h
        001037fa 00              ??         00h
        001037fb 00              ??         00h
        001037fc 00              ??         00h
        001037fd 00              ??         00h
        001037fe 00              ??         00h
        001037ff 90              ??         90h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103800()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     0010381c(W), 
                                                                                                   00103867(R)  
             undefined8        Stack[-0x38]:8 local_38                                XREF[3]:     00103829(*), 
                                                                                                   00103839(W), 
                                                                                                   0010384f(R)  
                             FUN_00103800                                    XREF[7]:     FUN_00104010:0010483f(c), 
                                                                                          FUN_00104010:00104af1(c), 
                                                                                          FUN_00104010:00104c43(c), 
                                                                                          FUN_00104010:00104f23(c), 
                                                                                          FUN_00104010:00105076(c), 
                                                                                          00107978, 00107ce8(*)  
        00103800 55              PUSH       RBP
        00103801 48 89 e5        MOV        RBP,RSP
        00103804 41 55           PUSH       R13
        00103806 49 89 f5        MOV        R13,RSI
        00103809 41 54           PUSH       R12
        0010380b 49 89 fc        MOV        R12,RDI
        0010380e 53              PUSH       RBX
        0010380f 48 83 ec 18     SUB        RSP,0x18
        00103813 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0010381c 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        00103820 31 c0           XOR        EAX,EAX
        00103822 e8 29 ea        CALL       <EXTERNAL>::__errno_location                     int * __errno_location(void)
                 ff ff
        00103827 31 d2           XOR        EDX,EDX
        00103829 48 8d 75 d0     LEA        RSI=>local_38,[RBP + -0x30]
        0010382d 4c 89 e7        MOV        RDI,R12
        00103830 c7 00 00        MOV        dword ptr [RAX],0x0
                 00 00 00
        00103836 48 89 c3        MOV        RBX,RAX
        00103839 48 c7 45        MOV        qword ptr [RBP + local_38],0x0
                 d0 00 00 
                 00 00
        00103841 e8 0a eb        CALL       <EXTERNAL>::strtoll                              longlong strtoll(char * __nptr, 
                 ff ff
        00103846 8b 13           MOV        EDX,dword ptr [RBX]
        00103848 45 31 c0        XOR        R8D,R8D
        0010384b 85 d2           TEST       EDX,EDX
        0010384d 75 18           JNZ        LAB_00103867
        0010384f 48 8b 55 d0     MOV        RDX,qword ptr [RBP + local_38]
        00103853 48 85 d2        TEST       RDX,RDX
        00103856 74 0f           JZ         LAB_00103867
        00103858 80 3a 00        CMP        byte ptr [RDX],0x0
        0010385b 75 0a           JNZ        LAB_00103867
        0010385d 49 89 45 00     MOV        qword ptr [R13],RAX
        00103861 41 b8 01        MOV        R8D,0x1
                 00 00 00
                             LAB_00103867                                    XREF[3]:     0010384d(j), 00103856(j), 
                                                                                          0010385b(j)  
        00103867 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        0010386b 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103874 75 0e           JNZ        LAB_00103884
        00103876 48 83 c4 18     ADD        RSP,0x18
        0010387a 44 89 c0        MOV        EAX,R8D
        0010387d 5b              POP        RBX
        0010387e 41 5c           POP        R12
        00103880 41 5d           POP        R13
        00103882 5d              POP        RBP
        00103883 c3              RET
                             LAB_00103884                                    XREF[1]:     00103874(j)  
        00103884 e8 37 ea        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103889 0f              ??         0Fh
        0010388a 1f              ??         1Fh
        0010388b 80              ??         80h
        0010388c 00              ??         00h
        0010388d 00              ??         00h
        0010388e 00              ??         00h
        0010388f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103890()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     001038a6(W), 
                                                                                                   001038f4(R)  
                             FUN_00103890                                    XREF[4]:     FUN_00102400:00102cc6(c), 
                                                                                          FUN_00105330:0010596d(c), 
                                                                                          00107980, 00107d14(*)  
        00103890 55              PUSH       RBP
        00103891 48 89 e5        MOV        RBP,RSP
        00103894 41 55           PUSH       R13
        00103896 41 54           PUSH       R12
        00103898 53              PUSH       RBX
        00103899 48 83 ec 18     SUB        RSP,0x18
        0010389d 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001038a6 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        001038aa 31 c0           XOR        EAX,EAX
        001038ac 48 85 f6        TEST       RSI,RSI
        001038af 74 2a           JZ         LAB_001038db
        001038b1 49 89 fd        MOV        R13,RDI
        001038b4 49 89 f4        MOV        R12,RSI
        001038b7 31 db           XOR        EBX,EBX
                             LAB_001038b9                                    XREF[1]:     001038d9(j)  
        001038b9 4c 89 e2        MOV        RDX,R12
        001038bc 49 8d 74        LEA        RSI,[R13 + RBX*0x1]
                 1d 00
        001038c1 bf 01 00        MOV        EDI,0x1
                 00 00
        001038c6 48 29 da        SUB        RDX,RBX
        001038c9 e8 c2 e9        CALL       <EXTERNAL>::write                                ssize_t write(int __fd, void * _
                 ff ff
        001038ce 48 85 c0        TEST       RAX,RAX
        001038d1 78 15           JS         LAB_001038e8
        001038d3 48 01 c3        ADD        RBX,RAX
                             LAB_001038d6                                    XREF[1]:     001038f0(j)  
        001038d6 49 39 dc        CMP        R12,RBX
        001038d9 77 de           JA         LAB_001038b9
                             LAB_001038db                                    XREF[1]:     001038af(j)  
        001038db b8 01 00        MOV        EAX,0x1
                 00 00
        001038e0 eb 12           JMP        LAB_001038f4
        001038e2 66              ??         66h    f
        001038e3 0f              ??         0Fh
        001038e4 1f              ??         1Fh
        001038e5 44              ??         44h    D
        001038e6 00              ??         00h
        001038e7 00              ??         00h
                             LAB_001038e8                                    XREF[1]:     001038d1(j)  
        001038e8 e8 63 e9        CALL       <EXTERNAL>::__errno_location                     int * __errno_location(void)
                 ff ff
        001038ed 83 38 04        CMP        dword ptr [RAX],0x4
        001038f0 74 e4           JZ         LAB_001038d6
        001038f2 31 c0           XOR        EAX,EAX
                             LAB_001038f4                                    XREF[1]:     001038e0(j)  
        001038f4 48 8b 55 d8     MOV        RDX,qword ptr [RBP + local_30]
        001038f8 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00103901 75 0b           JNZ        LAB_0010390e
        00103903 48 83 c4 18     ADD        RSP,0x18
        00103907 5b              POP        RBX
        00103908 41 5c           POP        R12
        0010390a 41 5d           POP        R13
        0010390c 5d              POP        RBP
        0010390d c3              RET
                             LAB_0010390e                                    XREF[1]:     00103901(j)  
        0010390e e8 ad e9        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103913 66              ??         66h    f
        00103914 66              ??         66h    f
        00103915 2e              ??         2Eh    .
        00103916 0f              ??         0Fh
        00103917 1f              ??         1Fh
        00103918 84              ??         84h
        00103919 00              ??         00h
        0010391a 00              ??         00h
        0010391b 00              ??         00h
        0010391c 00              ??         00h
        0010391d 00              ??         00h
        0010391e 66              ??         66h    f
        0010391f 90              ??         90h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103920()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[2]:     00103936(W), 
                                                                                                   00103984(R)  
                             FUN_00103920                                    XREF[6]:     FUN_00102400:00102a0e(c), 
                                                                                          FUN_00102400:00102a4e(c), 
                                                                                          FUN_00105330:00105ac5(c), 
                                                                                          FUN_00105330:00105f38(c), 
                                                                                          00107988, 00107d3c(*)  
        00103920 55              PUSH       RBP
        00103921 48 89 e5        MOV        RBP,RSP
        00103924 41 55           PUSH       R13
        00103926 41 54           PUSH       R12
        00103928 53              PUSH       RBX
        00103929 48 83 ec 18     SUB        RSP,0x18
        0010392d 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103936 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        0010393a 31 c0           XOR        EAX,EAX
        0010393c 48 85 f6        TEST       RSI,RSI
        0010393f 74 29           JZ         LAB_0010396a
        00103941 49 89 fd        MOV        R13,RDI
        00103944 49 89 f4        MOV        R12,RSI
        00103947 31 db           XOR        EBX,EBX
                             LAB_00103949                                    XREF[1]:     00103968(j)  
        00103949 4c 89 e2        MOV        RDX,R12
        0010394c 31 ff           XOR        EDI,EDI
        0010394e 49 8d 74        LEA        RSI,[R13 + RBX*0x1]
                 1d 00
        00103953 48 29 da        SUB        RDX,RBX
        00103956 e8 a5 e9        CALL       <EXTERNAL>::read                                 ssize_t read(int __fd, void * __
                 ff ff
        0010395b 48 85 c0        TEST       RAX,RAX
        0010395e 78 18           JS         LAB_00103978
        00103960 74 20           JZ         LAB_00103982
        00103962 48 01 c3        ADD        RBX,RAX
                             LAB_00103965                                    XREF[1]:     00103980(j)  
        00103965 49 39 dc        CMP        R12,RBX
        00103968 77 df           JA         LAB_00103949
                             LAB_0010396a                                    XREF[1]:     0010393f(j)  
        0010396a b8 01 00        MOV        EAX,0x1
                 00 00
        0010396f eb 13           JMP        LAB_00103984
        00103971 0f              ??         0Fh
        00103972 1f              ??         1Fh
        00103973 80              ??         80h
        00103974 00              ??         00h
        00103975 00              ??         00h
        00103976 00              ??         00h
        00103977 00              ??         00h
                             LAB_00103978                                    XREF[1]:     0010395e(j)  
        00103978 e8 d3 e8        CALL       <EXTERNAL>::__errno_location                     int * __errno_location(void)
                 ff ff
        0010397d 83 38 04        CMP        dword ptr [RAX],0x4
        00103980 74 e3           JZ         LAB_00103965
                             LAB_00103982                                    XREF[1]:     00103960(j)  
        00103982 31 c0           XOR        EAX,EAX
                             LAB_00103984                                    XREF[1]:     0010396f(j)  
        00103984 48 8b 55 d8     MOV        RDX,qword ptr [RBP + local_30]
        00103988 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00103991 75 0b           JNZ        LAB_0010399e
        00103993 48 83 c4 18     ADD        RSP,0x18
        00103997 5b              POP        RBX
        00103998 41 5c           POP        R12
        0010399a 41 5d           POP        R13
        0010399c 5d              POP        RBP
        0010399d c3              RET
                             LAB_0010399e                                    XREF[1]:     00103991(j)  
        0010399e e8 1d e9        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001039a3 66              ??         66h    f
        001039a4 66              ??         66h    f
        001039a5 2e              ??         2Eh    .
        001039a6 0f              ??         0Fh
        001039a7 1f              ??         1Fh
        001039a8 84              ??         84h
        001039a9 00              ??         00h
        001039aa 00              ??         00h
        001039ab 00              ??         00h
        001039ac 00              ??         00h
        001039ad 00              ??         00h
        001039ae 66              ??         66h    f
        001039af 90              ??         90h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             noreturn undefined FUN_001039b0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     001039d5(W)  
                             FUN_001039b0                                    XREF[20]:    FUN_001039f0:00103ad6(c), 
                                                                                          FUN_00103ae0:00103bbb(c), 
                                                                                          FUN_00103d10:00103dcf(c), 
                                                                                          FUN_00103eb0:00103f1d(c), 
                                                                                          FUN_00103eb0:00103f43(c), 
                                                                                          FUN_00103f50:00103fc8(c), 
                                                                                          FUN_00103f50:00104003(c), 
                                                                                          FUN_00105330:0010590a(c), 
                                                                                          FUN_00105330:00105981(c), 
                                                                                          FUN_00105330:00105ad9(c), 
                                                                                          FUN_00105330:00105c2d(c), 
                                                                                          FUN_00105330:00105f9d(c), 
                                                                                          FUN_00105330:00105fa9(c), 
                                                                                          FUN_00105330:00105fc3(c), 
                                                                                          FUN_00105330:00105fcf(c), 
                                                                                          FUN_00105330:00105fdb(c), 
                                                                                          FUN_00105330:00105fe7(c), 
                                                                                          FUN_00105330:00105ff3(c), 
                                                                                          FUN_00105330:00105fff(c), 
                                                                                          00107990, [more]
        001039b0 55              PUSH       RBP
        001039b1 48 89 f9        MOV        RCX,RDI
        001039b4 48 8d 15        LEA        RDX,[s_trap:_%s_001073ef]                        = "trap: %s\n"
                 34 3a 00 00
        001039bb bf 02 00        MOV        EDI,0x2
                 00 00
        001039c0 be 01 00        MOV        ESI,0x1
                 00 00
        001039c5 48 89 e5        MOV        RBP,RSP
        001039c8 48 83 ec 10     SUB        RSP,0x10
        001039cc 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001039d5 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        001039d9 31 c0           XOR        EAX,EAX
        001039db e8 e0 e9        CALL       <EXTERNAL>::__dprintf_chk                        undefined __dprintf_chk()
                 ff ff
        001039e0 bf 01 00        MOV        EDI,0x1
                 00 00
        001039e5 e8 76 e8        CALL       <EXTERNAL>::_exit                                void _exit(int __status)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        001039ea 66              ??         66h    f
        001039eb 0f              ??         0Fh
        001039ec 1f              ??         1Fh
        001039ed 44              ??         44h    D
        001039ee 00              ??         00h
        001039ef 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_001039f0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x30]:8 local_30                                XREF[3]:     00103a06(W), 
                                                                                                   00103a41(R), 
                                                                                                   00103aa4(R)  
                             FUN_001039f0                                    XREF[3]:     FUN_00103bd0:00103cf7(c), 
                                                                                          00107998, 00107d80(*)  
        001039f0 55              PUSH       RBP
        001039f1 48 89 e5        MOV        RBP,RSP
        001039f4 41 55           PUSH       R13
        001039f6 41 54           PUSH       R12
        001039f8 53              PUSH       RBX
        001039f9 48 83 ec 18     SUB        RSP,0x18
        001039fd 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103a06 48 89 45 d8     MOV        qword ptr [RBP + local_30],RAX
        00103a0a 31 c0           XOR        EAX,EAX
        00103a0c 48 85 f6        TEST       RSI,RSI
        00103a0f 0f 84 8f        JZ         LAB_00103aa4
                 00 00 00
        00103a15 8b 0e           MOV        ECX,dword ptr [RSI]
        00103a17 49 89 f4        MOV        R12,RSI
        00103a1a 49 89 fd        MOV        R13,RDI
        00103a1d ba 10 00        MOV        EDX,0x10
                 00 00
        00103a22 48 8d 35        LEA        RSI,[DAT_001078a0]                               = 10h
                 77 3e 00 00
        00103a29 eb 08           JMP        LAB_00103a33
        00103a2b 0f              ??         0Fh
        00103a2c 1f              ??         1Fh
        00103a2d 44              ??         44h    D
        00103a2e 00              ??         00h
        00103a2f 00              ??         00h
                             LAB_00103a30                                    XREF[1]:     00103a3f(j)  
        00103a30 8b 14 86        MOV        EDX,dword ptr [RSI + RAX*0x4]=>DAT_001078a4      = 00000020h
                             LAB_00103a33                                    XREF[1]:     00103a29(j)  
        00103a33 39 d1           CMP        ECX,EDX
        00103a35 74 39           JZ         LAB_00103a70
        00103a37 48 83 c0 01     ADD        RAX,0x1
        00103a3b 48 83 f8 09     CMP        RAX,0x9
        00103a3f 75 ef           JNZ        LAB_00103a30
        00103a41 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        00103a45 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103a4e 0f 85 87        JNZ        LAB_00103adb
                 00 00 00
        00103a54 48 83 c4 18     ADD        RSP,0x18
        00103a58 4c 89 e7        MOV        RDI,R12
        00103a5b 5b              POP        RBX
        00103a5c 41 5c           POP        R12
        00103a5e 41 5d           POP        R13
        00103a60 5d              POP        RBP
        00103a61 e9 ca e7        JMP        <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103a66 66              ??         66h    f
        00103a67 2e              ??         2Eh    .
        00103a68 0f              ??         0Fh
        00103a69 1f              ??         1Fh
        00103a6a 84              ??         84h
        00103a6b 00              ??         00h
        00103a6c 00              ??         00h
        00103a6d 00              ??         00h
        00103a6e 00              ??         00h
        00103a6f 00              ??         00h
                             LAB_00103a70                                    XREF[1]:     00103a35(j)  
        00103a70 89 c3           MOV        EBX,EAX
        00103a72 49 8b 85        MOV        RAX,qword ptr [R13 + 0x10298]
                 98 02 01 00
        00103a79 48 85 c0        TEST       RAX,RAX
        00103a7c 74 42           JZ         LAB_00103ac0
        00103a7e 48 8b 50 08     MOV        RDX,qword ptr [RAX + 0x8]
        00103a82 49 89 95        MOV        qword ptr [R13 + 0x10298],RDX
                 98 02 01 00
                             LAB_00103a89                                    XREF[1]:     00103acd(j)  
        00103a89 48 63 d3        MOVSXD     RDX,EBX
        00103a8c 4c 89 20        MOV        qword ptr [RAX],R12
        00103a8f 48 81 c2        ADD        RDX,0x2048
                 48 20 00 00
        00103a96 49 8b 4c        MOV        RCX,qword ptr [R13 + RDX*0x8 + 0x8]
                 d5 08
        00103a9b 48 89 48 08     MOV        qword ptr [RAX + 0x8],RCX
        00103a9f 49 89 44        MOV        qword ptr [R13 + RDX*0x8 + 0x8],RAX
                 d5 08
                             LAB_00103aa4                                    XREF[1]:     00103a0f(j)  
        00103aa4 48 8b 45 d8     MOV        RAX,qword ptr [RBP + local_30]
        00103aa8 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103ab1 75 28           JNZ        LAB_00103adb
        00103ab3 48 83 c4 18     ADD        RSP,0x18
        00103ab7 5b              POP        RBX
        00103ab8 41 5c           POP        R12
        00103aba 41 5d           POP        R13
        00103abc 5d              POP        RBP
        00103abd c3              RET
        00103abe 66              ??         66h    f
        00103abf 90              ??         90h
                             LAB_00103ac0                                    XREF[1]:     00103a7c(j)  
        00103ac0 bf 10 00        MOV        EDI,0x10
                 00 00
        00103ac5 e8 a6 e8        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        00103aca 48 85 c0        TEST       RAX,RAX
        00103acd 75 ba           JNZ        LAB_00103a89
        00103acf 48 8d 3d        LEA        RDI,[DAT_001073f9]                               = 6Fh    o
                 23 39 00 00
        00103ad6 e8 d5 fe        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00103adb                                    XREF[2]:     00103a4e(j), 00103ab1(j)  
        00103adb e8 e0 e7        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103ae0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     00103b90(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00103b00(W), 
                                                                                                   00103b81(R)  
                             FUN_00103ae0                                    XREF[4]:     FUN_00105330:0010588f(c), 
                                                                                          FUN_00105330:00105b0d(c), 
                                                                                          001079a0, 00107db0(*)  
        00103ae0 55              PUSH       RBP
        00103ae1 ba 10 00        MOV        EDX,0x10
                 00 00
        00103ae6 48 8d 0d        LEA        RCX,[DAT_001078a0]                               = 10h
                 b3 3d 00 00
        00103aed 48 89 e5        MOV        RBP,RSP
        00103af0 53              PUSH       RBX
        00103af1 89 f3           MOV        EBX,ESI
        00103af3 48 83 ec 18     SUB        RSP,0x18
        00103af7 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103b00 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        00103b04 31 c0           XOR        EAX,EAX
        00103b06 eb 0b           JMP        LAB_00103b13
        00103b08 0f              ??         0Fh
        00103b09 1f              ??         1Fh
        00103b0a 84              ??         84h
        00103b0b 00              ??         00h
        00103b0c 00              ??         00h
        00103b0d 00              ??         00h
        00103b0e 00              ??         00h
        00103b0f 00              ??         00h
                             LAB_00103b10                                    XREF[1]:     00103b1f(j)  
        00103b10 8b 14 81        MOV        EDX,dword ptr [RCX + RAX*0x4]=>DAT_001078a4      = 00000020h
                             LAB_00103b13                                    XREF[1]:     00103b06(j)  
        00103b13 39 d3           CMP        EBX,EDX
        00103b15 76 29           JBE        LAB_00103b40
        00103b17 48 83 c0 01     ADD        RAX,0x1
        00103b1b 48 83 f8 09     CMP        RAX,0x9
        00103b1f 75 ef           JNZ        LAB_00103b10
        00103b21 8d 7b 08        LEA        EDI,[RBX + 0x8]
        00103b24 e8 47 e8        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        00103b29 48 85 c0        TEST       RAX,RAX
        00103b2c 0f 84 82        JZ         LAB_00103bb4
                 00 00 00
                             LAB_00103b32                                    XREF[1]:     00103bae(j)  
        00103b32 89 18           MOV        dword ptr [RAX],EBX
        00103b34 c7 40 04        MOV        dword ptr [RAX + 0x4],0x0
                 00 00 00 00
        00103b3b eb 44           JMP        LAB_00103b81
        00103b3d 0f              ??         0Fh
        00103b3e 1f              ??         1Fh
        00103b3f 00              ??         00h
                             LAB_00103b40                                    XREF[1]:     00103b15(j)  
        00103b40 48 98           CDQE
        00103b42 48 8d 15        LEA        RDX,[DAT_001078a0]                               = 10h
                 57 3d 00 00
        00103b49 8b 1c 82        MOV        EBX,dword ptr [RDX + RAX*0x4]=>DAT_001078a0      = 10h
        00103b4c 48 05 48        ADD        RAX,0x2048
                 20 00 00
        00103b52 48 8b 54        MOV        RDX,qword ptr [RDI + RAX*0x8 + 0x8]
                 c7 08
        00103b57 48 85 d2        TEST       RDX,RDX
        00103b5a 74 44           JZ         LAB_00103ba0
        00103b5c 48 8b 4a 08     MOV        RCX,qword ptr [RDX + 0x8]
        00103b60 48 89 4c        MOV        qword ptr [RDI + RAX*0x8 + 0x8],RCX
                 c7 08
        00103b65 48 8b 8f        MOV        RCX,qword ptr [RDI + 0x10298]
                 98 02 01 00
        00103b6c 48 8b 02        MOV        RAX,qword ptr [RDX]
        00103b6f 48 c7 02        MOV        qword ptr [RDX],0x0
                 00 00 00 00
        00103b76 48 89 4a 08     MOV        qword ptr [RDX + 0x8],RCX
        00103b7a 48 89 97        MOV        qword ptr [RDI + 0x10298],RDX
                 98 02 01 00
                             LAB_00103b81                                    XREF[1]:     00103b3b(j)  
        00103b81 48 8b 55 e8     MOV        RDX,qword ptr [RBP + local_20]
        00103b85 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00103b8e 75 30           JNZ        LAB_00103bc0
        00103b90 48 8b 5d f8     MOV        RBX,qword ptr [RBP + local_10]
        00103b94 c9              LEAVE
        00103b95 c3              RET
        00103b96 66              ??         66h    f
        00103b97 2e              ??         2Eh    .
        00103b98 0f              ??         0Fh
        00103b99 1f              ??         1Fh
        00103b9a 84              ??         84h
        00103b9b 00              ??         00h
        00103b9c 00              ??         00h
        00103b9d 00              ??         00h
        00103b9e 00              ??         00h
        00103b9f 00              ??         00h
                             LAB_00103ba0                                    XREF[1]:     00103b5a(j)  
        00103ba0 89 df           MOV        EDI,EBX
        00103ba2 48 83 c7 08     ADD        RDI,0x8
        00103ba6 e8 c5 e7        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        00103bab 48 85 c0        TEST       RAX,RAX
        00103bae 0f 85 7e        JNZ        LAB_00103b32
                 ff ff ff
                             LAB_00103bb4                                    XREF[1]:     00103b2c(j)  
        00103bb4 48 8d 3d        LEA        RDI,[DAT_001073f9]                               = 6Fh    o
                 3e 38 00 00
        00103bbb e8 f0 fd        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00103bc0                                    XREF[1]:     00103b8e(j)  
        00103bc0 e8 fb e6        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103bc5 66              ??         66h    f
        00103bc6 66              ??         66h    f
        00103bc7 2e              ??         2Eh    .
        00103bc8 0f              ??         0Fh
        00103bc9 1f              ??         1Fh
        00103bca 84              ??         84h
        00103bcb 00              ??         00h
        00103bcc 00              ??         00h
        00103bcd 00              ??         00h
        00103bce 00              ??         00h
        00103bcf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103bd0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00103bed(W), 
                                                                                                   00103c9f(R)  
                             FUN_00103bd0                                    XREF[4]:     FUN_00103d10:00103dc1(c), 
                                                                                          FUN_00105330:0010548d(c), 
                                                                                          001079a8, 00107dd4(*)  
        00103bd0 55              PUSH       RBP
        00103bd1 48 89 e5        MOV        RBP,RSP
        00103bd4 41 54           PUSH       R12
        00103bd6 53              PUSH       RBX
        00103bd7 48 89 fb        MOV        RBX,RDI
        00103bda 48 83 ec 10     SUB        RSP,0x10
        00103bde 8b 97 00        MOV        EDX,dword ptr [RDI + 0x8000]
                 80 00 00
        00103be4 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103bed 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        00103bf1 31 c0           XOR        EAX,EAX
        00103bf3 85 d2           TEST       EDX,EDX
        00103bf5 74 35           JZ         LAB_00103c2c
        00103bf7 83 ea 01        SUB        EDX,0x1
        00103bfa 48 89 f8        MOV        RAX,RDI
        00103bfd 48 8d 4c        LEA        RCX,[RDI + RDX*0x8 + 0x8]
                 d7 08
        00103c02 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 44 00 00
                             LAB_00103c08                                    XREF[1]:     00103c2a(j)  
        00103c08 48 8b 10        MOV        RDX,qword ptr [RAX]
        00103c0b 48 85 d2        TEST       RDX,RDX
        00103c0e 74 13           JZ         LAB_00103c23
        00103c10 f6 c2 01        TEST       DL,0x1
        00103c13 75 0e           JNZ        LAB_00103c23
        00103c15 8b 7a 04        MOV        EDI,dword ptr [RDX + 0x4]
        00103c18 85 ff           TEST       EDI,EDI
        00103c1a 75 07           JNZ        LAB_00103c23
        00103c1c c7 42 04        MOV        dword ptr [RDX + 0x4],0x1
                 01 00 00 00
                             LAB_00103c23                                    XREF[3]:     00103c0e(j), 00103c13(j), 
                                                                                          00103c1a(j)  
        00103c23 48 83 c0 08     ADD        RAX,0x8
        00103c27 48 39 c8        CMP        RAX,RCX
        00103c2a 75 dc           JNZ        LAB_00103c08
                             LAB_00103c2c                                    XREF[1]:     00103bf5(j)  
        00103c2c 48 8d 83        LEA        RAX,[RBX + 0x8008]
                 08 80 00 00
        00103c33 48 8d 8b        LEA        RCX,[RBX + 0x8208]
                 08 82 00 00
        00103c3a 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 44 00 00
                             LAB_00103c40                                    XREF[1]:     00103c62(j)  
        00103c40 48 8b 10        MOV        RDX,qword ptr [RAX]
        00103c43 48 85 d2        TEST       RDX,RDX
        00103c46 74 13           JZ         LAB_00103c5b
        00103c48 f6 c2 01        TEST       DL,0x1
        00103c4b 75 0e           JNZ        LAB_00103c5b
        00103c4d 8b 72 04        MOV        ESI,dword ptr [RDX + 0x4]
        00103c50 85 f6           TEST       ESI,ESI
        00103c52 75 07           JNZ        LAB_00103c5b
        00103c54 c7 42 04        MOV        dword ptr [RDX + 0x4],0x1
                 01 00 00 00
                             LAB_00103c5b                                    XREF[3]:     00103c46(j), 00103c4b(j), 
                                                                                          00103c52(j)  
        00103c5b 48 83 c0 08     ADD        RAX,0x8
        00103c5f 48 39 c1        CMP        RCX,RAX
        00103c62 75 dc           JNZ        LAB_00103c40
        00103c64 48 8b 83        MOV        RAX,qword ptr [RBX + 0x10238]
                 38 02 01 00
        00103c6b 4c 8d a3        LEA        R12,[RBX + 0x10238]
                 38 02 01 00
                             LAB_00103c72                                    XREF[2]:     00103ce0(j), 00103ceb(j)  
        00103c72 48 85 c0        TEST       RAX,RAX
        00103c75 74 1e           JZ         LAB_00103c95
                             LAB_00103c77                                    XREF[1]:     00103c93(j)  
        00103c77 8b 48 04        MOV        ECX,dword ptr [RAX + 0x4]
        00103c7a 48 8b 50 08     MOV        RDX,qword ptr [RAX + 0x8]
        00103c7e 85 c9           TEST       ECX,ECX
        00103c80 74 3e           JZ         LAB_00103cc0
        00103c82 c7 40 04        MOV        dword ptr [RAX + 0x4],0x0
                 00 00 00 00
        00103c89 4c 8d 60 08     LEA        R12,[RAX + 0x8]
        00103c8d 48 89 d0        MOV        RAX,RDX
        00103c90 48 85 c0        TEST       RAX,RAX
        00103c93 75 e2           JNZ        LAB_00103c77
                             LAB_00103c95                                    XREF[1]:     00103c75(j)  
        00103c95 c7 83 44        MOV        dword ptr [RBX + 0x10244],0x0
                 02 01 00 
                 00 00 00 00
        00103c9f 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00103ca3 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103cac 75 54           JNZ        LAB_00103d02
        00103cae 48 83 c4 10     ADD        RSP,0x10
        00103cb2 5b              POP        RBX
        00103cb3 41 5c           POP        R12
        00103cb5 5d              POP        RBP
        00103cb6 c3              RET
        00103cb7 66              ??         66h    f
        00103cb8 0f              ??         0Fh
        00103cb9 1f              ??         1Fh
        00103cba 84              ??         84h
        00103cbb 00              ??         00h
        00103cbc 00              ??         00h
        00103cbd 00              ??         00h
        00103cbe 00              ??         00h
        00103cbf 00              ??         00h
                             LAB_00103cc0                                    XREF[1]:     00103c80(j)  
        00103cc0 8b 08           MOV        ECX,dword ptr [RAX]
        00103cc2 49 89 14 24     MOV        qword ptr [R12],RDX
        00103cc6 83 f9 02        CMP        ECX,0x2
        00103cc9 74 25           JZ         LAB_00103cf0
        00103ccb 83 f9 03        CMP        ECX,0x3
        00103cce 74 20           JZ         LAB_00103cf0
        00103cd0 83 f9 01        CMP        ECX,0x1
        00103cd3 74 1b           JZ         LAB_00103cf0
        00103cd5 48 89 d0        MOV        RAX,RDX
                             LAB_00103cd8                                    XREF[1]:     00103d00(j)  
        00103cd8 8b 93 40        MOV        EDX,dword ptr [RBX + 0x10240]
                 02 01 00
        00103cde 85 d2           TEST       EDX,EDX
        00103ce0 74 90           JZ         LAB_00103c72
        00103ce2 83 ea 01        SUB        EDX,0x1
        00103ce5 89 93 40        MOV        dword ptr [RBX + 0x10240],EDX
                 02 01 00
        00103ceb eb 85           JMP        LAB_00103c72
        00103ced 0f              ??         0Fh
        00103cee 1f              ??         1Fh
        00103cef 00              ??         00h
                             LAB_00103cf0                                    XREF[3]:     00103cc9(j), 00103cce(j), 
                                                                                          00103cd3(j)  
        00103cf0 48 8b 70 18     MOV        RSI,qword ptr [RAX + 0x18]
        00103cf4 48 89 df        MOV        RDI,RBX
        00103cf7 e8 f4 fc        CALL       FUN_001039f0                                     undefined FUN_001039f0()
                 ff ff
        00103cfc 49 8b 04 24     MOV        RAX,qword ptr [R12]
        00103d00 eb d6           JMP        LAB_00103cd8
                             LAB_00103d02                                    XREF[1]:     00103cac(j)  
        00103d02 e8 b9 e5        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103d07 66              ??         66h    f
        00103d08 0f              ??         0Fh
        00103d09 1f              ??         1Fh
        00103d0a 84              ??         84h
        00103d0b 00              ??         00h
        00103d0c 00              ??         00h
        00103d0d 00              ??         00h
        00103d0e 00              ??         00h
        00103d0f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103d10()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[1]:     00103dac(R)  
             undefined8        Stack[-0x20]:8 local_20                                XREF[2]:     00103d23(W), 
                                                                                                   00103d9a(R)  
                             FUN_00103d10                                    XREF[5]:     FUN_00105330:00105858(c), 
                                                                                          FUN_00105330:00105a11(c), 
                                                                                          FUN_00105330:00105aff(c), 
                                                                                          001079b0, 00107dfc(*)  
        00103d10 55              PUSH       RBP
        00103d11 48 89 e5        MOV        RBP,RSP
        00103d14 41 54           PUSH       R12
        00103d16 48 83 ec 18     SUB        RSP,0x18
        00103d1a 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103d23 48 89 45 e8     MOV        qword ptr [RBP + local_20],RAX
        00103d27 31 c0           XOR        EAX,EAX
        00103d29 81 bf 40        CMP        dword ptr [RDI + 0x10240],0x1fff
                 02 01 00 
                 ff 1f 00 00
        00103d33 0f 87 8f        JA         LAB_00103dc8
                 00 00 00
        00103d39 44 8b a7        MOV        R12D,dword ptr [RDI + 0x10230]
                 30 02 01 00
        00103d40 41 8d 44        LEA        EAX,[R12 + 0x20]
                 24 20
        00103d45 3d 00 00        CMP        EAX,0x400000
                 40 00
        00103d4a 77 7c           JA         LAB_00103dc8
        00103d4c 4c 03 a7        ADD        R12,qword ptr [RDI + 0x10228]
                 28 02 01 00
        00103d53 66 0f ef c0     PXOR       XMM0,XMM0
        00103d57 89 87 30        MOV        dword ptr [RDI + 0x10230],EAX
                 02 01 00
        00103d5d 41 0f 11        MOVUPS     xmmword ptr [R12],XMM0
                 04 24
        00103d62 41 0f 11        MOVUPS     xmmword ptr [R12 + 0x10],XMM0
                 44 24 10
        00103d68 48 8b 87        MOV        RAX,qword ptr [RDI + 0x10238]
                 38 02 01 00
        00103d6f 41 89 34 24     MOV        dword ptr [R12],ESI
        00103d73 49 89 44        MOV        qword ptr [R12 + 0x8],RAX
                 24 08
        00103d78 8b 87 44        MOV        EAX,dword ptr [RDI + 0x10244]
                 02 01 00
        00103d7e 83 87 40        ADD        dword ptr [RDI + 0x10240],0x1
                 02 01 00 01
        00103d85 83 c0 01        ADD        EAX,0x1
        00103d88 4c 89 a7        MOV        qword ptr [RDI + 0x10238],R12
                 38 02 01 00
        00103d8f 89 87 44        MOV        dword ptr [RDI + 0x10244],EAX
                 02 01 00
        00103d95 83 f8 7f        CMP        EAX,0x7f
        00103d98 77 1e           JA         LAB_00103db8
                             LAB_00103d9a                                    XREF[1]:     00103dc6(j)  
        00103d9a 48 8b 45 e8     MOV        RAX,qword ptr [RBP + local_20]
        00103d9e 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103da7 75 2b           JNZ        LAB_00103dd4
        00103da9 4c 89 e0        MOV        RAX,R12
        00103dac 4c 8b 65 f8     MOV        R12,qword ptr [RBP + local_10]
        00103db0 c9              LEAVE
        00103db1 c3              RET
        00103db2 66              ??         66h    f
        00103db3 0f              ??         0Fh
        00103db4 1f              ??         1Fh
        00103db5 44              ??         44h    D
        00103db6 00              ??         00h
        00103db7 00              ??         00h
                             LAB_00103db8                                    XREF[1]:     00103d98(j)  
        00103db8 41 c7 44        MOV        dword ptr [R12 + 0x4],0x1
                 24 04 01 
                 00 00 00
        00103dc1 e8 0a fe        CALL       FUN_00103bd0                                     undefined FUN_00103bd0()
                 ff ff
        00103dc6 eb d2           JMP        LAB_00103d9a
                             LAB_00103dc8                                    XREF[2]:     00103d33(j), 00103d4a(j)  
        00103dc8 48 8d 3d        LEA        RDI,[s_limit_exceeded_001073fd]                  = "limit exceeded"
                 2e 36 00 00
        00103dcf e8 dc fb        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00103dd4                                    XREF[1]:     00103da7(j)  
        00103dd4 e8 e7 e4        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103dd9 0f              ??         0Fh
        00103dda 1f              ??         1Fh
        00103ddb 80              ??         80h
        00103ddc 00              ??         00h
        00103ddd 00              ??         00h
        00103dde 00              ??         00h
        00103ddf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103de0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x40]:8 local_40                                XREF[2]:     00103e00(W), 
                                                                                                   00103e47(R)  
             undefined8        Stack[-0x48]:8 local_48                                XREF[3]:     00103e6c(W), 
                                                                                                   00103e76(*), 
                                                                                                   00103e86(R)  
                             FUN_00103de0                                    XREF[5]:     FUN_00104010:001049be(c), 
                                                                                          FUN_00104010:00104dea(c), 
                                                                                          FUN_00104010:001051fc(c), 
                                                                                          001079b8, 00107e20(*)  
        00103de0 55              PUSH       RBP
        00103de1 48 89 e5        MOV        RBP,RSP
        00103de4 41 57           PUSH       R15
        00103de6 49 89 d7        MOV        R15,RDX
        00103de9 41 56           PUSH       R14
        00103deb 49 89 ce        MOV        R14,RCX
        00103dee 41 55           PUSH       R13
        00103df0 41 54           PUSH       R12
        00103df2 53              PUSH       RBX
        00103df3 48 83 ec 18     SUB        RSP,0x18
        00103df7 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103e00 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        00103e04 31 c0           XOR        EAX,EAX
        00103e06 48 85 f6        TEST       RSI,RSI
        00103e09 74 5d           JZ         LAB_00103e68
        00103e0b 49 89 f5        MOV        R13,RSI
        00103e0e 48 89 fb        MOV        RBX,RDI
        00103e11 45 31 e4        XOR        R12D,R12D
        00103e14 eb 17           JMP        LAB_00103e2d
        00103e16 66              ??         66h    f
        00103e17 2e              ??         2Eh    .
        00103e18 0f              ??         0Fh
        00103e19 1f              ??         1Fh
        00103e1a 84              ??         84h
        00103e1b 00              ??         00h
        00103e1c 00              ??         00h
        00103e1d 00              ??         00h
        00103e1e 00              ??         00h
        00103e1f 00              ??         00h
                             LAB_00103e20                                    XREF[1]:     00103e3a(j)  
        00103e20 49 83 c4 01     ADD        R12,0x1
        00103e24 48 83 c3 10     ADD        RBX,0x10
        00103e28 4d 39 e5        CMP        R13,R12
        00103e2b 74 3b           JZ         LAB_00103e68
                             LAB_00103e2d                                    XREF[1]:     00103e14(j)  
        00103e2d 48 8b 3b        MOV        RDI,qword ptr [RBX]
        00103e30 4c 89 fe        MOV        RSI,R15
        00103e33 e8 08 e5        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00103e38 85 c0           TEST       EAX,EAX
        00103e3a 75 e4           JNZ        LAB_00103e20
        00103e3c 8b 43 08        MOV        EAX,dword ptr [RBX + 0x8]
        00103e3f 41 89 06        MOV        dword ptr [R14],EAX
        00103e42 b8 01 00        MOV        EAX,0x1
                 00 00
                             LAB_00103e47                                    XREF[2]:     00103e93(j), 00103e9a(j)  
        00103e47 48 8b 55 c8     MOV        RDX,qword ptr [RBP + local_40]
        00103e4b 64 48 2b        SUB        RDX,qword ptr FS:[0x28]
                 14 25 28 
                 00 00 00
        00103e54 75 46           JNZ        LAB_00103e9c
        00103e56 48 83 c4 18     ADD        RSP,0x18
        00103e5a 5b              POP        RBX
        00103e5b 41 5c           POP        R12
        00103e5d 41 5d           POP        R13
        00103e5f 41 5e           POP        R14
        00103e61 41 5f           POP        R15
        00103e63 5d              POP        RBP
        00103e64 c3              RET
        00103e65 0f              ??         0Fh
        00103e66 1f              ??         1Fh
        00103e67 00              ??         00h
                             LAB_00103e68                                    XREF[2]:     00103e09(j), 00103e2b(j)  
        00103e68 41 80 3f 2d     CMP        byte ptr [R15],0x2d
        00103e6c 48 c7 45        MOV        qword ptr [RBP + local_48],0x0
                 c0 00 00 
                 00 00
        00103e74 74 22           JZ         LAB_00103e98
        00103e76 48 8d 75 c0     LEA        RSI=>local_48,[RBP + -0x40]
        00103e7a 4c 89 ff        MOV        RDI,R15
        00103e7d e8 ee f7        CALL       FUN_00103670                                     undefined FUN_00103670()
                 ff ff
        00103e82 84 c0           TEST       AL,AL
        00103e84 74 12           JZ         LAB_00103e98
        00103e86 48 8b 55 c0     MOV        RDX,qword ptr [RBP + local_48]
        00103e8a 48 83 fa 3f     CMP        RDX,0x3f
        00103e8e 77 08           JA         LAB_00103e98
        00103e90 41 89 16        MOV        dword ptr [R14],EDX
        00103e93 eb b2           JMP        LAB_00103e47
        00103e95 0f              ??         0Fh
        00103e96 1f              ??         1Fh
        00103e97 00              ??         00h
                             LAB_00103e98                                    XREF[3]:     00103e74(j), 00103e84(j), 
                                                                                          00103e8e(j)  
        00103e98 31 c0           XOR        EAX,EAX
        00103e9a eb ab           JMP        LAB_00103e47
                             LAB_00103e9c                                    XREF[1]:     00103e54(j)  
        00103e9c e8 1f e4        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103ea1 66              ??         66h    f
        00103ea2 66              ??         66h    f
        00103ea3 2e              ??         2Eh    .
        00103ea4 0f              ??         0Fh
        00103ea5 1f              ??         1Fh
        00103ea6 84              ??         84h
        00103ea7 00              ??         00h
        00103ea8 00              ??         00h
        00103ea9 00              ??         00h
        00103eaa 00              ??         00h
        00103eab 00              ??         00h
        00103eac 0f              ??         0Fh
        00103ead 1f              ??         1Fh
        00103eae 40              ??         40h    @
        00103eaf 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103eb0()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00103ecd(W), 
                                                                                                   00103f28(R)  
                             FUN_00103eb0                                    XREF[12]:    FUN_00105330:001055ae(c), 
                                                                                          FUN_00105330:001055ec(c), 
                                                                                          FUN_00105330:0010562d(c), 
                                                                                          FUN_00105330:0010563c(c), 
                                                                                          FUN_00105330:00105734(c), 
                                                                                          FUN_00105330:00105835(c), 
                                                                                          FUN_00105330:00105993(c), 
                                                                                          FUN_00105330:0010599e(c), 
                                                                                          FUN_00105330:00105a57(c), 
                                                                                          FUN_00105330:00105ae3(c), 
                                                                                          001079c0, 00107e50(*)  
        00103eb0 55              PUSH       RBP
        00103eb1 31 c9           XOR        ECX,ECX
        00103eb3 45 31 c0        XOR        R8D,R8D
        00103eb6 48 89 e5        MOV        RBP,RSP
        00103eb9 48 83 ec 10     SUB        RSP,0x10
        00103ebd 44 8b 8f        MOV        R9D,dword ptr [RDI + 0x10218]
                 18 02 01 00
        00103ec4 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103ecd 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00103ed1 31 c0           XOR        EAX,EAX
        00103ed3 8b 87 1c        MOV        EAX,dword ptr [RDI + 0x1021c]
                 02 01 00
        00103ed9 0f 1f 80        NOP        dword ptr [RAX]
                 00 00 00 00
                             LAB_00103ee0                                    XREF[1]:     00103f14(j)  
        00103ee0 41 39 c1        CMP        R9D,EAX
        00103ee3 76 57           JBE        LAB_00103f3c
        00103ee5 48 8b 97        MOV        RDX,qword ptr [RDI + 0x10210]
                 10 02 01 00
        00103eec 8d 70 01        LEA        ESI,[RAX + 0x1]
        00103eef 89 b7 1c        MOV        dword ptr [RDI + 0x1021c],ESI
                 02 01 00
        00103ef5 0f b6 34 02     MOVZX      ESI,byte ptr [RDX + RAX*0x1]
        00103ef9 48 89 f2        MOV        RDX,RSI
        00103efc 83 e2 7f        AND        EDX,0x7f
        00103eff 48 d3 e2        SHL        RDX,CL
        00103f02 49 09 d0        OR         R8,RDX
        00103f05 40 84 f6        TEST       SIL,SIL
        00103f08 79 1e           JNS        LAB_00103f28
        00103f0a 83 c1 07        ADD        ECX,0x7
        00103f0d 48 83 c0 01     ADD        RAX,0x1
        00103f11 83 f9 46        CMP        ECX,0x46
        00103f14 75 ca           JNZ        LAB_00103ee0
        00103f16 48 8d 3d        LEA        RDI,[s_bad_leb128_00107419]                      = "bad leb128"
                 fc 34 00 00
        00103f1d e8 8e fa        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103f22 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 44 00 00
                             LAB_00103f28                                    XREF[1]:     00103f08(j)  
        00103f28 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00103f2c 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103f35 75 11           JNZ        LAB_00103f48
        00103f37 c9              LEAVE
        00103f38 4c 89 c0        MOV        RAX,R8
        00103f3b c3              RET
                             LAB_00103f3c                                    XREF[1]:     00103ee3(j)  
        00103f3c 48 8d 3d        LEA        RDI,[s_bad_bytecode_0010740c]                    = "bad bytecode"
                 c9 34 00 00
        00103f43 e8 68 fa        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00103f48                                    XREF[1]:     00103f35(j)  
        00103f48 e8 73 e3        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103f4d 0f              ??         0Fh
        00103f4e 1f              ??         1Fh
        00103f4f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00103f50()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x10]:8 local_10                                XREF[2]:     00103f6e(W), 
                                                                                                   00103fe8(R)  
                             FUN_00103f50                                    XREF[5]:     FUN_00105330:00105551(c), 
                                                                                          FUN_00105330:001058e9(c), 
                                                                                          FUN_00105330:00105ef3(c), 
                                                                                          001079c8, 00107e74(*)  
        00103f50 55              PUSH       RBP
        00103f51 48 89 e5        MOV        RBP,RSP
        00103f54 48 83 ec 10     SUB        RSP,0x10
        00103f58 8b 97 1c        MOV        EDX,dword ptr [RDI + 0x1021c]
                 02 01 00
        00103f5e 44 8b 97        MOV        R10D,dword ptr [RDI + 0x10218]
                 18 02 01 00
        00103f65 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103f6e 48 89 45 f8     MOV        qword ptr [RBP + local_10],RAX
        00103f72 31 c0           XOR        EAX,EAX
        00103f74 41 39 d2        CMP        R10D,EDX
        00103f77 0f 86 7f        JBE        LAB_00103ffc
                 00 00 00
        00103f7d 8d 72 01        LEA        ESI,[RDX + 0x1]
        00103f80 31 c9           XOR        ECX,ECX
        00103f82 48 03 97        ADD        RDX,qword ptr [RDI + 0x10210]
                 10 02 01 00
        00103f89 45 31 c9        XOR        R9D,R9D
        00103f8c eb 10           JMP        LAB_00103f9e
        00103f8e 66              ??         66h    f
        00103f8f 90              ??         90h
                             LAB_00103f90                                    XREF[1]:     00103fbf(j)  
        00103f90 8d 46 01        LEA        EAX,[RSI + 0x1]
        00103f93 48 83 c2 01     ADD        RDX,0x1
        00103f97 44 39 d6        CMP        ESI,R10D
        00103f9a 74 60           JZ         LAB_00103ffc
        00103f9c 89 c6           MOV        ESI,EAX
                             LAB_00103f9e                                    XREF[1]:     00103f8c(j)  
        00103f9e 89 b7 1c        MOV        dword ptr [RDI + 0x1021c],ESI
                 02 01 00
        00103fa4 44 0f b6 02     MOVZX      R8D,byte ptr [RDX]
        00103fa8 4c 89 c0        MOV        RAX,R8
        00103fab 83 e0 7f        AND        EAX,0x7f
        00103fae 48 d3 e0        SHL        RAX,CL
        00103fb1 83 c1 07        ADD        ECX,0x7
        00103fb4 49 09 c1        OR         R9,RAX
        00103fb7 45 84 c0        TEST       R8B,R8B
        00103fba 79 14           JNS        LAB_00103fd0
        00103fbc 83 f9 46        CMP        ECX,0x46
        00103fbf 75 cf           JNZ        LAB_00103f90
        00103fc1 48 8d 3d        LEA        RDI,[s_bad_leb128_00107419]                      = "bad leb128"
                 51 34 00 00
        00103fc8 e8 e3 f9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00103fcd 0f 1f 00        NOP        dword ptr [RAX]
                             LAB_00103fd0                                    XREF[1]:     00103fba(j)  
        00103fd0 83 f9 3f        CMP        ECX,0x3f
        00103fd3 7f 13           JG         LAB_00103fe8
        00103fd5 41 83 e0 40     AND        R8D,0x40
        00103fd9 74 0d           JZ         LAB_00103fe8
        00103fdb 48 c7 c0        MOV        RAX,-0x1
                 ff ff ff ff
        00103fe2 48 d3 e0        SHL        RAX,CL
        00103fe5 49 09 c1        OR         R9,RAX
                             LAB_00103fe8                                    XREF[2]:     00103fd3(j), 00103fd9(j)  
        00103fe8 48 8b 45 f8     MOV        RAX,qword ptr [RBP + local_10]
        00103fec 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00103ff5 75 11           JNZ        LAB_00104008
        00103ff7 c9              LEAVE
        00103ff8 4c 89 c8        MOV        RAX,R9
        00103ffb c3              RET
                             LAB_00103ffc                                    XREF[2]:     00103f77(j), 00103f9a(j)  
        00103ffc 48 8d 3d        LEA        RDI,[s_bad_bytecode_0010740c]                    = "bad bytecode"
                 09 34 00 00
        00104003 e8 a8 f9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00104008                                    XREF[1]:     00103ff5(j)  
        00104008 e8 b3 e2        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        0010400d 0f              ??         0Fh
        0010400e 1f              ??         1Fh
        0010400f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00104010()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x40]:8 local_40                                XREF[2]:     00104034(W), 
                                                                                                   001045cd(R)  
             undefined4        Stack[-0x4a]:4 local_4a                                XREF[13]:    00104853(*), 
                                                                                                   001048d5(*), 
                                                                                                   001049d1(*), 
                                                                                                   00104b05(*), 
                                                                                                   00104ba4(*), 
                                                                                                   00104d56(*), 
                                                                                                   00104df9(*), 
                                                                                                   0010508a(*), 
                                                                                                   00105128(*), 
                                                                                                   001051ae(*), 
                                                                                                   0010520f(*), 
                                                                                                   00105246(*), 
                                                                                                   0010525d(W)  
             undefined8        Stack[-0x70]:8 local_70                                XREF[3]:     0010418c(*), 
                                                                                                   00104318(R), 
                                                                                                   0010446f(*)  
             undefined8        Stack[-0x78]:8 local_78                                XREF[2]:     001042f0(R), 
                                                                                                   0010443a(*)  
             undefined8        Stack[-0x90]:8 local_90                                XREF[2]:     00105239(R), 
                                                                                                   00105267(R)  
             undefined8        Stack[-0x98]:8 local_98                                XREF[13]:    0010405d(*), 
                                                                                                   001041fc(W), 
                                                                                                   00104838(*), 
                                                                                                   0010484c(R), 
                                                                                                   0010487f(W), 
                                                                                                   00104c65(R), 
                                                                                                   00104c65(*), 
                                                                                                   00104d04(*), 
                                                                                                   00104d0b(W), 
                                                                                                   00104d2d(R), 
                                                                                                   00104fe7(*), 
                                                                                                   00105273(R), 
                                                                                                   001052e5(*)  
             undefined8        Stack[-0xa0]:8 local_a0                                XREF[11]:    00104870(W), 
                                                                                                   001048ba(*), 
                                                                                                   001048ce(R), 
                                                                                                   00104aea(*), 
                                                                                                   00104afe(R), 
                                                                                                   00104b4a(W), 
                                                                                                   00104f19(*), 
                                                                                                   0010500b(*), 
                                                                                                   0010504d(W), 
                                                                                                   00105152(W), 
                                                                                                   00105189(R)  
             undefined8        Stack[-0xa8]:8 local_a8                                XREF[10]:    001047f6(*), 
                                                                                                   0010488e(W), 
                                                                                                   001049cb(R), 
                                                                                                   00104b3f(W), 
                                                                                                   00104b89(*), 
                                                                                                   00104b9d(R), 
                                                                                                   00104c39(*), 
                                                                                                   0010506f(*), 
                                                                                                   00105083(R), 
                                                                                                   001050d1(W)  
             undefined8        Stack[-0xb0]:8 local_b0                                XREF[6]:     00104a51(*), 
                                                                                                   00104b55(W), 
                                                                                                   00104df3(R), 
                                                                                                   001050c2(W), 
                                                                                                   0010510d(*), 
                                                                                                   00105121(R)  
             undefined4        Stack[-0xb4]:4 local_b4                                XREF[3]:     00105027(*), 
                                                                                                   001050e1(W), 
                                                                                                   00105209(R)  
             undefined8        Stack[-0xc0]:8 local_c0                                XREF[16]:    00104064(W), 
                                                                                                   001040db(R), 
                                                                                                   001042b4(RW), 
                                                                                                   0010450e(W), 
                                                                                                   001045e0(R), 
                                                                                                   00104724(W), 
                                                                                                   001047ea(W), 
                                                                                                   00104c57(R), 
                                                                                                   00104c81(W), 
                                                                                                   00105012(W), 
                                                                                                   0010519d(R), 
                                                                                                   001051bd(R), 
                                                                                                   00105256(R), 
                                                                                                   00105290(W), 
                                                                                                   001052ca(R), 
                                                                                                   001052d8(W)  
             undefined8        Stack[-0xc8]:8 local_c8                                XREF[12]:    0010408b(W), 
                                                                                                   00104207(R), 
                                                                                                   00104238(R), 
                                                                                                   0010429a(W), 
                                                                                                   00104595(R), 
                                                                                                   001045c1(R), 
                                                                                                   001045f9(R), 
                                                                                                   001046a7(W), 
                                                                                                   001046e9(W), 
                                                                                                   001048f7(W), 
                                                                                                   00104d16(R), 
                                                                                                   00105164(R)  
             undefined8        Stack[-0xd0]:8 local_d0                                XREF[26]:    00104389(W), 
                                                                                                   001043d2(R), 
                                                                                                   001043e4(W), 
                                                                                                   00104430(R), 
                                                                                                   001044a8(R), 
                                                                                                   00104819(W), 
                                                                                                   001049e5(R), 
                                                                                                   00104a77(R), 
                                                                                                   00104a92(R), 
                                                                                                   00104c50(R), 
                                                                                                   00104c8d(R), 
                                                                                                   00104caf(R), 
                                                                                                   00104d3d(R), 
                                                                                                   00104d4f(R), 
                                                                                                   00104daf(R), 
                                                                                                   00104e1b(R), 
                                                                                                   00104e4e(R), 
                                                                                                   00104ea5(R), 
                                                                                                   00104ed9(R), 
                                                                                                   00104f42(R)  
             undefined8        Stack[-0xd8]:8 local_d8                                XREF[30]:    001040e7(W), 
                                                                                                   00104355(R), 
                                                                                                   0010441c(R), 
                                                                                                   00104451(W), 
                                                                                                   00104468(R), 
                                                                                                   001044d3(R), 
                                                                                                   001046ba(R), 
                                                                                                   00104807(W), 
                                                                                                   00104937(R), 
                                                                                                   00104966(R), 
                                                                                                   00104a2a(R), 
                                                                                                   00104a3d(W), 
                                                                                                   00104a58(W), 
                                                                                                   00104a87(R), 
                                                                                                   00104a9d(R), 
                                                                                                   00104bb4(R), 
                                                                                                   00104be3(R), 
                                                                                                   00104c0d(R), 
                                                                                                   00104c5e(R), 
                                                                                                   00104d9d(R)  
             undefined8        Stack[-0xe0]:8 local_e0                                XREF[10]:    00104080(W), 
                                                                                                   001041f2(R), 
                                                                                                   0010421b(R), 
                                                                                                   0010426a(R), 
                                                                                                   001042a1(W), 
                                                                                                   0010458e(R), 
                                                                                                   00104702(W), 
                                                                                                   0010490d(W), 
                                                                                                   00104cfd(R), 
                                                                                                   0010515d(R)  
             undefined8        Stack[-0xe8]:8 local_e8                                XREF[11]:    001040c2(W), 
                                                                                                   0010428f(R), 
                                                                                                   001043fa(R), 
                                                                                                   00104415(R), 
                                                                                                   001044bf(RW), 
                                                                                                   00104506(R), 
                                                                                                   00104517(R), 
                                                                                                   001047a0(R), 
                                                                                                   001047b5(R), 
                                                                                                   00104a44(R), 
                                                                                                   00104ab9(R)  
             undefined8        Stack[-0xf0]:8 local_f0                                XREF[13]:    001040ac(W), 
                                                                                                   00104325(R), 
                                                                                                   00104553(R), 
                                                                                                   00104582(R), 
                                                                                                   0010462c(R), 
                                                                                                   00104692(W), 
                                                                                                   0010469e(R), 
                                                                                                   001046f7(W), 
                                                                                                   0010478d(W), 
                                                                                                   001048e9(W), 
                                                                                                   001049b7(R), 
                                                                                                   00104de3(R), 
                                                                                                   001051f5(R)  
             undefined8        Stack[-0xf8]:8 local_f8                                XREF[12]:    001040a1(W), 
                                                                                                   00104311(R), 
                                                                                                   0010454c(R), 
                                                                                                   00104605(R), 
                                                                                                   00104613(R), 
                                                                                                   0010465e(R), 
                                                                                                   0010468b(W), 
                                                                                                   0010470d(W), 
                                                                                                   00104902(W), 
                                                                                                   001049a9(R), 
                                                                                                   00104ddc(R), 
                                                                                                   001051ee(R)  
             undefined8        Stack[-0x100   local_100                               XREF[33]:    001040d4(W), 
                                                                                                   00104371(R), 
                                                                                                   001043f3(R), 
                                                                                                   0010445a(W), 
                                                                                                   001044b1(R), 
                                                                                                   001044c7(W), 
                                                                                                   001044ee(R), 
                                                                                                   001046ae(R), 
                                                                                                   001046d8(R), 
                                                                                                   00104737(R), 
                                                                                                   00104781(R), 
                                                                                                   00104794(R), 
                                                                                                   001047a8(R), 
                                                                                                   00104812(W), 
                                                                                                   00104955(R), 
                                                                                                   00104981(R), 
                                                                                                   001049b0(R), 
                                                                                                   00104a70(W), 
                                                                                                   00104b25(R), 
                                                                                                   00104bd2(R)  
             undefined8        Stack[-0x108   local_108                               XREF[5]:     0010403f(W), 
                                                                                                   0010406e(R), 
                                                                                                   001044fa(R), 
                                                                                                   00104718(R), 
                                                                                                   00104a19(R)  
             undefined8        Stack[-0x110   local_110                               XREF[11]:    00104075(W), 
                                                                                                   00104222(R), 
                                                                                                   0010424e(W), 
                                                                                                   00104ad7(W), 
                                                                                                   00104b10(RW), 
                                                                                                   00104b1a(R), 
                                                                                                   00104b38(R), 
                                                                                                   00104e82(W), 
                                                                                                   00104f88(W), 
                                                                                                   00105190(R), 
                                                                                                   0010522c(R)  
             undefined8        Stack[-0x118   local_118                               XREF[9]:     001040b7(W), 
                                                                                                   00104408(R), 
                                                                                                   00104730(R), 
                                                                                                   00104757(W), 
                                                                                                   00104ad0(W), 
                                                                                                   00104e72(W), 
                                                                                                   00104eb8(R), 
                                                                                                   00104fd3(W), 
                                                                                                   001052b7(R)  
             undefined8        Stack[-0x120   local_120                               XREF[12]:    001040cd(W), 
                                                                                                   001041eb(R), 
                                                                                                   001047fd(W), 
                                                                                                   00105019(R), 
                                                                                                   0010508e(W), 
                                                                                                   0010509a(R), 
                                                                                                   0010512c(W), 
                                                                                                   0010516e(W), 
                                                                                                   0010517a(R), 
                                                                                                   001051b2(W), 
                                                                                                   001051d3(R), 
                                                                                                   00105213(W)  
             undefined8        Stack[-0x128   local_128                               XREF[9]:     00104401(W), 
                                                                                                   00104429(R), 
                                                                                                   001044b8(R), 
                                                                                                   00104774(W), 
                                                                                                   00104a5f(W), 
                                                                                                   00104ec5(RW), 
                                                                                                   00104f61(R), 
                                                                                                   0010502e(W), 
                                                                                                   001051e7(R)  
             undefined8        Stack[-0x130   local_130                               XREF[5]:     00104096(W), 
                                                                                                   0010461a(R), 
                                                                                                   0010463f(W), 
                                                                                                   00104aae(W), 
                                                                                                   00104fc8(R)  
             undefined8        Stack[-0x138   local_138                               XREF[3]:     00104024(W), 
                                                                                                   0010523f(R), 
                                                                                                   0010527e(R)  
             undefined8        Stack[-0x140   local_140                               XREF[4]:     0010473e(W), 
                                                                                                   0010476a(R), 
                                                                                                   00104ac2(W), 
                                                                                                   00104f0e(R)  
             undefined8        Stack[-0x148   local_148                               XREF[2]:     00104a69(W), 
                                                                                                   00104dd5(R)  
             undefined8        Stack[-0x150   local_150                               XREF[2]:     00104d5a(W), 
                                                                                                   00104ef9(R)  
             undefined8        Stack[-0x158   local_158                               XREF[2]:     00104d65(W), 
                                                                                                   00104f00(R)  
                             FUN_00104010                                    XREF[4]:     FUN_00102400:001025eb(c), 
                                                                                          FUN_00102400:00102712(c), 
                                                                                          001079d0, 00107e98(*)  
        00104010 55              PUSH       RBP
        00104011 48 89 e5        MOV        RBP,RSP
        00104014 41 57           PUSH       R15
        00104016 41 56           PUSH       R14
        00104018 41 55           PUSH       R13
        0010401a 41 54           PUSH       R12
        0010401c 53              PUSH       RBX
        0010401d 48 81 ec        SUB        RSP,0x128
                 28 01 00 00
        00104024 48 89 b5        MOV        qword ptr [RBP + local_138],RSI
                 d0 fe ff ff
        0010402b 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00104034 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        00104038 31 c0           XOR        EAX,EAX
        0010403a e8 11 f0        CALL       FUN_00103050                                     undefined FUN_00103050()
                 ff ff
        0010403f 48 89 85        MOV        qword ptr [RBP + local_108],RAX
                 00 ff ff ff
        00104046 48 85 c0        TEST       RAX,RAX
        00104049 0f 84 9a        JZ         LAB_001046e9
                 06 00 00
        0010404f 0f b6 00        MOVZX      EAX,byte ptr [RAX]
        00104052 84 c0           TEST       AL,AL
        00104054 0f 84 8f        JZ         LAB_001048e9
                 08 00 00
        0010405a 45 31 ed        XOR        R13D,R13D
        0010405d 48 8d b5        LEA        RSI=>local_98,[RBP + -0x90]
                 70 ff ff ff
        00104064 c7 85 48        MOV        dword ptr [RBP + local_c0],0x2
                 ff ff ff 
                 02 00 00 00
        0010406e 4c 8b a5        MOV        R12,qword ptr [RBP + local_108]
                 00 ff ff ff
        00104075 48 c7 85        MOV        qword ptr [RBP + local_110],0x0
                 f8 fe ff 
                 ff 00 00 
        00104080 48 c7 85        MOV        qword ptr [RBP + local_e0],0x0
                 28 ff ff 
                 ff 00 00 
        0010408b 48 c7 85        MOV        qword ptr [RBP + local_c8],0x0
                 40 ff ff 
                 ff 00 00 
        00104096 48 c7 85        MOV        qword ptr [RBP + local_130],0x0
                 d8 fe ff 
                 ff 00 00 
        001040a1 48 c7 85        MOV        qword ptr [RBP + local_f8],0x0
                 10 ff ff 
                 ff 00 00 
        001040ac 48 c7 85        MOV        qword ptr [RBP + local_f0],0x0
                 18 ff ff 
                 ff 00 00 
        001040b7 48 c7 85        MOV        qword ptr [RBP + local_118],0x0
                 f0 fe ff 
                 ff 00 00 
        001040c2 48 c7 85        MOV        qword ptr [RBP + local_e8],0x0
                 20 ff ff 
                 ff 00 00 
        001040cd 48 89 b5        MOV        qword ptr [RBP + local_120],RSI
                 e8 fe ff ff
        001040d4 4c 89 ad        MOV        qword ptr [RBP + local_100],R13
                 08 ff ff ff
                             LAB_001040db                                    XREF[1]:     001042c6(j)  
        001040db 8b b5 48        MOV        ESI,dword ptr [RBP + local_c0]
                 ff ff ff
        001040e1 4d 89 e7        MOV        R15,R12
        001040e4 83 ee 01        SUB        ESI,0x1
        001040e7 89 b5 30        MOV        dword ptr [RBP + local_d8],ESI
                 ff ff ff
        001040ed eb 12           JMP        LAB_00104101
        001040ef 90              ??         90h
                             LAB_001040f0                                    XREF[1]:     00104103(j)  
        001040f0 41 0f b6        MOVZX      EAX,byte ptr [R15 + 0x1]
                 47 01
        001040f5 49 83 c7 01     ADD        R15,0x1
        001040f9 84 c0           TEST       AL,AL
        001040fb 0f 84 cf        JZ         LAB_001042d0
                 01 00 00
                             LAB_00104101                                    XREF[1]:     001040ed(j)  
        00104101 3c 0a           CMP        AL,0xa
        00104103 75 eb           JNZ        LAB_001040f0
                             LAB_00104105                                    XREF[1]:     001042d8(j)  
        00104105 41 c6 07 00     MOV        byte ptr [R15],0x0
        00104109 49 83 c7 01     ADD        R15,0x1
                             LAB_0010410d                                    XREF[1]:     001042d2(j)  
        0010410d be 3b 00        MOV        ESI,0x3b
                 00 00
        00104112 4c 89 e7        MOV        RDI,R12
        00104115 e8 c6 e1        CALL       <EXTERNAL>::strchr                               char * strchr(char * __s, int __c)
                 ff ff
        0010411a 48 85 c0        TEST       RAX,RAX
        0010411d 74 03           JZ         LAB_00104122
        0010411f c6 00 00        MOV        byte ptr [RAX],0x0
                             LAB_00104122                                    XREF[1]:     0010411d(j)  
        00104122 4c 89 e7        MOV        RDI,R12
        00104125 e8 96 ef        CALL       FUN_001030c0                                     undefined FUN_001030c0()
                 ff ff
        0010412a 0f b6 18        MOVZX      EBX,byte ptr [RAX]
        0010412d 49 89 c4        MOV        R12,RAX
        00104130 84 db           TEST       BL,BL
        00104132 0f 84 78        JZ         LAB_001042b0
                 01 00 00
        00104138 48 89 c7        MOV        RDI,RAX
        0010413b e8 70 e1        CALL       <EXTERNAL>::strlen                               size_t strlen(char * __s)
                 ff ff
        00104140 49 8d 44        LEA        RAX,[R12 + RAX*0x1 + -0x1]
                 04 ff
        00104145 80 38 3a        CMP        byte ptr [RAX],0x3a
        00104148 0f 84 86        JZ         LAB_001041d4
                 00 00 00
        0010414e e8 9d e2        CALL       <EXTERNAL>::__ctype_b_loc                        ushort * * __ctype_b_loc(void)
                 ff ff
        00104153 31 ff           XOR        EDI,EDI
        00104155 48 89 c6        MOV        RSI,RAX
        00104158 48 8b 00        MOV        RAX,qword ptr [RAX]
        0010415b eb 19           JMP        LAB_00104176
        0010415d 0f              ??         0Fh
        0010415e 1f              ??         1Fh
        0010415f 00              ??         00h
                             LAB_00104160                                    XREF[1]:     0010417b(j)  
        00104160 41 0f b6        MOVZX      EBX,byte ptr [R12 + 0x1]
                 5c 24 01
        00104166 49 8d 54        LEA        RDX,[R12 + 0x1]
                 24 01
        0010416b 84 db           TEST       BL,BL
        0010416d 0f 84 6d        JZ         LAB_001042e0
                 01 00 00
                             LAB_00104173                                    XREF[1]:     001041d2(j)  
        00104173 49 89 d4        MOV        R12,RDX
                             LAB_00104176                                    XREF[1]:     0010415b(j)  
        00104176 f6 44 58        TEST       byte ptr [RAX + RBX*0x2 + 0x1],0x20
                 01 20
        0010417b 75 e3           JNZ        LAB_00104160
        0010417d 48 83 ff 04     CMP        RDI,0x4
        00104181 0f 84 4c        JZ         LAB_001044d3
                 03 00 00
        00104187 41 0f b6        MOVZX      EBX,byte ptr [R12]
                 1c 24
        0010418c 4c 89 64        MOV        qword ptr [RBP + RDI*0x8 + local_70],R12
                 fd 90
        00104191 4c 8d 6f 01     LEA        R13,[RDI + 0x1]
        00104195 84 db           TEST       BL,BL
        00104197 75 0f           JNZ        LAB_001041a8
        00104199 e9 52 01        JMP        LAB_001042f0
                 00 00
        0010419e 66              ??         66h    f
        0010419f 90              ??         90h
                             LAB_001041a0                                    XREF[1]:     001041bc(j)  
        001041a0 84 db           TEST       BL,BL
        001041a2 0f 84 48        JZ         LAB_001042f0
                 01 00 00
                             LAB_001041a8                                    XREF[1]:     00104197(j)  
        001041a8 4c 89 e1        MOV        RCX,R12
        001041ab 0f b6 d3        MOVZX      EDX,BL
        001041ae 49 83 c4 01     ADD        R12,0x1
        001041b2 41 0f b6        MOVZX      EBX,byte ptr [R12]
                 1c 24
        001041b7 f6 44 50        TEST       byte ptr [RAX + RDX*0x2 + 0x1],0x20
                 01 20
        001041bc 74 e2           JZ         LAB_001041a0
        001041be c6 01 00        MOV        byte ptr [RCX],0x0
        001041c1 84 db           TEST       BL,BL
        001041c3 0f 84 27        JZ         LAB_001042f0
                 01 00 00
        001041c9 48 8b 06        MOV        RAX,qword ptr [RSI]
        001041cc 4c 89 ef        MOV        RDI,R13
        001041cf 4c 89 e2        MOV        RDX,R12
        001041d2 eb 9f           JMP        LAB_00104173
                             LAB_001041d4                                    XREF[1]:     00104148(j)  
        001041d4 c6 00 00        MOV        byte ptr [RAX],0x0
        001041d7 4c 89 e7        MOV        RDI,R12
        001041da e8 e1 ee        CALL       FUN_001030c0                                     undefined FUN_001030c0()
                 ff ff
        001041df 80 38 00        CMP        byte ptr [RAX],0x0
        001041e2 49 89 c4        MOV        R12,RAX
        001041e5 0f 84 22        JZ         LAB_00104c0d
                 0a 00 00
        001041eb 48 8b 8d        MOV        RCX,qword ptr [RBP + local_120]
                 e8 fe ff ff
        001041f2 48 8b b5        MOV        RSI,qword ptr [RBP + local_e0]
                 28 ff ff ff
        001041f9 48 89 c2        MOV        RDX,RAX
        001041fc 48 c7 85        MOV        qword ptr [RBP + local_98],0x0
                 70 ff ff 
                 ff 00 00 
        00104207 48 8b bd        MOV        RDI,qword ptr [RBP + local_c8]
                 40 ff ff ff
        0010420e e8 bd f3        CALL       FUN_001035d0                                     undefined FUN_001035d0()
                 ff ff
        00104213 84 c0           TEST       AL,AL
        00104215 0f 85 99        JNZ        LAB_00104bb4
                 09 00 00
        0010421b 48 8b 85        MOV        RAX,qword ptr [RBP + local_e0]
                 28 ff ff ff
        00104222 48 8b b5        MOV        RSI,qword ptr [RBP + local_110]
                 f8 fe ff ff
        00104229 48 39 f0        CMP        RAX,RSI
        0010422c 0f 85 c7        JNZ        LAB_001045f9
                 03 00 00
        00104232 48 89 c6        MOV        RSI,RAX
        00104235 48 01 c0        ADD        RAX,RAX
        00104238 48 8b bd        MOV        RDI,qword ptr [RBP + local_c8]
                 40 ff ff ff
        0010423f 48 85 f6        TEST       RSI,RSI
        00104242 be 10 00        MOV        ESI,0x10
                 00 00
        00104247 48 0f 44 c6     CMOVZ      RAX,RSI
        0010424b 48 89 c6        MOV        RSI,RAX
        0010424e 48 89 85        MOV        qword ptr [RBP + local_110],RAX
                 f8 fe ff ff
        00104255 48 c1 e6 04     SHL        RSI,0x4
        00104259 e8 22 e1        CALL       <EXTERNAL>::realloc                              void * realloc(void * __ptr, siz
                 ff ff
        0010425e 48 89 c3        MOV        RBX,RAX
        00104261 48 85 c0        TEST       RAX,RAX
        00104264 0f 84 17        JZ         LAB_00104781
                 05 00 00
                             LAB_0010426a                                    XREF[1]:     00104600(j)  
        0010426a 4c 8b ad        MOV        R13,qword ptr [RBP + local_e0]
                 28 ff ff ff
        00104271 4c 89 e7        MOV        RDI,R12
        00104274 e8 d7 ed        CALL       FUN_00103050                                     undefined FUN_00103050()
                 ff ff
        00104279 4d 89 ee        MOV        R14,R13
        0010427c 49 c1 e6 04     SHL        R14,0x4
        00104280 49 01 de        ADD        R14,RBX
        00104283 49 89 06        MOV        qword ptr [R14],RAX
        00104286 48 85 c0        TEST       RAX,RAX
        00104289 0f 84 18        JZ         LAB_001046a7
                 04 00 00
        0010428f 48 8b 85        MOV        RAX,qword ptr [RBP + local_e8]
                 20 ff ff ff
        00104296 49 83 c5 01     ADD        R13,0x1
        0010429a 48 89 9d        MOV        qword ptr [RBP + local_c8],RBX
                 40 ff ff ff
        001042a1 4c 89 ad        MOV        qword ptr [RBP + local_e0],R13
                 28 ff ff ff
        001042a8 49 89 46 08     MOV        qword ptr [R14 + 0x8],RAX
        001042ac 0f 1f 40 00     NOP        dword ptr [RAX]
                             LAB_001042b0                                    XREF[4]:     00104132(j), 001042e6(j), 
                                                                                          001044ce(j), 00104699(j)  
        001042b0 41 0f b6 07     MOVZX      EAX,byte ptr [R15]
        001042b4 83 85 48        ADD        dword ptr [RBP + local_c0],0x1
                 ff ff ff 01
        001042bb 84 c0           TEST       AL,AL
        001042bd 0f 84 dd        JZ         LAB_001047a0
                 04 00 00
        001042c3 4d 89 fc        MOV        R12,R15
        001042c6 e9 10 fe        JMP        LAB_001040db
                 ff ff
        001042cb 0f              ??         0Fh
        001042cc 1f              ??         1Fh
        001042cd 44              ??         44h    D
        001042ce 00              ??         00h
        001042cf 00              ??         00h
                             LAB_001042d0                                    XREF[1]:     001040fb(j)  
        001042d0 3c 0a           CMP        AL,0xa
        001042d2 0f 85 35        JNZ        LAB_0010410d
                 fe ff ff
        001042d8 e9 28 fe        JMP        LAB_00104105
                 ff ff
        001042dd 0f              ??         0Fh
        001042de 1f              ??         1Fh
        001042df 00              ??         00h
                             LAB_001042e0                                    XREF[1]:     0010416d(j)  
        001042e0 49 89 fd        MOV        R13,RDI
        001042e3 48 85 ff        TEST       RDI,RDI
        001042e6 74 c8           JZ         LAB_001042b0
        001042e8 0f 1f 84        NOP        dword ptr [RAX + RAX*0x1]
                 00 00 00 
                 00 00
                             LAB_001042f0                                    XREF[3]:     00104199(j), 001041a2(j), 
                                                                                          001041c3(j)  
        001042f0 48 8b 5d 90     MOV        RBX,qword ptr [RBP + local_78]
        001042f4 48 8d 35        LEA        RSI,[s_GLOBAL_00107424]                          = "GLOBAL"
                 29 31 00 00
        001042fb 48 89 df        MOV        RDI,RBX
        001042fe e8 3d df        CALL       <EXTERNAL>::strcasecmp                           int strcasecmp(char * __s1, char
                 ff ff
        00104303 85 c0           TEST       EAX,EAX
        00104305 75 7b           JNZ        LAB_00104382
        00104307 49 83 fd 02     CMP        R13,0x2
        0010430b 0f 85 d2        JNZ        LAB_00104be3
                 08 00 00
        00104311 4c 8b b5        MOV        R14,qword ptr [RBP + local_f8]
                 10 ff ff ff
        00104318 4c 8b 65 98     MOV        R12,qword ptr [RBP + local_70]
        0010431c 4d 85 f6        TEST       R14,R14
        0010431f 0f 84 ee        JZ         LAB_00104613
                 02 00 00
        00104325 4c 8b ad        MOV        R13,qword ptr [RBP + local_f0]
                 18 ff ff ff
        0010432c 31 db           XOR        EBX,EBX
        0010432e eb 0d           JMP        LAB_0010433d
                             LAB_00104330                                    XREF[1]:     00104353(j)  
        00104330 48 83 c3 01     ADD        RBX,0x1
        00104334 49 39 de        CMP        R14,RBX
        00104337 0f 84 c8        JZ         LAB_00104605
                 02 00 00
                             LAB_0010433d                                    XREF[1]:     0010432e(j)  
        0010433d 48 89 d8        MOV        RAX,RBX
        00104340 4c 89 e6        MOV        RSI,R12
        00104343 48 c1 e0 04     SHL        RAX,0x4
        00104347 49 8b 7c        MOV        RDI,qword ptr [R13 + RAX*0x1]
                 05 00
        0010434c e8 ef df        CALL       <EXTERNAL>::strcmp                               int strcmp(char * __s1, char * _
                 ff ff
        00104351 85 c0           TEST       EAX,EAX
        00104353 75 db           JNZ        LAB_00104330
        00104355 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        0010435b 4d 89 e0        MOV        R8,R12
        0010435e 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 db 5c 00 00
        00104365 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_duplicate_GLO_001071   = "asm error line %u: duplicate 
                 4c 2e 00 00
        0010436c be 01 00        MOV        ESI,0x1
                 00 00
        00104371 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104378 e8 63 e0        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        0010437d e9 78 01        JMP        LAB_001044fa
                 00 00
                             LAB_00104382                                    XREF[1]:     00104305(j)  
        00104382 48 8d 15        LEA        RDX,[PTR_DAT_00109a80]                           = 0010766f
                 f7 56 00 00
        00104389 4c 89 ad        MOV        qword ptr [RBP + local_d0],R13
                 38 ff ff ff
        00104390 45 31 e4        XOR        R12D,R12D
        00104393 49 89 d6        MOV        R14,RDX
        00104396 eb 1a           JMP        LAB_001043b2
        00104398 0f              ??         0Fh
        00104399 1f              ??         1Fh
        0010439a 84              ??         84h
        0010439b 00              ??         00h
        0010439c 00              ??         00h
        0010439d 00              ??         00h
        0010439e 00              ??         00h
        0010439f 00              ??         00h
                             LAB_001043a0                                    XREF[1]:     001043c2(j)  
        001043a0 49 83 c4 01     ADD        R12,0x1
        001043a4 49 83 c6 18     ADD        R14,0x18
        001043a8 49 83 fc 19     CMP        R12,0x19
        001043ac 0f 84 08        JZ         LAB_001046ba
                 03 00 00
                             LAB_001043b2                                    XREF[1]:     00104396(j)  
        001043b2 4d 8b 2e        MOV        R13,qword ptr [R14]=>PTR_DAT_00109a80            = 0010766f
                                                                                             = 00107674
        001043b5 48 89 df        MOV        RDI,RBX
        001043b8 4c 89 ee        MOV        RSI=>DAT_0010766f,R13                            = 50h    P
                                                                                             = 44h    D
        001043bb e8 80 de        CALL       <EXTERNAL>::strcasecmp                           int strcasecmp(char * __s1, char
                 ff ff
        001043c0 85 c0           TEST       EAX,EAX
        001043c2 75 dc           JNZ        LAB_001043a0
        001043c4 49 6b d4 18     IMUL       RDX,R12,0x18
        001043c8 48 8d 05        LEA        RAX,[PTR_DAT_00109a80]                           = 0010766f
                 b1 56 00 00
        001043cf 4d 89 ee        MOV        R14,R13
        001043d2 4c 8b ad        MOV        R13,qword ptr [RBP + local_d0]
                 38 ff ff ff
        001043d9 49 8d 4d ff     LEA        RCX,[R13 + -0x1]
        001043dd 48 01 c2        ADD        RDX=>PTR_DAT_00109a80,RAX                        = 0010766f
        001043e0 0f b6 42 09     MOVZX      EAX,byte ptr [RDX + 0x9]=>DAT_00109a89           = 01h
        001043e4 88 85 38        MOV        byte ptr [RBP + local_d0],AL
                 ff ff ff
        001043ea 48 39 c1        CMP        RCX,RAX
        001043ed 0f 85 44        JNZ        LAB_00104937
                 05 00 00
        001043f3 48 8b 85        MOV        RAX,qword ptr [RBP + local_100]
                 08 ff ff ff
        001043fa 48 8b b5        MOV        RSI,qword ptr [RBP + local_e8]
                 20 ff ff ff
        00104401 48 89 85        MOV        qword ptr [RBP + local_128],RAX
                 e0 fe ff ff
        00104408 48 39 b5        CMP        qword ptr [RBP + local_118],RSI
                 f0 fe ff ff
        0010440f 0f 84 1b        JZ         LAB_00104730
                 03 00 00
                             LAB_00104415                                    XREF[1]:     0010477b(j)  
        00104415 48 8b 9d        MOV        RBX,qword ptr [RBP + local_e8]
                 20 ff ff ff
        0010441c 8b 85 30        MOV        EAX,dword ptr [RBP + local_d8]
                 ff ff ff
        00104422 45 31 f6        XOR        R14D,R14D
        00104425 48 c1 e3 05     SHL        RBX,0x5
        00104429 48 03 9d        ADD        RBX,qword ptr [RBP + local_128]
                 e0 fe ff ff
        00104430 80 bd 38        CMP        byte ptr [RBP + local_d0],0x0
                 ff ff ff 00
        00104437 89 43 18        MOV        dword ptr [RBX + 0x18],EAX
        0010443a 48 8d 45 90     LEA        RAX=>local_78,[RBP + -0x70]
        0010443e 48 89 13        MOV        qword ptr [RBX],RDX=>PTR_DAT_00109a80            = 0010766f
        00104441 48 c7 43        MOV        qword ptr [RBX + 0x8],0x0
                 08 00 00 
                 00 00
        00104449 48 c7 43        MOV        qword ptr [RBX + 0x10],0x0
                 10 00 00 
                 00 00
        00104451 48 89 85        MOV        qword ptr [RBP + local_d8],RAX
                 30 ff ff ff
        00104458 74 5e           JZ         LAB_001044b8
        0010445a 4c 89 bd        MOV        qword ptr [RBP + local_100],R15
                 08 ff ff ff
        00104461 4d 89 f7        MOV        R15,R14
        00104464 0f 1f 40 00     NOP        dword ptr [RAX]
                             LAB_00104468                                    XREF[1]:     001044af(j)  
        00104468 48 8b 85        MOV        RAX,qword ptr [RBP + local_d8]
                 30 ff ff ff
        0010446f 4e 8b 64        MOV        R12,qword ptr [RAX + R15*local_70 + 0x8]
                 f8 08
        00104474 4c 89 e7        MOV        RDI,R12
        00104477 e8 34 de        CALL       <EXTERNAL>::strlen                               size_t strlen(char * __s)
                 ff ff
        0010447c 4c 8d 68 01     LEA        R13,[RAX + 0x1]
        00104480 4c 89 ef        MOV        RDI,R13
        00104483 e8 e8 de        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        00104488 48 89 c7        MOV        RDI,RAX
        0010448b 48 85 c0        TEST       RAX,RAX
        0010448e 0f 84 c1        JZ         LAB_00104f55
                 0a 00 00
        00104494 4c 89 ea        MOV        RDX,R13
        00104497 4c 89 e6        MOV        RSI,R12
        0010449a e8 c1 de        CALL       <EXTERNAL>::memcpy                               void * memcpy(void * __dest, voi
                 ff ff
        0010449f 4a 89 44        MOV        qword ptr [RBX + R15*0x8 + 0x8],RAX
                 fb 08
        001044a4 49 83 c7 01     ADD        R15,0x1
        001044a8 44 38 bd        CMP        byte ptr [RBP + local_d0],R15B
                 38 ff ff ff
        001044af 77 b7           JA         LAB_00104468
        001044b1 4c 8b bd        MOV        R15,qword ptr [RBP + local_100]
                 08 ff ff ff
                             LAB_001044b8                                    XREF[1]:     00104458(j)  
        001044b8 48 8b 85        MOV        RAX,qword ptr [RBP + local_128]
                 e0 fe ff ff
        001044bf 48 83 85        ADD        qword ptr [RBP + local_e8],0x1
                 20 ff ff 
                 ff 01
        001044c7 48 89 85        MOV        qword ptr [RBP + local_100],RAX
                 08 ff ff ff
        001044ce e9 dd fd        JMP        LAB_001042b0
                 ff ff
                             LAB_001044d3                                    XREF[1]:     00104181(j)  
        001044d3 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        001044d9 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 60 5b 00 00
        001044e0 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_too_many_toke_001073   = "asm error line %u: too many t
                 d1 2e 00 00
        001044e7 31 c0           XOR        EAX,EAX
        001044e9 be 01 00        MOV        ESI,0x1
                 00 00
        001044ee 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        001044f5 e8 e6 de        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
                             LAB_001044fa                                    XREF[11]:    0010437d(j), 001046b5(j), 
                                                                                          001046e4(j), 00104788(j), 
                                                                                          0010479b(j), 00104961(j), 
                                                                                          0010498d(j), 00104bde(j), 
                                                                                          00104c08(j), 00104c34(j), 
                                                                                          00104f68(j)  
        001044fa 48 8b bd        MOV        RDI,qword ptr [RBP + local_108]
                 00 ff ff ff
        00104501 e8 2a dd        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104506 48 83 bd        CMP        qword ptr [RBP + local_e8],0x0
                 20 ff ff 
                 ff 00
        0010450e c6 85 48        MOV        byte ptr [RBP + local_c0],0x0
                 ff ff ff 00
        00104515 74 2d           JZ         LAB_00104544
                             LAB_00104517                                    XREF[1]:     00104a25(j)  
        00104517 4c 8b b5        MOV        R14,qword ptr [RBP + local_e8]
                 20 ff ff ff
        0010451e 31 db           XOR        EBX,EBX
                             LAB_00104520                                    XREF[1]:     00104542(j)  
        00104520 49 89 dc        MOV        R12,RBX
        00104523 48 83 c3 01     ADD        RBX,0x1
        00104527 49 c1 e4 05     SHL        R12,0x5
        0010452b 4b 8b 7c        MOV        RDI,qword ptr [R13 + R12*0x1 + 0x8]
                 25 08
        00104530 e8 fb dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104535 4b 8b 7c        MOV        RDI,qword ptr [R13 + R12*0x1 + 0x10]
                 25 10
        0010453a e8 f1 dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        0010453f 4c 39 f3        CMP        RBX,R14
        00104542 72 dc           JC         LAB_00104520
                             LAB_00104544                                    XREF[2]:     00104515(j), 0010472b(j)  
        00104544 4c 89 ef        MOV        RDI,R13
        00104547 e8 e4 dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        0010454c 48 8b 85        MOV        RAX,qword ptr [RBP + local_f8]
                 10 ff ff ff
        00104553 48 8b b5        MOV        RSI,qword ptr [RBP + local_f0]
                 18 ff ff ff
        0010455a 48 89 c3        MOV        RBX,RAX
        0010455d 49 89 f4        MOV        R12,RSI
        00104560 48 c1 e3 04     SHL        RBX,0x4
        00104564 48 01 f3        ADD        RBX,RSI
        00104567 48 85 c0        TEST       RAX,RAX
        0010456a 74 16           JZ         LAB_00104582
        0010456c 0f 1f 40 00     NOP        dword ptr [RAX]
                             LAB_00104570                                    XREF[1]:     00104580(j)  
        00104570 49 8b 3c 24     MOV        RDI,qword ptr [R12]
        00104574 49 83 c4 10     ADD        R12,0x10
        00104578 e8 b3 dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        0010457d 4c 39 e3        CMP        RBX,R12
        00104580 75 ee           JNZ        LAB_00104570
                             LAB_00104582                                    XREF[1]:     0010456a(j)  
        00104582 48 8b bd        MOV        RDI,qword ptr [RBP + local_f0]
                 18 ff ff ff
        00104589 e8 a2 dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        0010458e 48 8b 85        MOV        RAX,qword ptr [RBP + local_e0]
                 28 ff ff ff
        00104595 48 8b b5        MOV        RSI,qword ptr [RBP + local_c8]
                 40 ff ff ff
        0010459c 49 89 c4        MOV        R12,RAX
        0010459f 48 89 f3        MOV        RBX,RSI
        001045a2 49 c1 e4 04     SHL        R12,0x4
        001045a6 49 01 f4        ADD        R12,RSI
        001045a9 48 85 c0        TEST       RAX,RAX
        001045ac 74 13           JZ         LAB_001045c1
        001045ae 66 90           NOP
                             LAB_001045b0                                    XREF[1]:     001045bf(j)  
        001045b0 48 8b 3b        MOV        RDI,qword ptr [RBX]
        001045b3 48 83 c3 10     ADD        RBX,0x10
        001045b7 e8 74 dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001045bc 49 39 dc        CMP        R12,RBX
        001045bf 75 ef           JNZ        LAB_001045b0
                             LAB_001045c1                                    XREF[1]:     001045ac(j)  
        001045c1 48 8b bd        MOV        RDI,qword ptr [RBP + local_c8]
                 40 ff ff ff
        001045c8 e8 63 dc        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001045cd 48 8b 45 c8     MOV        RAX,qword ptr [RBP + local_40]
        001045d1 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        001045da 0f 85 a3        JNZ        LAB_00104f83
                 09 00 00
        001045e0 0f b6 85        MOVZX      EAX,byte ptr [RBP + local_c0]
                 48 ff ff ff
        001045e7 48 81 c4        ADD        RSP,0x128
                 28 01 00 00
        001045ee 5b              POP        RBX
        001045ef 41 5c           POP        R12
        001045f1 41 5d           POP        R13
        001045f3 41 5e           POP        R14
        001045f5 41 5f           POP        R15
        001045f7 5d              POP        RBP
        001045f8 c3              RET
                             LAB_001045f9                                    XREF[1]:     0010422c(j)  
        001045f9 48 8b 9d        MOV        RBX,qword ptr [RBP + local_c8]
                 40 ff ff ff
        00104600 e9 65 fc        JMP        LAB_0010426a
                 ff ff
                             LAB_00104605                                    XREF[1]:     00104337(j)  
        00104605 48 83 bd        CMP        qword ptr [RBP + local_f8],0x3f
                 10 ff ff 
                 ff 3f
        0010460d 0f 87 53        JA         LAB_00104966
                 03 00 00
                             LAB_00104613                                    XREF[1]:     0010431f(j)  
        00104613 48 8b 85        MOV        RAX,qword ptr [RBP + local_f8]
                 10 ff ff ff
        0010461a 48 8b b5        MOV        RSI,qword ptr [RBP + local_130]
                 d8 fe ff ff
        00104621 48 39 f0        CMP        RAX,RSI
        00104624 75 78           JNZ        LAB_0010469e
        00104626 48 89 c6        MOV        RSI,RAX
        00104629 48 01 c0        ADD        RAX,RAX
        0010462c 48 8b bd        MOV        RDI,qword ptr [RBP + local_f0]
                 18 ff ff ff
        00104633 48 85 f6        TEST       RSI,RSI
        00104636 be 10 00        MOV        ESI,0x10
                 00 00
        0010463b 48 0f 44 c6     CMOVZ      RAX,RSI
        0010463f 48 89 85        MOV        qword ptr [RBP + local_130],RAX
                 d8 fe ff ff
        00104646 48 c1 e0 04     SHL        RAX,0x4
        0010464a 48 89 c6        MOV        RSI,RAX
        0010464d e8 2e dd        CALL       <EXTERNAL>::realloc                              void * realloc(void * __ptr, siz
                 ff ff
        00104652 49 89 c6        MOV        R14,RAX
        00104655 48 85 c0        TEST       RAX,RAX
        00104658 0f 84 23        JZ         LAB_00104781
                 01 00 00
                             LAB_0010465e                                    XREF[1]:     001046a5(j)  
        0010465e 4c 8b ad        MOV        R13,qword ptr [RBP + local_f8]
                 10 ff ff ff
        00104665 4c 89 e7        MOV        RDI,R12
        00104668 e8 e3 e9        CALL       FUN_00103050                                     undefined FUN_00103050()
                 ff ff
        0010466d 4c 89 eb        MOV        RBX,R13
        00104670 48 c1 e3 04     SHL        RBX,0x4
        00104674 4c 01 f3        ADD        RBX,R14
        00104677 48 89 03        MOV        qword ptr [RBX],RAX
        0010467a 48 85 c0        TEST       RAX,RAX
        0010467d 0f 84 0a        JZ         LAB_0010478d
                 01 00 00
        00104683 44 89 6b 08     MOV        dword ptr [RBX + 0x8],R13D
        00104687 49 83 c5 01     ADD        R13,0x1
        0010468b 4c 89 ad        MOV        qword ptr [RBP + local_f8],R13
                 10 ff ff ff
        00104692 4c 89 b5        MOV        qword ptr [RBP + local_f0],R14
                 18 ff ff ff
        00104699 e9 12 fc        JMP        LAB_001042b0
                 ff ff
                             LAB_0010469e                                    XREF[1]:     00104624(j)  
        0010469e 4c 8b b5        MOV        R14,qword ptr [RBP + local_f0]
                 18 ff ff ff
        001046a5 eb b7           JMP        LAB_0010465e
                             LAB_001046a7                                    XREF[1]:     00104289(j)  
        001046a7 48 89 9d        MOV        qword ptr [RBP + local_c8],RBX
                 40 ff ff ff
        001046ae 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        001046b5 e9 40 fe        JMP        LAB_001044fa
                 ff ff
                             LAB_001046ba                                    XREF[1]:     001043ac(j)  
        001046ba 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        001046c0 49 89 d8        MOV        R8,RBX
        001046c3 be 01 00        MOV        ESI,0x1
                 00 00
        001046c8 31 c0           XOR        EAX,EAX
        001046ca 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 6f 59 00 00
        001046d1 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_unknown_mnemo_001073   = "asm error line %u: unknown mn
                 b0 2c 00 00
        001046d8 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        001046df e8 fc dc        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        001046e4 e9 11 fe        JMP        LAB_001044fa
                 ff ff
                             LAB_001046e9                                    XREF[1]:     00104049(j)  
        001046e9 48 c7 85        MOV        qword ptr [RBP + local_c8],0x0
                 40 ff ff 
                 ff 00 00 
        001046f4 45 31 ed        XOR        R13D,R13D
        001046f7 48 c7 85        MOV        qword ptr [RBP + local_f0],0x0
                 18 ff ff 
                 ff 00 00 
        00104702 48 c7 85        MOV        qword ptr [RBP + local_e0],0x0
                 28 ff ff 
                 ff 00 00 
        0010470d 48 c7 85        MOV        qword ptr [RBP + local_f8],0x0
                 10 ff ff 
                 ff 00 00 
                             LAB_00104718                                    XREF[1]:     00104932(j)  
        00104718 48 8b bd        MOV        RDI,qword ptr [RBP + local_108]
                 00 ff ff ff
        0010471f e8 0c db        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104724 c6 85 48        MOV        byte ptr [RBP + local_c0],0x0
                 ff ff ff 00
        0010472b e9 14 fe        JMP        LAB_00104544
                 ff ff
                             LAB_00104730                                    XREF[1]:     0010440f(j)  
        00104730 48 8b 85        MOV        RAX,qword ptr [RBP + local_118]
                 f0 fe ff ff
        00104737 48 8b bd        MOV        RDI,qword ptr [RBP + local_100]
                 08 ff ff ff
        0010473e 48 89 95        MOV        qword ptr [RBP + local_140],RDX=>PTR_DAT_00109   = 0010766f
                 c8 fe ff ff
        00104745 48 89 c1        MOV        RCX,RAX
        00104748 48 01 c1        ADD        RCX,RAX
        0010474b 48 85 c0        TEST       RAX,RAX
        0010474e b8 40 00        MOV        EAX,0x40
                 00 00
        00104753 48 0f 45 c1     CMOVNZ     RAX,RCX
        00104757 48 89 85        MOV        qword ptr [RBP + local_118],RAX
                 f0 fe ff ff
        0010475e 48 c1 e0 05     SHL        RAX,0x5
        00104762 48 89 c6        MOV        RSI,RAX
        00104765 e8 16 dc        CALL       <EXTERNAL>::realloc                              void * realloc(void * __ptr, siz
                 ff ff
        0010476a 48 8b 95        MOV        RDX,qword ptr [RBP + local_140]
                 c8 fe ff ff
        00104771 48 85 c0        TEST       RAX,RAX
        00104774 48 89 85        MOV        qword ptr [RBP + local_128],RAX
                 e0 fe ff ff
        0010477b 0f 85 94        JNZ        LAB_00104415
                 fc ff ff
                             LAB_00104781                                    XREF[2]:     00104264(j), 00104658(j)  
        00104781 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104788 e9 6d fd        JMP        LAB_001044fa
                 ff ff
                             LAB_0010478d                                    XREF[1]:     0010467d(j)  
        0010478d 4c 89 b5        MOV        qword ptr [RBP + local_f0],R14
                 18 ff ff ff
        00104794 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        0010479b e9 5a fd        JMP        LAB_001044fa
                 ff ff
                             LAB_001047a0                                    XREF[1]:     001042bd(j)  
        001047a0 48 83 bd        CMP        qword ptr [RBP + local_e8],0x0
                 20 ff ff 
                 ff 00
        001047a8 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        001047af 0f 84 63        JZ         LAB_00104918
                 01 00 00
        001047b5 48 8b 9d        MOV        RBX,qword ptr [RBP + local_e8]
                 20 ff ff ff
        001047bc be 04 00        MOV        ESI,0x4
                 00 00
        001047c1 48 89 df        MOV        RDI,RBX
        001047c4 e8 67 db        CALL       <EXTERNAL>::calloc                               void * calloc(size_t __nmemb, si
                 ff ff
        001047c9 be 04 00        MOV        ESI,0x4
                 00 00
        001047ce 48 89 df        MOV        RDI,RBX
        001047d1 49 89 c7        MOV        R15,RAX
        001047d4 e8 57 db        CALL       <EXTERNAL>::calloc                               void * calloc(size_t __nmemb, si
                 ff ff
        001047d9 4d 85 ff        TEST       R15,R15
        001047dc 0f 94 c2        SETZ       DL
        001047df 48 85 c0        TEST       RAX,RAX
        001047e2 49 89 c4        MOV        R12,RAX
        001047e5 0f 94 c0        SETZ       AL
        001047e8 08 c2           OR         DL,AL
        001047ea 88 95 48        MOV        byte ptr [RBP + local_c0],DL
                 ff ff ff
        001047f0 0f 85 7b        JNZ        LAB_00104c71
                 04 00 00
        001047f6 48 8d 85        LEA        RAX=>local_a8,[RBP + -0xa0]
                 60 ff ff ff
        001047fd 4c 89 ad        MOV        qword ptr [RBP + local_120],R13
                 e8 fe ff ff
        00104804 4c 89 eb        MOV        RBX,R13
        00104807 48 c7 85        MOV        qword ptr [RBP + local_d8],0x0
                 30 ff ff 
                 ff 00 00 
        00104812 48 89 85        MOV        qword ptr [RBP + local_100],RAX
                 08 ff ff ff
        00104819 4c 89 a5        MOV        qword ptr [RBP + local_d0],R12
                 38 ff ff ff
                             LAB_00104820                                    XREF[1]:     00104a4b(j)  
        00104820 48 8b 13        MOV        RDX,qword ptr [RBX]
        00104823 45 31 e4        XOR        R12D,R12D
        00104826 41 be 01        MOV        R14D,0x1
                 00 00 00
        0010482c eb 38           JMP        LAB_00104866
                             LAB_0010482e                                    XREF[1]:     001048aa(j)  
        0010482e 83 f8 02        CMP        EAX,0x2
        00104831 75 2f           JNZ        LAB_00104862
        00104833 48 8b 7c        MOV        RDI,qword ptr [RBX + RCX*0x8 + 0x8]
                 cb 08
        00104838 48 8d b5        LEA        RSI=>local_98,[RBP + -0x90]
                 70 ff ff ff
        0010483f e8 bc ef        CALL       FUN_00103800                                     undefined FUN_00103800()
                 ff ff
        00104844 84 c0           TEST       AL,AL
        00104846 0f 84 41        JZ         LAB_00104c8d
                 04 00 00
        0010484c 48 8b bd        MOV        RDI,qword ptr [RBP + local_98]
                 70 ff ff ff
        00104853 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        00104857 e8 34 e7        CALL       FUN_00102f90                                     undefined FUN_00102f90()
                 ff ff
        0010485c 48 8b 13        MOV        RDX,qword ptr [RBX]
        0010485f 41 01 c6        ADD        R14D,EAX
                             LAB_00104862                                    XREF[5]:     00104831(j), 001048e4(j), 
                                                                                          00104995(j), 0010499f(j), 
                                                                                          001049e0(j)  
        00104862 41 83 c4 01     ADD        R12D,0x1
                             LAB_00104866                                    XREF[1]:     0010482c(j)  
        00104866 44 38 62 09     CMP        byte ptr [RDX + 0x9],R12B
        0010486a 0f 86 ba        JBE        LAB_00104a2a
                 01 00 00
        00104870 48 c7 85        MOV        qword ptr [RBP + local_a0],0x0
                 68 ff ff 
                 ff 00 00 
        0010487b 41 0f b6 cc     MOVZX      ECX,R12B
        0010487f 48 c7 85        MOV        qword ptr [RBP + local_98],0x0
                 70 ff ff 
                 ff 00 00 
        0010488a 8b 44 8a 0c     MOV        EAX,dword ptr [RDX + RCX*0x4 + 0xc]
        0010488e c7 85 60        MOV        dword ptr [RBP + local_a8],0x0
                 ff ff ff 
                 00 00 00 00
        00104898 83 f8 03        CMP        EAX,0x3
        0010489b 0f 84 03        JZ         LAB_001049a4
                 01 00 00
        001048a1 0f 87 eb        JA         LAB_00104992
                 00 00 00
        001048a7 83 f8 01        CMP        EAX,0x1
        001048aa 75 82           JNZ        LAB_0010482e
        001048ac 48 8b 7c        MOV        RDI,qword ptr [RBX + RCX*0x8 + 0x8]
                 cb 08
        001048b1 80 3f 2d        CMP        byte ptr [RDI],0x2d
        001048b4 0f 84 2b        JZ         LAB_001049e5
                 01 00 00
        001048ba 48 8d b5        LEA        RSI=>local_a0,[RBP + -0x98]
                 68 ff ff ff
        001048c1 e8 aa ed        CALL       FUN_00103670                                     undefined FUN_00103670()
                 ff ff
        001048c6 84 c0           TEST       AL,AL
        001048c8 0f 84 17        JZ         LAB_001049e5
                 01 00 00
        001048ce 48 8b bd        MOV        RDI,qword ptr [RBP + local_a0]
                 68 ff ff ff
        001048d5 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        001048d9 e8 42 e6        CALL       FUN_00102f20                                     undefined FUN_00102f20()
                 ff ff
        001048de 48 8b 13        MOV        RDX,qword ptr [RBX]
        001048e1 41 01 c6        ADD        R14D,EAX
        001048e4 e9 79 ff        JMP        LAB_00104862
                 ff ff
                             LAB_001048e9                                    XREF[1]:     00104054(j)  
        001048e9 48 c7 85        MOV        qword ptr [RBP + local_f0],0x0
                 18 ff ff 
                 ff 00 00 
        001048f4 45 31 ed        XOR        R13D,R13D
        001048f7 48 c7 85        MOV        qword ptr [RBP + local_c8],0x0
                 40 ff ff 
                 ff 00 00 
        00104902 48 c7 85        MOV        qword ptr [RBP + local_f8],0x0
                 10 ff ff 
                 ff 00 00 
        0010490d 48 c7 85        MOV        qword ptr [RBP + local_e0],0x0
                 28 ff ff 
                 ff 00 00 
                             LAB_00104918                                    XREF[1]:     001047af(j)  
        00104918 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 21 57 00 00
        0010491f 48 8d 15        LEA        RDX,[s_asm_error:_empty_program_0010742b]        = "asm error: empty program\n"
                 05 2b 00 00
        00104926 be 01 00        MOV        ESI,0x1
                 00 00
        0010492b 31 c0           XOR        EAX,EAX
        0010492d e8 ae da        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104932 e9 e1 fd        JMP        LAB_00104718
                 ff ff
                             LAB_00104937                                    XREF[1]:     001043ed(j)  
        00104937 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        0010493d 4d 89 f0        MOV        R8=>DAT_0010766f,R14                             = 50h    P
        00104940 be 01 00        MOV        ESI,0x1
                 00 00
        00104945 31 c0           XOR        EAX,EAX
        00104947 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 f2 56 00 00
        0010494e 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_wrong_operand_001072   = "asm error line %u: wrong oper
                 bb 28 00 00
        00104955 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        0010495c e8 7f da        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104961 e9 94 fb        JMP        LAB_001044fa
                 ff ff
                             LAB_00104966                                    XREF[1]:     0010460d(j)  
        00104966 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        0010496c 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 cd 56 00 00
        00104973 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_too_many_glob_001071   = "asm error line %u: too many g
                 6e 28 00 00
        0010497a 31 c0           XOR        EAX,EAX
        0010497c be 01 00        MOV        ESI,0x1
                 00 00
        00104981 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104988 e8 53 da        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        0010498d e9 68 fb        JMP        LAB_001044fa
                 ff ff
                             LAB_00104992                                    XREF[1]:     001048a1(j)  
        00104992 83 f8 04        CMP        EAX,0x4
        00104995 0f 85 c7        JNZ        LAB_00104862
                 fe ff ff
        0010499b 41 83 c6 01     ADD        R14D,0x1
        0010499f e9 be fe        JMP        LAB_00104862
                 ff ff
                             LAB_001049a4                                    XREF[1]:     0010489b(j)  
        001049a4 48 8b 54        MOV        RDX,qword ptr [RBX + RCX*0x8 + 0x8]
                 cb 08
        001049a9 48 8b b5        MOV        RSI,qword ptr [RBP + local_f8]
                 10 ff ff ff
        001049b0 48 8b 8d        MOV        RCX,qword ptr [RBP + local_100]
                 08 ff ff ff
        001049b7 48 8b bd        MOV        RDI,qword ptr [RBP + local_f0]
                 18 ff ff ff
        001049be e8 1d f4        CALL       FUN_00103de0                                     undefined FUN_00103de0()
                 ff ff
        001049c3 84 c0           TEST       AL,AL
        001049c5 0f 84 a2        JZ         LAB_00104f6d
                 05 00 00
        001049cb 8b bd 60        MOV        EDI,dword ptr [RBP + local_a8]
                 ff ff ff
        001049d1 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        001049d5 e8 46 e5        CALL       FUN_00102f20                                     undefined FUN_00102f20()
                 ff ff
        001049da 48 8b 13        MOV        RDX,qword ptr [RBX]
        001049dd 41 01 c6        ADD        R14D,EAX
        001049e0 e9 7d fe        JMP        LAB_00104862
                 ff ff
                             LAB_001049e5                                    XREF[2]:     001048b4(j), 001048c8(j)  
        001049e5 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        001049ec 8b 4b 18        MOV        ECX,dword ptr [RBX + 0x18]
        001049ef 31 c0           XOR        EAX,EAX
        001049f1 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_unsig_001072   = "asm error line %u: invalid un
                 48 28 00 00
        001049f8 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 41 56 00 00
        001049ff be 01 00        MOV        ESI,0x1
                 00 00
                             LAB_00104a04                                    XREF[3]:     00104caa(j), 00104dcb(j), 
                                                                                          00104e37(j)  
        00104a04 e8 d7 d9        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104a09 4c 89 ff        MOV        RDI,R15
        00104a0c e8 1f d8        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104a11 4c 89 e7        MOV        RDI,R12
        00104a14 e8 17 d8        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_00104a19                                    XREF[3]:     00104c88(j), 00104cea(j), 
                                                                                          001052b2(j)  
        00104a19 48 8b bd        MOV        RDI,qword ptr [RBP + local_108]
                 00 ff ff ff
        00104a20 e8 0b d8        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104a25 e9 ed fa        JMP        LAB_00104517
                 ff ff
                             LAB_00104a2a                                    XREF[1]:     0010486a(j)  
        00104a2a 48 8b 85        MOV        RAX,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104a31 48 83 c3 20     ADD        RBX,0x20
        00104a35 45 89 34 87     MOV        dword ptr [R15 + RAX*0x4],R14D
        00104a39 48 83 c0 01     ADD        RAX,0x1
        00104a3d 48 89 85        MOV        qword ptr [RBP + local_d8],RAX
                 30 ff ff ff
        00104a44 48 3b 85        CMP        RAX,qword ptr [RBP + local_e8]
                 20 ff ff ff
        00104a4b 0f 85 cf        JNZ        LAB_00104820
                 fd ff ff
        00104a51 48 8d 85        LEA        RAX=>local_b0,[RBP + -0xa8]
                 58 ff ff ff
        00104a58 4c 89 bd        MOV        qword ptr [RBP + local_d8],R15
                 30 ff ff ff
        00104a5f c7 85 e0        MOV        dword ptr [RBP + local_128],0x14
                 fe ff ff 
                 14 00 00 00
        00104a69 48 89 85        MOV        qword ptr [RBP + local_148],RAX
                 c0 fe ff ff
        00104a70 4c 89 ad        MOV        qword ptr [RBP + local_100],R13
                 08 ff ff ff
                             LAB_00104a77                                    XREF[1]:     00104ecc(j)  
        00104a77 48 8b 85        MOV        RAX,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104a7e 45 31 ff        XOR        R15D,R15D
        00104a81 c7 00 00        MOV        dword ptr [RAX],0x0
                 00 00 00
        00104a87 48 8b 85        MOV        RAX,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104a8e 8b 00           MOV        EAX,dword ptr [RAX]
        00104a90 eb 1c           JMP        LAB_00104aae
                             LAB_00104a92                                    XREF[1]:     00104ac0(j)  
        00104a92 48 8b b5        MOV        RSI,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104a99 42 89 04 be     MOV        dword ptr [RSI + R15*0x4],EAX
        00104a9d 48 8b b5        MOV        RSI,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104aa4 42 03 04 be     ADD        EAX,dword ptr [RSI + R15*0x4]
        00104aa8 0f 82 01        JC         LAB_00104caf
                 02 00 00
                             LAB_00104aae                                    XREF[1]:     00104a90(j)  
        00104aae 4c 89 bd        MOV        qword ptr [RBP + local_130],R15
                 d8 fe ff ff
        00104ab5 49 83 c7 01     ADD        R15,0x1
        00104ab9 4c 39 bd        CMP        qword ptr [RBP + local_e8],R15
                 20 ff ff ff
        00104ac0 75 d0           JNZ        LAB_00104a92
        00104ac2 89 85 c8        MOV        dword ptr [RBP + local_140],EAX
                 fe ff ff
        00104ac8 45 31 e4        XOR        R12D,R12D
        00104acb bb 01 00        MOV        EBX,0x1
                 00 00
        00104ad0 c6 85 f0        MOV        byte ptr [RBP + local_118],0x0
                 fe ff ff 00
        00104ad7 c6 85 f8        MOV        byte ptr [RBP + local_110],0x0
                 fe ff ff 00
        00104ade eb 37           JMP        LAB_00104b17
                             LAB_00104ae0                                    XREF[1]:     00104b75(j)  
        00104ae0 83 fa 02        CMP        EDX,0x2
        00104ae3 75 2b           JNZ        LAB_00104b10
        00104ae5 49 8b 7c        MOV        RDI,qword ptr [R14 + RAX*0x8 + 0x8]
                 c6 08
        00104aea 48 8d b5        LEA        RSI=>local_a0,[RBP + -0x98]
                 68 ff ff ff
        00104af1 e8 0a ed        CALL       FUN_00103800                                     undefined FUN_00103800()
                 ff ff
        00104af6 84 c0           TEST       AL,AL
        00104af8 0f 84 95        JZ         LAB_00104e93
                 03 00 00
                             LAB_00104afe                                    XREF[1]:     00104f2a(j)  
        00104afe 48 8b bd        MOV        RDI,qword ptr [RBP + local_a0]
                 68 ff ff ff
        00104b05 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        00104b09 e8 82 e4        CALL       FUN_00102f90                                     undefined FUN_00102f90()
                 ff ff
        00104b0e 01 c3           ADD        EBX,EAX
                             LAB_00104b10                                    XREF[5]:     00104ae3(j), 00104baf(j), 
                                                                                          00104cf2(j), 00104e04(j), 
                                                                                          00104f09(j)  
        00104b10 80 85 f8        ADD        byte ptr [RBP + local_110],0x1
                 fe ff ff 01
                             LAB_00104b17                                    XREF[2]:     00104ade(j), 00104e8e(j)  
        00104b17 4d 89 e6        MOV        R14,R12
        00104b1a 0f b6 85        MOVZX      EAX,byte ptr [RBP + local_110]
                 f8 fe ff ff
        00104b21 49 c1 e6 05     SHL        R14,0x5
        00104b25 4c 03 b5        ADD        R14,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104b2c 49 8b 16        MOV        RDX,qword ptr [R14]
        00104b2f 38 42 09        CMP        byte ptr [RDX + 0x9],AL
        00104b32 0f 86 29        JBE        LAB_00104e61
                 03 00 00
        00104b38 0f b6 85        MOVZX      EAX,byte ptr [RBP + local_110]
                 f8 fe ff ff
        00104b3f 48 c7 85        MOV        qword ptr [RBP + local_a8],0x0
                 60 ff ff 
                 ff 00 00 
        00104b4a 48 c7 85        MOV        qword ptr [RBP + local_a0],0x0
                 68 ff ff 
                 ff 00 00 
        00104b55 c7 85 58        MOV        dword ptr [RBP + local_b0],0x0
                 ff ff ff 
                 00 00 00 00
        00104b5f 8b 54 82 0c     MOV        EDX,dword ptr [RDX + RAX*0x4 + 0xc]
        00104b63 83 fa 03        CMP        EDX,0x3
        00104b66 0f 84 64        JZ         LAB_00104dd0
                 02 00 00
        00104b6c 0f 87 7d        JA         LAB_00104cef
                 01 00 00
        00104b72 83 fa 01        CMP        EDX,0x1
        00104b75 0f 85 65        JNZ        LAB_00104ae0
                 ff ff ff
        00104b7b 49 8b 7c        MOV        RDI,qword ptr [R14 + RAX*0x8 + 0x8]
                 c6 08
        00104b80 80 3f 2d        CMP        byte ptr [RDI],0x2d
        00104b83 0f 84 80        JZ         LAB_00104e09
                 02 00 00
        00104b89 48 8d b5        LEA        RSI=>local_a8,[RBP + -0xa0]
                 60 ff ff ff
        00104b90 e8 db ea        CALL       FUN_00103670                                     undefined FUN_00103670()
                 ff ff
        00104b95 84 c0           TEST       AL,AL
        00104b97 0f 84 6c        JZ         LAB_00104e09
                 02 00 00
        00104b9d 48 8b bd        MOV        RDI,qword ptr [RBP + local_a8]
                 60 ff ff ff
        00104ba4 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        00104ba8 e8 73 e3        CALL       FUN_00102f20                                     undefined FUN_00102f20()
                 ff ff
        00104bad 01 c3           ADD        EBX,EAX
        00104baf e9 5c ff        JMP        LAB_00104b10
                 ff ff
                             LAB_00104bb4                                    XREF[1]:     00104215(j)  
        00104bb4 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        00104bba 4d 89 e0        MOV        R8,R12
        00104bbd be 01 00        MOV        ESI,0x1
                 00 00
        00104bc2 31 c0           XOR        EAX,EAX
        00104bc4 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 75 54 00 00
        00104bcb 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_duplicate_lab_001071   = "asm error line %u: duplicate 
                 86 25 00 00
        00104bd2 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104bd9 e8 02 d8        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104bde e9 17 f9        JMP        LAB_001044fa
                 ff ff
                             LAB_00104be3                                    XREF[1]:     0010430b(j)  
        00104be3 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        00104be9 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 50 54 00 00
        00104bf0 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_GLOBAL_expect_001071   = "asm error line %u: GLOBAL exp
                 91 25 00 00
        00104bf7 be 01 00        MOV        ESI,0x1
                 00 00
        00104bfc 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104c03 e8 d8 d7        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104c08 e9 ed f8        JMP        LAB_001044fa
                 ff ff
                             LAB_00104c0d                                    XREF[1]:     001041e5(j)  
        00104c0d 8b 8d 30        MOV        ECX,dword ptr [RBP + local_d8]
                 ff ff ff
        00104c13 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 26 54 00 00
        00104c1a 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_empty_label_00107138]  = "asm error line %u: empty labe
                 17 25 00 00
        00104c21 31 c0           XOR        EAX,EAX
        00104c23 be 01 00        MOV        ESI,0x1
                 00 00
        00104c28 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104c2f e8 ac d7        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104c34 e9 c1 f8        JMP        LAB_001044fa
                 ff ff
                             LAB_00104c39                                    XREF[1]:     00105183(j)  
        00104c39 48 8d b5        LEA        RSI=>local_a8,[RBP + -0xa0]
                 60 ff ff ff
        00104c40 4c 89 c7        MOV        RDI,R8
        00104c43 e8 b8 eb        CALL       FUN_00103800                                     undefined FUN_00103800()
                 ff ff
        00104c48 84 c0           TEST       AL,AL
        00104c4a 0f 85 33        JNZ        LAB_00105083
                 04 00 00
                             LAB_00104c50                                    XREF[5]:     0010507d(j), 001050ae(j), 
                                                                                          00105107(j), 0010511b(j), 
                                                                                          00105203(j)  
        00104c50 4c 8b bd        MOV        R15,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104c57 4c 8b a5        MOV        R12,qword ptr [RBP + local_c0]
                 48 ff ff ff
        00104c5e 4c 8b ad        MOV        R13,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104c65 48 8b bd        MOV        RDI=>local_98,qword ptr [RBP + local_98]
                 70 ff ff ff
                             LAB_00104c6c                                    XREF[1]:     001052c5(j)  
        00104c6c e8 bf d5        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_00104c71                                    XREF[3]:     001047f0(j), 00105308(j), 
                                                                                          00105327(j)  
        00104c71 4c 89 ff        MOV        RDI,R15
        00104c74 e8 b7 d5        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104c79 4c 89 e7        MOV        RDI,R12
        00104c7c e8 af d5        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104c81 c6 85 48        MOV        byte ptr [RBP + local_c0],0x0
                 ff ff ff 00
        00104c88 e9 8c fd        JMP        LAB_00104a19
                 ff ff
                             LAB_00104c8d                                    XREF[1]:     00104846(j)  
        00104c8d 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104c94 8b 4b 18        MOV        ECX,dword ptr [RBX + 0x18]
        00104c97 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_signe_001072   = "asm error line %u: invalid si
                 d2 25 00 00
                             LAB_00104c9e                                    XREF[4]:     00104e5c(j), 00104eb3(j), 
                                                                                          00104f50(j), 00104f7e(j)  
        00104c9e 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 9b 53 00 00
        00104ca5 be 01 00        MOV        ESI,0x1
                 00 00
        00104caa e9 55 fd        JMP        LAB_00104a04
                 ff ff
                             LAB_00104caf                                    XREF[1]:     00104aa8(j)  
        00104caf 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104cb6 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104cbd 49 89 f7        MOV        R15,RSI
        00104cc0 48 8d 15        LEA        RDX,[s_asm_error:_program_too_large_00107445]    = "asm error: program too large\n"
                 7e 27 00 00
                             LAB_00104cc7                                    XREF[1]:     00104eee(j)  
        00104cc7 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 72 53 00 00
        00104cce be 01 00        MOV        ESI,0x1
                 00 00
        00104cd3 31 c0           XOR        EAX,EAX
        00104cd5 e8 06 d7        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00104cda 4c 89 ff        MOV        RDI,R15
        00104cdd e8 4e d5        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104ce2 4c 89 e7        MOV        RDI,R12
        00104ce5 e8 46 d5        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        00104cea e9 2a fd        JMP        LAB_00104a19
                 ff ff
                             LAB_00104cef                                    XREF[1]:     00104b6c(j)  
        00104cef 83 fa 04        CMP        EDX,0x4
        00104cf2 0f 85 18        JNZ        LAB_00104b10
                 fe ff ff
        00104cf8 4d 8b 6c        MOV        R13,qword ptr [R14 + RAX*0x8 + 0x8]
                 c6 08
        00104cfd 48 8b b5        MOV        RSI,qword ptr [RBP + local_e0]
                 28 ff ff ff
        00104d04 48 8d 8d        LEA        RCX=>local_98,[RBP + -0x90]
                 70 ff ff ff
        00104d0b 48 c7 85        MOV        qword ptr [RBP + local_98],0x0
                 70 ff ff 
                 ff 00 00 
        00104d16 48 8b bd        MOV        RDI,qword ptr [RBP + local_c8]
                 40 ff ff ff
        00104d1d 4c 89 ea        MOV        RDX,R13
        00104d20 e8 ab e8        CALL       FUN_001035d0                                     undefined FUN_001035d0()
                 ff ff
        00104d25 84 c0           TEST       AL,AL
        00104d27 0f 84 ec        JZ         LAB_00104f19
                 01 00 00
        00104d2d 48 8b 85        MOV        RAX,qword ptr [RBP + local_98]
                 70 ff ff ff
        00104d34 4c 39 f8        CMP        RAX,R15
        00104d37 0f 84 d1        JZ         LAB_00104f0e
                 01 00 00
        00104d3d 48 8b b5        MOV        RSI,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104d44 8b 04 86        MOV        EAX,dword ptr [RSI + RAX*0x4]
                             LAB_00104d47                                    XREF[1]:     00104f14(j)  
        00104d47 41 89 c5        MOV        R13D,EAX
        00104d4a ba 01 00        MOV        EDX,0x1
                 00 00
        00104d4f 48 8b 85        MOV        RAX,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104d56 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        00104d5a 4c 89 a5        MOV        qword ptr [RBP + local_150],R12
                 b8 fe ff ff
        00104d61 42 8b 04 a0     MOV        EAX,dword ptr [RAX + R12*0x4]
        00104d65 4c 89 bd        MOV        qword ptr [RBP + local_158],R15
                 b0 fe ff ff
        00104d6c 49 89 f4        MOV        R12,RSI
        00104d6f 41 89 df        MOV        R15D,EBX
        00104d72 48 89 d3        MOV        RBX,RDX
        00104d75 49 29 c5        SUB        R13,RAX
        00104d78 49 83 ed 01     SUB        R13,0x1
                             LAB_00104d7c                                    XREF[1]:     00104d9b(j)  
        00104d7c 4c 89 ef        MOV        RDI,R13
        00104d7f 4c 89 e6        MOV        RSI,R12
        00104d82 48 29 df        SUB        RDI,RBX
        00104d85 e8 06 e2        CALL       FUN_00102f90                                     undefined FUN_00102f90()
                 ff ff
        00104d8a 48 39 d8        CMP        RAX,RBX
        00104d8d 0f 84 60        JZ         LAB_00104ef3
                 01 00 00
        00104d93 48 83 c3 01     ADD        RBX,0x1
        00104d97 48 83 fb 0b     CMP        RBX,0xb
        00104d9b 75 df           JNZ        LAB_00104d7c
        00104d9d 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104da4 41 8b 4e 18     MOV        ECX,dword ptr [R14 + 0x18]
        00104da8 be 01 00        MOV        ESI,0x1
                 00 00
        00104dad 31 c0           XOR        EAX,EAX
        00104daf 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104db6 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104dbd 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_jump_target_t_001072   = "asm error line %u: jump targe
                 0c 25 00 00
        00104dc4 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 75 52 00 00
        00104dcb e9 34 fc        JMP        LAB_00104a04
                 ff ff
                             LAB_00104dd0                                    XREF[1]:     00104b66(j)  
        00104dd0 49 8b 54        MOV        RDX,qword ptr [R14 + RAX*0x8 + 0x8]
                 c6 08
        00104dd5 48 8b 8d        MOV        RCX,qword ptr [RBP + local_148]
                 c0 fe ff ff
        00104ddc 48 8b b5        MOV        RSI,qword ptr [RBP + local_f8]
                 10 ff ff ff
        00104de3 48 8b bd        MOV        RDI,qword ptr [RBP + local_f0]
                 18 ff ff ff
        00104dea e8 f1 ef        CALL       FUN_00103de0                                     undefined FUN_00103de0()
                 ff ff
        00104def 84 c0           TEST       AL,AL
        00104df1 74 49           JZ         LAB_00104e3c
        00104df3 8b bd 58        MOV        EDI,dword ptr [RBP + local_b0]
                 ff ff ff
        00104df9 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        00104dfd e8 1e e1        CALL       FUN_00102f20                                     undefined FUN_00102f20()
                 ff ff
        00104e02 01 c3           ADD        EBX,EAX
        00104e04 e9 07 fd        JMP        LAB_00104b10
                 ff ff
                             LAB_00104e09                                    XREF[2]:     00104b83(j), 00104b97(j)  
        00104e09 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104e10 41 8b 4e 18     MOV        ECX,dword ptr [R14 + 0x18]
        00104e14 be 01 00        MOV        ESI,0x1
                 00 00
        00104e19 31 c0           XOR        EAX,EAX
        00104e1b 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104e22 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104e29 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_unsig_001072   = "asm error line %u: invalid un
                 10 24 00 00
        00104e30 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 09 52 00 00
        00104e37 e9 c8 fb        JMP        LAB_00104a04
                 ff ff
                             LAB_00104e3c                                    XREF[1]:     00104df1(j)  
        00104e3c 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104e43 41 8b 4e 18     MOV        ECX,dword ptr [R14 + 0x18]
        00104e47 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_globa_001072   = "asm error line %u: invalid gl
                 52 24 00 00
        00104e4e 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104e55 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104e5c e9 3d fe        JMP        LAB_00104c9e
                 ff ff
                             LAB_00104e61                                    XREF[1]:     00104b32(j)  
        00104e61 48 8b 85        MOV        RAX,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104e68 4a 8d 04 a0     LEA        RAX,[RAX + R12*0x4]
        00104e6c 39 18           CMP        dword ptr [RAX],EBX
        00104e6e 74 09           JZ         LAB_00104e79
        00104e70 89 18           MOV        dword ptr [RAX],EBX
        00104e72 c6 85 f0        MOV        byte ptr [RBP + local_118],0x1
                 fe ff ff 01
                             LAB_00104e79                                    XREF[1]:     00104e6e(j)  
        00104e79 49 83 c4 01     ADD        R12,0x1
        00104e7d 4d 39 fc        CMP        R12,R15
        00104e80 73 36           JNC        LAB_00104eb8
        00104e82 c6 85 f8        MOV        byte ptr [RBP + local_110],0x0
                 fe ff ff 00
        00104e89 bb 01 00        MOV        EBX,0x1
                 00 00
        00104e8e e9 84 fc        JMP        LAB_00104b17
                 ff ff
                             LAB_00104e93                                    XREF[1]:     00104af8(j)  
        00104e93 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104e9a 41 8b 4e 18     MOV        ECX,dword ptr [R14 + 0x18]
        00104e9e 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_signe_001072   = "asm error line %u: invalid si
                 cb 23 00 00
        00104ea5 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104eac 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104eb3 e9 e6 fd        JMP        LAB_00104c9e
                 ff ff
                             LAB_00104eb8                                    XREF[1]:     00104e80(j)  
        00104eb8 80 bd f0        CMP        byte ptr [RBP + local_118],0x0
                 fe ff ff 00
        00104ebf 0f 84 c3        JZ         LAB_00104f88
                 00 00 00
        00104ec5 83 ad e0        SUB        dword ptr [RBP + local_128],0x1
                 fe ff ff 01
        00104ecc 0f 85 a5        JNZ        LAB_00104a77
                 fb ff ff
        00104ed2 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104ed9 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104ee0 48 8d 15        LEA        RDX,[s_asm_error:_jump-size_convergence_001073   = "asm error: jump-size converge
                 41 24 00 00
        00104ee7 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104eee e9 d4 fd        JMP        LAB_00104cc7
                 ff ff
                             LAB_00104ef3                                    XREF[1]:     00104d8d(j)  
        00104ef3 48 89 da        MOV        RDX,RBX
        00104ef6 44 89 fb        MOV        EBX,R15D
        00104ef9 4c 8b a5        MOV        R12,qword ptr [RBP + local_150]
                 b8 fe ff ff
        00104f00 4c 8b bd        MOV        R15,qword ptr [RBP + local_158]
                 b0 fe ff ff
        00104f07 01 d3           ADD        EBX,EDX
        00104f09 e9 02 fc        JMP        LAB_00104b10
                 ff ff
                             LAB_00104f0e                                    XREF[1]:     00104d37(j)  
        00104f0e 8b 85 c8        MOV        EAX,dword ptr [RBP + local_140]
                 fe ff ff
        00104f14 e9 2e fe        JMP        LAB_00104d47
                 ff ff
                             LAB_00104f19                                    XREF[1]:     00104d27(j)  
        00104f19 48 8d b5        LEA        RSI=>local_a0,[RBP + -0x98]
                 68 ff ff ff
        00104f20 4c 89 ef        MOV        RDI,R13
        00104f23 e8 d8 e8        CALL       FUN_00103800                                     undefined FUN_00103800()
                 ff ff
        00104f28 84 c0           TEST       AL,AL
        00104f2a 0f 85 ce        JNZ        LAB_00104afe
                 fb ff ff
        00104f30 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104f37 41 8b 4e 18     MOV        ECX,dword ptr [R14 + 0x18]
        00104f3b 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_jump_o_00107   = "asm error line %u: invalid ju
                 b6 23 00 00
        00104f42 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104f49 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104f50 e9 49 fd        JMP        LAB_00104c9e
                 ff ff
                             LAB_00104f55                                    XREF[1]:     0010448e(j)  
        00104f55 4d 63 ef        MOVSXD     R13,R15D
        00104f58 4a c7 44        MOV        qword ptr [RBX + R13*0x8 + 0x8],0x0
                 eb 08 00 
                 00 00 00
        00104f61 4c 8b ad        MOV        R13,qword ptr [RBP + local_128]
                 e0 fe ff ff
        00104f68 e9 8d f5        JMP        LAB_001044fa
                 ff ff
                             LAB_00104f6d                                    XREF[1]:     001049c5(j)  
        00104f6d 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104f74 8b 4b 18        MOV        ECX,dword ptr [RBX + 0x18]
        00104f77 48 8d 15        LEA        RDX,[s_asm_error_line_%u:_invalid_globa_001072   = "asm error line %u: invalid gl
                 22 23 00 00
        00104f7e e9 1b fd        JMP        LAB_00104c9e
                 ff ff
                             LAB_00104f83                                    XREF[1]:     001045da(j)  
        00104f83 e8 38 d3        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00104f88                                    XREF[1]:     00104ebf(j)  
        00104f88 4c 89 bd        MOV        qword ptr [RBP + local_110],R15
                 f8 fe ff ff
        00104f8f 4c 8b a5        MOV        R12,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00104f96 31 c0           XOR        EAX,EAX
        00104f98 4c 8b bd        MOV        R15,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00104f9f 4c 8b ad        MOV        R13,qword ptr [RBP + local_100]
                 08 ff ff ff
        00104fa6 41 c7 04        MOV        dword ptr [R12],0x0
                 24 00 00 
                 00 00
        00104fae 41 8b 17        MOV        EDX,dword ptr [R15]
        00104fb1 eb 0e           JMP        LAB_00104fc1
                             LAB_00104fb3                                    XREF[1]:     00104fcf(j)  
        00104fb3 41 89 14 84     MOV        dword ptr [R12 + RAX*0x4],EDX
        00104fb7 41 03 14 87     ADD        EDX,dword ptr [R15 + RAX*0x4]
        00104fbb 0f 82 2d        JC         LAB_001052ee
                 03 00 00
                             LAB_00104fc1                                    XREF[1]:     00104fb1(j)  
        00104fc1 48 89 c1        MOV        RCX,RAX
        00104fc4 48 83 c0 01     ADD        RAX,0x1
        00104fc8 48 39 8d        CMP        qword ptr [RBP + local_130],RCX
                 d8 fe ff ff
        00104fcf 75 e2           JNZ        LAB_00104fb3
        00104fd1 89 d0           MOV        EAX,EDX
        00104fd3 89 95 f0        MOV        dword ptr [RBP + local_118],EDX
                 fe ff ff
        00104fd9 83 e8 01        SUB        EAX,0x1
        00104fdc 3d ff ff        CMP        EAX,0xffff
                 00 00
        00104fe1 0f 87 26        JA         LAB_0010530d
                 03 00 00
        00104fe7 48 8d 9d        LEA        RBX=>local_98,[RBP + -0x90]
                 70 ff ff ff
        00104fee 31 c0           XOR        EAX,EAX
        00104ff0 b9 06 00        MOV        ECX,0x6
                 00 00
        00104ff5 4c 89 bd        MOV        qword ptr [RBP + local_d0],R15
                 38 ff ff ff
        00104ffc 48 89 df        MOV        RDI,RBX
        00104fff 4c 89 ad        MOV        qword ptr [RBP + local_d8],R13
                 30 ff ff ff
        00105006 45 31 f6        XOR        R14D,R14D
        00105009 f3 ab           STOSD.REP  RDI
        0010500b 48 8d 85        LEA        RAX=>local_a0,[RBP + -0x98]
                 68 ff ff ff
        00105012 4c 89 a5        MOV        qword ptr [RBP + local_c0],R12
                 48 ff ff ff
        00105019 4c 8b a5        MOV        R12,qword ptr [RBP + local_120]
                 e8 fe ff ff
        00105020 48 89 85        MOV        qword ptr [RBP + local_100],RAX
                 08 ff ff ff
        00105027 48 8d 85        LEA        RAX=>local_b4,[RBP + -0xac]
                 54 ff ff ff
        0010502e 48 89 85        MOV        qword ptr [RBP + local_128],RAX
                 e0 fe ff ff
                             LAB_00105035                                    XREF[1]:     00105233(j)  
        00105035 4d 8b 2c 24     MOV        R13,qword ptr [R12]
        00105039 48 8b b5        MOV        RSI,qword ptr [RBP + local_100]
                 08 ff ff ff
        00105040 ba 01 00        MOV        EDX,0x1
                 00 00
        00105045 48 89 df        MOV        RDI,RBX
        00105048 41 0f b6        MOVZX      EAX,byte ptr [R13 + 0x8]
                 45 08
        0010504d 88 85 68        MOV        byte ptr [RBP + local_a0],AL
                 ff ff ff
        00105053 e8 f8 e1        CALL       FUN_00103250                                     undefined FUN_00103250()
                 ff ff
        00105058 84 c0           TEST       AL,AL
        0010505a 0f 84 6a        JZ         LAB_001052ca
                 02 00 00
        00105060 45 31 ff        XOR        R15D,R15D
        00105063 eb 53           JMP        LAB_001050b8
                             LAB_00105065                                    XREF[1]:     001050f9(j)  
        00105065 83 fa 02        CMP        EDX,0x2
        00105068 75 4a           JNZ        LAB_001050b4
        0010506a 49 8b 7c        MOV        RDI,qword ptr [R12 + RAX*0x8 + 0x8]
                 c4 08
        0010506f 48 8d b5        LEA        RSI=>local_a8,[RBP + -0xa0]
                 60 ff ff ff
        00105076 e8 85 e7        CALL       FUN_00103800                                     undefined FUN_00103800()
                 ff ff
        0010507b 84 c0           TEST       AL,AL
        0010507d 0f 84 cd        JZ         LAB_00104c50
                 fb ff ff
                             LAB_00105083                                    XREF[1]:     00104c4a(j)  
        00105083 48 8b bd        MOV        RDI,qword ptr [RBP + local_a8]
                 60 ff ff ff
        0010508a 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        0010508e 48 89 b5        MOV        qword ptr [RBP + local_120],RSI
                 e8 fe ff ff
        00105095 e8 f6 de        CALL       FUN_00102f90                                     undefined FUN_00102f90()
                 ff ff
                             LAB_0010509a                                    XREF[2]:     00105138(j), 0010521f(j)  
        0010509a 48 8b b5        MOV        RSI,qword ptr [RBP + local_120]
                 e8 fe ff ff
        001050a1 48 89 c2        MOV        RDX,RAX
                             LAB_001050a4                                    XREF[1]:     001051dd(j)  
        001050a4 48 89 df        MOV        RDI,RBX
        001050a7 e8 a4 e1        CALL       FUN_00103250                                     undefined FUN_00103250()
                 ff ff
        001050ac 84 c0           TEST       AL,AL
        001050ae 0f 84 9c        JZ         LAB_00104c50
                 fb ff ff
                             LAB_001050b4                                    XREF[2]:     00105068(j), 00105140(j)  
        001050b4 41 83 c7 01     ADD        R15D,0x1
                             LAB_001050b8                                    XREF[1]:     00105063(j)  
        001050b8 45 38 7d 09     CMP        byte ptr [R13 + 0x9],R15B
        001050bc 0f 86 62        JBE        LAB_00105224
                 01 00 00
        001050c2 48 c7 85        MOV        qword ptr [RBP + local_b0],0x0
                 58 ff ff 
                 ff 00 00 
        001050cd 41 0f b6 c7     MOVZX      EAX,R15B
        001050d1 48 c7 85        MOV        qword ptr [RBP + local_a8],0x0
                 60 ff ff 
                 ff 00 00 
        001050dc 41 8b 54        MOV        EDX,dword ptr [R13 + RAX*0x4 + 0xc]
                 85 0c
        001050e1 c7 85 54        MOV        dword ptr [RBP + local_b4],0x0
                 ff ff ff 
                 00 00 00 00
        001050eb 83 fa 03        CMP        EDX,0x3
        001050ee 0f 84 ee        JZ         LAB_001051e2
                 00 00 00
        001050f4 77 47           JA         LAB_0010513d
        001050f6 83 fa 01        CMP        EDX,0x1
        001050f9 0f 85 66        JNZ        LAB_00105065
                 ff ff ff
        001050ff 49 8b 7c        MOV        RDI,qword ptr [R12 + RAX*0x8 + 0x8]
                 c4 08
        00105104 80 3f 2d        CMP        byte ptr [RDI],0x2d
        00105107 0f 84 43        JZ         LAB_00104c50
                 fb ff ff
        0010510d 48 8d b5        LEA        RSI=>local_b0,[RBP + -0xa8]
                 58 ff ff ff
        00105114 e8 57 e5        CALL       FUN_00103670                                     undefined FUN_00103670()
                 ff ff
        00105119 84 c0           TEST       AL,AL
        0010511b 0f 84 2f        JZ         LAB_00104c50
                 fb ff ff
        00105121 48 8b bd        MOV        RDI,qword ptr [RBP + local_b0]
                 58 ff ff ff
        00105128 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        0010512c 48 89 b5        MOV        qword ptr [RBP + local_120],RSI
                 e8 fe ff ff
        00105133 e8 e8 dd        CALL       FUN_00102f20                                     undefined FUN_00102f20()
                 ff ff
        00105138 e9 5d ff        JMP        LAB_0010509a
                 ff ff
                             LAB_0010513d                                    XREF[1]:     001050f4(j)  
        0010513d 83 fa 04        CMP        EDX,0x4
        00105140 0f 85 6e        JNZ        LAB_001050b4
                 ff ff ff
        00105146 4d 8b 44        MOV        R8,qword ptr [R12 + RAX*0x8 + 0x8]
                 c4 08
        0010514b 48 8b 8d        MOV        RCX,qword ptr [RBP + local_100]
                 08 ff ff ff
        00105152 48 c7 85        MOV        qword ptr [RBP + local_a0],0x0
                 68 ff ff 
                 ff 00 00 
        0010515d 48 8b b5        MOV        RSI,qword ptr [RBP + local_e0]
                 28 ff ff ff
        00105164 48 8b bd        MOV        RDI,qword ptr [RBP + local_c8]
                 40 ff ff ff
        0010516b 4c 89 c2        MOV        RDX,R8
        0010516e 4c 89 85        MOV        qword ptr [RBP + local_120],R8
                 e8 fe ff ff
        00105175 e8 56 e4        CALL       FUN_001035d0                                     undefined FUN_001035d0()
                 ff ff
        0010517a 4c 8b 85        MOV        R8,qword ptr [RBP + local_120]
                 e8 fe ff ff
        00105181 84 c0           TEST       AL,AL
        00105183 0f 84 b0        JZ         LAB_00104c39
                 fa ff ff
        00105189 48 8b 85        MOV        RAX,qword ptr [RBP + local_a0]
                 68 ff ff ff
        00105190 48 3b 85        CMP        RAX,qword ptr [RBP + local_110]
                 f8 fe ff ff
        00105197 0f 84 1a        JZ         LAB_001052b7
                 01 00 00
        0010519d 48 8b b5        MOV        RSI,qword ptr [RBP + local_c0]
                 48 ff ff ff
        001051a4 8b 04 86        MOV        EAX,dword ptr [RSI + RAX*0x4]
                             LAB_001051a7                                    XREF[1]:     001052bd(j)  
        001051a7 48 8b 8d        MOV        RCX,qword ptr [RBP + local_d0]
                 38 ff ff ff
        001051ae 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        001051b2 48 89 b5        MOV        qword ptr [RBP + local_120],RSI
                 e8 fe ff ff
        001051b9 42 8b 14 b1     MOV        EDX,dword ptr [RCX + R14*0x4]
        001051bd 48 8b 8d        MOV        RCX,qword ptr [RBP + local_c0]
                 48 ff ff ff
        001051c4 42 03 14 b1     ADD        EDX,dword ptr [RCX + R14*0x4]
        001051c8 48 29 d0        SUB        RAX,RDX
        001051cb 48 89 c7        MOV        RDI,RAX
        001051ce e8 bd dd        CALL       FUN_00102f90                                     undefined FUN_00102f90()
                 ff ff
        001051d3 48 8b b5        MOV        RSI,qword ptr [RBP + local_120]
                 e8 fe ff ff
        001051da 48 89 c2        MOV        RDX,RAX
        001051dd e9 c2 fe        JMP        LAB_001050a4
                 ff ff
                             LAB_001051e2                                    XREF[1]:     001050ee(j)  
        001051e2 49 8b 54        MOV        RDX,qword ptr [R12 + RAX*0x8 + 0x8]
                 c4 08
        001051e7 48 8b 8d        MOV        RCX,qword ptr [RBP + local_128]
                 e0 fe ff ff
        001051ee 48 8b b5        MOV        RSI,qword ptr [RBP + local_f8]
                 10 ff ff ff
        001051f5 48 8b bd        MOV        RDI,qword ptr [RBP + local_f0]
                 18 ff ff ff
        001051fc e8 df eb        CALL       FUN_00103de0                                     undefined FUN_00103de0()
                 ff ff
        00105201 84 c0           TEST       AL,AL
        00105203 0f 84 47        JZ         LAB_00104c50
                 fa ff ff
        00105209 8b bd 54        MOV        EDI,dword ptr [RBP + local_b4]
                 ff ff ff
        0010520f 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        00105213 48 89 b5        MOV        qword ptr [RBP + local_120],RSI
                 e8 fe ff ff
        0010521a e8 01 dd        CALL       FUN_00102f20                                     undefined FUN_00102f20()
                 ff ff
        0010521f e9 76 fe        JMP        LAB_0010509a
                 ff ff
                             LAB_00105224                                    XREF[1]:     001050bc(j)  
        00105224 49 83 c6 01     ADD        R14,0x1
        00105228 49 83 c4 20     ADD        R12,0x20
        0010522c 4c 3b b5        CMP        R14,qword ptr [RBP + local_110]
                 f8 fe ff ff
        00105233 0f 82 fc        JC         LAB_00105035
                 fd ff ff
        00105239 8b 85 78        MOV        EAX,dword ptr [RBP + local_90]
                 ff ff ff
        0010523f 48 8b bd        MOV        RDI,qword ptr [RBP + local_138]
                 d0 fe ff ff
        00105246 48 8d 75 be     LEA        RSI=>local_4a,[RBP + -0x42]
        0010524a ba 04 00        MOV        EDX,0x4
                 00 00
        0010524f 4c 8b bd        MOV        R15,qword ptr [RBP + local_d0]
                 38 ff ff ff
        00105256 4c 8b a5        MOV        R12,qword ptr [RBP + local_c0]
                 48 ff ff ff
        0010525d 89 45 be        MOV        dword ptr [RBP + local_4a],EAX
        00105260 4c 8b ad        MOV        R13,qword ptr [RBP + local_d8]
                 30 ff ff ff
        00105267 48 8b 9d        MOV        RBX,qword ptr [RBP + local_90]
                 78 ff ff ff
        0010526e e8 dd df        CALL       FUN_00103250                                     undefined FUN_00103250()
                 ff ff
        00105273 4c 8b b5        MOV        R14,qword ptr [RBP + local_98]
                 70 ff ff ff
        0010527a 84 c0           TEST       AL,AL
        0010527c 74 44           JZ         LAB_001052c2
        0010527e 48 8b bd        MOV        RDI,qword ptr [RBP + local_138]
                 d0 fe ff ff
        00105285 48 89 da        MOV        RDX,RBX
        00105288 4c 89 f6        MOV        RSI,R14
        0010528b e8 c0 df        CALL       FUN_00103250                                     undefined FUN_00103250()
                 ff ff
        00105290 88 85 48        MOV        byte ptr [RBP + local_c0],AL
                 ff ff ff
        00105296 84 c0           TEST       AL,AL
        00105298 74 28           JZ         LAB_001052c2
        0010529a 4c 89 f7        MOV        RDI,R14
                             LAB_0010529d                                    XREF[1]:     001052ec(j)  
        0010529d e8 8e cf        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001052a2 4c 89 ff        MOV        RDI,R15
        001052a5 e8 86 cf        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001052aa 4c 89 e7        MOV        RDI,R12
        001052ad e8 7e cf        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001052b2 e9 62 f7        JMP        LAB_00104a19
                 ff ff
                             LAB_001052b7                                    XREF[1]:     00105197(j)  
        001052b7 8b 85 f0        MOV        EAX,dword ptr [RBP + local_118]
                 fe ff ff
        001052bd e9 e5 fe        JMP        LAB_001051a7
                 ff ff
                             LAB_001052c2                                    XREF[2]:     0010527c(j), 00105298(j)  
        001052c2 4c 89 f7        MOV        RDI,R14
        001052c5 e9 a2 f9        JMP        LAB_00104c6c
                 ff ff
                             LAB_001052ca                                    XREF[1]:     0010505a(j)  
        001052ca 4c 8b a5        MOV        R12,qword ptr [RBP + local_c0]
                 48 ff ff ff
        001052d1 4c 8b bd        MOV        R15,qword ptr [RBP + local_d0]
                 38 ff ff ff
        001052d8 88 85 48        MOV        byte ptr [RBP + local_c0],AL
                 ff ff ff
        001052de 4c 8b ad        MOV        R13,qword ptr [RBP + local_d8]
                 30 ff ff ff
        001052e5 48 8b bd        MOV        RDI=>local_98,qword ptr [RBP + -0x90]
                 70 ff ff ff
        001052ec eb af           JMP        LAB_0010529d
                             LAB_001052ee                                    XREF[1]:     00104fbb(j)  
        001052ee 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 4b 4d 00 00
        001052f5 48 8d 15        LEA        RDX,[s_asm_error:_program_too_large_00107445]    = "asm error: program too large\n"
                 49 21 00 00
        001052fc be 01 00        MOV        ESI,0x1
                 00 00
        00105301 31 c0           XOR        EAX,EAX
        00105303 e8 d8 d0        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00105308 e9 64 f9        JMP        LAB_00104c71
                 ff ff
                             LAB_0010530d                                    XREF[1]:     00104fe1(j)  
        0010530d 48 8b 3d        MOV        RDI,qword ptr [stderr]
                 2c 4d 00 00
        00105314 48 8d 15        LEA        RDX,[s_asm_error:_bytecode_length_out_o_001073   = "asm error: bytecode length ou
                 3d 20 00 00
        0010531b be 01 00        MOV        ESI,0x1
                 00 00
        00105320 31 c0           XOR        EAX,EAX
        00105322 e8 b9 d0        CALL       <EXTERNAL>::__fprintf_chk                        undefined __fprintf_chk()
                 ff ff
        00105327 e9 45 f9        JMP        LAB_00104c71
                 ff ff
        0010532c 0f              ??         0Fh
        0010532d 1f              ??         1Fh
        0010532e 40              ??         40h    @
        0010532f 00              ??         00h
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined FUN_00105330()
             undefined         <UNASSIGNED>   <RETURN>
             undefined8        Stack[-0x40]:8 local_40                                XREF[2]:     0010536b(W), 
                                                                                                   00105527(R)  
             undefined1        Stack[-0x48]:1 local_48                                XREF[3]:     001053f5(R), 
                                                                                                   00105492(R), 
                                                                                                   00105f1c(W)  
             undefined8        Stack[-0x50]:8 local_50                                XREF[3]:     001054d4(W), 
                                                                                                   001054dd(R), 
                                                                                                   001054ed(*)  
             undefined8        Stack[-0x98]:8 local_98                                XREF[1]:     00105501(*)  
             undefined8        Stack[-0xa0]:8 local_a0                                XREF[2]:     001054e6(*), 
                                                                                                   00105516(*)  
             undefined8        Stack[-0xc0]:8 local_c0                                XREF[3]:     001053a7(W), 
                                                                                                   001054b4(R), 
                                                                                                   00105f86(W)  
             undefined8        Stack[-0xc8]:8 local_c8                                XREF[2]:     00105420(R), 
                                                                                                   0010542b(W)  
             undefined4        Stack[-0xcc]:4 local_cc                                XREF[6]:     00105400(W), 
                                                                                                   0010543e(R), 
                                                                                                   0010545e(W), 
                                                                                                   0010558e(R), 
                                                                                                   001055a0(W), 
                                                                                                   001058f1(R)  
             undefined4        Stack[-0xd0]:4 local_d0                                XREF[2]:     001053f9(W), 
                                                                                                   00105444(R)  
             undefined8        Stack[-0xd8]:8 local_d8                                XREF[4]:     001053d7(W), 
                                                                                                   00105454(R), 
                                                                                                   00105498(R), 
                                                                                                   001054a9(W)  
             undefined4        Stack[-0xe0]:4 local_e0                                XREF[2]:     001057e5(W), 
                                                                                                   00105803(W)  
             undefined8        Stack[-0x103   local_1030                              XREF[1]:     0010534c(*)  
             undefined         Stack[-0x82e   local_82e0                              XREF[1]:     001053b8(*)  
             undefined4        Stack[-0x82e   local_82e8                              XREF[57]:    00105556(R), 
                                                                                                   0010556f(W), 
                                                                                                   001055bd(R), 
                                                                                                   001055ce(W), 
                                                                                                   00105603(R), 
                                                                                                   00105617(W), 
                                                                                                   0010565a(R), 
                                                                                                   00105673(W), 
                                                                                                   001056c6(R), 
                                                                                                   001056df(W), 
                                                                                                   0010571e(W), 
                                                                                                   00105748(R), 
                                                                                                   00105763(W), 
                                                                                                   001057db(W), 
                                                                                                   001057fd(R), 
                                                                                                   00105827(W), 
                                                                                                   001058bf(R), 
                                                                                                   001058db(W), 
                                                                                                   00105910(R), 
                                                                                                   00105921(W)  
                             FUN_00105330                                    XREF[4]:     FUN_00102400:00102a61(c), 
                                                                                          FUN_00102400:00102b45(c), 
                                                                                          001079d8, 00107ec8(*)  
        00105330 55              PUSH       RBP
        00105331 48 89 e5        MOV        RBP,RSP
        00105334 41 57           PUSH       R15
        00105336 41 56           PUSH       R14
        00105338 41 55           PUSH       R13
        0010533a 41 54           PUSH       R12
        0010533c 53              PUSH       RBX
        0010533d 4c 8d 9c        LEA        R11,[RSP + -0x10000]
                 24 00 00 
                 ff ff
                             LAB_00105345                                    XREF[1]:     00105354(j)  
        00105345 48 81 ec        SUB        RSP,0x1000
                 00 10 00 00
        0010534c 48 83 0c        OR         qword ptr [RSP]=>local_1030,0x0
                 24 00
        00105351 4c 39 dc        CMP        RSP,R11
        00105354 75 ef           JNZ        LAB_00105345
        00105356 48 81 ec        SUB        RSP,0x2c8
                 c8 02 00 00
        0010535d ba a8 02        MOV        EDX,0x102a8
                 01 00
        00105362 64 48 8b        MOV        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        0010536b 48 89 45 c8     MOV        qword ptr [RBP + local_40],RAX
        0010536f 31 c0           XOR        EAX,EAX
        00105371 48 8d 9d        LEA        RBX,[RBP + -0x102e0]
                 20 fd fe ff
        00105378 49 89 fd        MOV        R13,RDI
        0010537b 41 89 f4        MOV        R12D,ESI
        0010537e 48 89 df        MOV        RDI,RBX
        00105381 31 f6           XOR        ESI,ESI
        00105383 e8 68 cf        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
        00105388 45 31 c9        XOR        R9D,R9D
        0010538b 41 b8 ff        MOV        R8D,0xffffffff
                 ff ff ff
        00105391 31 ff           XOR        EDI,EDI
        00105393 b9 22 00        MOV        ECX,0x22
                 00 00
        00105398 ba 03 00        MOV        EDX,0x3
                 00 00
        0010539d be 00 00        MOV        ESI,0x400000
                 40 00
        001053a2 e8 29 cf        CALL       <EXTERNAL>::mmap                                 void * mmap(void * __addr, size_
                 ff ff
        001053a7 48 89 85        MOV        qword ptr [RBP + local_c0],RAX
                 48 ff ff ff
        001053ae 48 83 f8 ff     CMP        RAX,-0x1
        001053b2 0f 84 40        JZ         LAB_00105ff8
                 0c 00 00
        001053b8 48 8d 95        LEA        RDX=>local_82e0,[RBP + -0x82d8]
                 28 7d ff ff
        001053bf 31 c0           XOR        EAX,EAX
        001053c1 b9 40 00        MOV        ECX,0x40
                 00 00
        001053c6 45 89 e6        MOV        R14D,R12D
        001053c9 48 89 d7        MOV        RDI,RDX
        001053cc f3 48 ab        STOSQ.REP  RDI
        001053cf 4c 89 f7        MOV        RDI,R14
        001053d2 e8 99 cf        CALL       <EXTERNAL>::malloc                               void * malloc(size_t __size)
                 ff ff
        001053d7 48 89 85        MOV        qword ptr [RBP + local_d8],RAX
                 30 ff ff ff
        001053de 48 89 c7        MOV        RDI,RAX
        001053e1 48 85 c0        TEST       RAX,RAX
        001053e4 0f 84 0e        JZ         LAB_00105ff8
                 0c 00 00
        001053ea 4c 89 f2        MOV        RDX,R14
        001053ed 4c 89 ee        MOV        RSI,R13
        001053f0 e8 6b cf        CALL       <EXTERNAL>::memcpy                               void * memcpy(void * __dest, voi
                 ff ff
        001053f5 80 7d c0 00     CMP        byte ptr [RBP + local_48],0x0
        001053f9 44 89 a5        MOV        dword ptr [RBP + local_d0],R12D
                 38 ff ff ff
        00105400 c7 85 3c        MOV        dword ptr [RBP + local_cc],0x0
                 ff ff ff 
                 00 00 00 00
        0010540a 48 89 c7        MOV        RDI,RAX
        0010540d 0f 85 91        JNZ        LAB_001054a4
                 00 00 00
        00105413 4c 8d 25        LEA        R12,[DAT_00107700]                               = 96h
                 e6 22 00 00
        0010541a 41 bd ff        MOV        R13D,0xffffffff
                 ff ff ff
                             LAB_00105420                                    XREF[1]:     00105496(j)  
        00105420 48 8b 85        MOV        RAX,qword ptr [RBP + local_c8]
                 40 ff ff ff
        00105427 48 8d 50 01     LEA        RDX,[RAX + 0x1]
        0010542b 48 89 95        MOV        qword ptr [RBP + local_c8],RDX
                 40 ff ff ff
        00105432 48 3d 80        CMP        RAX,0x1e8480
                 84 1e 00
        00105438 0f 87 e8        JA         LAB_00105c26
                 07 00 00
        0010543e 8b 85 3c        MOV        EAX,dword ptr [RBP + local_cc]
                 ff ff ff
        00105444 44 8b b5        MOV        R14D,dword ptr [RBP + local_d0]
                 38 ff ff ff
        0010544b 44 39 f0        CMP        EAX,R14D
        0010544e 0f 83 74        JNC        LAB_00105fc8
                 0b 00 00
        00105454 48 8b bd        MOV        RDI,qword ptr [RBP + local_d8]
                 30 ff ff ff
        0010545b 8d 50 01        LEA        EDX,[RAX + 0x1]
        0010545e 89 95 3c        MOV        dword ptr [RBP + local_cc],EDX
                 ff ff ff
        00105464 0f b6 04 07     MOVZX      EAX,byte ptr [RDI + RAX*0x1]
        00105468 3c 60           CMP        AL,0x60
        0010546a 0f 87 a8        JA         LAB_00105f18
                 0a 00 00
        00105470 84 c0           TEST       AL,AL
        00105472 0f 84 1e        JZ         switchD_00105487::caseD_5
                 0b 00 00
        00105478 3c 60           CMP        AL,0x60
        0010547a 0f 87 16        JA         switchD_00105487::caseD_5
                 0b 00 00
        00105480 49 63 04 84     MOVSXD     RAX,dword ptr [R12 + RAX*0x4]=>DAT_00107700      = 96h
        00105484 4c 01 e0        ADD        RAX,R12
                             switchD_00105487::switchD
        00105487 3e ff e0        JMP        RAX
                             switchD_00105487::caseD_60                      XREF[1]:     00105487(j)  
        0010548a 48 89 df        MOV        RDI,RBX
        0010548d e8 3e e7        CALL       FUN_00103bd0                                     undefined FUN_00103bd0()
                 ff ff
                             LAB_00105492                                    XREF[17]:    00105588(j), 001055a6(j), 
                                                                                          001055e4(j), 00105625(j), 
                                                                                          001056b7(j), 001056c1(j), 
                                                                                          0010572c(j), 0010582d(j), 
                                                                                          001058e1(j), 00105965(j), 
                                                                                          00105974(j), 00105a4f(j), 
                                                                                          00105b46(j), 00105bbd(j), 
                                                                                          00105cab(j), 00105e87(j), 
                                                                                          00105ec1(j)  
        00105492 80 7d c0 00     CMP        byte ptr [RBP + local_48],0x0
        00105496 74 88           JZ         LAB_00105420
        00105498 48 8b bd        MOV        RDI,qword ptr [RBP + local_d8]
                 30 ff ff ff
                             LAB_0010549f                                    XREF[1]:     00105f20(j)  
        0010549f 48 85 ff        TEST       RDI,RDI
        001054a2 74 10           JZ         LAB_001054b4
                             LAB_001054a4                                    XREF[1]:     0010540d(j)  
        001054a4 e8 87 cd        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
        001054a9 48 c7 85        MOV        qword ptr [RBP + local_d8],0x0
                 30 ff ff 
                 ff 00 00 
                             LAB_001054b4                                    XREF[1]:     001054a2(j)  
        001054b4 48 8b bd        MOV        RDI,qword ptr [RBP + local_c0]
                 48 ff ff ff
        001054bb 48 8d 47 ff     LEA        RAX,[RDI + -0x1]
        001054bf 48 83 f8 fd     CMP        RAX,-0x3
        001054c3 77 18           JA         LAB_001054dd
        001054c5 e9 b2 0a        JMP        LAB_00105f7c
                 00 00
        001054ca 66              ??         66h    f
        001054cb 0f              ??         0Fh
        001054cc 1f              ??         1Fh
        001054cd 44              ??         44h    D
        001054ce 00              ??         00h
        001054cf 00              ??         00h
                             LAB_001054d0                                    XREF[1]:     001054e4(j)  
        001054d0 48 8b 47 08     MOV        RAX,qword ptr [RDI + 0x8]
        001054d4 48 89 45 b8     MOV        qword ptr [RBP + local_50],RAX
        001054d8 e8 53 cd        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_001054dd                                    XREF[2]:     001054c3(j), 00105f91(j)  
        001054dd 48 8b 7d b8     MOV        RDI,qword ptr [RBP + local_50]
        001054e1 48 85 ff        TEST       RDI,RDI
        001054e4 75 ea           JNZ        LAB_001054d0
        001054e6 48 8d 9d        LEA        RBX=>local_a0,[RBP + -0x98]
                 68 ff ff ff
        001054ed 4c 8d 6d b8     LEA        R13=>local_50,[RBP + -0x48]
        001054f1 eb 23           JMP        LAB_00105516
        001054f3 0f              ??         0Fh
        001054f4 1f              ??         1Fh
        001054f5 44              ??         44h    D
        001054f6 00              ??         00h
        001054f7 00              ??         00h
                             LAB_001054f8                                    XREF[1]:     0010551c(j)  
        001054f8 49 8b 44        MOV        RAX,qword ptr [R12 + 0x8]
                 24 08
        001054fd 49 8b 3c 24     MOV        RDI,qword ptr [R12]
        00105501 48 89 03        MOV        qword ptr [RBX]=>local_98,RAX
        00105504 48 85 ff        TEST       RDI,RDI
        00105507 74 05           JZ         LAB_0010550e
        00105509 e8 22 cd        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_0010550e                                    XREF[1]:     00105507(j)  
        0010550e 4c 89 e7        MOV        RDI,R12
        00105511 e8 1a cd        CALL       <EXTERNAL>::free                                 void free(void * __ptr)
                 ff ff
                             LAB_00105516                                    XREF[2]:     001054f1(j), 00105525(j)  
        00105516 4c 8b 23        MOV        R12,qword ptr [RBX]=>local_a0
        00105519 4d 85 e4        TEST       R12,R12
        0010551c 75 da           JNZ        LAB_001054f8
        0010551e 48 83 c3 08     ADD        RBX,0x8
        00105522 49 39 dd        CMP        R13,RBX
        00105525 75 ef           JNZ        LAB_00105516
        00105527 48 8b 45 c8     MOV        RAX,qword ptr [RBP + local_40]
        0010552b 64 48 2b        SUB        RAX,qword ptr FS:[0x28]
                 04 25 28 
                 00 00 00
        00105534 0f 85 ca        JNZ        LAB_00106004
                 0a 00 00
        0010553a 48 81 c4        ADD        RSP,0x102c8
                 c8 02 01 00
        00105541 31 c0           XOR        EAX,EAX
        00105543 5b              POP        RBX
        00105544 41 5c           POP        R12
        00105546 41 5d           POP        R13
        00105548 41 5e           POP        R14
        0010554a 41 5f           POP        R15
        0010554c 5d              POP        RBP
        0010554d c3              RET
                             switchD_00105487::caseD_51                      XREF[1]:     00105487(j)  
        0010554e 48 89 df        MOV        RDI,RBX
        00105551 e8 fa e9        CALL       FUN_00103f50                                     undefined FUN_00103f50()
                 ff ff
        00105556 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        0010555c 85 d2           TEST       EDX,EDX
        0010555e 0f 84 58        JZ         LAB_00105fbc
                 0a 00 00
        00105564 83 ea 01        SUB        EDX,0x1
        00105567 48 8b 8c        MOV        RCX,qword ptr [RBP + RDX*0x8 + -0x102e0]
                 d5 20 fd 
                 fe ff
        0010556f 89 95 20        MOV        dword ptr [RBP + local_82e8],EDX
                 7d ff ff
        00105575 48 85 c9        TEST       RCX,RCX
        00105578 0f 94 c2        SETZ       DL
        0010557b f6 c1 01        TEST       CL,0x1
        0010557e 74 06           JZ         LAB_00105586
        00105580 48 d1 e9        SHR        RCX,0x1
        00105583 0f 94 c2        SETZ       DL
                             LAB_00105586                                    XREF[1]:     0010557e(j)  
        00105586 84 d2           TEST       DL,DL
        00105588 0f 84 04        JZ         LAB_00105492
                 ff ff ff
        0010558e 8b 95 3c        MOV        EDX,dword ptr [RBP + local_cc]
                 ff ff ff
        00105594 48 01 d0        ADD        RAX,RDX
        00105597 4c 39 f0        CMP        RAX,R14
        0010559a 0f 83 63        JNC        LAB_00105903
                 03 00 00
                             LAB_001055a0                                    XREF[1]:     001058fd(j)  
        001055a0 89 85 3c        MOV        dword ptr [RBP + local_cc],EAX
                 ff ff ff
        001055a6 e9 e7 fe        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_31                      XREF[1]:     00105487(j)  
        001055ab 48 89 df        MOV        RDI,RBX
        001055ae e8 fd e8        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        001055b3 48 83 f8 3f     CMP        RAX,0x3f
        001055b7 0f 87 2f        JA         LAB_00105fec
                 0a 00 00
        001055bd 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        001055c3 85 d2           TEST       EDX,EDX
        001055c5 0f 84 f1        JZ         LAB_00105fbc
                 09 00 00
        001055cb 83 ea 01        SUB        EDX,0x1
        001055ce 89 95 20        MOV        dword ptr [RBP + local_82e8],EDX
                 7d ff ff
        001055d4 48 8b 94        MOV        RDX,qword ptr [RBP + RDX*0x8 + -0x102e0]
                 d5 20 fd 
                 fe ff
        001055dc 48 89 94        MOV        qword ptr [RBP + RAX*0x8 + -0x82d8],RDX
                 c5 28 7d 
                 ff ff
        001055e4 e9 a9 fe        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_30                      XREF[1]:     00105487(j)  
        001055e9 48 89 df        MOV        RDI,RBX
        001055ec e8 bf e8        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        001055f1 48 83 f8 3f     CMP        RAX,0x3f
        001055f5 0f 87 f1        JA         LAB_00105fec
                 09 00 00
        001055fb 48 8b 94        MOV        RDX,qword ptr [RBP + RAX*0x8 + -0x82d8]
                 c5 28 7d 
                 ff ff
        00105603 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105609 3d ff 0f        CMP        EAX,0xfff
                 00 00
        0010560e 0f 87 12        JA         LAB_00105c26
                 06 00 00
                             LAB_00105614                                    XREF[1]:     00105ee4(j)  
        00105614 8d 48 01        LEA        ECX,[RAX + 0x1]
        00105617 89 8d 20        MOV        dword ptr [RBP + local_82e8],ECX
                 7d ff ff
        0010561d 48 89 94        MOV        qword ptr [RBP + RAX*0x8 + -0x102e0],RDX
                 c5 20 fd 
                 fe ff
        00105625 e9 68 fe        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_25                      XREF[1]:     00105487(j)  
        0010562a 48 89 df        MOV        RDI,RBX
        0010562d e8 7e e8        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        00105632 48 89 df        MOV        RDI,RBX
        00105635 48 89 85        MOV        qword ptr [RBP + -0x102e8],RAX
                 18 fd fe ff
        0010563c e8 6f e8        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        00105641 48 8b 95        MOV        RDX,qword ptr [RBP + -0x102e8]
                 18 fd fe ff
        00105648 49 89 c6        MOV        R14,RAX
        0010564b 48 89 d0        MOV        RAX,RDX
        0010564e 4c 09 f0        OR         RAX,R14
        00105651 4c 39 e8        CMP        RAX,R13
        00105654 0f 87 cc        JA         LAB_00105c26
                 05 00 00
        0010565a 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105660 85 c0           TEST       EAX,EAX
        00105662 0f 84 54        JZ         LAB_00105fbc
                 09 00 00
        00105668 83 e8 01        SUB        EAX,0x1
        0010566b 4c 8b bc        MOV        R15,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105673 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105679 4d 85 ff        TEST       R15,R15
        0010567c 0f 84 20        JZ         LAB_00105fa2
                 09 00 00
        00105682 41 f6 c7 01     TEST       R15B,0x1
        00105686 0f 85 16        JNZ        LAB_00105fa2
                 09 00 00
        0010568c 41 83 3f 01     CMP        dword ptr [R15],0x1
        00105690 0f 85 0c        JNZ        LAB_00105fa2
                 09 00 00
        00105696 41 8b 47 14     MOV        EAX,dword ptr [R15 + 0x14]
        0010569a 4a 8d 0c 32     LEA        RCX,[RDX + R14*0x1]
        0010569e 48 39 c1        CMP        RCX,RAX
        001056a1 0f 87 2d        JA         LAB_00105fd4
                 09 00 00
        001056a7 4d 85 f6        TEST       R14,R14
        001056aa 0f 85 75        JNZ        LAB_00105f25
                 08 00 00
                             LAB_001056b0                                    XREF[1]:     00105f46(j)  
        001056b0 41 01 d6        ADD        R14D,EDX
        001056b3 45 3b 77 10     CMP        R14D,dword ptr [R15 + 0x10]
        001056b7 0f 86 d5        JBE        LAB_00105492
                 fd ff ff
                             LAB_001056bd                                    XREF[2]:     00105ab4(j), 00105acc(j)  
        001056bd 45 89 77 10     MOV        dword ptr [R15 + 0x10],R14D
        001056c1 e9 cc fd        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_24                      XREF[1]:     00105487(j)  
        001056c6 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        001056cc 85 d2           TEST       EDX,EDX
        001056ce 0f 84 e8        JZ         LAB_00105fbc
                 08 00 00
        001056d4 8d 72 ff        LEA        ESI,[RDX + -0x1]
        001056d7 48 8b 84        MOV        RAX,qword ptr [RBP + RSI*0x8 + -0x102e0]
                 f5 20 fd 
                 fe ff
        001056df 89 b5 20        MOV        dword ptr [RBP + local_82e8],ESI
                 7d ff ff
        001056e5 48 85 c0        TEST       RAX,RAX
        001056e8 0f 84 b4        JZ         LAB_00105fa2
                 08 00 00
        001056ee a8 01           TEST       AL,0x1
        001056f0 0f 85 ac        JNZ        LAB_00105fa2
                 08 00 00
        001056f6 8b 38           MOV        EDI,dword ptr [RAX]
        001056f8 83 ff 01        CMP        EDI,0x1
        001056fb 0f 84 60        JZ         LAB_00105f61
                 08 00 00
        00105701 83 ff 02        CMP        EDI,0x2
        00105704 0f 85 98        JNZ        LAB_00105fa2
                 08 00 00
        0010570a 8b 40 10        MOV        EAX,dword ptr [RAX + 0x10]
        0010570d 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105712 81 fe ff        CMP        ESI,0xfff
                 0f 00 00
        00105718 0f 87 08        JA         LAB_00105c26
                 05 00 00
                             LAB_0010571e                                    XREF[1]:     00105f71(j)  
        0010571e 89 95 20        MOV        dword ptr [RBP + local_82e8],EDX
                 7d ff ff
        00105724 48 89 84        MOV        qword ptr [RBP + RSI*0x8 + -0x102e0],RAX
                 f5 20 fd 
                 fe ff
        0010572c e9 61 fd        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_41                      XREF[1]:     00105487(j)  
        00105731 48 89 df        MOV        RDI,RBX
        00105734 e8 77 e7        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        00105739 48 89 c6        MOV        RSI,RAX
        0010573c 48 3d 00        CMP        RAX,0x1000
                 10 00 00
        00105742 0f 87 de        JA         LAB_00105c26
                 04 00 00
        00105748 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        0010574e 89 c7           MOV        EDI,EAX
        00105750 85 d2           TEST       EDX,EDX
        00105752 0f 84 64        JZ         LAB_00105fbc
                 08 00 00
        00105758 8d 4a ff        LEA        ECX,[RDX + -0x1]
        0010575b 4c 8b 84        MOV        R8,qword ptr [RBP + RCX*0x8 + -0x102e0]
                 cd 20 fd 
                 fe ff
        00105763 89 8d 20        MOV        dword ptr [RBP + local_82e8],ECX
                 7d ff ff
        00105769 48 89 c8        MOV        RAX,RCX
        0010576c 4d 85 c0        TEST       R8,R8
        0010576f 45 89 c1        MOV        R9D,R8D
        00105772 0f 94 c1        SETZ       CL
        00105775 41 83 e1 01     AND        R9D,0x1
        00105779 44 08 c9        OR         CL,R9B
        0010577c 0f 85 20        JNZ        LAB_00105fa2
                 08 00 00
        00105782 41 83 38 03     CMP        dword ptr [R8],0x3
        00105786 0f 85 16        JNZ        LAB_00105fa2
                 08 00 00
        0010578c 41 3b 70 10     CMP        ESI,dword ptr [R8 + 0x10]
        00105790 0f 85 97        JNZ        LAB_0010602d
                 08 00 00
        00105796 39 c6           CMP        ESI,EAX
        00105798 0f 87 1e        JA         LAB_00105fbc
                 08 00 00
        0010579e 85 f6           TEST       ESI,ESI
        001057a0 74 3f           JZ         LAB_001057e1
        001057a2 41 89 c1        MOV        R9D,EAX
        001057a5 29 d7           SUB        EDI,EDX
        001057a7 41 29 f1        SUB        R9D,ESI
        001057aa 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 44 00 00
                             LAB_001057b0                                    XREF[1]:     001057d9(j)  
        001057b0 8d 14 07        LEA        EDX,[RDI + RAX*0x1]
        001057b3 85 c0           TEST       EAX,EAX
        001057b5 0f 84 f3        JZ         LAB_00105fae
                 07 00 00
        001057bb 8d 48 ff        LEA        ECX,[RAX + -0x1]
        001057be 48 89 c8        MOV        RAX,RCX
        001057c1 48 8b 8c        MOV        RCX,qword ptr [RBP + RCX*0x8 + -0x102e0]
                 cd 20 fd 
                 fe ff
        001057c9 48 89 8c        MOV        qword ptr [RBP + RDX*0x8 + -0x80d8],RCX
                 d5 28 7f 
                 ff ff
        001057d1 b9 01 00        MOV        ECX,0x1
                 00 00
        001057d6 44 39 c8        CMP        EAX,R9D
        001057d9 75 d5           JNZ        LAB_001057b0
        001057db 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
                             LAB_001057e1                                    XREF[1]:     001057a0(j)  
        001057e1 49 8b 40 18     MOV        RAX,qword ptr [R8 + 0x18]
        001057e5 89 b5 28        MOV        dword ptr [RBP + local_e0],ESI
                 ff ff ff
        001057eb 48 8b 40 08     MOV        RAX,qword ptr [RAX + 0x8]
        001057ef 48 85 c0        TEST       RAX,RAX
        001057f2 0f 84 1d        JZ         LAB_00106015
                 08 00 00
        001057f8 48 89 df        MOV        RDI,RBX
        001057fb ff d0           CALL       RAX
        001057fd 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105803 c7 85 28        MOV        dword ptr [RBP + local_e0],0x0
                 ff ff ff 
                 00 00 00 00
        0010580d 3d ff 0f        CMP        EAX,0xfff
                 00 00
        00105812 0f 87 0e        JA         LAB_00105c26
                 04 00 00
        00105818 48 c7 84        MOV        qword ptr [RBP + RAX*0x8 + -0x102e0],0x0
                 c5 20 fd 
                 fe ff 00 
        00105824 8d 50 01        LEA        EDX,[RAX + 0x1]
        00105827 89 95 20        MOV        dword ptr [RBP + local_82e8],EDX
                 7d ff ff
        0010582d e9 60 fc        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_40                      XREF[1]:     00105487(j)  
        00105832 48 89 df        MOV        RDI,RBX
        00105835 e8 76 e6        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        0010583a 49 89 c7        MOV        R15,RAX
        0010583d 4c 39 e8        CMP        RAX,R13
        00105840 0f 87 c3        JA         LAB_00106009
                 07 00 00
        00105846 48 83 f8 01     CMP        RAX,0x1
        0010584a 0f 87 b9        JA         LAB_00106009
                 07 00 00
        00105850 be 03 00        MOV        ESI,0x3
                 00 00
        00105855 48 89 df        MOV        RDI,RBX
        00105858 e8 b3 e4        CALL       FUN_00103d10                                     undefined FUN_00103d10()
                 ff ff
        0010585d 48 8d 0d        LEA        RCX,[PTR_FUN_00109a60]                           = 001031d0
                 fc 41 00 00
        00105864 be 20 00        MOV        ESI,0x20
                 00 00
        00105869 48 89 df        MOV        RDI,RBX
        0010586c 49 89 c6        MOV        R14,RAX
        0010586f 44 89 f8        MOV        EAX,R15D
        00105872 48 c1 e0 04     SHL        RAX,0x4
        00105876 41 c7 46        MOV        dword ptr [R14 + 0x14],0x0
                 14 00 00 
                 00 00
        0010587e 48 01 c1        ADD        RCX,RAX
        00105881 8b 41 08        MOV        EAX,dword ptr [RCX + 0x8]=>DAT_00109a68          = 01h
        00105884 48 89 8d        MOV        qword ptr [RBP + -0x102e8],RCX
                 18 fd fe ff
        0010588b 41 89 46 10     MOV        dword ptr [R14 + 0x10],EAX
        0010588f e8 4c e2        CALL       FUN_00103ae0                                     undefined FUN_00103ae0()
                 ff ff
        00105894 31 f6           XOR        ESI,ESI
        00105896 49 89 46 18     MOV        qword ptr [R14 + 0x18],RAX
        0010589a 8b 10           MOV        EDX,dword ptr [RAX]
        0010589c 48 8d 78 08     LEA        RDI,[RAX + 0x8]
        001058a0 e8 4b ca        CALL       <EXTERNAL>::memset                               void * memset(void * __s, int __
                 ff ff
        001058a5 48 8b 8d        MOV        RCX,qword ptr [RBP + -0x102e8]
                 18 fd fe ff
        001058ac 49 8b 46 18     MOV        RAX,qword ptr [R14 + 0x18]
        001058b0 48 8b 11        MOV        RDX,qword ptr [RCX]=>PTR_FUN_00109a60            = 001031d0
        001058b3 48 89 50 08     MOV        qword ptr [RAX + 0x8],RDX
        001058b7 49 8b 46 18     MOV        RAX,qword ptr [R14 + 0x18]
        001058bb 44 89 78 10     MOV        dword ptr [RAX + 0x10],R15D
        001058bf 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        001058c5 3d ff 0f        CMP        EAX,0xfff
                 00 00
        001058ca 0f 87 56        JA         LAB_00105c26
                 03 00 00
        001058d0 8d 50 01        LEA        EDX,[RAX + 0x1]
        001058d3 4c 89 b4        MOV        qword ptr [RBP + RAX*0x8 + -0x102e0],R14
                 c5 20 fd 
                 fe ff
        001058db 89 95 20        MOV        dword ptr [RBP + local_82e8],EDX
                 7d ff ff
        001058e1 e9 ac fb        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_50                      XREF[1]:     00105487(j)  
        001058e6 48 89 df        MOV        RDI,RBX
        001058e9 e8 62 e6        CALL       FUN_00103f50                                     undefined FUN_00103f50()
                 ff ff
        001058ee 49 89 c0        MOV        R8,RAX
        001058f1 8b 85 3c        MOV        EAX,dword ptr [RBP + local_cc]
                 ff ff ff
        001058f7 4c 01 c0        ADD        RAX,R8
        001058fa 4c 39 f0        CMP        RAX,R14
        001058fd 0f 82 9d        JC         LAB_001055a0
                 fc ff ff
                             LAB_00105903                                    XREF[1]:     0010559a(j)  
        00105903 48 8d 3d        LEA        RDI,[s_bad_jump_00107516]                        = "bad jump"
                 0c 1c 00 00
        0010590a e8 a1 e0        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        0010590f 90              NOP
                             switchD_00105487::caseD_23                      XREF[1]:     00105487(j)  
        00105910 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105916 85 c0           TEST       EAX,EAX
        00105918 0f 84 9e        JZ         LAB_00105fbc
                 06 00 00
        0010591e 83 e8 01        SUB        EAX,0x1
        00105921 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105927 48 8b 84        MOV        RAX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        0010592f 48 85 c0        TEST       RAX,RAX
        00105932 0f 84 6a        JZ         LAB_00105fa2
                 06 00 00
        00105938 a8 01           TEST       AL,0x1
        0010593a 0f 85 62        JNZ        LAB_00105fa2
                 06 00 00
        00105940 8b 10           MOV        EDX,dword ptr [RAX]
        00105942 83 fa 01        CMP        EDX,0x1
        00105945 0f 84 06        JZ         LAB_00105f51
                 06 00 00
        0010594b 83 fa 02        CMP        EDX,0x2
        0010594e 0f 85 4e        JNZ        LAB_00105fa2
                 06 00 00
        00105954 48 8b 48 18     MOV        RCX,qword ptr [RAX + 0x18]
        00105958 8b 50 14        MOV        EDX,dword ptr [RAX + 0x14]
        0010595b 8b 40 10        MOV        EAX,dword ptr [RAX + 0x10]
        0010595e 48 8d 7c        LEA        RDI,[RCX + RDX*0x1 + 0x8]
                 11 08
                             LAB_00105963                                    XREF[1]:     00105f5c(j)  
        00105963 85 c0           TEST       EAX,EAX
        00105965 0f 84 27        JZ         LAB_00105492
                 fb ff ff
        0010596b 89 c6           MOV        ESI,EAX
        0010596d e8 1e df        CALL       FUN_00103890                                     undefined FUN_00103890()
                 ff ff
        00105972 84 c0           TEST       AL,AL
        00105974 0f 85 18        JNZ        LAB_00105492
                 fb ff ff
        0010597a 48 8d 3d        LEA        RDI,[s_write_failed_001074ae]                    = "write failed"
                 2d 1b 00 00
        00105981 e8 2a e0        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00105986 66 2e 0f        NOP        word ptr CS:[RAX + RAX*0x1]
                 1f 84 00 
                 00 00 00 00
                             switchD_00105487::caseD_22                      XREF[1]:     00105487(j)  
        00105990 48 89 df        MOV        RDI,RBX
        00105993 e8 18 e5        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        00105998 48 89 df        MOV        RDI,RBX
        0010599b 49 89 c6        MOV        R14,RAX
        0010599e e8 0d e5        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        001059a3 48 89 c2        MOV        RDX,RAX
        001059a6 4c 89 f0        MOV        RAX,R14
        001059a9 48 09 d0        OR         RAX,RDX
        001059ac 4c 39 e8        CMP        RAX,R13
        001059af 0f 87 71        JA         LAB_00105c26
                 02 00 00
        001059b5 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        001059bb 85 c0           TEST       EAX,EAX
        001059bd 0f 84 f9        JZ         LAB_00105fbc
                 05 00 00
        001059c3 83 e8 01        SUB        EAX,0x1
        001059c6 4c 8b bc        MOV        R15,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        001059ce 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        001059d4 4d 85 ff        TEST       R15,R15
        001059d7 0f 84 c5        JZ         LAB_00105fa2
                 05 00 00
        001059dd 41 f6 c7 01     TEST       R15B,0x1
        001059e1 0f 85 bb        JNZ        LAB_00105fa2
                 05 00 00
        001059e7 41 83 3f 01     CMP        dword ptr [R15],0x1
        001059eb 0f 85 b1        JNZ        LAB_00105fa2
                 05 00 00
        001059f1 41 8b 47 10     MOV        EAX,dword ptr [R15 + 0x10]
        001059f5 49 8d 0c 16     LEA        RCX,[R14 + RDX*0x1]
        001059f9 48 39 c1        CMP        RCX,RAX
        001059fc 0f 87 de        JA         LAB_00105fe0
                 05 00 00
        00105a02 be 02 00        MOV        ESI,0x2
                 00 00
        00105a07 48 89 df        MOV        RDI,RBX
        00105a0a 48 89 95        MOV        qword ptr [RBP + -0x102e8],RDX
                 18 fd fe ff
        00105a11 e8 fa e2        CALL       FUN_00103d10                                     undefined FUN_00103d10()
                 ff ff
        00105a16 48 8b 95        MOV        RDX,qword ptr [RBP + -0x102e8]
                 18 fd fe ff
        00105a1d 44 89 70 14     MOV        dword ptr [RAX + 0x14],R14D
        00105a21 89 50 10        MOV        dword ptr [RAX + 0x10],EDX
        00105a24 49 8b 57 18     MOV        RDX,qword ptr [R15 + 0x18]
        00105a28 48 89 50 18     MOV        qword ptr [RAX + 0x18],RDX
        00105a2c 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105a32 81 fa ff        CMP        EDX,0xfff
                 0f 00 00
        00105a38 0f 87 e8        JA         LAB_00105c26
                 01 00 00
                             LAB_00105a3e                                    XREF[1]:     00105f09(j)  
        00105a3e 8d 4a 01        LEA        ECX,[RDX + 0x1]
        00105a41 89 8d 20        MOV        dword ptr [RBP + local_82e8],ECX
                 7d ff ff
        00105a47 48 89 84        MOV        qword ptr [RBP + RDX*0x8 + -0x102e0],RAX
                 d5 20 fd 
                 fe ff
        00105a4f e9 3e fa        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_21                      XREF[1]:     00105487(j)  
        00105a54 48 89 df        MOV        RDI,RBX
        00105a57 e8 54 e4        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        00105a5c 49 89 c6        MOV        R14,RAX
        00105a5f 48 3d 00        CMP        RAX,0x10000
                 00 01 00
        00105a65 0f 87 bb        JA         LAB_00105c26
                 01 00 00
        00105a6b 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105a71 85 c0           TEST       EAX,EAX
        00105a73 0f 84 43        JZ         LAB_00105fbc
                 05 00 00
        00105a79 83 e8 01        SUB        EAX,0x1
        00105a7c 4c 8b bc        MOV        R15,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105a84 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105a8a 4d 85 ff        TEST       R15,R15
        00105a8d 0f 84 0f        JZ         LAB_00105fa2
                 05 00 00
        00105a93 41 f6 c7 01     TEST       R15B,0x1
        00105a97 0f 85 05        JNZ        LAB_00105fa2
                 05 00 00
        00105a9d 41 83 3f 01     CMP        dword ptr [R15],0x1
        00105aa1 0f 85 fb        JNZ        LAB_00105fa2
                 04 00 00
        00105aa7 45 3b 77 14     CMP        R14D,dword ptr [R15 + 0x14]
        00105aab 0f 87 70        JA         LAB_00106021
                 05 00 00
        00105ab1 45 85 f6        TEST       R14D,R14D
        00105ab4 0f 84 03        JZ         LAB_001056bd
                 fc ff ff
        00105aba 49 8b 47 18     MOV        RAX,qword ptr [R15 + 0x18]
        00105abe 4c 89 f6        MOV        RSI,R14
        00105ac1 48 8d 78 08     LEA        RDI,[RAX + 0x8]
        00105ac5 e8 56 de        CALL       FUN_00103920                                     undefined FUN_00103920()
                 ff ff
        00105aca 84 c0           TEST       AL,AL
        00105acc 0f 85 eb        JNZ        LAB_001056bd
                 fb ff ff
                             LAB_00105ad2                                    XREF[1]:     00105f4c(j)  
        00105ad2 48 8d 3d        LEA        RDI,[s_short_read_00107490]                      = "short read"
                 b7 19 00 00
        00105ad9 e8 d2 de        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00105ade 66 90           NOP
                             switchD_00105487::caseD_20                      XREF[1]:     00105487(j)  
        00105ae0 48 89 df        MOV        RDI,RBX
        00105ae3 e8 c8 e3        CALL       FUN_00103eb0                                     undefined FUN_00103eb0()
                 ff ff
        00105ae8 49 89 c6        MOV        R14,RAX
        00105aeb 48 3d 00        CMP        RAX,0x10000
                 00 01 00
        00105af1 0f 87 2f        JA         LAB_00105c26
                 01 00 00
        00105af7 be 01 00        MOV        ESI,0x1
                 00 00
        00105afc 48 89 df        MOV        RDI,RBX
        00105aff e8 0c e2        CALL       FUN_00103d10                                     undefined FUN_00103d10()
                 ff ff
        00105b04 44 89 f6        MOV        ESI,R14D
        00105b07 48 89 df        MOV        RDI,RBX
        00105b0a 49 89 c7        MOV        R15,RAX
        00105b0d e8 ce df        CALL       FUN_00103ae0                                     undefined FUN_00103ae0()
                 ff ff
        00105b12 49 89 47 18     MOV        qword ptr [R15 + 0x18],RAX
        00105b16 8b 00           MOV        EAX,dword ptr [RAX]
        00105b18 41 c7 47        MOV        dword ptr [R15 + 0x10],0x0
                 10 00 00 
                 00 00
        00105b20 41 89 47 14     MOV        dword ptr [R15 + 0x14],EAX
        00105b24 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105b2a 3d ff 0f        CMP        EAX,0xfff
                 00 00
        00105b2f 0f 87 f1        JA         LAB_00105c26
                 00 00 00
        00105b35 8d 50 01        LEA        EDX,[RAX + 0x1]
        00105b38 4c 89 bc        MOV        qword ptr [RBP + RAX*0x8 + -0x102e0],R15
                 c5 20 fd 
                 fe ff
        00105b40 89 95 20        MOV        dword ptr [RBP + local_82e8],EDX
                 7d ff ff
        00105b46 e9 47 f9        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_16                      XREF[1]:     00105487(j)  
        00105b4b 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105b51 85 d2           TEST       EDX,EDX
        00105b53 0f 84 63        JZ         LAB_00105fbc
                 04 00 00
        00105b59 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105b5c 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105b62 48 89 c1        MOV        RCX,RAX
        00105b65 48 8b 84        MOV        RAX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105b6d a8 01           TEST       AL,0x1
        00105b6f 0f 84 2d        JZ         LAB_00105fa2
                 04 00 00
        00105b75 48 d1 f8        SAR        RAX,0x1
        00105b78 48 89 c6        MOV        RSI,RAX
        00105b7b 85 c9           TEST       ECX,ECX
        00105b7d 0f 84 39        JZ         LAB_00105fbc
                 04 00 00
        00105b83 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105b86 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105b8e 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105b94 a8 01           TEST       AL,0x1
        00105b96 0f 84 06        JZ         LAB_00105fa2
                 04 00 00
        00105b9c 48 d1 f8        SAR        RAX,0x1
        00105b9f 48 09 f0        OR         RAX,RSI
        00105ba2 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105ba7 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105bad 77 77           JA         LAB_00105c26
                             LAB_00105baf                                    XREF[4]:     00105c24(j), 00105d82(j), 
                                                                                          00105df2(j), 00105e62(j)  
        00105baf 89 8d 20        MOV        dword ptr [RBP + local_82e8],ECX
                 7d ff ff
        00105bb5 48 89 84        MOV        qword ptr [RBP + RDI*0x8 + -0x102e0],RAX
                 fd 20 fd 
                 fe ff
        00105bbd e9 d0 f8        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_15                      XREF[1]:     00105487(j)  
        00105bc2 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105bc8 85 d2           TEST       EDX,EDX
        00105bca 0f 84 ec        JZ         LAB_00105fbc
                 03 00 00
        00105bd0 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105bd3 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105bd9 48 89 c1        MOV        RCX,RAX
        00105bdc 48 8b 84        MOV        RAX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105be4 a8 01           TEST       AL,0x1
        00105be6 0f 84 b6        JZ         LAB_00105fa2
                 03 00 00
        00105bec 48 d1 f8        SAR        RAX,0x1
        00105bef 48 89 c6        MOV        RSI,RAX
        00105bf2 85 c9           TEST       ECX,ECX
        00105bf4 0f 84 c2        JZ         LAB_00105fbc
                 03 00 00
        00105bfa 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105bfd 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105c05 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105c0b a8 01           TEST       AL,0x1
        00105c0d 0f 84 8f        JZ         LAB_00105fa2
                 03 00 00
        00105c13 48 d1 f8        SAR        RAX,0x1
        00105c16 48 21 f0        AND        RAX,RSI
        00105c19 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105c1e 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105c24 76 89           JBE        LAB_00105baf
                             LAB_00105c26                                    XREF[20]:    00105438(j), 0010560e(j), 
                                                                                          00105654(j), 00105718(j), 
                                                                                          00105742(j), 00105812(j), 
                                                                                          001058ca(j), 001059af(j), 
                                                                                          00105a38(j), 00105a65(j), 
                                                                                          00105af1(j), 00105b2f(j), 
                                                                                          00105bad(j), 00105c9b(j), 
                                                                                          00105d15(j), 00105d88(j), 
                                                                                          00105df8(j), 00105e68(j), 
                                                                                          00105eea(j), 00105f0f(j), [more]
        00105c26 48 8d 3d        LEA        RDI,[s_limit_exceeded_001073fd]                  = "limit exceeded"
                 d0 17 00 00
        00105c2d e8 7e dd        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
        00105c32 66 0f 1f        NOP        word ptr [RAX + RAX*0x1]
                 44 00 00
                             switchD_00105487::caseD_14                      XREF[1]:     00105487(j)  
        00105c38 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105c3e 85 d2           TEST       EDX,EDX
        00105c40 0f 84 76        JZ         LAB_00105fbc
                 03 00 00
        00105c46 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105c49 48 8b 8c        MOV        RCX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105c51 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105c57 48 89 c6        MOV        RSI,RAX
        00105c5a f6 c1 01        TEST       CL,0x1
        00105c5d 0f 84 3f        JZ         LAB_00105fa2
                 03 00 00
        00105c63 48 d1 f9        SAR        RCX,0x1
        00105c66 85 c0           TEST       EAX,EAX
        00105c68 0f 84 4e        JZ         LAB_00105fbc
                 03 00 00
        00105c6e 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105c71 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105c79 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105c7f a8 01           TEST       AL,0x1
        00105c81 0f 84 1b        JZ         LAB_00105fa2
                 03 00 00
        00105c87 48 d1 f8        SAR        RAX,0x1
        00105c8a 83 e1 3f        AND        ECX,0x3f
        00105c8d 48 d3 e8        SHR        RAX,CL
        00105c90 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105c95 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105c9b 77 89           JA         LAB_00105c26
                             LAB_00105c9d                                    XREF[1]:     00105d13(j)  
        00105c9d 89 b5 20        MOV        dword ptr [RBP + local_82e8],ESI
                 7d ff ff
        00105ca3 48 89 84        MOV        qword ptr [RBP + RDI*0x8 + -0x102e0],RAX
                 fd 20 fd 
                 fe ff
        00105cab e9 e2 f7        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_13                      XREF[1]:     00105487(j)  
        00105cb0 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105cb6 85 d2           TEST       EDX,EDX
        00105cb8 0f 84 fe        JZ         LAB_00105fbc
                 02 00 00
        00105cbe 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105cc1 48 8b 8c        MOV        RCX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105cc9 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105ccf 48 89 c6        MOV        RSI,RAX
        00105cd2 f6 c1 01        TEST       CL,0x1
        00105cd5 0f 84 c7        JZ         LAB_00105fa2
                 02 00 00
        00105cdb 48 d1 f9        SAR        RCX,0x1
        00105cde 85 c0           TEST       EAX,EAX
        00105ce0 0f 84 d6        JZ         LAB_00105fbc
                 02 00 00
        00105ce6 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105ce9 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105cf1 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105cf7 a8 01           TEST       AL,0x1
        00105cf9 0f 84 a3        JZ         LAB_00105fa2
                 02 00 00
        00105cff 48 d1 f8        SAR        RAX,0x1
        00105d02 83 e1 3f        AND        ECX,0x3f
        00105d05 48 d3 e0        SHL        RAX,CL
        00105d08 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105d0d 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105d13 76 88           JBE        LAB_00105c9d
        00105d15 e9 0c ff        JMP        LAB_00105c26
                 ff ff
        00105d1a 66              ??         66h    f
        00105d1b 0f              ??         0Fh
        00105d1c 1f              ??         1Fh
        00105d1d 44              ??         44h    D
        00105d1e 00              ??         00h
        00105d1f 00              ??         00h
                             switchD_00105487::caseD_12                      XREF[1]:     00105487(j)  
        00105d20 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105d26 85 d2           TEST       EDX,EDX
        00105d28 0f 84 8e        JZ         LAB_00105fbc
                 02 00 00
        00105d2e 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105d31 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105d37 48 89 c1        MOV        RCX,RAX
        00105d3a 48 8b 84        MOV        RAX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105d42 a8 01           TEST       AL,0x1
        00105d44 0f 84 58        JZ         LAB_00105fa2
                 02 00 00
        00105d4a 48 d1 f8        SAR        RAX,0x1
        00105d4d 48 89 c6        MOV        RSI,RAX
        00105d50 85 c9           TEST       ECX,ECX
        00105d52 0f 84 64        JZ         LAB_00105fbc
                 02 00 00
        00105d58 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105d5b 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105d63 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105d69 a8 01           TEST       AL,0x1
        00105d6b 0f 84 31        JZ         LAB_00105fa2
                 02 00 00
        00105d71 48 d1 f8        SAR        RAX,0x1
        00105d74 48 31 f0        XOR        RAX,RSI
        00105d77 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105d7c 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105d82 0f 86 27        JBE        LAB_00105baf
                 fe ff ff
        00105d88 e9 99 fe        JMP        LAB_00105c26
                 ff ff
        00105d8d 0f              ??         0Fh
        00105d8e 1f              ??         1Fh
        00105d8f 00              ??         00h
                             switchD_00105487::caseD_11                      XREF[1]:     00105487(j)  
        00105d90 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105d96 85 d2           TEST       EDX,EDX
        00105d98 0f 84 1e        JZ         LAB_00105fbc
                 02 00 00
        00105d9e 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105da1 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105da7 48 89 c1        MOV        RCX,RAX
        00105daa 48 8b 84        MOV        RAX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105db2 a8 01           TEST       AL,0x1
        00105db4 0f 84 e8        JZ         LAB_00105fa2
                 01 00 00
        00105dba 48 d1 f8        SAR        RAX,0x1
        00105dbd 48 89 c6        MOV        RSI,RAX
        00105dc0 85 c9           TEST       ECX,ECX
        00105dc2 0f 84 f4        JZ         LAB_00105fbc
                 01 00 00
        00105dc8 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105dcb 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105dd3 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105dd9 a8 01           TEST       AL,0x1
        00105ddb 0f 84 c1        JZ         LAB_00105fa2
                 01 00 00
        00105de1 48 d1 f8        SAR        RAX,0x1
        00105de4 48 29 f0        SUB        RAX,RSI
        00105de7 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105dec 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105df2 0f 86 b7        JBE        LAB_00105baf
                 fd ff ff
        00105df8 e9 29 fe        JMP        LAB_00105c26
                 ff ff
        00105dfd 0f              ??         0Fh
        00105dfe 1f              ??         1Fh
        00105dff 00              ??         00h
                             switchD_00105487::caseD_10                      XREF[1]:     00105487(j)  
        00105e00 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105e06 85 d2           TEST       EDX,EDX
        00105e08 0f 84 ae        JZ         LAB_00105fbc
                 01 00 00
        00105e0e 8d 42 ff        LEA        EAX,[RDX + -0x1]
        00105e11 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105e17 48 89 c1        MOV        RCX,RAX
        00105e1a 48 8b 84        MOV        RAX,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105e22 a8 01           TEST       AL,0x1
        00105e24 0f 84 78        JZ         LAB_00105fa2
                 01 00 00
        00105e2a 48 d1 f8        SAR        RAX,0x1
        00105e2d 48 89 c6        MOV        RSI,RAX
        00105e30 85 c9           TEST       ECX,ECX
        00105e32 0f 84 84        JZ         LAB_00105fbc
                 01 00 00
        00105e38 8d 7a fe        LEA        EDI,[RDX + -0x2]
        00105e3b 48 8b 84        MOV        RAX,qword ptr [RBP + RDI*0x8 + -0x102e0]
                 fd 20 fd 
                 fe ff
        00105e43 89 bd 20        MOV        dword ptr [RBP + local_82e8],EDI
                 7d ff ff
        00105e49 a8 01           TEST       AL,0x1
        00105e4b 0f 84 51        JZ         LAB_00105fa2
                 01 00 00
        00105e51 48 d1 f8        SAR        RAX,0x1
        00105e54 48 01 f0        ADD        RAX,RSI
        00105e57 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105e5c 81 ff ff        CMP        EDI,0xfff
                 0f 00 00
        00105e62 0f 86 47        JBE        LAB_00105baf
                 fd ff ff
        00105e68 e9 b9 fd        JMP        LAB_00105c26
                 ff ff
        00105e6d 0f              ??         0Fh
        00105e6e 1f              ??         1Fh
        00105e6f 00              ??         00h
                             switchD_00105487::caseD_4                       XREF[1]:     00105487(j)  
        00105e70 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105e76 85 c0           TEST       EAX,EAX
        00105e78 0f 84 3e        JZ         LAB_00105fbc
                 01 00 00
        00105e7e 83 e8 01        SUB        EAX,0x1
        00105e81 89 85 20        MOV        dword ptr [RBP + local_82e8],EAX
                 7d ff ff
        00105e87 e9 06 f6        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_3                       XREF[1]:     00105487(j)  
        00105e8c 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105e92 83 f8 01        CMP        EAX,0x1
        00105e95 0f 86 21        JBE        LAB_00105fbc
                 01 00 00
        00105e9b 8d 50 ff        LEA        EDX,[RAX + -0x1]
        00105e9e 83 e8 02        SUB        EAX,0x2
        00105ea1 48 8b 8c        MOV        RCX,qword ptr [RBP + RDX*0x8 + -0x102e0]
                 d5 20 fd 
                 fe ff
        00105ea9 48 8b b4        MOV        RSI,qword ptr [RBP + RAX*0x8 + -0x102e0]
                 c5 20 fd 
                 fe ff
        00105eb1 48 89 b4        MOV        qword ptr [RBP + RDX*0x8 + -0x102e0],RSI
                 d5 20 fd 
                 fe ff
        00105eb9 48 89 8c        MOV        qword ptr [RBP + RAX*0x8 + -0x102e0],RCX
                 c5 20 fd 
                 fe ff
        00105ec1 e9 cc f5        JMP        LAB_00105492
                 ff ff
                             switchD_00105487::caseD_2                       XREF[1]:     00105487(j)  
        00105ec6 8b 85 20        MOV        EAX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105ecc 85 c0           TEST       EAX,EAX
        00105ece 0f 84 e8        JZ         LAB_00105fbc
                 00 00 00
        00105ed4 8d 50 ff        LEA        EDX,[RAX + -0x1]
        00105ed7 48 8b 94        MOV        RDX,qword ptr [RBP + RDX*0x8 + -0x102e0]
                 d5 20 fd 
                 fe ff
        00105edf 3d ff 0f        CMP        EAX,0xfff
                 00 00
        00105ee4 0f 86 2a        JBE        LAB_00105614
                 f7 ff ff
        00105eea e9 37 fd        JMP        LAB_00105c26
                 ff ff
        00105eef 90              ??         90h
                             switchD_00105487::caseD_1                       XREF[1]:     00105487(j)  
        00105ef0 48 89 df        MOV        RDI,RBX
        00105ef3 e8 58 e0        CALL       FUN_00103f50                                     undefined FUN_00103f50()
                 ff ff
        00105ef8 8b 95 20        MOV        EDX,dword ptr [RBP + local_82e8]
                 7d ff ff
        00105efe 48 8d 44        LEA        RAX,[RAX + RAX*0x1 + 0x1]
                 00 01
        00105f03 81 fa ff        CMP        EDX,0xfff
                 0f 00 00
        00105f09 0f 86 2f        JBE        LAB_00105a3e
                 fb ff ff
        00105f0f e9 12 fd        JMP        LAB_00105c26
                 ff ff
        00105f14 0f              ??         0Fh
        00105f15 1f              ??         1Fh
        00105f16 40              ??         40h    @
        00105f17 00              ??         00h
                             LAB_00105f18                                    XREF[1]:     0010546a(j)  
        00105f18 3c ff           CMP        AL,0xff
        00105f1a 75 7a           JNZ        switchD_00105487::caseD_5
        00105f1c c6 45 c0 01     MOV        byte ptr [RBP + local_48],0x1
        00105f20 e9 7a f5        JMP        LAB_0010549f
                 ff ff
                             LAB_00105f25                                    XREF[1]:     001056aa(j)  
        00105f25 49 8b 47 18     MOV        RAX,qword ptr [R15 + 0x18]
        00105f29 4c 89 f6        MOV        RSI,R14
        00105f2c 48 89 95        MOV        qword ptr [RBP + -0x102e8],RDX
                 18 fd fe ff
        00105f33 48 8d 7c        LEA        RDI,[RAX + RDX*0x1 + 0x8]
                 10 08
        00105f38 e8 e3 d9        CALL       FUN_00103920                                     undefined FUN_00103920()
                 ff ff
        00105f3d 48 8b 95        MOV        RDX,qword ptr [RBP + -0x102e8]
                 18 fd fe ff
        00105f44 84 c0           TEST       AL,AL
        00105f46 0f 85 64        JNZ        LAB_001056b0
                 f7 ff ff
        00105f4c e9 81 fb        JMP        LAB_00105ad2
                 ff ff
                             LAB_00105f51                                    XREF[1]:     00105945(j)  
        00105f51 48 8b 70 18     MOV        RSI,qword ptr [RAX + 0x18]
        00105f55 8b 40 10        MOV        EAX,dword ptr [RAX + 0x10]
        00105f58 48 8d 7e 08     LEA        RDI,[RSI + 0x8]
        00105f5c e9 02 fa        JMP        LAB_00105963
                 ff ff
                             LAB_00105f61                                    XREF[1]:     001056fb(j)  
        00105f61 8b 40 10        MOV        EAX,dword ptr [RAX + 0x10]
        00105f64 48 01 c0        ADD        RAX,RAX
        00105f67 48 83 c8 01     OR         RAX,0x1
        00105f6b 81 fe ff        CMP        ESI,0xfff
                 0f 00 00
        00105f71 0f 86 a7        JBE        LAB_0010571e
                 f7 ff ff
        00105f77 e9 aa fc        JMP        LAB_00105c26
                 ff ff
                             LAB_00105f7c                                    XREF[1]:     001054c5(j)  
        00105f7c be 00 00        MOV        ESI,0x400000
                 40 00
        00105f81 e8 0a c4        CALL       <EXTERNAL>::munmap                               int munmap(void * __addr, size_t
                 ff ff
        00105f86 48 c7 85        MOV        qword ptr [RBP + local_c0],0x0
                 48 ff ff 
                 ff 00 00 
        00105f91 e9 47 f5        JMP        LAB_001054dd
                 ff ff
                             switchD_00105487::caseD_6                       XREF[4]:     00105472(j), 0010547a(j), 
                             switchD_00105487::caseD_7                                    00105487(j), 00105f1a(j)  
                             switchD_00105487::caseD_8
                             switchD_00105487::caseD_9
                             switchD_00105487::caseD_a
                             switchD_00105487::caseD_b
                             switchD_00105487::caseD_c
                             switchD_00105487::caseD_d
                             switchD_00105487::caseD_e
                             switchD_00105487::caseD_f
                             switchD_00105487::caseD_17
                             switchD_00105487::caseD_18
                             switchD_00105487::caseD_19
                             switchD_00105487::caseD_1a
                             switchD_00105487::caseD_1b
                             switchD_00105487::caseD_1c
                             switchD_00105487::caseD_1d
                             switchD_00105487::caseD_1e
                             switchD_00105487::caseD_1f
                             switchD_00105487::caseD_26
                             switchD_00105487::caseD_27
                             switchD_00105487::caseD_28
                             switchD_00105487::caseD_29
                             switchD_00105487::caseD_2a
                             switchD_00105487::caseD_2b
                             switchD_00105487::caseD_2c
                             switchD_00105487::caseD_2d
                             switchD_00105487::caseD_2e
                             switchD_00105487::caseD_2f
                             switchD_00105487::caseD_32
                             switchD_00105487::caseD_33
                             switchD_00105487::caseD_34
                             switchD_00105487::caseD_35
                             switchD_00105487::caseD_36
                             switchD_00105487::caseD_37
                             switchD_00105487::caseD_38
                             switchD_00105487::caseD_39
                             switchD_00105487::caseD_3a
                             switchD_00105487::caseD_3b
                             switchD_00105487::caseD_3c
                             switchD_00105487::caseD_3d
                             switchD_00105487::caseD_3e
                             switchD_00105487::caseD_3f
                             switchD_00105487::caseD_42
                             switchD_00105487::caseD_43
                             switchD_00105487::caseD_44
                             switchD_00105487::caseD_45
                             switchD_00105487::caseD_46
                             switchD_00105487::caseD_47
                             switchD_00105487::caseD_48
                             switchD_00105487::caseD_49
                             switchD_00105487::caseD_4a
                             switchD_00105487::caseD_4b
                             switchD_00105487::caseD_4c
                             switchD_00105487::caseD_4d
                             switchD_00105487::caseD_4e
                             switchD_00105487::caseD_4f
                             switchD_00105487::caseD_52
                             switchD_00105487::caseD_53
                             switchD_00105487::caseD_54
                             switchD_00105487::caseD_55
                             switchD_00105487::caseD_56
                             switchD_00105487::caseD_57
                             switchD_00105487::caseD_58
                             switchD_00105487::caseD_59
                             switchD_00105487::caseD_5a
                             switchD_00105487::caseD_5b
                             switchD_00105487::caseD_5c
                             switchD_00105487::caseD_5d
                             switchD_00105487::caseD_5e
                             switchD_00105487::caseD_5f
                             switchD_00105487::caseD_5
        00105f96 48 8d 3d        LEA        RDI,[s_bad_opcode_0010751f]                      = "bad opcode"
                 82 15 00 00
        00105f9d e8 0e da        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105fa2                                    XREF[20]:    0010567c(j), 00105686(j), 
                                                                                          00105690(j), 001056e8(j), 
                                                                                          001056f0(j), 00105704(j), 
                                                                                          0010577c(j), 00105786(j), 
                                                                                          00105932(j), 0010593a(j), 
                                                                                          0010594e(j), 001059d7(j), 
                                                                                          001059e1(j), 001059eb(j), 
                                                                                          00105a8d(j), 00105a97(j), 
                                                                                          00105aa1(j), 00105b6f(j), 
                                                                                          00105b96(j), 00105c5d(j), [more]
        00105fa2 48 8d 3d        LEA        RDI,[s_type_error_00107473]                      = "type error"
                 ca 14 00 00
        00105fa9 e8 02 da        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105fae                                    XREF[1]:     001057b5(j)  
        00105fae 84 c9           TEST       CL,CL
        00105fb0 74 0a           JZ         LAB_00105fbc
        00105fb2 c7 85 20        MOV        dword ptr [RBP + local_82e8],0x0
                 7d ff ff 
                 00 00 00 00
                             LAB_00105fbc                                    XREF[20]:    0010555e(j), 001055c5(j), 
                                                                                          00105662(j), 001056ce(j), 
                                                                                          00105752(j), 00105798(j), 
                                                                                          00105918(j), 001059bd(j), 
                                                                                          00105a73(j), 00105b53(j), 
                                                                                          00105b7d(j), 00105bca(j), 
                                                                                          00105bf4(j), 00105c40(j), 
                                                                                          00105c68(j), 00105cb8(j), 
                                                                                          00105ce0(j), 00105d28(j), 
                                                                                          00105d52(j), 00105d98(j), [more]
        00105fbc 48 8d 3d        LEA        RDI,[s_stack_underflow_00107463]                 = "stack underflow"
                 a0 14 00 00
        00105fc3 e8 e8 d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105fc8                                    XREF[1]:     0010544e(j)  
        00105fc8 48 8d 3d        LEA        RDI,[s_bad_bytecode_0010740c]                    = "bad bytecode"
                 3d 14 00 00
        00105fcf e8 dc d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105fd4                                    XREF[1]:     001056a1(j)  
        00105fd4 48 8d 3d        LEA        RDI,[s_write_out_of_range_001074bb]              = "write out of range"
                 e0 14 00 00
        00105fdb e8 d0 d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105fe0                                    XREF[1]:     001059fc(j)  
        00105fe0 48 8d 3d        LEA        RDI,[s_slice_out_of_range_0010749b]              = "slice out of range"
                 b4 14 00 00
        00105fe7 e8 c4 d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105fec                                    XREF[2]:     001055b7(j), 001055f5(j)  
        00105fec 48 8d 3d        LEA        RDI,[s_global_index_out_of_range_001074ce]       = "global index out of range"
                 db 14 00 00
        00105ff3 e8 b8 d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00105ff8                                    XREF[2]:     001053b2(j), 001053e4(j)  
        00105ff8 48 8d 3d        LEA        RDI,[DAT_001073f9]                               = 6Fh    o
                 fa 13 00 00
        00105fff e8 ac d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00106004                                    XREF[1]:     00105534(j)  
        00106004 e8 b7 c2        CALL       <EXTERNAL>::__stack_chk_fail                     undefined __stack_chk_fail()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00106009                                    XREF[2]:     00105840(j), 0010584a(j)  
        00106009 48 8d 3d        LEA        RDI,[s_bad_builtin_id_001074e8]                  = "bad builtin id"
                 d8 14 00 00
        00106010 e8 9b d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00106015                                    XREF[1]:     001057f2(j)  
        00106015 48 8d 3d        LEA        RDI,[s_bad_call_target_00107506]                 = "bad call target"
                 ea 14 00 00
        0010601c e8 8f d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_00106021                                    XREF[1]:     00105aab(j)  
        00106021 48 8d 3d        LEA        RDI,[s_read_out_of_range_0010747e]               = "read out of range"
                 56 14 00 00
        00106028 e8 83 d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             LAB_0010602d                                    XREF[1]:     00105790(j)  
        0010602d 48 8d 3d        LEA        RDI,[s_arity_mismatch_001074f7]                  = "arity mismatch"
                 c3 14 00 00
        00106034 e8 77 d9        CALL       FUN_001039b0                                     undefined FUN_001039b0()
                 ff ff
                             -- Flow Override: CALL_RETURN (CALL_TERMINATOR)
                             //
                             // .fini
                             // SHT_PROGBITS  [0x603c - 0x6048]
                             // ram:0010603c-ram:00106048
                             //
                             **************************************************************
                             *                          FUNCTION                          *
                             **************************************************************
                             undefined _DT_FINI()
             undefined         <UNASSIGNED>   <RETURN>
                             __DT_FINI                                       XREF[3]:     Entry Point(*), 00109d00(*), 
                             _DT_FINI                                                     _elfSectionHeaders::00000450(*)  
        0010603c f3 0f 1e fa     ENDBR64
