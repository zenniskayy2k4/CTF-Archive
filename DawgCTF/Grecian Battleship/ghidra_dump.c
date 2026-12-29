
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___0040dff8 != (undefined *)0x0) {
    __gmon_start__();
  }
  return;
}


// Function: FUN_00402020

void FUN_00402020(void)

{
  (*(code *)PTR_0040e010)();
  return;
}


// Function: FUN_00402530

void FUN_00402530(void)

{
  FUN_00404dc5();
  return;
}


// Function: FUN_00402538

void FUN_00402538(void)

{
  FUN_00404f47();
  return;
}


// Function: default

void switchD_00405124::default(void)

{
  FUN_0040517f();
  return;
}


// Function: default

undefined8 switchD_00405394::default(void)

{
  void *unaff_R12;
  
  free(unaff_R12);
  return 0xffffffff;
}


// Function: default

void switchD_004053d0::default(void)

{
  FUN_004054bf();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(thunk_FUN_00403e80,param_2,&stack0x00000008,FUN_004086b0,FUN_00408720,param_1,
                    auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_004025a0

/* WARNING: Removing unreachable block (ram,0x004025ad) */
/* WARNING: Removing unreachable block (ram,0x004025b7) */

void FUN_004025a0(void)

{
  return;
}


// Function: FUN_004025d0

/* WARNING: Removing unreachable block (ram,0x004025ef) */
/* WARNING: Removing unreachable block (ram,0x004025f9) */

void FUN_004025d0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_0040e2b0 == '\0') {
    FUN_004025a0();
    DAT_0040e2b0 = 1;
    return;
  }
  return;
}


// Function: FUN_00402650

undefined4 FUN_00402650(FILE *param_1,long param_2,FILE *param_3,undefined8 *param_4)

{
  int iVar1;
  int iVar2;
  void *__ptr;
  undefined8 *__ptr_00;
  ulong uVar3;
  size_t sVar4;
  long lVar5;
  size_t __n;
  undefined8 *puVar6;
  undefined8 *puVar7;
  undefined4 uVar8;
  ulong uVar9;
  ulong uVar10;
  byte bVar11;
  undefined8 *local_c0;
  void *local_a8;
  undefined4 local_a0;
  undefined8 *local_90;
  uint local_88;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  
  bVar11 = 0;
  local_68 = 0;
  local_60 = 0;
  local_58 = 0;
  local_a0 = 0;
  local_a8 = (void *)0x0;
  iVar1 = inflateInit_(&local_a8,"1.2.13",0x70);
  if (iVar1 == 0) {
    __ptr = malloc(0x2000);
    uVar8 = 0;
    if (__ptr == (void *)0x0) {
      __ptr_00 = (undefined8 *)0x0;
      FUN_004034d0("malloc","Failed to extract %s: failed to allocate temporary input buffer!\n",
                   param_2 + 0x12);
    }
    else {
      __ptr_00 = malloc(0x2000);
      if (__ptr_00 == (undefined8 *)0x0) {
        FUN_004034d0("malloc","Failed to extract %s: failed to allocate temporary output buffer!\n",
                     param_2 + 0x12);
      }
      else {
        uVar10 = (ulong)*(uint *)(param_2 + 8);
        local_c0 = param_4;
        do {
          uVar9 = 0x2000;
          if (uVar10 < 0x2001) {
            uVar9 = uVar10;
          }
          uVar3 = __fread_chk(__ptr,0x2000,1,uVar9,param_1);
          if ((uVar9 != uVar3) || (iVar1 = ferror(param_1), iVar1 != 0)) {
            uVar8 = 0xffffffff;
            goto LAB_00402838;
          }
          local_a0 = (undefined4)uVar9;
          local_a8 = __ptr;
          do {
            local_88 = 0x2000;
            local_90 = __ptr_00;
            iVar1 = inflate(&local_a8,0);
            if (iVar1 < -1) {
              if (-5 < iVar1) goto LAB_0040281a;
            }
            else if (iVar1 == 2) {
              iVar1 = -3;
              goto LAB_0040281a;
            }
            lVar5 = -(ulong)local_88;
            __n = lVar5 + 0x2000;
            if (param_3 == (FILE *)0x0) {
              if (local_c0 != (undefined8 *)0x0) {
                if (__n < 8) {
                  if ((__n & 4) == 0) {
                    if ((__n != 0) &&
                       (*(undefined1 *)local_c0 = *(undefined1 *)__ptr_00, (__n & 2) != 0)) {
                      *(undefined2 *)((long)local_c0 + lVar5 + 0x1ffe) =
                           *(undefined2 *)((long)__ptr_00 + lVar5 + 0x1ffe);
                    }
                  }
                  else {
                    *(undefined4 *)local_c0 = *(undefined4 *)__ptr_00;
                    *(undefined4 *)((long)local_c0 + lVar5 + 0x1ffc) =
                         *(undefined4 *)((long)__ptr_00 + lVar5 + 0x1ffc);
                  }
                }
                else {
                  *local_c0 = *__ptr_00;
                  *(undefined8 *)((long)local_c0 + lVar5 + 0x1ff8) =
                       *(undefined8 *)((long)__ptr_00 + lVar5 + 0x1ff8);
                  lVar5 = (long)local_c0 - (long)((ulong)(local_c0 + 1) & 0xfffffffffffffff8);
                  puVar6 = (undefined8 *)((long)__ptr_00 - lVar5);
                  puVar7 = (undefined8 *)((ulong)(local_c0 + 1) & 0xfffffffffffffff8);
                  for (uVar3 = lVar5 + __n >> 3; uVar3 != 0; uVar3 = uVar3 - 1) {
                    *puVar7 = *puVar6;
                    puVar6 = puVar6 + (ulong)bVar11 * -2 + 1;
                    puVar7 = puVar7 + (ulong)bVar11 * -2 + 1;
                  }
                }
                local_c0 = (undefined8 *)((long)local_c0 + __n);
              }
            }
            else {
              sVar4 = fwrite(__ptr_00,1,__n,param_3);
              if ((sVar4 != __n) || (iVar2 = ferror(param_3), iVar2 != 0)) {
                iVar1 = -1;
                goto LAB_0040281a;
              }
            }
          } while (local_88 == 0);
          uVar10 = uVar10 - uVar9;
          uVar8 = 0;
          if (iVar1 == 1) goto LAB_00402838;
        } while (uVar10 != 0);
        if (iVar1 != 1) {
LAB_0040281a:
          uVar8 = 0xffffffff;
          FUN_00403400("Failed to extract %s: decompression resulted in return code %d!\n",
                       param_2 + 0x12,iVar1);
        }
      }
    }
LAB_00402838:
    inflateEnd(&local_a8);
    free(__ptr);
    free(__ptr_00);
  }
  else {
    uVar8 = 0xffffffff;
    FUN_00403400("Failed to extract %s: inflateInit() failed with return code %d!\n",param_2 + 0x12,
                 iVar1);
  }
  return uVar8;
}


// Function: FUN_004029a0

long FUN_004029a0(undefined8 param_1,int *param_2)

{
  return (long)*param_2 + (long)param_2;
}


// Function: FUN_004029b0

void * FUN_004029b0(long *param_1,long param_2)

{
  void *__ptr;
  int iVar1;
  FILE *__stream;
  void *__ptr_00;
  size_t sVar2;
  ulong __size;
  size_t __size_00;
  
  __stream = fopen((char *)(param_1 + 0xe),"rb");
  if (__stream == (FILE *)0x0) {
    __ptr_00 = (void *)0x0;
    FUN_00403400("Failed to extract %s: failed to open archive file!\n",param_2 + 0x12);
  }
  else {
    iVar1 = fseeko(__stream,(ulong)*(uint *)(param_2 + 4) + *param_1,0);
    if (iVar1 < 0) {
      FUN_004034d0("fseek","Failed to extract %s: failed to seek to the entry\'s data!\n",
                   param_2 + 0x12);
      __ptr_00 = (void *)0x0;
    }
    else {
      __size = (ulong)*(uint *)(param_2 + 0xc);
      __ptr_00 = malloc(__size);
      if (__ptr_00 == (void *)0x0) {
        FUN_004034d0("malloc","Failed to extract %s: failed to allocate data buffer (%u bytes)!\n",
                     param_2 + 0x12,__size);
      }
      else {
        __ptr = __ptr_00;
        if (*(char *)(param_2 + 0x10) == '\x01') {
          iVar1 = FUN_00402650(__stream,param_2,0,__ptr_00);
          if (iVar1 != 0) {
LAB_00402a63:
            free(__ptr_00);
            __ptr_00 = (void *)0x0;
          }
        }
        else {
          for (; __size != 0; __size = __size - __size_00) {
            __size_00 = 0x2000;
            if (__size < 0x2001) {
              __size_00 = __size;
            }
            sVar2 = fread(__ptr,__size_00,1,__stream);
            if (sVar2 == 0) {
              FUN_004034d0("fread","Failed to extract %s: failed to read data chunk!\n",
                           param_2 + 0x12);
              goto LAB_00402a63;
            }
            __ptr = (void *)((long)__ptr + __size_00);
          }
        }
      }
    }
    fclose(__stream);
  }
  return __ptr_00;
}


// Function: FUN_00402b10

int FUN_00402b10(long param_1,long param_2)

{
  int iVar1;
  char *__from;
  char local_1028 [4104];
  
  __from = (char *)FUN_004029b0();
  if (__from != (char *)0x0) {
    iVar1 = FUN_00407cd0(param_1 + 0x3070,param_2 + 0x12);
    if (-1 < iVar1) {
      iVar1 = __snprintf_chk(local_1028,0x1000,1,0x1000,"%s%c%s",param_1 + 0x3070,0x2f,
                             param_2 + 0x12);
      if (iVar1 < 0x1000) {
        iVar1 = symlink(__from,local_1028);
        goto LAB_00402b88;
      }
    }
  }
  iVar1 = -1;
LAB_00402b88:
  free(__from);
  return iVar1;
}


// Function: FUN_00402bb0

int FUN_00402bb0(long *param_1,long param_2)

{
  long lVar1;
  char cVar2;
  int iVar3;
  int iVar4;
  FILE *__s;
  FILE *__stream;
  void *__ptr;
  size_t sVar5;
  long lVar6;
  ulong uVar7;
  size_t __size;
  
  if ((int)param_1[0xa0e] != 1) {
    FUN_00403400("pyi_arch_extract2fs was called before temporary directory was initialized!\n");
    return -1;
  }
  if (*(char *)(param_2 + 0x11) == 'n') {
    iVar3 = FUN_00402b10();
    if (-1 < iVar3) {
      return iVar3;
    }
    FUN_00403400("Failed to create symbolic link %s!\n",param_2 + 0x12);
    return iVar3;
  }
  lVar1 = param_2 + 0x12;
  __s = (FILE *)FUN_00407df0(param_1 + 0x60e,lVar1);
  if (__s == (FILE *)0x0) {
    FUN_004034d0("fopen","Failed to extract %s: failed to open target file!\n",lVar1);
    return -1;
  }
  __stream = fopen((char *)(param_1 + 0xe),"rb");
  if (__stream == (FILE *)0x0) {
    iVar3 = -1;
    FUN_00403400("Failed to extract %s: failed to open archive file!\n",lVar1);
    goto LAB_00402d56;
  }
  iVar3 = fseeko(__stream,(ulong)*(uint *)(param_2 + 4) + *param_1,0);
  if (iVar3 < 0) {
    iVar3 = -1;
    FUN_004034d0("fseek","Failed to extract %s: failed to seek to the entry\'s data!\n",lVar1);
  }
  else {
    if (*(char *)(param_2 + 0x10) == '\x01') {
      iVar3 = FUN_00402650(__stream,param_2,__s,0);
LAB_00402d33:
      cVar2 = *(char *)(param_2 + 0x11);
    }
    else {
      __ptr = malloc(0x2000);
      if (__ptr == (void *)0x0) {
        iVar3 = -1;
        FUN_004034d0("malloc","Failed to extract %s: failed to allocate temporary buffer!\n",lVar1);
        goto LAB_00402d33;
      }
      for (uVar7 = (ulong)*(uint *)(param_2 + 0xc); uVar7 != 0; uVar7 = uVar7 - __size) {
        __size = 0x2000;
        if (uVar7 < 0x2001) {
          __size = uVar7;
        }
        lVar6 = __fread_chk(__ptr,0x2000,__size,1,__stream);
        if (lVar6 == 0) {
          iVar3 = -1;
          FUN_004034d0("fread","Failed to extract %s: failed to read data chunk!\n",lVar1);
          goto LAB_00402cd5;
        }
        sVar5 = fwrite(__ptr,__size,1,__s);
        if (sVar5 == 0) {
          iVar3 = -1;
          FUN_004034d0("fwrite","Failed to extract %s: failed to write data chunk!\n",lVar1);
          goto LAB_00402cd5;
        }
      }
      iVar3 = 0;
LAB_00402cd5:
      free(__ptr);
      cVar2 = *(char *)(param_2 + 0x11);
    }
    if (cVar2 == 'b') {
      iVar4 = fileno(__s);
      fchmod(iVar4,0x1c0);
    }
    else {
      iVar4 = fileno(__s);
      fchmod(iVar4,0x180);
    }
  }
  fclose(__stream);
LAB_00402d56:
  fclose(__s);
  return iVar3;
}


// Function: FUN_00402e40

undefined4 FUN_00402e40(long *param_1)

{
  uint uVar1;
  uint uVar2;
  uint *puVar3;
  int iVar4;
  uint uVar5;
  FILE *__stream;
  long lVar6;
  size_t sVar7;
  void *__ptr;
  uint *puVar8;
  uint uVar9;
  undefined4 uVar10;
  undefined3 local_30;
  char cStack_2d;
  undefined4 uStack_2c;
  
  __stream = fopen((char *)(param_1 + 0xe),"rb");
  if (__stream == (FILE *)0x0) {
    uVar10 = 0xffffffff;
  }
  else {
    uVar10 = 0xffffffff;
    uStack_2c = (undefined4)((ulong)DAT_0040b0c0 >> 0x20);
    _local_30 = CONCAT13((char)((ulong)DAT_0040b0c0 >> 0x18) + '\f',(int3)DAT_0040b0c0);
    lVar6 = FUN_00408580(__stream,&local_30,8);
    if (lVar6 != 0) {
      iVar4 = fseeko(__stream,lVar6,0);
      if (iVar4 < 0) {
        FUN_004034d0("fseek","Failed to seek to cookie position!\n");
      }
      else {
        sVar7 = fread(param_1 + 3,0x58,1,__stream);
        if (sVar7 == 0) {
          FUN_004034d0("fread","Failed to read cookie!\n");
        }
        else {
          uVar1 = *(uint *)(param_1 + 4);
          uVar9 = *(uint *)(param_1 + 5);
          *(undefined4 *)((long)param_1 + 0x5074) = 0;
          uVar2 = *(uint *)((long)param_1 + 0x24);
          uVar5 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
          *(uint *)(param_1 + 4) = uVar5;
          *(uint *)(param_1 + 5) =
               uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
          uVar1 = *(uint *)((long)param_1 + 0x2c);
          lVar6 = (lVar6 + 0x58) - (ulong)uVar5;
          uVar9 = uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
          *param_1 = lVar6;
          DAT_0040e2b4 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                         uVar1 << 0x18;
          *(uint *)((long)param_1 + 0x24) = uVar9;
          *(uint *)((long)param_1 + 0x2c) = DAT_0040e2b4;
          fseeko(__stream,(ulong)uVar9 + lVar6,0);
          lVar6 = param_1[5];
          __ptr = malloc((long)(int)lVar6);
          param_1[1] = (long)__ptr;
          if (__ptr == (void *)0x0) {
            FUN_004034d0("malloc","Could not allocate buffer for TOC!\n");
          }
          else {
            sVar7 = fread(__ptr,(long)(int)lVar6,1,__stream);
            if (sVar7 == 0) {
              FUN_004034d0("fread","Could not read full TOC!\n");
            }
            else {
              param_1[2] = (long)(int)param_1[5] + param_1[1];
              iVar4 = ferror(__stream);
              if (iVar4 == 0) {
                puVar3 = (uint *)param_1[2];
                uVar10 = 0;
                for (puVar8 = (uint *)param_1[1]; puVar8 < puVar3;
                    puVar8 = (uint *)((long)puVar8 + (long)(int)uVar9)) {
                  uVar1 = puVar8[1];
                  uVar9 = *puVar8;
                  puVar8[1] = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                              uVar1 << 0x18;
                  uVar1 = puVar8[2];
                  uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 |
                          uVar9 << 0x18;
                  *puVar8 = uVar9;
                  puVar8[2] = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                              uVar1 << 0x18;
                  uVar1 = puVar8[3];
                  puVar8[3] = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                              uVar1 << 0x18;
                }
              }
              else {
                uVar10 = 0xffffffff;
                FUN_00403400("Error on file.\n");
              }
            }
          }
        }
      }
    }
    fclose(__stream);
  }
  return uVar10;
}


// Function: FUN_00403060

undefined4 FUN_00403060(long param_1)

{
  return *(undefined4 *)(param_1 + 0x2c);
}


// Function: FUN_00403070

void * FUN_00403070(void)

{
  void *pvVar1;
  
  pvVar1 = calloc(1,0x5088);
  if (pvVar1 == (void *)0x0) {
    FUN_004034d0("calloc","Cannot allocate memory for ARCHIVE_STATUS\n");
  }
  return pvVar1;
}


// Function: FUN_004030b0

void FUN_004030b0(void *param_1)

{
  if (param_1 != (void *)0x0) {
    free(*(void **)((long)param_1 + 8));
    free(param_1);
    return;
  }
  return;
}


// Function: FUN_004030e0

char * FUN_004030e0(long param_1,char *param_2)

{
  int *piVar1;
  int iVar2;
  size_t __n;
  int *piVar3;
  
  piVar3 = *(int **)(param_1 + 8);
  __n = strlen(param_2);
  piVar1 = *(int **)(param_1 + 0x10);
  do {
    if (piVar1 <= piVar3) {
      return (char *)0x0;
    }
    if (*(char *)((long)piVar3 + 0x11) == 'o') {
      iVar2 = strncmp((char *)((long)piVar3 + 0x12),param_2,__n);
      if (iVar2 == 0) {
        return (char *)((long)piVar3 + 0x12) +
               ((__n + 1) - (ulong)(*(char *)((long)piVar3 + __n + 0x12) == '\0'));
      }
    }
    piVar3 = (int *)((long)piVar3 + (long)*piVar3);
  } while( true );
}


// Function: FUN_00403160

undefined4 FUN_00403160(long param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  undefined1 auStack_2028 [4096];
  undefined1 local_1028 [4104];
  
  iVar1 = snprintf((char *)(param_1 + 0x70),0x1000,"%s",param_2);
  if (((iVar1 < 0x1000) &&
      (iVar1 = snprintf((char *)(param_1 + 0x1070),0x1000,"%s",param_3), iVar1 < 0x1000)) &&
     (iVar1 = FUN_00402e40(param_1), iVar1 == 0)) {
    FUN_00404310(auStack_2028,param_3);
    lVar2 = FUN_004030e0(param_1,"pyi-contents-directory");
    if (lVar2 != 0) {
      FUN_00404310(local_1028,param_2);
      FUN_004043a0(param_1 + 0x2070,local_1028,lVar2);
      *(undefined4 *)(param_1 + 0x5070) = 0;
      __strcpy_chk(param_1 + 0x4070,param_1 + 0x2070,0x1000);
      return 1;
    }
    FUN_00403400("pyi-contents-directory option not found in onedir bundle archive!");
    return 0;
  }
  return 0;
}


// Function: FUN_00403270

int * FUN_00403270(long param_1,char *param_2)

{
  int *piVar1;
  int iVar2;
  int *piVar3;
  
  piVar3 = *(int **)(param_1 + 8);
  piVar1 = *(int **)(param_1 + 0x10);
  while( true ) {
    if (piVar1 <= piVar3) {
      return (int *)0x0;
    }
    iVar2 = strcmp((char *)((long)piVar3 + 0x12),param_2);
    if (iVar2 == 0) break;
    piVar3 = (int *)((long)piVar3 + (long)*piVar3);
  }
  return piVar3;
}


// Function: FUN_004032d0

undefined8 FUN_004032d0(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  
  uVar3 = 0;
  if (*(int *)(param_1 + 0x5070) != 1) {
    uVar2 = FUN_004030e0(param_1,"pyi-runtime-tmpdir");
    iVar1 = FUN_00407ac0(param_1 + 0x3070,uVar2);
    if (iVar1 == 0) {
      uVar3 = 0xffffffff;
      FUN_00403400("Cannot create temporary directory!\n");
    }
    else {
      *(undefined4 *)(param_1 + 0x5070) = 1;
    }
  }
  return uVar3;
}


// Function: FUN_00403330

void FUN_00403330(undefined8 param_1,undefined8 param_2)

{
  __vfprintf_chk(stderr,1,param_1,param_2);
  return;
}


// Function: FUN_00403350

void FUN_00403350(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined1 *local_c8;
  undefined1 *local_c0;
  undefined1 local_b8 [8];
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c8 = &stack0x00000008;
  local_c0 = local_b8;
  local_d0 = 8;
  local_cc = 0x30;
  local_b0 = param_10;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  __vfprintf_chk(stderr,1,param_9,&local_d0);
  return;
}


// Function: FUN_00403400

void FUN_00403400(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  __pid_t _Var1;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined1 *local_c8;
  undefined1 *local_c0;
  undefined1 local_b8 [8];
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_b0 = param_10;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  _Var1 = getpid();
  __fprintf_chk(stderr,1,"[%d] ",_Var1);
  local_c8 = &stack0x00000008;
  local_c0 = local_b8;
  local_d0 = 8;
  local_cc = 0x30;
  __vfprintf_chk(stderr,1,param_9,&local_d0);
  return;
}


// Function: FUN_004034d0

void FUN_004034d0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 char *param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  undefined4 local_d0;
  undefined4 local_cc;
  undefined1 *local_c8;
  undefined1 *local_c0;
  undefined1 local_b8 [16];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c8 = &stack0x00000008;
  local_c0 = local_b8;
  local_d0 = 0x10;
  local_cc = 0x30;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  __vfprintf_chk(stderr,1,param_10,&local_d0);
  perror(param_9);
  return;
}


// Function: FUN_00403580

int FUN_00403580(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                char *param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                undefined8 param_13,undefined8 param_14)

{
  char in_AL;
  int iVar1;
  undefined4 local_160;
  undefined4 local_15c;
  undefined1 *local_158;
  undefined1 *local_150;
  stat local_148;
  undefined1 local_b8 [16];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_158 = &stack0x00000008;
  local_160 = 0x10;
  local_150 = local_b8;
  local_15c = 0x30;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  iVar1 = __vsnprintf_chk(param_9,0x1000,1,0xffffffffffffffff,param_10,&local_160);
  if (iVar1 < 0x1000) {
    iVar1 = __xstat(1,param_9,&local_148);
  }
  else {
    iVar1 = -1;
  }
  return iVar1;
}


// Function: FUN_00403670

undefined8 FUN_00403670(char *param_1,char *param_2,undefined8 param_3)

{
  int iVar1;
  char *pcVar2;
  
  iVar1 = snprintf(param_1,0x1000,"%s",param_3);
  if ((iVar1 < 0x1000) && (pcVar2 = strchr(param_1,0x3a), pcVar2 != (char *)0x0)) {
    *pcVar2 = '\0';
    strcpy(param_2,pcVar2 + 1);
    if ((*param_1 != '\0') && (*param_2 != '\0')) {
      return 0;
    }
  }
  return 0xffffffff;
}


// Function: FUN_004036e0

undefined8 FUN_004036e0(long *param_1,undefined8 param_2)

{
  long *plVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  long *plVar7;
  undefined1 local_6028 [4096];
  char local_5028 [4096];
  undefined1 local_4028 [4096];
  char local_3028 [4096];
  undefined1 local_2028 [4096];
  undefined1 local_1028 [4104];
  
  lVar6 = *param_1;
  uVar3 = FUN_00403670(local_6028,local_5028,param_2);
  if ((int)uVar3 != -1) {
    FUN_00404310(local_2028,local_6028);
    FUN_00404310(local_1028,lVar6 + 0x2070);
    lVar4 = FUN_004030e0(*param_1,"pyi-contents-directory");
    if (lVar4 == 0) {
      FUN_00403400("pyi-contents-directory option not found in onedir bundle archive!");
      uVar3 = 0xffffffff;
    }
    else {
      iVar2 = FUN_00403580(local_4028,"%s%c%s%c%s%c%s",local_1028,0x2f,local_2028,0x2f,lVar4,0x2f,
                           local_5028);
      if ((iVar2 == 0) ||
         (iVar2 = FUN_00403580(local_4028,"%s%c%s%c%s%c%s",local_1028,0x2f,local_2028,0x2f,lVar4,
                               0x2f,local_5028), iVar2 == 0)) {
        iVar2 = FUN_00407f30(local_4028,lVar6 + 0x3070,local_5028);
        if (iVar2 == -1) {
          FUN_00403400("Failed to copy %s\n",local_5028);
          uVar3 = 0xffffffff;
        }
        else {
LAB_004038b4:
          uVar3 = 0;
        }
      }
      else {
        iVar2 = FUN_00403580(local_3028,"%s%c%s%c%s.pkg",local_1028,0x2f,lVar4,0x2f,local_6028);
        if ((iVar2 == 0) ||
           ((iVar2 = FUN_00403580(local_3028,"%s%c%s.exe",local_1028,0x2f,local_6028), iVar2 == 0 ||
            (iVar2 = FUN_00403580(local_3028,"%s%c%s",local_1028,0x2f,local_6028), iVar2 == 0)))) {
          lVar6 = param_1[1];
          if (lVar6 == 0) {
            plVar7 = param_1 + 1;
          }
          else {
            plVar1 = param_1 + 2;
            do {
              plVar7 = plVar1;
              iVar2 = strcmp((char *)(lVar6 + 0x70),local_3028);
              if (iVar2 == 0) goto LAB_00403862;
              lVar6 = *plVar7;
              plVar1 = plVar7 + 1;
            } while (lVar6 != 0);
          }
          lVar6 = FUN_00403070();
          if (lVar6 != 0) {
            snprintf((char *)(lVar6 + 0x70),0x1000,"%s",local_3028);
            iVar2 = snprintf((char *)(lVar6 + 0x2070),0x1000,"%s",*param_1 + 0x2070);
            if ((iVar2 < 0x1000) &&
               (iVar2 = snprintf((char *)(lVar6 + 0x3070),0x1000,"%s",*param_1 + 0x3070),
               iVar2 < 0x1000)) {
              *(undefined4 *)(lVar6 + 0x5070) = *(undefined4 *)(*param_1 + 0x5070);
              iVar2 = FUN_00402e40(lVar6);
              if (iVar2 == 0) {
                *plVar7 = lVar6;
LAB_00403862:
                uVar5 = *(ulong *)(lVar6 + 8);
                if (uVar5 < *(ulong *)(lVar6 + 0x10)) {
                  do {
                    iVar2 = strcmp((char *)(uVar5 + 0x12),local_5028);
                    if (iVar2 == 0) {
                      iVar2 = FUN_00402bb0();
                      if (iVar2 != -1) goto LAB_004038b4;
                      break;
                    }
                    uVar5 = FUN_004029a0(lVar6,uVar5);
                  } while (uVar5 < *(ulong *)(lVar6 + 0x10));
                }
                FUN_00403400("Failed to extract %s\n",local_5028);
                return 0xffffffff;
              }
              FUN_00403400("Failed to open archive %s!\n",local_3028);
              FUN_004030b0(lVar6);
            }
            else {
              FUN_00403400("Archive path exceeds PATH_MAX\n");
              FUN_004030b0(lVar6);
            }
          }
        }
        FUN_00403400("Archive not found: %s\n",local_3028);
        uVar3 = 0xffffffff;
      }
    }
  }
  return uVar3;
}


// Function: FUN_00403ac0

undefined8 FUN_00403ac0(long param_1)

{
  uint uVar1;
  ulong uVar2;
  
  uVar2 = *(ulong *)(param_1 + 8);
  if (*(ulong *)(param_1 + 0x10) <= uVar2) {
    return 0;
  }
  while ((uVar1 = *(byte *)(uVar2 + 0x11) - 0x5a, 0x1e < (byte)uVar1 ||
         ((0x40100501UL >> ((ulong)uVar1 & 0x3f) & 1) == 0))) {
    uVar2 = FUN_004029a0(param_1);
    if (*(ulong *)(param_1 + 0x10) <= uVar2) {
      return 0;
    }
  }
  return 1;
}


// Function: FUN_00403b20

undefined4 FUN_00403b20(long param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  long *plVar5;
  undefined4 uVar6;
  long local_c8;
  long local_c0 [19];
  
  uVar3 = *(ulong *)(param_1 + 8);
  plVar5 = local_c0;
  for (lVar4 = 0x13; lVar4 != 0; lVar4 = lVar4 + -1) {
    *plVar5 = 0;
    plVar5 = plVar5 + 1;
  }
  local_c8 = param_1;
  if (uVar3 < *(ulong *)(param_1 + 0x10)) {
    do {
      uVar1 = *(byte *)(uVar3 + 0x11) - 0x5a;
      if ((byte)uVar1 < 0x1f) {
        if ((0x40100101UL >> ((ulong)uVar1 & 0x3f) & 1) == 0) {
          if ((*(byte *)(uVar3 + 0x11) == 100) &&
             (iVar2 = FUN_004036e0(&local_c8,uVar3 + 0x12), iVar2 == -1)) {
            uVar6 = 0xffffffff;
            goto LAB_00403bb0;
          }
        }
        else {
          if (param_2 != 0) {
            FUN_00407280(param_2,uVar3);
          }
          iVar2 = FUN_00402bb0(param_1,uVar3);
          if (iVar2 != 0) {
            uVar6 = 0xffffffff;
            goto LAB_00403bb0;
          }
        }
      }
      uVar3 = FUN_004029a0(param_1,uVar3);
    } while (uVar3 < *(ulong *)(param_1 + 0x10));
    uVar6 = 0;
LAB_00403bb0:
    plVar5 = local_c0;
    while (plVar5 = plVar5 + 1, local_c0[0] != 0) {
      FUN_004030b0();
      local_c0[0] = *plVar5;
    }
  }
  else {
    uVar6 = 0;
  }
  return uVar6;
}


// Function: FUN_00403c30

undefined8 FUN_00403c30(long param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  void *__ptr;
  undefined8 uVar5;
  long lVar6;
  undefined1 local_1038 [4104];
  
  uVar4 = *(ulong *)(param_1 + 8);
  lVar2 = (*DAT_0040e370)("__main__");
  if (lVar2 == 0) {
    FUN_00403400("Could not get __main__ module.\n");
    uVar5 = 0xffffffff;
  }
  else {
    lVar3 = (*DAT_0040e340)(lVar2);
    if (lVar3 == 0) {
      FUN_00403400("Could not get __main__ module\'s dict.\n");
      uVar5 = 0xffffffff;
    }
    else {
      if (uVar4 < *(ulong *)(param_1 + 0x10)) {
        do {
          if (*(char *)(uVar4 + 0x11) == 's') {
            __ptr = (void *)FUN_004029b0(param_1,uVar4);
            iVar1 = __snprintf_chk(local_1038,0x1000,1,0x1000,"%s%c%s.py",param_1 + 0x4070);
            if (0xfff < iVar1) {
              FUN_00403400("Absolute path to script exceeds PATH_MAX\n");
              return 0xffffffff;
            }
            uVar5 = (*DAT_0040e2c8)(local_1038);
            (*DAT_0040e320)(lVar2,"__file__",uVar5);
            (*DAT_0040e410)(uVar5);
            lVar6 = (*DAT_0040e350)(__ptr,*(undefined4 *)(uVar4 + 0xc));
            if (lVar6 == 0) {
              FUN_00403400("Failed to unmarshal code object for %s\n",uVar4 + 0x12);
              (*DAT_0040e388)();
              return 0xffffffff;
            }
            (*DAT_0040e320)(lVar2,"_pyi_main_co",lVar6);
            lVar6 = (*DAT_0040e378)(lVar6,lVar3,lVar3);
            if (lVar6 == 0) {
              (*DAT_0040e388)();
              FUN_00403400("Failed to execute script \'%s\' due to unhandled exception!\n",
                           uVar4 + 0x12);
              return 1;
            }
            free(__ptr);
          }
          uVar4 = FUN_004029a0(param_1,uVar4);
        } while (uVar4 < *(ulong *)(param_1 + 0x10));
      }
      uVar5 = 0;
    }
  }
  return uVar5;
}


// Function: FUN_00403e00

void FUN_00403e00(void)

{
  return;
}


// Function: FUN_00403e10

undefined8 FUN_00403e10(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = FUN_004060d0();
  if (iVar1 == 0) {
    *(undefined4 *)(param_1 + 0x5074) = 1;
    iVar1 = FUN_004061a0(param_1);
    if (iVar1 == 0) {
      iVar1 = FUN_004063b0(param_1);
      if (iVar1 == 0) {
        iVar1 = FUN_00406580(param_1);
        if (iVar1 == 0) {
          uVar2 = FUN_00403c30(param_1);
          return uVar2;
        }
      }
    }
  }
  return 0xffffffff;
}


// Function: FUN_00403e70

void FUN_00403e70(void)

{
  return;
}


// Function: FUN_00403e80

undefined4 FUN_00403e80(undefined4 param_1,undefined8 *param_2)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  char *__s2;
  char *__ptr;
  void *__ptr_00;
  FILE *__stream;
  long lVar4;
  undefined8 uVar5;
  bool bVar6;
  undefined8 local_2050;
  undefined8 local_2048;
  char local_2038 [4096];
  undefined1 local_1038 [4104];
  
  local_2050 = 0;
  lVar3 = FUN_00403070();
  if (lVar3 == 0) {
    return 0xffffffff;
  }
  iVar1 = FUN_004045b0(local_2038,*param_2);
  if (iVar1 == 0) {
    return 0xffffffff;
  }
  iVar1 = FUN_004047a0(local_1038,local_2038);
  if (iVar1 == 0) {
    return 0xffffffff;
  }
  bVar6 = false;
  __s2 = (char *)FUN_00407a20("_MEIPASS2");
  if (__s2 != (char *)0x0) {
    bVar6 = true;
    __ptr = (char *)FUN_00407a20("_PYI_ONEDIR_MODE");
    if (__ptr != (char *)0x0) {
      bVar6 = true;
      if (*__ptr == '1') {
        bVar6 = __ptr[1] != '\0';
      }
      free(__ptr);
      unsetenv("_PYI_ONEDIR_MODE");
    }
  }
  unsetenv("_MEIPASS2");
  iVar1 = FUN_00403160(lVar3,local_2038);
  if (iVar1 == 0) {
    iVar1 = FUN_00403160(lVar3,local_1038,local_2038);
    if (iVar1 == 0) {
      FUN_00403400("Cannot open PyInstaller archive from executable (%s) or external archive (%s)\n"
                   ,local_2038,local_1038);
      return 0xffffffff;
    }
    if (__s2 == (char *)0x0) {
      __stream = fopen(local_2038,"rb");
      uVar5 = 0xffffffff;
      if (__stream == (FILE *)0x0) {
LAB_00404151:
        FUN_00403400("Cannot side-load external archive %s (code %d)!\n",local_1038,uVar5);
        return 0xffffffff;
      }
      local_2048._4_4_ = (undefined4)((ulong)DAT_0040b0c0 >> 0x20);
      local_2048._0_4_ = CONCAT13((char)((ulong)DAT_0040b0c0 >> 0x18) + '\r',(int3)DAT_0040b0c0);
      lVar4 = FUN_00408580(__stream,&local_2048,8);
      if (lVar4 == 0) {
        fclose(__stream);
        uVar5 = 1;
        goto LAB_00404151;
      }
    }
  }
  __ptr_00 = (void *)FUN_00407a20("_PYI_PROCNAME");
  if (__ptr_00 != (void *)0x0) {
    iVar1 = prctl(0xf,__ptr_00,0,0);
    if (iVar1 != 0) {
      FUN_00403400("LOADER: failed to set linux process name!\n");
      return 0xffffffff;
    }
    free(__ptr_00);
  }
  unsetenv("_PYI_PROCNAME");
  *(undefined4 *)(lVar3 + 0x5078) = param_1;
  *(undefined8 **)(lVar3 + 0x5080) = param_2;
  iVar1 = FUN_00403ac0(lVar3);
  if ((bVar6) || (iVar1 == 0)) {
    if ((__s2 != (char *)0x0) || (iVar1 != 0)) goto LAB_00404001;
    FUN_00407a50("_MEIPASS2",lVar3 + 0x2070);
    FUN_00407a50("_PYI_ONEDIR_MODE",&DAT_004096b4);
    iVar1 = FUN_00408070(lVar3);
    if (iVar1 == -1) {
      return 0xffffffff;
    }
    iVar1 = FUN_00408210(local_2038,param_1,param_2);
  }
  else {
    iVar1 = FUN_004032d0(lVar3);
  }
  if (iVar1 == -1) {
    return 0xffffffff;
  }
LAB_00404001:
  local_2050 = FUN_00406d20();
  if ((bVar6) || (iVar1 = FUN_00406860(local_2050,lVar3), iVar1 != 0)) {
    FUN_00406d60(&local_2050);
  }
  else {
    iVar1 = FUN_00406a60(lVar3,local_2050);
    if ((iVar1 == 0) && (iVar1 = FUN_00406ca0(local_2050), iVar1 == 0)) {
      FUN_00406f90(local_2050,local_2038);
    }
    else {
      FUN_00406ea0(local_2050);
      FUN_00406d60(&local_2050);
    }
  }
  if (__s2 != (char *)0x0) {
    iVar1 = strcmp((char *)(lVar3 + 0x2070),__s2);
    if (iVar1 != 0) {
      iVar1 = snprintf((char *)(lVar3 + 0x3070),0x1000,"%s",__s2);
      if (0xfff < iVar1) {
        return 0xffffffff;
      }
      *(undefined4 *)(lVar3 + 0x5070) = 1;
      __strcpy_chk(lVar3 + 0x4070,(char *)(lVar3 + 0x3070),0x1000);
    }
    FUN_00403e00(lVar3);
    uVar2 = FUN_00403e10(lVar3);
    thunk_FUN_004065e0(lVar3);
    FUN_00406ea0(local_2050);
    FUN_00406d60(&local_2050);
    return uVar2;
  }
  iVar1 = FUN_00403b20(lVar3,local_2050);
  if (iVar1 == 0) {
    lVar4 = lVar3 + 0x2070;
    if (*(char *)(lVar3 + 0x3070) != '\0') {
      lVar4 = lVar3 + 0x3070;
    }
    FUN_00407a50("_MEIPASS2",lVar4);
    iVar1 = prctl(0x10,&local_2048,0,0);
    if (iVar1 == 0) {
      FUN_00407a50("_PYI_PROCNAME",&local_2048);
    }
    iVar1 = FUN_00408070(lVar3);
    if (iVar1 != -1) {
      FUN_00403e70();
      uVar2 = FUN_00408240(local_2038,lVar3,param_1,param_2);
      FUN_00406ea0(local_2050);
      FUN_00406d60(&local_2050);
      if (*(int *)(lVar3 + 0x5070) == 1) {
        FUN_00407b80(lVar3 + 0x3070);
      }
      FUN_004030b0(lVar3);
      FUN_00408120();
      return uVar2;
    }
  }
  return 0xffffffff;
}


// Function: FUN_00404310

bool FUN_00404310(char *param_1,undefined8 param_2)

{
  bool bVar1;
  int iVar2;
  char *pcVar3;
  char acStack_1008 [4096];
  
  iVar2 = snprintf(acStack_1008,0x1000,"%s",param_2);
  bVar1 = false;
  if (iVar2 < 0x1000) {
    pcVar3 = dirname(acStack_1008);
    iVar2 = snprintf(param_1,0x1000,"%s",pcVar3);
    bVar1 = iVar2 < 0x1000;
  }
  return bVar1;
}


// Function: FUN_00404380

undefined8 FUN_00404380(char *param_1,char *param_2)

{
  char *__src;
  
  __src = __xpg_basename(param_2);
  strcpy(param_1,__src);
  return 1;
}


// Function: FUN_004043a0

char * FUN_004043a0(char *param_1,undefined8 param_2,char *param_3)

{
  long lVar1;
  int iVar2;
  ulong uVar3;
  size_t sVar4;
  char *pcVar5;
  
  iVar2 = snprintf(param_1,0x1000,"%s",param_2);
  uVar3 = (ulong)iVar2;
  if (uVar3 < 0xfff) {
    if (param_1[uVar3 - 1] != '/') {
      lVar1 = uVar3 + 1;
      param_1[uVar3] = '/';
      uVar3 = uVar3 + 2;
      param_1[lVar1] = '\0';
    }
    uVar3 = 0x1000 - uVar3;
    sVar4 = strlen(param_3);
    if (sVar4 < uVar3) {
      if (param_3[sVar4 - 1] != '/') {
        pcVar5 = strncat(param_1,param_3,uVar3);
        return pcVar5;
      }
      strncat(param_1,param_3,uVar3);
      sVar4 = strlen(param_1);
      param_1[sVar4 - 1] = '\0';
      return param_1;
    }
  }
  return (char *)0x0;
}


// Function: FUN_00404440

bool FUN_00404440(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  long lVar2;
  bool bVar3;
  undefined1 auStack_3018 [4096];
  undefined1 local_2018 [4096];
  undefined1 local_1018 [4104];
  
  pcVar1 = __xpg_basename(param_2);
  __strcpy_chk(local_1018,pcVar1,0x1000);
  FUN_00404310(auStack_3018,param_2);
  lVar2 = __realpath_chk(auStack_3018,local_2018,0x1000);
  bVar3 = false;
  if (lVar2 != 0) {
    lVar2 = FUN_004043a0(param_1,local_2018,local_1018);
    bVar3 = lVar2 != 0;
  }
  return bVar3;
}


// Function: FUN_004044d0

bool FUN_004044d0(char *param_1,undefined8 param_2,char *param_3)

{
  char *pcVar1;
  
  pcVar1 = realpath(param_3,param_1);
  return pcVar1 != (char *)0x0;
}


// Function: FUN_004044f0

bool FUN_004044f0(char *param_1)

{
  int iVar1;
  stat sStack_98;
  
  iVar1 = __xstat(1,param_1,&sStack_98);
  return iVar1 == 0;
}


// Function: FUN_00404520

undefined8 FUN_00404520(char *param_1,undefined8 param_2)

{
  int iVar1;
  char *pcVar2;
  long lVar3;
  stat sStack_a8;
  
  pcVar2 = (char *)FUN_00407a20("PATH");
  if (pcVar2 != (char *)0x0) {
    pcVar2 = strtok(pcVar2,":");
    while (pcVar2 != (char *)0x0) {
      lVar3 = FUN_004043a0(param_1,pcVar2,param_2);
      if ((lVar3 != 0) && (iVar1 = __xstat(1,param_1,&sStack_a8), iVar1 == 0)) {
        return 1;
      }
      pcVar2 = strtok((char *)0x0,":");
    }
  }
  return 0;
}


// Function: FUN_004045b0

undefined4 FUN_004045b0(char *param_1,char *param_2)

{
  int iVar1;
  ssize_t sVar2;
  char *pcVar3;
  undefined4 local_106c;
  undefined1 local_1068 [16];
  undefined1 local_1058 [16];
  undefined1 local_1048 [16];
  undefined1 local_1038 [16];
  undefined1 local_1028;
  stat local_1018 [28];
  
  sVar2 = readlink("/proc/self/exe",param_1,0xfff);
  if (sVar2 == -1) {
    local_1028 = 0;
    local_1068 = (undefined1  [16])0x0;
    local_1058 = (undefined1  [16])0x0;
    local_1048 = (undefined1  [16])0x0;
    local_1038 = (undefined1  [16])0x0;
    local_106c = 0;
    pcVar3 = __xpg_basename(param_1);
    __strcpy_chk(local_1018,pcVar3,0x1000);
    __isoc99_sscanf(local_1018,"ld-%64[^.].so.%d",local_1068,&local_106c);
  }
  else {
    param_1[sVar2] = '\0';
    local_1068 = (undefined1  [16])0x0;
    local_1058 = (undefined1  [16])0x0;
    local_1048 = (undefined1  [16])0x0;
    local_1038 = (undefined1  [16])0x0;
    local_1028 = 0;
    local_106c = 0;
    pcVar3 = __xpg_basename(param_1);
    __strcpy_chk(local_1018,pcVar3,0x1000);
    iVar1 = __isoc99_sscanf(local_1018,"ld-%64[^.].so.%d",local_1068,&local_106c);
    if (iVar1 != 2) goto LAB_0040466b;
  }
  pcVar3 = strchr(param_2,0x2f);
  if (pcVar3 == (char *)0x0) {
    iVar1 = FUN_00404520(local_1018,param_2);
    if ((iVar1 == 0) && (iVar1 = snprintf((char *)local_1018,0x1000,"%s",param_2), 0xfff < iVar1)) {
      return 0;
    }
    iVar1 = FUN_00404440(param_1,local_1018);
    if (iVar1 == 0) {
      return 0;
    }
  }
  else {
    iVar1 = FUN_00404440(param_1);
    if (iVar1 == 0) {
      return 0;
    }
  }
LAB_0040466b:
  iVar1 = __lxstat(1,param_1,local_1018);
  if (iVar1 < 0) {
    return 1;
  }
  if ((local_1018[0].st_mode & 0xf000) == 0xa000) {
    iVar1 = snprintf((char *)local_1018,0x1000,"%s",param_1);
    if ((iVar1 < 0x1000) && (pcVar3 = realpath((char *)local_1018,param_1), pcVar3 != (char *)0x0))
    {
      return 1;
    }
    return 0;
  }
  return 1;
}


// Function: FUN_004047a0

bool FUN_004047a0(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  
  iVar1 = __snprintf_chk(param_1,0x1000,1,0xffffffffffffffff,"%s.pkg",param_2);
  return iVar1 < 0x1000;
}


// Function: FUN_004047e0

bool FUN_004047e0(char *param_1)

{
  int iVar1;
  stat sStack_98;
  
  iVar1 = __lxstat(1,param_1,&sStack_98);
  return -1 < iVar1 && (sStack_98.st_mode & 0xf000) == 0xa000;
}


// Function: FUN_00404820

void FUN_00404820(char *param_1)

{
  mkdir(param_1,0x1c0);
  return;
}


// Function: FUN_00404840

char * FUN_00404840(char *param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  size_t __n;
  char *pcVar3;
  
  __n = strlen(param_2);
  iVar2 = strncmp(param_1,param_2,__n);
  if (iVar2 != 0) {
    return (char *)0x0;
  }
  pcVar3 = param_1 + __n;
  cVar1 = *pcVar3;
  if ((cVar1 != '\0') && ((cVar1 == '=' || (pcVar3 = (char *)0x0, cVar1 == ' ')))) {
    return param_1 + __n + 1;
  }
  return pcVar3;
}


// Function: FUN_004048a0

int FUN_004048a0(char *param_1,undefined8 *param_2)

{
  wchar_t *pwVar1;
  wchar_t awStack_4018 [4100];
  
  mbstowcs(awStack_4018,param_1,0x1000);
  pwVar1 = wcsdup(awStack_4018);
  *param_2 = pwVar1;
  return -(uint)(pwVar1 == (wchar_t *)0x0);
}


// Function: FUN_004048e0

void FUN_004048e0(void *param_1)

{
  long lVar1;
  long lVar2;
  
  if (param_1 != (void *)0x0) {
    if (0 < *(int *)((long)param_1 + 0x20)) {
      lVar2 = 0;
      do {
        lVar1 = lVar2 * 8;
        lVar2 = lVar2 + 1;
        free(*(void **)(*(long *)((long)param_1 + 0x28) + lVar1));
      } while ((int)lVar2 < *(int *)((long)param_1 + 0x20));
    }
    free(*(void **)((long)param_1 + 0x28));
    if (0 < *(int *)((long)param_1 + 0x30)) {
      lVar2 = 0;
      do {
        lVar1 = lVar2 * 8;
        lVar2 = lVar2 + 1;
        free(*(void **)(*(long *)((long)param_1 + 0x38) + lVar1));
      } while ((int)lVar2 < *(int *)((long)param_1 + 0x30));
    }
    free(*(void **)((long)param_1 + 0x38));
    free(param_1);
    return;
  }
  return;
}


// Function: FUN_00404970

int * FUN_00404970(long param_1)

{
  byte bVar1;
  int iVar2;
  int *piVar3;
  ulong uVar4;
  void *pvVar5;
  void *pvVar6;
  byte *pbVar7;
  char *__nptr;
  ulong uVar8;
  long lVar9;
  uint uVar10;
  byte *pbVar11;
  byte *pbVar12;
  size_t __nmemb;
  int iVar13;
  size_t __nmemb_00;
  bool bVar14;
  bool bVar15;
  bool bVar16;
  byte bVar17;
  
  bVar17 = 0;
  piVar3 = calloc(1,0x40);
  if (piVar3 != (int *)0x0) {
    piVar3[6] = -1;
    uVar4 = *(ulong *)(param_1 + 8);
    if (uVar4 < *(ulong *)(param_1 + 0x10)) {
      iVar13 = 0;
      bVar14 = false;
      iVar2 = 0;
      bVar16 = true;
      do {
        pbVar7 = (byte *)(uVar4 + 0x12);
        lVar9 = 4;
        pbVar11 = pbVar7;
        pbVar12 = &DAT_0040978d;
        do {
          if (lVar9 == 0) break;
          lVar9 = lVar9 + -1;
          bVar14 = *pbVar11 < *pbVar12;
          bVar16 = *pbVar11 == *pbVar12;
          pbVar11 = pbVar11 + (ulong)bVar17 * -2 + 1;
          pbVar12 = pbVar12 + (ulong)bVar17 * -2 + 1;
        } while (bVar16);
        if ((!bVar14 && !bVar16) != bVar14) {
          bVar1 = *(byte *)(uVar4 + 0x12);
          bVar14 = bVar1 < 0x76;
          if (bVar1 == 0x76) {
            bVar14 = false;
            bVar16 = *(char *)(uVar4 + 0x13) == '\0';
            if (!bVar16) {
              lVar9 = 8;
              pbVar11 = pbVar7;
              pbVar12 = (byte *)"verbose";
              do {
                if (lVar9 == 0) break;
                lVar9 = lVar9 + -1;
                bVar14 = *pbVar11 < *pbVar12;
                bVar16 = *pbVar11 == *pbVar12;
                pbVar11 = pbVar11 + (ulong)bVar17 * -2 + 1;
                pbVar12 = pbVar12 + (ulong)bVar17 * -2 + 1;
              } while (bVar16);
              bVar14 = (!bVar14 && !bVar16) == bVar14;
              if (!bVar14) {
LAB_00404a5c:
                bVar15 = false;
                lVar9 = 0xb;
                pbVar11 = pbVar7;
                pbVar12 = (byte *)"unbuffered";
                do {
                  if (lVar9 == 0) break;
                  lVar9 = lVar9 + -1;
                  bVar15 = *pbVar11 < *pbVar12;
                  bVar14 = *pbVar11 == *pbVar12;
                  pbVar11 = pbVar11 + (ulong)bVar17 * -2 + 1;
                  pbVar12 = pbVar12 + (ulong)bVar17 * -2 + 1;
                } while (bVar14);
                bVar16 = false;
                bVar14 = (!bVar15 && !bVar14) == bVar15;
                if (!bVar14) goto LAB_00404a74;
                goto LAB_00404a2e;
              }
            }
          }
          else {
            lVar9 = 8;
            bVar16 = false;
            pbVar11 = pbVar7;
            pbVar12 = (byte *)"verbose";
            do {
              if (lVar9 == 0) break;
              lVar9 = lVar9 + -1;
              bVar14 = *pbVar11 < *pbVar12;
              bVar16 = *pbVar11 == *pbVar12;
              pbVar11 = pbVar11 + (ulong)bVar17 * -2 + 1;
              pbVar12 = pbVar12 + (ulong)bVar17 * -2 + 1;
            } while (bVar16);
            if ((!bVar14 && !bVar16) != bVar14) {
              bVar14 = bVar1 < 0x75;
              bVar16 = bVar1 == 0x75;
              if (bVar16) {
                bVar14 = *(char *)(uVar4 + 0x13) == '\0';
                if (!bVar14) goto LAB_00404a5c;
              }
              else {
                lVar9 = 0xb;
                pbVar11 = pbVar7;
                pbVar12 = (byte *)"unbuffered";
                do {
                  if (lVar9 == 0) break;
                  lVar9 = lVar9 + -1;
                  bVar14 = *pbVar11 < *pbVar12;
                  bVar16 = *pbVar11 == *pbVar12;
                  pbVar11 = pbVar11 + (ulong)bVar17 * -2 + 1;
                  pbVar12 = pbVar12 + (ulong)bVar17 * -2 + 1;
                } while (bVar16);
                if ((!bVar14 && !bVar16) != bVar14) {
                  bVar16 = bVar1 < 0x4f;
                  bVar14 = bVar1 == 0x4f;
                  if (bVar14) {
                    bVar16 = false;
                    bVar14 = *(char *)(uVar4 + 0x13) == '\0';
                    if (!bVar14) goto LAB_00404a74;
                  }
                  else {
LAB_00404a74:
                    lVar9 = 9;
                    pbVar11 = pbVar7;
                    pbVar12 = (byte *)"optimize";
                    do {
                      if (lVar9 == 0) break;
                      lVar9 = lVar9 + -1;
                      bVar16 = *pbVar11 < *pbVar12;
                      bVar14 = *pbVar11 == *pbVar12;
                      pbVar11 = pbVar11 + (ulong)bVar17 * -2 + 1;
                      pbVar12 = pbVar12 + (ulong)bVar17 * -2 + 1;
                    } while (bVar14);
                    if ((!bVar16 && !bVar14) != bVar16) {
                      if ((*pbVar7 == 0x57) && (*(char *)(uVar4 + 0x13) == ' ')) {
                        iVar2 = iVar2 + 1;
                      }
                      else if ((*pbVar7 == 0x58) && (*(char *)(uVar4 + 0x13) == ' ')) {
                        iVar13 = iVar13 + 1;
                      }
                      else {
                        __nptr = (char *)FUN_00404840(pbVar7);
                        if ((__nptr != (char *)0x0) && (*__nptr != '\0')) {
                          piVar3[3] = 1;
                          uVar8 = strtoul(__nptr,(char **)0x0,10);
                          *(ulong *)(piVar3 + 4) = uVar8;
                        }
                      }
                      goto LAB_004049cb;
                    }
                  }
                  piVar3[2] = piVar3[2] + 1;
                  goto LAB_004049cb;
                }
              }
LAB_00404a2e:
              piVar3[1] = 1;
              goto LAB_004049cb;
            }
          }
          *piVar3 = *piVar3 + 1;
        }
LAB_004049cb:
        uVar4 = FUN_004029a0(param_1,uVar4);
        uVar8 = *(ulong *)(param_1 + 0x10);
        bVar14 = uVar8 < uVar4;
        bVar16 = uVar8 == uVar4;
      } while (uVar4 < uVar8);
      __nmemb = (size_t)iVar2;
      __nmemb_00 = (size_t)iVar13;
    }
    else {
      __nmemb_00 = 0;
      __nmemb = 0;
    }
    pvVar5 = calloc(__nmemb,8);
    *(void **)(piVar3 + 10) = pvVar5;
    pvVar6 = calloc(__nmemb_00,8);
    *(void **)(piVar3 + 0xe) = pvVar6;
    if ((pvVar5 == (void *)0x0) || (pvVar6 == (void *)0x0)) {
LAB_00404ae8:
      FUN_004048e0(piVar3);
      piVar3 = (int *)0x0;
    }
    else {
      uVar4 = *(ulong *)(param_1 + 8);
      if (uVar4 < *(ulong *)(param_1 + 0x10)) {
        do {
          if ((*(char *)(uVar4 + 0x12) == 'W') && (*(char *)(uVar4 + 0x13) == ' ')) {
            iVar2 = FUN_004048a0(uVar4 + 0x14,*(long *)(piVar3 + 10) + (long)piVar3[8] * 8);
            if (iVar2 < 0) goto LAB_00404ae8;
            piVar3[8] = piVar3[8] + 1;
          }
          else if ((*(char *)(uVar4 + 0x12) == 'X') && (*(char *)(uVar4 + 0x13) == ' ')) {
            lVar9 = uVar4 + 0x14;
            iVar2 = FUN_004048a0(lVar9,*(long *)(piVar3 + 0xe) + (long)piVar3[0xc] * 8);
            if (iVar2 < 0) goto LAB_00404ae8;
            piVar3[0xc] = piVar3[0xc] + 1;
            pbVar7 = (byte *)FUN_00404840(lVar9,&DAT_004097b8);
            if (pbVar7 != (byte *)0x0) {
              if (*pbVar7 == 0) {
                piVar3[6] = 1;
              }
              else {
                uVar10 = *pbVar7 - 0x30;
                if (uVar10 == 0) {
                  uVar10 = (uint)pbVar7[1];
                }
                piVar3[6] = (uint)(uVar10 != 0);
              }
            }
            pbVar7 = (byte *)FUN_00404840(lVar9,&DAT_004097bd);
            if (pbVar7 != (byte *)0x0) {
              if (*pbVar7 == 0) {
                piVar3[7] = 1;
              }
              else {
                uVar10 = *pbVar7 - 0x30;
                if (uVar10 == 0) {
                  uVar10 = (uint)pbVar7[1];
                }
                piVar3[7] = (uint)(uVar10 != 0);
              }
            }
          }
          uVar4 = FUN_004029a0(param_1,uVar4);
        } while (uVar4 < *(ulong *)(param_1 + 0x10));
      }
    }
  }
  return piVar3;
}


// Function: FUN_00404cd0

void * FUN_00404cd0(void)

{
  void *pvVar1;
  
  switch(DAT_0040e2b4) {
  case 0x134:
    pvVar1 = calloc(1,0x168);
    return pvVar1;
  case 0x135:
  case 0x136:
    pvVar1 = calloc(1,0x188);
    return pvVar1;
  case 0x137:
    pvVar1 = calloc(1,0x1a8);
    return pvVar1;
  case 0x138:
    pvVar1 = calloc(1,0x1b0);
    return pvVar1;
  default:
    return (void *)0x0;
  }
}


// Function: FUN_00404d40

void FUN_00404d40(void *param_1)

{
  (*DAT_0040e3d8)();
  free(param_1);
  return;
}


// Function: FUN_00404d60

void FUN_00404d60(long param_1,long param_2)

{
  int iVar1;
  undefined1 local_28 [40];
  
  if (4 < DAT_0040e2b4 - 0x134U) {
    FUN_00404dc5();
    return;
  }
  switch(DAT_0040e2b4) {
  case 0x134:
    (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x70);
    iVar1 = (*DAT_0040e300)();
    if (iVar1 != 0) {
      FUN_00404dc5();
      return;
    }
    break;
  case 0x135:
    (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x70);
    iVar1 = (*DAT_0040e300)();
    if (iVar1 != 0) {
      FUN_00404dc5();
      return;
    }
    break;
  case 0x136:
    (*DAT_0040e3c0)(local_28,param_1,param_1 + 0xf0);
    iVar1 = (*DAT_0040e300)();
    if (iVar1 != 0) {
      FUN_00404dc5();
      return;
    }
    break;
  case 0x137:
    (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x108);
    iVar1 = (*DAT_0040e300)();
    if (iVar1 != 0) {
      FUN_00404dc5();
      return;
    }
    break;
  case 0x138:
    (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x110,param_2 + 0x1070);
    iVar1 = (*DAT_0040e300)();
    if (iVar1 != 0) {
      FUN_00404dc5();
      return;
    }
  }
  return;
}


// Function: FUN_00404dc5

void FUN_00404dc5(void)

{
  return;
}


// Function: caseD_134

void switchD_00404d7f::caseD_134(void)

{
  int iVar1;
  
  (*DAT_0040e3c0)();
  iVar1 = (*DAT_0040e300)();
  if (iVar1 != 0) {
    FUN_00404dc5();
    return;
  }
  return;
}


// Function: FUN_00404ee0

ulong FUN_00404ee0(long param_1,long param_2)

{
  int iVar1;
  ulong uVar2;
  undefined1 local_28 [40];
  
  if (DAT_0040e2b4 - 0x134U < 5) {
    switch(DAT_0040e2b4) {
    case 0x134:
      (*DAT_0040e3c0)(local_28,param_1,param_1 + 0xf0);
      iVar1 = (*DAT_0040e300)();
      return (ulong)-(uint)(iVar1 != 0);
    case 0x135:
      (*DAT_0040e3c0)(local_28,param_1,param_1 + 0xf0);
      iVar1 = (*DAT_0040e300)();
      return (ulong)-(uint)(iVar1 != 0);
    case 0x136:
      (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x100);
      iVar1 = (*DAT_0040e300)();
      return (ulong)-(uint)(iVar1 != 0);
    case 0x137:
      (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x118);
      iVar1 = (*DAT_0040e300)();
      return (ulong)-(uint)(iVar1 != 0);
    case 0x138:
      (*DAT_0040e3c0)(local_28,param_1,param_1 + 0x120,param_2 + 0x4070);
      iVar1 = (*DAT_0040e300)();
      return (ulong)-(uint)(iVar1 != 0);
    }
  }
  uVar2 = FUN_00404f47();
  return uVar2;
}


// Function: FUN_00404f47

void FUN_00404f47(void)

{
  return;
}


// Function: caseD_134

int switchD_00404eff::caseD_134(void)

{
  int iVar1;
  
  (*DAT_0040e3c0)();
  iVar1 = (*DAT_0040e300)();
  return -(uint)(iVar1 != 0);
}


// Function: FUN_00405050

ulong FUN_00405050(long param_1,long param_2)

{
  int iVar1;
  ulong uVar2;
  long lVar3;
  undefined8 *puVar4;
  undefined1 *puVar5;
  uint uVar6;
  undefined1 auVar7 [16];
  undefined8 uVar8;
  undefined1 *local_2090;
  long local_2088;
  undefined8 local_2078 [4];
  undefined1 local_2058 [32];
  undefined1 local_2038 [4112];
  undefined1 local_1028 [4112];
  
  param_2 = param_2 + 0x4070;
  iVar1 = __snprintf_chk(local_2038,0x1000,1,0x1001,"%s%c%s",param_2,0x2f,"base_library.zip");
  if (iVar1 < 0x1000) {
    uVar8 = 0x2f;
    iVar1 = __snprintf_chk(local_1028,0x1000,1,0x1001,"%s%c%s",param_2,0x2f,"lib-dynload");
    if (iVar1 < 0x1000) {
      local_2090 = local_1028;
      puVar5 = local_2038;
      lVar3 = 0;
      local_2088 = param_2;
      while( true ) {
        auVar7 = (*DAT_0040e408)(puVar5,0,uVar8);
        uVar8 = auVar7._8_8_;
        *(long *)((long)local_2078 + lVar3) = auVar7._0_8_;
        if (lVar3 + 8 == 0x18) break;
        puVar5 = *(undefined1 **)((long)&local_2090 + lVar3);
        lVar3 = lVar3 + 8;
      }
      switch(DAT_0040e2b4) {
      case 0x134:
      case 0x135:
        (*DAT_0040e3b0)(local_2058,param_1,param_1 + 0x100,3,local_2078);
        *(undefined4 *)(param_1 + 0xf8) = 1;
        break;
      case 0x136:
        (*DAT_0040e3b0)(local_2058,param_1,param_1 + 0x118,3,local_2078);
        *(undefined4 *)(param_1 + 0x110) = 1;
        break;
      case 0x137:
        (*DAT_0040e3b0)(local_2058,param_1,param_1 + 0x130,3,local_2078);
        *(undefined4 *)(param_1 + 0x128) = 1;
        break;
      case 0x138:
        (*DAT_0040e3b0)(local_2058,param_1,param_1 + 0x138,3,local_2078);
        *(undefined4 *)(param_1 + 0x130) = 1;
        break;
      default:
        uVar2 = FUN_0040517f();
        return uVar2;
      }
      iVar1 = (*DAT_0040e300)();
      uVar6 = -(uint)(iVar1 != 0);
      puVar4 = local_2078;
      do {
        uVar8 = *puVar4;
        puVar4 = puVar4 + 1;
        (*DAT_0040e348)(uVar8);
      } while (puVar4 != local_2078 + 3);
      goto LAB_0040519b;
    }
  }
  uVar6 = 0xffffffff;
LAB_0040519b:
  return (ulong)uVar6;
}


// Function: FUN_0040517f

undefined4 FUN_0040517f(void)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined4 unaff_R12D;
  
  puVar2 = (undefined8 *)&stack0x00000020;
  do {
    uVar1 = *puVar2;
    puVar2 = puVar2 + 1;
    (*DAT_0040e348)(uVar1);
  } while (puVar2 != (undefined8 *)&stack0x00000038);
  return unaff_R12D;
}


// Function: FUN_00405250

ulong FUN_00405250(long param_1,long param_2)

{
  long lVar1;
  int iVar2;
  ulong uVar3;
  void *__ptr;
  undefined8 uVar4;
  long lVar5;
  uint uVar6;
  size_t __nmemb;
  undefined1 auStack_48 [32];
  
  iVar2 = *(int *)(param_2 + 0x5078);
  __nmemb = (size_t)iVar2;
  __ptr = calloc(__nmemb,8);
  if (__ptr == (void *)0x0) {
    uVar6 = 0xffffffff;
    goto LAB_0040533e;
  }
  if (iVar2 < 1) {
    switch(DAT_0040e2b4) {
    case 0x134:
    case 0x135:
      goto switchD_004052cc_caseD_134;
    case 0x136:
      goto switchD_004052cc_caseD_136;
    case 0x137:
      goto switchD_004052cc_caseD_137;
    case 0x138:
      goto switchD_004052cc_caseD_138;
    default:
      uVar6 = 0xffffffff;
    }
  }
  else {
    lVar5 = 0;
    do {
      uVar4 = (*DAT_0040e408)(*(undefined8 *)(*(long *)(param_2 + 0x5080) + lVar5 * 8),0);
      iVar2 = *(int *)(param_2 + 0x5078);
      *(undefined8 *)((long)__ptr + lVar5 * 8) = uVar4;
      lVar5 = lVar5 + 1;
    } while ((int)lVar5 < iVar2);
    if (4 < DAT_0040e2b4 - 0x134U) {
      uVar3 = FUN_0040531a();
      return uVar3;
    }
    __nmemb = (size_t)iVar2;
    switch(DAT_0040e2b4) {
    default:
switchD_004052cc_caseD_134:
      lVar5 = param_1 + 0x60;
      break;
    case 0x136:
switchD_004052cc_caseD_136:
      lVar5 = param_1 + 0x68;
      break;
    case 0x137:
switchD_004052cc_caseD_137:
      lVar5 = param_1 + 0x78;
      break;
    case 0x138:
switchD_004052cc_caseD_138:
      lVar5 = param_1 + 0x80;
    }
    (*DAT_0040e3b0)(auStack_48,param_1,lVar5,__nmemb,__ptr);
    iVar2 = (*DAT_0040e300)();
    uVar6 = -(uint)(iVar2 != 0);
    if (0 < *(int *)(param_2 + 0x5078)) {
      lVar5 = 0;
      do {
        lVar1 = lVar5 * 8;
        lVar5 = lVar5 + 1;
        (*DAT_0040e348)(*(undefined8 *)((long)__ptr + lVar1));
      } while ((int)lVar5 < *(int *)(param_2 + 0x5078));
    }
  }
  free(__ptr);
LAB_0040533e:
  return (ulong)uVar6;
}


// Function: caseD_134

int switchD_004052cc::caseD_134(void)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long unaff_RBP;
  void *unaff_R12;
  
  (*DAT_0040e3b0)();
  iVar2 = (*DAT_0040e300)();
  if (0 < *(int *)(unaff_RBP + 0x5078)) {
    lVar3 = 0;
    do {
      lVar1 = lVar3 * 8;
      lVar3 = lVar3 + 1;
      (*DAT_0040e348)(*(undefined8 *)((long)unaff_R12 + lVar1));
    } while ((int)lVar3 < *(int *)(unaff_RBP + 0x5078));
  }
  free(unaff_R12);
  return -(uint)(iVar2 != 0);
}


// Function: FUN_0040531a

undefined4 FUN_0040531a(void)

{
  long lVar1;
  int in_ECX;
  long lVar2;
  long unaff_RBP;
  void *unaff_R12;
  undefined4 unaff_R13D;
  
  if (0 < in_ECX) {
    lVar2 = 0;
    do {
      lVar1 = lVar2 * 8;
      lVar2 = lVar2 + 1;
      (*DAT_0040e348)(*(undefined8 *)((long)unaff_R12 + lVar1));
    } while ((int)lVar2 < *(int *)(unaff_RBP + 0x5078));
  }
  free(unaff_R12);
  return unaff_R13D;
}


// Function: FUN_004053b0

ulong FUN_004053b0(long param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  ulong uVar5;
  undefined1 local_38 [40];
  
  switch(DAT_0040e2b4) {
  case 0x134:
    uVar1 = param_2[2];
    iVar4 = param_2[1];
    *(undefined4 *)(param_1 + 0x98) = 0;
    *(undefined4 *)(param_1 + 0xb0) = 0;
    iVar2 = param_2[8];
    *(undefined4 *)(param_1 + 0xa8) = uVar1;
    *(undefined4 *)(param_1 + 0xc0) = 1;
    *(uint *)(param_1 + 0xc4) = (uint)(iVar4 == 0);
    *(undefined4 *)(param_1 + 0xb4) = *param_2;
    *(undefined4 *)(param_1 + 0x14) = param_2[3];
    *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(param_2 + 4);
    *(undefined4 *)(param_1 + 0xc) = param_2[7];
    if (iVar2 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x88,(long)iVar2,*(undefined8 *)(param_2 + 10));
      iVar4 = (*DAT_0040e300)();
      if (iVar4 != 0) {
        return 0xffffffff;
      }
    }
    uVar3 = param_2[0xc];
    uVar5 = (ulong)uVar3;
    if (uVar3 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x78,(long)(int)uVar3,
                      *(undefined8 *)(param_2 + 0xe));
      (*DAT_0040e300)();
      uVar5 = FUN_004054bf();
      return uVar5;
    }
    break;
  case 0x135:
    uVar1 = param_2[2];
    iVar4 = param_2[8];
    *(undefined4 *)(param_1 + 0x98) = 0;
    *(undefined4 *)(param_1 + 0xb0) = 0;
    *(undefined4 *)(param_1 + 0xa8) = uVar1;
    *(undefined4 *)(param_1 + 0xc0) = 1;
    *(uint *)(param_1 + 0xc4) = (uint)(param_2[1] == 0);
    *(undefined4 *)(param_1 + 0xb4) = *param_2;
    *(undefined4 *)(param_1 + 0x14) = param_2[3];
    *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(param_2 + 4);
    *(undefined4 *)(param_1 + 0xc) = param_2[7];
    if (iVar4 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x88,(long)iVar4,*(undefined8 *)(param_2 + 10));
      iVar4 = (*DAT_0040e300)();
      if (iVar4 != 0) {
        return 0xffffffff;
      }
    }
    uVar3 = param_2[0xc];
    uVar5 = (ulong)uVar3;
    if (uVar3 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x78,(long)(int)uVar3,
                      *(undefined8 *)(param_2 + 0xe));
      (*DAT_0040e300)();
      uVar5 = FUN_004054bf();
      return uVar5;
    }
    break;
  case 0x136:
    uVar1 = param_2[2];
    iVar4 = param_2[1];
    *(undefined4 *)(param_1 + 0x98) = 0;
    *(undefined4 *)(param_1 + 0xb4) = 0;
    iVar2 = param_2[8];
    *(undefined4 *)(param_1 + 0xac) = uVar1;
    *(undefined4 *)(param_1 + 0xc4) = 1;
    *(uint *)(param_1 + 200) = (uint)(iVar4 == 0);
    *(undefined4 *)(param_1 + 0xb8) = *param_2;
    *(undefined4 *)(param_1 + 0x14) = param_2[3];
    *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(param_2 + 4);
    *(undefined4 *)(param_1 + 0xc) = param_2[7];
    if (iVar2 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x88,(long)iVar2,*(undefined8 *)(param_2 + 10));
      iVar4 = (*DAT_0040e300)();
      if (iVar4 != 0) {
        return 0xffffffff;
      }
    }
    uVar3 = param_2[0xc];
    uVar5 = (ulong)uVar3;
    if (uVar3 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x78,(long)(int)uVar3,
                      *(undefined8 *)(param_2 + 0xe));
      (*DAT_0040e300)();
      uVar5 = FUN_004054bf();
      return uVar5;
    }
    break;
  case 0x137:
    uVar1 = param_2[2];
    iVar4 = param_2[1];
    *(undefined4 *)(param_1 + 0xa8) = 0;
    *(undefined4 *)(param_1 + 0xc4) = 0;
    *(undefined4 *)(param_1 + 0xbc) = uVar1;
    iVar2 = param_2[8];
    *(undefined4 *)(param_1 + 0xd4) = 1;
    *(uint *)(param_1 + 0xd8) = (uint)(iVar4 == 0);
    *(undefined4 *)(param_1 + 200) = *param_2;
    *(undefined4 *)(param_1 + 0x14) = param_2[3];
    *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(param_2 + 4);
    *(undefined4 *)(param_1 + 0xc) = param_2[7];
    if (iVar2 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x98,(long)iVar2,*(undefined8 *)(param_2 + 10));
      iVar4 = (*DAT_0040e300)();
      if (iVar4 != 0) {
        return 0xffffffff;
      }
    }
    uVar3 = param_2[0xc];
    uVar5 = (ulong)uVar3;
    if (uVar3 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x88,(long)(int)uVar3,
                      *(undefined8 *)(param_2 + 0xe));
      iVar4 = (*DAT_0040e300)();
      uVar5 = (ulong)-(uint)(iVar4 != 0);
    }
    break;
  case 0x138:
    uVar1 = param_2[2];
    iVar4 = param_2[1];
    *(undefined4 *)(param_1 + 0xb0) = 0;
    *(undefined4 *)(param_1 + 0xcc) = 0;
    iVar2 = param_2[8];
    *(undefined4 *)(param_1 + 0xc4) = uVar1;
    *(undefined4 *)(param_1 + 0xdc) = 1;
    *(uint *)(param_1 + 0xe0) = (uint)(iVar4 == 0);
    *(undefined4 *)(param_1 + 0xd0) = *param_2;
    *(undefined4 *)(param_1 + 0x14) = param_2[3];
    *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(param_2 + 4);
    *(undefined4 *)(param_1 + 0xc) = param_2[7];
    if (iVar2 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0xa0,(long)iVar2,*(undefined8 *)(param_2 + 10));
      iVar4 = (*DAT_0040e300)();
      if (iVar4 != 0) {
        return 0xffffffff;
      }
    }
    uVar3 = param_2[0xc];
    uVar5 = (ulong)uVar3;
    if (uVar3 != 0) {
      (*DAT_0040e3b0)(local_38,param_1,param_1 + 0x90,(long)(int)uVar3,
                      *(undefined8 *)(param_2 + 0xe));
      (*DAT_0040e300)();
      uVar5 = FUN_004054bf();
      return uVar5;
    }
    break;
  default:
    uVar5 = FUN_004054bf();
    return uVar5;
  }
  return uVar5;
}


// Function: FUN_004054bf

void FUN_004054bf(void)

{
  return;
}


// Function: caseD_134

undefined8 switchD_004053d0::caseD_134(long param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  long unaff_RBX;
  
  uVar1 = param_2[2];
  iVar3 = param_2[1];
  *(undefined4 *)(param_1 + 0x98) = 0;
  *(undefined4 *)(param_1 + 0xb0) = 0;
  iVar2 = param_2[8];
  *(undefined4 *)(param_1 + 0xa8) = uVar1;
  *(undefined4 *)(param_1 + 0xc0) = 1;
  *(uint *)(param_1 + 0xc4) = (uint)(iVar3 == 0);
  *(undefined4 *)(param_1 + 0xb4) = *param_2;
  *(undefined4 *)(param_1 + 0x14) = param_2[3];
  *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(param_2 + 4);
  *(undefined4 *)(param_1 + 0xc) = param_2[7];
  if (iVar2 != 0) {
    (*DAT_0040e3b0)();
    iVar3 = (*DAT_0040e300)();
    if (iVar3 != 0) {
      return 0xffffffff;
    }
  }
  if (*(int *)(unaff_RBX + 0x30) == 0) {
    return 0;
  }
  (*DAT_0040e3b0)(&stack0x00000000);
  (*DAT_0040e300)();
  uVar4 = FUN_004054bf();
  return uVar4;
}


// Function: FUN_00405890

int FUN_00405890(long param_1)

{
  int iVar1;
  undefined1 local_58 [32];
  undefined1 local_38 [28];
  undefined8 local_1c;
  
  (*DAT_0040e310)(local_38);
  local_1c = *(undefined8 *)(param_1 + 0x18);
  (*DAT_0040e3e0)(local_58,local_38);
  iVar1 = (*DAT_0040e300)();
  return -(uint)(iVar1 != 0);
}


// Function: FUN_004058e0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_004058e0(undefined8 param_1)

{
  DAT_0040e410 = dlsym(param_1,"Py_DecRef");
  if (DAT_0040e410 == 0) {
    FUN_00403400("Cannot dlsym for Py_DecRef\n");
    return 0xffffffff;
  }
  DAT_0040e408 = dlsym(param_1,"Py_DecodeLocale");
  if (DAT_0040e408 == 0) {
    FUN_00403400("Cannot dlsym for Py_DecodeLocale\n");
    return 0xffffffff;
  }
  DAT_0040e400 = dlsym(param_1,"Py_ExitStatusException");
  if (DAT_0040e400 == 0) {
    FUN_00403400("Cannot dlsym for Py_ExitStatusException\n");
    return 0xffffffff;
  }
  _DAT_0040e3f8 = dlsym(param_1,"Py_Finalize");
  if (_DAT_0040e3f8 == 0) {
    FUN_00403400("Cannot dlsym for Py_Finalize\n");
    return 0xffffffff;
  }
  DAT_0040e3f0 = dlsym(param_1,"Py_InitializeFromConfig");
  if (DAT_0040e3f0 == 0) {
    FUN_00403400("Cannot dlsym for Py_InitializeFromConfig\n");
    return 0xffffffff;
  }
  DAT_0040e3e8 = dlsym(param_1,"Py_IsInitialized");
  if (DAT_0040e3e8 == 0) {
    FUN_00403400("Cannot dlsym for Py_IsInitialized\n");
    return 0xffffffff;
  }
  DAT_0040e3e0 = dlsym(param_1,"Py_PreInitialize");
  if (DAT_0040e3e0 == 0) {
    FUN_00403400("Cannot dlsym for Py_PreInitialize\n");
    return 0xffffffff;
  }
  DAT_0040e3d8 = dlsym(param_1,"PyConfig_Clear");
  if (DAT_0040e3d8 == 0) {
    FUN_00403400("Cannot dlsym for PyConfig_Clear\n");
    return 0xffffffff;
  }
  DAT_0040e3d0 = dlsym(param_1,"PyConfig_InitIsolatedConfig");
  if (DAT_0040e3d0 == 0) {
    FUN_00403400("Cannot dlsym for PyConfig_InitIsolatedConfig\n");
    return 0xffffffff;
  }
  _DAT_0040e3c8 = dlsym(param_1,"PyConfig_Read");
  if (_DAT_0040e3c8 == 0) {
    FUN_00403400("Cannot dlsym for PyConfig_Read\n");
    return 0xffffffff;
  }
  DAT_0040e3c0 = dlsym(param_1,"PyConfig_SetBytesString");
  if (DAT_0040e3c0 == 0) {
    FUN_00403400("Cannot dlsym for PyConfig_SetBytesString\n");
    return 0xffffffff;
  }
  _DAT_0040e3b8 = dlsym(param_1,"PyConfig_SetString");
  if (_DAT_0040e3b8 == 0) {
    FUN_00403400("Cannot dlsym for PyConfig_SetString\n");
    return 0xffffffff;
  }
  DAT_0040e3b0 = dlsym(param_1,"PyConfig_SetWideStringList");
  if (DAT_0040e3b0 == 0) {
    FUN_00403400("Cannot dlsym for PyConfig_SetWideStringList\n");
    return 0xffffffff;
  }
  DAT_0040e3a8 = dlsym(param_1,"PyErr_Clear");
  if (DAT_0040e3a8 == 0) {
    FUN_00403400("Cannot dlsym for PyErr_Clear\n");
    return 0xffffffff;
  }
  _DAT_0040e3a0 = dlsym(param_1,"PyErr_Fetch");
  if (_DAT_0040e3a0 == 0) {
    FUN_00403400("Cannot dlsym for PyErr_Fetch\n");
    return 0xffffffff;
  }
  _DAT_0040e398 = dlsym(param_1,"PyErr_NormalizeException");
  if (_DAT_0040e398 == 0) {
    FUN_00403400("Cannot dlsym for PyErr_NormalizeException\n");
    return 0xffffffff;
  }
  DAT_0040e390 = dlsym(param_1,"PyErr_Occurred");
  if (DAT_0040e390 == 0) {
    FUN_00403400("Cannot dlsym for PyErr_Occurred\n");
    return 0xffffffff;
  }
  DAT_0040e388 = dlsym(param_1,"PyErr_Print");
  if (DAT_0040e388 == 0) {
    FUN_00403400("Cannot dlsym for PyErr_Print\n");
    return 0xffffffff;
  }
  _DAT_0040e380 = dlsym(param_1,"PyErr_Restore");
  if (_DAT_0040e380 == 0) {
    FUN_00403400("Cannot dlsym for PyErr_Restore\n");
    return 0xffffffff;
  }
  DAT_0040e378 = dlsym(param_1,"PyEval_EvalCode");
  if (DAT_0040e378 == 0) {
    FUN_00403400("Cannot dlsym for PyEval_EvalCode\n");
    return 0xffffffff;
  }
  DAT_0040e370 = dlsym(param_1,"PyImport_AddModule");
  if (DAT_0040e370 == 0) {
    FUN_00403400("Cannot dlsym for PyImport_AddModule\n");
    return 0xffffffff;
  }
  DAT_0040e368 = dlsym(param_1,"PyImport_ExecCodeModule");
  if (DAT_0040e368 == 0) {
    FUN_00403400("Cannot dlsym for PyImport_ExecCodeModule\n");
    return 0xffffffff;
  }
  _DAT_0040e360 = dlsym(param_1,"PyImport_ImportModule");
  if (_DAT_0040e360 == 0) {
    FUN_00403400("Cannot dlsym for PyImport_ImportModule\n");
    return 0xffffffff;
  }
  DAT_0040e358 = dlsym(param_1,"PyList_Append");
  if (DAT_0040e358 == 0) {
    FUN_00403400("Cannot dlsym for PyList_Append\n");
    return 0xffffffff;
  }
  DAT_0040e350 = dlsym(param_1,"PyMarshal_ReadObjectFromString");
  if (DAT_0040e350 == 0) {
    FUN_00403400("Cannot dlsym for PyMarshal_ReadObjectFromString\n");
    return 0xffffffff;
  }
  DAT_0040e348 = dlsym(param_1,"PyMem_RawFree");
  if (DAT_0040e348 == 0) {
    FUN_00403400("Cannot dlsym for PyMem_RawFree\n");
    return 0xffffffff;
  }
  DAT_0040e340 = dlsym(param_1,"PyModule_GetDict");
  if (DAT_0040e340 == 0) {
    FUN_00403400("Cannot dlsym for PyModule_GetDict\n");
    return 0xffffffff;
  }
  _DAT_0040e338 = dlsym(param_1,"PyObject_CallFunction");
  if (_DAT_0040e338 == 0) {
    FUN_00403400("Cannot dlsym for PyObject_CallFunction\n");
    return 0xffffffff;
  }
  _DAT_0040e330 = dlsym(param_1,"PyObject_CallFunctionObjArgs");
  if (_DAT_0040e330 == 0) {
    FUN_00403400("Cannot dlsym for PyObject_CallFunctionObjArgs\n");
    return 0xffffffff;
  }
  _DAT_0040e328 = dlsym(param_1,"PyObject_GetAttrString");
  if (_DAT_0040e328 == 0) {
    FUN_00403400("Cannot dlsym for PyObject_GetAttrString\n");
    return 0xffffffff;
  }
  DAT_0040e320 = dlsym(param_1,"PyObject_SetAttrString");
  if (DAT_0040e320 == 0) {
    FUN_00403400("Cannot dlsym for PyObject_SetAttrString\n");
    return 0xffffffff;
  }
  _DAT_0040e318 = dlsym(param_1,"PyObject_Str");
  if (_DAT_0040e318 != 0) {
    DAT_0040e310 = dlsym(param_1,"PyPreConfig_InitIsolatedConfig");
    if (DAT_0040e310 == 0) {
      FUN_00403400("Cannot dlsym for PyPreConfig_InitIsolatedConfig\n");
      return 0xffffffff;
    }
    DAT_0040e308 = dlsym(param_1,"PyRun_SimpleStringFlags");
    if (DAT_0040e308 == 0) {
      FUN_00403400("Cannot dlsym for PyRun_SimpleStringFlags\n");
      return 0xffffffff;
    }
    DAT_0040e300 = dlsym(param_1,"PyStatus_Exception");
    if (DAT_0040e300 == 0) {
      FUN_00403400("Cannot dlsym for PyStatus_Exception\n");
      return 0xffffffff;
    }
    DAT_0040e2f8 = dlsym(param_1,"PySys_GetObject");
    if (DAT_0040e2f8 == 0) {
      FUN_00403400("Cannot dlsym for PySys_GetObject\n");
      return 0xffffffff;
    }
    DAT_0040e2f0 = dlsym(param_1,"PySys_SetObject");
    if (DAT_0040e2f0 == 0) {
      FUN_00403400("Cannot dlsym for PySys_SetObject\n");
      return 0xffffffff;
    }
    _DAT_0040e2e8 = dlsym(param_1,"PyUnicode_AsUTF8");
    if (_DAT_0040e2e8 == 0) {
      FUN_00403400("Cannot dlsym for PyUnicode_AsUTF8\n");
      return 0xffffffff;
    }
    _DAT_0040e2e0 = dlsym(param_1,"PyUnicode_Decode");
    if (_DAT_0040e2e0 == 0) {
      FUN_00403400("Cannot dlsym for PyUnicode_Decode\n");
      return 0xffffffff;
    }
    DAT_0040e2d8 = dlsym(param_1,"PyUnicode_DecodeFSDefault");
    if (DAT_0040e2d8 != 0) {
      DAT_0040e2d0 = dlsym(param_1,"PyUnicode_FromFormat");
      if (DAT_0040e2d0 == 0) {
        FUN_00403400("Cannot dlsym for PyUnicode_FromFormat\n");
        return 0xffffffff;
      }
      DAT_0040e2c8 = dlsym(param_1,"PyUnicode_FromString");
      if (DAT_0040e2c8 == 0) {
        FUN_00403400("Cannot dlsym for PyUnicode_FromString\n");
        return 0xffffffff;
      }
      _DAT_0040e2c0 = dlsym(param_1,"PyUnicode_Join");
      if (_DAT_0040e2c0 == 0) {
        FUN_00403400("Cannot dlsym for PyUnicode_Join\n");
        return 0xffffffff;
      }
      _DAT_0040e2b8 = dlsym(param_1,"PyUnicode_Replace");
      if (_DAT_0040e2b8 != 0) {
        return 0;
      }
      FUN_00403400("Cannot dlsym for PyUnicode_Replace\n");
      return 0xffffffff;
    }
    FUN_00403400("Cannot dlsym for PyUnicode_DecodeFSDefault\n");
    return 0xffffffff;
  }
  FUN_00403400("Cannot dlsym for PyObject_Str\n");
  return 0xffffffff;
}


// Function: FUN_004060d0

undefined8 FUN_004060d0(long param_1)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  char acStack_1058 [64];
  undefined1 local_1018 [4104];
  
  iVar1 = snprintf(acStack_1058,0x40,"%s",param_1 + 0x30);
  if ((ulong)(long)iVar1 < 0x40) {
    lVar2 = FUN_004043a0(local_1018,param_1 + 0x4070,acStack_1058);
    if (lVar2 == 0) {
      FUN_00403400("Path of DLL (%s) length exceeds buffer[%d] space\n",param_1 + 0x4070,0x1000);
    }
    lVar2 = FUN_00408050(local_1018);
    if (lVar2 == 0) {
      uVar3 = dlerror(0);
      FUN_00403400("Error loading Python lib \'%s\': dlopen: %s\n",local_1018,uVar3);
      uVar3 = 0xffffffff;
    }
    else {
      uVar3 = FUN_004058e0(lVar2,DAT_0040e2b4);
    }
  }
  else {
    FUN_00403400("Reported length (%d) of DLL name (%s) length exceeds buffer[%d] space\n",
                 (long)iVar1,param_1 + 0x30,0x40);
    uVar3 = 0xffffffff;
  }
  return uVar3;
}


// Function: FUN_004061a0

undefined4 FUN_004061a0(undefined8 param_1)

{
  int iVar1;
  long lVar2;
  long lVar3;
  undefined4 uVar4;
  undefined1 local_38 [32];
  
  lVar2 = FUN_00404970();
  if (lVar2 == 0) {
    lVar3 = 0;
    uVar4 = 0xffffffff;
    FUN_00403400("Failed to parse run-time options!\n");
  }
  else {
    iVar1 = FUN_00405890(lVar2);
    if (iVar1 < 0) {
      uVar4 = 0xffffffff;
      lVar3 = 0;
      FUN_00403400("Failed to pre-initialize embedded python interpreter!\n");
    }
    else {
      lVar3 = FUN_00404cd0();
      if (lVar3 == 0) {
        uVar4 = 0xffffffff;
        FUN_00403400("Failed to allocate PyConfig structure! Unsupported python version?\n");
      }
      else {
        (*DAT_0040e3d0)(lVar3);
        iVar1 = FUN_00404d60(lVar3,param_1);
        if (iVar1 < 0) {
          uVar4 = 0xffffffff;
          FUN_00403400("Failed to set program name!\n");
        }
        else {
          iVar1 = FUN_00404ee0(lVar3,param_1);
          if (iVar1 < 0) {
            uVar4 = 0xffffffff;
            FUN_00403400("Failed to set python home path!\n");
          }
          else {
            iVar1 = FUN_00405050(lVar3,param_1);
            if (iVar1 < 0) {
              uVar4 = 0xffffffff;
              FUN_00403400("Failed to set module search paths!\n");
            }
            else {
              iVar1 = FUN_00405250(lVar3,param_1);
              if (iVar1 < 0) {
                uVar4 = 0xffffffff;
                FUN_00403400("Failed to set sys.argv!\n");
              }
              else {
                iVar1 = FUN_004053b0(lVar3,lVar2);
                if (iVar1 < 0) {
                  uVar4 = 0xffffffff;
                  FUN_00403400("Failed to set run-time options!\n");
                }
                else {
                  if (*(int *)(lVar2 + 4) != 0) {
                    fflush(stdout);
                    fflush(stderr);
                  }
                  (*DAT_0040e3f0)(local_38,lVar3);
                  iVar1 = (*DAT_0040e300)();
                  uVar4 = 0;
                  if (iVar1 != 0) {
                    uVar4 = 0xffffffff;
                    FUN_00403400("Failed to start embedded python interpreter!\n");
                    (*DAT_0040e400)();
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  FUN_00404d40(lVar3);
  FUN_004048e0(lVar2);
  return uVar4;
}


// Function: FUN_004063b0

undefined8 FUN_004063b0(long param_1)

{
  long lVar1;
  ulong uVar2;
  void *__ptr;
  
  lVar1 = (*DAT_0040e2d8)(param_1 + 0x4070);
  if (lVar1 == 0) {
    FUN_00403400("Failed to get _MEIPASS as PyObject.\n");
    return 0xffffffff;
  }
  (*DAT_0040e2f0)("_MEIPASS",lVar1);
  uVar2 = *(ulong *)(param_1 + 8);
  if (uVar2 < *(ulong *)(param_1 + 0x10)) {
    do {
      if ((*(byte *)(uVar2 + 0x11) & 0xdf) == 0x4d) {
        __ptr = (void *)FUN_004029b0(param_1,uVar2);
        lVar1 = (*DAT_0040e350)(__ptr,*(undefined4 *)(uVar2 + 0xc));
        if ((lVar1 == 0) || (lVar1 = (*DAT_0040e368)(uVar2 + 0x12,lVar1), lVar1 == 0)) {
          FUN_00403400("Module object for %s is NULL!\n",uVar2 + 0x12);
          lVar1 = (*DAT_0040e390)();
          if (lVar1 != 0) {
            (*DAT_0040e388)();
            (*DAT_0040e3a8)();
          }
          free(__ptr);
          return 0xffffffff;
        }
        lVar1 = (*DAT_0040e390)();
        if (lVar1 != 0) {
          (*DAT_0040e388)();
          (*DAT_0040e3a8)();
        }
        free(__ptr);
      }
      uVar2 = FUN_004029a0(param_1,uVar2);
    } while (uVar2 < *(ulong *)(param_1 + 0x10));
  }
  return 0;
}


// Function: FUN_004064d0

int FUN_004064d0(long *param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  long lVar5;
  int iVar6;
  
  uVar1 = *(uint *)(param_2 + 4);
  lVar5 = *param_1;
  uVar3 = (*DAT_0040e2d8)();
  uVar4 = (*DAT_0040e2d0)("%U?%llu",uVar3,(ulong)uVar1 + lVar5);
  (*DAT_0040e410)(uVar3);
  lVar5 = (*DAT_0040e2f8)(&DAT_0040a393);
  if (lVar5 == 0) {
    FUN_00403400("Installing PYZ: Could not get sys.path!\n");
    iVar6 = -1;
    (*DAT_0040e410)(uVar4);
  }
  else {
    iVar2 = (*DAT_0040e358)(lVar5,uVar4);
    iVar6 = 0;
    if (iVar2 != 0) {
      FUN_00403400("Failed to append PYZ entry to sys.path!\n");
      return iVar2;
    }
  }
  return iVar6;
}


// Function: FUN_00406580

undefined8 FUN_00406580(long param_1)

{
  int iVar1;
  ulong uVar2;
  
  uVar2 = *(ulong *)(param_1 + 8);
  if (uVar2 < *(ulong *)(param_1 + 0x10)) {
    do {
      if ((*(char *)(uVar2 + 0x11) == 'z') && (iVar1 = FUN_004064d0(param_1,uVar2), iVar1 < 0)) {
        return 0xffffffff;
      }
      uVar2 = FUN_004029a0(param_1,uVar2);
    } while (uVar2 < *(ulong *)(param_1 + 0x10));
  }
  return 0;
}


// Function: FUN_004065e0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_004065e0(long param_1)

{
  int iVar1;
  
  if (*(int *)(param_1 + 0x5074) != 1) {
    return;
  }
  iVar1 = (*DAT_0040e3e8)();
  if (iVar1 != 0) {
    (*DAT_0040e308)("import sys; sys.stdout.flush();         (sys.__stdout__.flush if sys.__stdout__         is not sys.stdout else (lambda: None))()"
                    ,0);
    (*DAT_0040e308)("import sys; sys.stderr.flush();         (sys.__stderr__.flush if sys.__stderr__         is not sys.stderr else (lambda: None))()"
                    ,0);
                    /* WARNING: Could not recover jumptable at 0x0040661c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*_DAT_0040e3f8)();
    return;
  }
  return;
}


// Function: FUN_00406630

undefined8 FUN_00406630(long param_1)

{
  undefined8 uVar1;
  undefined4 uVar2;
  
  uVar2 = 0;
  if (*(code **)(param_1 + 0x30) != (code *)0x0) {
    uVar2 = (**(code **)(param_1 + 0x30))
                      (*(undefined8 *)(param_1 + 0x10),*(undefined8 *)(param_1 + 0x38));
  }
  if (*(int *)(param_1 + 0x18) == 0) {
    (*DAT_0040e4f8)(&DAT_0040e440);
    uVar1 = *(undefined8 *)(param_1 + 0x20);
    **(undefined4 **)(param_1 + 0x28) = uVar2;
    (*DAT_0040e4e0)(uVar1);
    (*DAT_0040e4f0)(&DAT_0040e440);
  }
  return 1;
}


// Function: FUN_00406690

undefined8 FUN_00406690(undefined8 *param_1,long param_2)

{
  (*DAT_0040e4b8)(*param_1,"status_text",0,param_2 + 0x12,1);
  return 0;
}


// Function: FUN_004066c0

undefined8 FUN_004066c0(void)

{
  return 0;
}


// Function: FUN_004066d0

undefined8 FUN_004066d0(void)

{
  DAT_0040e418 = 1;
  return 0;
}


// Function: FUN_004066e0

ulong FUN_004066e0(undefined8 param_1,undefined8 param_2,int param_3,long param_4)

{
  uint uVar1;
  undefined8 uVar2;
  ulong uVar3;
  undefined8 *puVar4;
  long lVar5;
  
  uVar2 = (*DAT_0040e4a8)(*(undefined8 *)(param_4 + -8 + (long)param_3 * 8));
  uVar3 = FUN_004044f0(uVar2);
  if ((int)uVar3 == 0) {
    return uVar3;
  }
  puVar4 = (undefined8 *)(*DAT_0040e468)(param_3 * 8);
  uVar2 = (*DAT_0040e4a0)("_source",0xffffffff);
  *puVar4 = uVar2;
  if (1 < param_3) {
    lVar5 = 1;
    do {
      puVar4[lVar5] = *(undefined8 *)(param_4 + lVar5 * 8);
      lVar5 = lVar5 + 1;
    } while (lVar5 != param_3);
  }
  uVar1 = (*DAT_0040e470)(param_2,param_3,puVar4,0);
  (*DAT_0040e460)(puVar4);
  return (ulong)uVar1;
}


// Function: FUN_004067a0

void FUN_004067a0(long param_1,undefined8 param_2,long param_3)

{
  undefined8 uVar1;
  undefined1 auStack_1018 [4104];
  
  uVar1 = (*DAT_0040e4a8)(*(undefined8 *)(param_3 + 0x20));
  FUN_004043a0(auStack_1018,param_1 + 0x2010,uVar1);
  (*DAT_0040e4b8)(param_2,"tk_library",0,param_1 + 0x2010,1);
  (*DAT_0040e480)(param_2,auStack_1018);
  return;
}


// Function: FUN_00406800

undefined8 FUN_00406800(undefined8 param_1,undefined8 param_2,undefined8 param_3,long param_4)

{
  byte *pbVar1;
  undefined8 uVar2;
  long lVar3;
  byte *pbVar4;
  undefined1 in_CF;
  undefined1 in_ZF;
  byte bVar5;
  
  bVar5 = 0;
  pbVar1 = (byte *)(*DAT_0040e4a8)(*(undefined8 *)(param_4 + 0x20));
  lVar3 = 7;
  pbVar4 = &DAT_0040a760;
  do {
    if (lVar3 == 0) break;
    lVar3 = lVar3 + -1;
    in_CF = *pbVar1 < *pbVar4;
    in_ZF = *pbVar1 == *pbVar4;
    pbVar1 = pbVar1 + (ulong)bVar5 * -2 + 1;
    pbVar4 = pbVar4 + (ulong)bVar5 * -2 + 1;
  } while ((bool)in_ZF);
  if ((!(bool)in_CF && !(bool)in_ZF) != (bool)in_CF) {
    return 1;
  }
  uVar2 = FUN_004067a0(param_1,param_2,param_4);
  return uVar2;
}


// Function: FUN_00406860

undefined8 FUN_00406860(long param_1,long param_2)

{
  uint uVar1;
  ulong uVar2;
  char *__src;
  void *__dest;
  void *__dest_00;
  void *__dest_01;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar2 = *(ulong *)(param_2 + 8);
  if (uVar2 < *(ulong *)(param_2 + 0x10)) {
    do {
      if (*(char *)(uVar2 + 0x11) == 'l') {
        __src = (char *)FUN_004029b0();
        if (__src == (char *)0x0) {
          return 0xffffffff;
        }
        strncpy((char *)(param_1 + 0x10),__src,0x10);
        strncpy((char *)(param_1 + 0x1010),__src + 0x10,0x10);
        strncpy((char *)(param_1 + 0x3010),__src + 0x30,0x10);
        FUN_004043a0(param_1 + 0x2010,param_2 + 0x2070,__src + 0x20);
        uVar4 = *(uint *)(__src + 0x40);
        uVar3 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
        *(uint *)(param_1 + 0x4018) = uVar3;
        __dest = calloc(1,(long)(int)(uVar3 + 1));
        uVar4 = *(uint *)(__src + 0x48);
        *(void **)(param_1 + 0x4010) = __dest;
        uVar5 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
        *(uint *)(param_1 + 0x4028) = uVar5;
        __dest_00 = malloc((long)(int)uVar5);
        uVar4 = *(uint *)(__src + 0x50);
        *(void **)(param_1 + 0x4020) = __dest_00;
        uVar4 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
        *(uint *)(param_1 + 0x4038) = uVar4;
        __dest_01 = malloc((long)(int)uVar4);
        *(void **)(param_1 + 0x4030) = __dest_01;
        if ((__dest_00 != (void *)0x0 && __dest != (void *)0x0) && (__dest_01 != (void *)0x0)) {
          uVar1 = *(uint *)(__src + 0x44);
          memcpy(__dest,__src + (uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                                uVar1 << 0x18),(long)(int)uVar3);
          uVar3 = *(uint *)(__src + 0x4c);
          memcpy(__dest_00,
                 __src + (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 |
                         uVar3 << 0x18),(long)(int)uVar5);
          uVar3 = *(uint *)(__src + 0x54);
          memcpy(__dest_01,
                 __src + (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 |
                         uVar3 << 0x18),(long)(int)uVar4);
          free(__src);
          return 0;
        }
        FUN_00403400("Cannot allocate memory for necessary files.\n");
        return 0xffffffff;
      }
      uVar2 = FUN_004029a0(param_2);
    } while (uVar2 < *(ulong *)(param_2 + 0x10));
  }
  return 0xffffffff;
}


// Function: FUN_00406a20

undefined8 FUN_00406a20(long param_1)

{
  ulong uVar1;
  undefined8 uVar2;
  
  uVar1 = *(ulong *)(param_1 + 8);
  if (*(ulong *)(param_1 + 0x10) <= uVar1) {
    return 0;
  }
  do {
    if (*(char *)(uVar1 + 0x11) == 'l') {
      uVar2 = FUN_004029b0();
      return uVar2;
    }
    uVar1 = FUN_004029a0(param_1);
  } while (uVar1 < *(ulong *)(param_1 + 0x10));
  return 0;
}


// Function: FUN_00406a60

undefined8 FUN_00406a60(long param_1,long param_2)

{
  char *__s;
  bool bVar1;
  int iVar2;
  int *__ptr;
  size_t sVar3;
  size_t sVar4;
  int *piVar5;
  ulong uVar6;
  undefined8 uVar7;
  char *__s_00;
  char local_2038 [4096];
  char local_1038 [4104];
  
  __ptr = calloc(1,0x1014);
  if (*(int *)(param_2 + 0x4038) != 0) {
    bVar1 = false;
    uVar6 = 0;
    do {
      __s_00 = (char *)(*(long *)(param_2 + 0x4030) + uVar6);
      piVar5 = (int *)FUN_00403270(param_1,__s_00);
      if (piVar5 == (int *)0x0) {
        if (bVar1) {
          uVar7 = 0xffffffff;
          FUN_00403400("SPLASH: Cannot find requirement %s in archive.\n",__s_00);
          goto LAB_00406b84;
        }
      }
      else {
        __memcpy_chk(__ptr,piVar5,(long)*piVar5,0x1014);
        __s = (char *)((long)piVar5 + 0x12);
        FUN_004043a0((char *)((long)__ptr + 0x12),param_2 + 0x3010,__s);
        sVar4 = strlen(__s);
        sVar3 = strlen((char *)((long)__ptr + 0x12));
        *__ptr = (*piVar5 - (int)sVar4) + (int)sVar3;
        iVar2 = FUN_00402bb0(param_1,__ptr);
        if (iVar2 != 0) {
          uVar7 = 0xfffffffe;
          FUN_00403400("SPLASH: Cannot extract requirement %s.\n",__s);
          goto LAB_00406b84;
        }
        bVar1 = true;
      }
      sVar4 = strlen(__s_00);
      uVar6 = uVar6 + 1 + sVar4;
    } while (uVar6 < (ulong)(long)*(int *)(param_2 + 0x4038));
    if (bVar1) {
      FUN_004043a0(local_1038,param_1 + 0x3070,param_2 + 0x3010);
      goto LAB_00406bcf;
    }
  }
  strncpy(local_1038,(char *)(param_1 + 0x2070),0x1000);
LAB_00406bcf:
  strncpy(local_2038,(char *)(param_2 + 0x10),0x1000);
  FUN_004043a0((char *)(param_2 + 0x10),local_1038,local_2038);
  strncpy(local_2038,(char *)(param_2 + 0x1010),0x1000);
  FUN_004043a0((char *)(param_2 + 0x1010),local_1038,local_2038);
  uVar7 = 0;
  FUN_00404380(local_2038,param_2 + 0x2010);
  FUN_004043a0(param_2 + 0x2010,local_1038,local_2038);
LAB_00406b84:
  free(__ptr);
  return uVar7;
}


// Function: FUN_00406ca0

undefined8 FUN_00406ca0(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  
  *(undefined4 *)(param_1 + 0x403c) = 0;
  uVar2 = FUN_00408050();
  *(undefined8 *)(param_1 + 0x4040) = uVar2;
  lVar3 = FUN_00408050(param_1 + 0x1010);
  *(long *)(param_1 + 0x4048) = lVar3;
  if ((lVar3 != 0) && (*(long *)(param_1 + 0x4040) != 0)) {
    iVar1 = FUN_004072a0(*(long *)(param_1 + 0x4040),lVar3);
    if (-1 < iVar1) {
      *(undefined4 *)(param_1 + 0x403c) = 1;
      return 0;
    }
    return 0xffffffff;
  }
  FUN_00403400("SPLASH: Failed to load Tcl/Tk libraries!\n");
  return 0xffffffff;
}


// Function: FUN_00406d20

void * FUN_00406d20(void)

{
  void *pvVar1;
  
  pvVar1 = calloc(1,0x4050);
  if (pvVar1 == (void *)0x0) {
    FUN_004034d0("calloc","Cannot allocate memory for SPLASH_STATUS.\n");
  }
  return pvVar1;
}


// Function: FUN_00406d60

void FUN_00406d60(undefined8 *param_1)

{
  void *__ptr;
  
  __ptr = (void *)*param_1;
  if (__ptr != (void *)0x0) {
    if (*(void **)((long)__ptr + 0x4010) != (void *)0x0) {
      free(*(void **)((long)__ptr + 0x4010));
    }
    if (*(void **)((long)__ptr + 0x4020) != (void *)0x0) {
      free(*(void **)((long)__ptr + 0x4020));
    }
    if (*(void **)((long)__ptr + 0x4030) != (void *)0x0) {
      free(*(void **)((long)__ptr + 0x4030));
    }
    free(__ptr);
  }
  *param_1 = 0;
  return;
}


// Function: FUN_00406dc0

undefined4 FUN_00406dc0(long param_1,int param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  undefined4 local_44;
  undefined8 local_40 [2];
  
  local_44 = 0;
  local_40[0] = 0;
  puVar1 = (undefined8 *)(*DAT_0040e468)(0x40);
  *puVar1 = FUN_00406630;
  puVar1[2] = param_1;
  *(int *)(puVar1 + 3) = param_2;
  puVar1[4] = local_40;
  puVar1[5] = &local_44;
  puVar1[6] = param_4;
  puVar1[7] = param_3;
  (*DAT_0040e4f8)(&DAT_0040e440);
  (*DAT_0040e4d0)(*(undefined8 *)(param_1 + 8),puVar1,0);
  (*DAT_0040e4c8)(*(undefined8 *)(param_1 + 8));
  if (param_2 == 0) {
    (*DAT_0040e4d8)(local_40,&DAT_0040e440,0);
    (*DAT_0040e4f0)(&DAT_0040e440);
    (*DAT_0040e4e8)(local_40);
  }
  else {
    (*DAT_0040e4f0)(&DAT_0040e440);
  }
  return local_44;
}


// Function: FUN_00406ea0

undefined8 FUN_00406ea0(long *param_1)

{
  long lVar1;
  long lVar2;
  
  if (param_1 == (long *)0x0) {
    return 0;
  }
  if (*(int *)((long)param_1 + 0x403c) == 1) {
    lVar1 = param_1[1];
    lVar2 = (*DAT_0040e500)();
    if (lVar1 == lVar2) {
      if (*param_1 == 0) {
        return 0;
      }
      (*DAT_0040e510)();
      *param_1 = 0;
      return 0;
    }
    if (*param_1 != 0) {
      (*DAT_0040e4f8)(&DAT_0040e420);
      DAT_0040e418 = 1;
      FUN_00406dc0(param_1,1,0,0);
      (*DAT_0040e4d8)(&DAT_0040e428,&DAT_0040e420,0);
      (*DAT_0040e4f0)(&DAT_0040e420);
      (*DAT_0040e4e8)(&DAT_0040e428);
    }
    (*DAT_0040e520)();
  }
  if (param_1[0x808] != 0) {
    dlclose();
    param_1[0x808] = 0;
  }
  if (param_1[0x809] != 0) {
    dlclose();
    param_1[0x809] = 0;
  }
  return 0;
}


// Function: FUN_00406f90

undefined4 FUN_00406f90(long param_1,undefined8 param_2)

{
  int iVar1;
  undefined4 uVar2;
  
  (*DAT_0040e4f8)(&DAT_0040e448);
  if ((*(long *)(param_1 + 0x4040) == 0) || (*(long *)(param_1 + 0x4048) == 0)) {
    uVar2 = 0xffffffff;
  }
  else {
    (*DAT_0040e530)(param_2);
    iVar1 = (*DAT_0040e508)(param_1 + 8,FUN_00407060,param_1,0,0);
    if (iVar1 == 0) {
      (*DAT_0040e4f8)(&DAT_0040e438);
      (*DAT_0040e4f0)(&DAT_0040e448);
      (*DAT_0040e4d8)(&DAT_0040e430,&DAT_0040e438,0);
      (*DAT_0040e4f0)(&DAT_0040e438);
      (*DAT_0040e4e8)(&DAT_0040e430);
      uVar2 = 0;
    }
    else {
      uVar2 = 0xffffffff;
      FUN_00403400("SPLASH: Tcl is not threaded. Only threaded tcl is supported.\n");
      (*DAT_0040e4f0)(&DAT_0040e448);
      FUN_00406ea0(param_1);
    }
  }
  return uVar2;
}


// Function: FUN_00407060

void FUN_00407060(undefined8 *param_1)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  undefined8 uVar8;
  
  (*DAT_0040e4f8)(&DAT_0040e448);
  DAT_0040e418 = 0;
  uVar3 = (*DAT_0040e538)();
  *param_1 = uVar3;
  if (param_1[1] == 0) {
    uVar8 = (*DAT_0040e500)(uVar3);
    uVar3 = *param_1;
    param_1[1] = uVar8;
  }
  lVar4 = (*DAT_0040e4b0)(uVar3,"tclInit",FUN_004066c0,param_1,0);
  lVar5 = (*DAT_0040e4b0)(*param_1,"tcl_findLibrary",FUN_00406800,param_1,0);
  lVar6 = (*DAT_0040e4b0)(*param_1,&DAT_0040a77f,FUN_004066d0,param_1,0);
  (*DAT_0040e478)(*param_1,"rename ::source ::_source",0xffffffff,0);
  lVar7 = (*DAT_0040e4b0)(*param_1,"source",FUN_004066e0,param_1,0);
  if ((lVar7 != 0) && ((lVar4 != 0 && lVar5 != 0) && lVar6 != 0)) {
    iVar1 = (*DAT_0040e540)(*param_1);
    iVar2 = (*DAT_0040e458)(*param_1);
    if (iVar1 == 0 && iVar2 == 0) {
      uVar3 = (*DAT_0040e498)(param_1[0x804],*(undefined4 *)(param_1 + 0x805));
      (*DAT_0040e490)(*param_1,"_image_data",0,uVar3,1);
      free((void *)param_1[0x804]);
      param_1[0x804] = 0;
      (*DAT_0040e478)(*param_1,param_1[0x802],*(undefined4 *)(param_1 + 0x803),1);
      (*DAT_0040e4f8)(&DAT_0040e438);
      (*DAT_0040e4e0)(&DAT_0040e430);
      (*DAT_0040e4f0)(&DAT_0040e438);
      while( true ) {
        iVar1 = (*DAT_0040e450)();
        if ((iVar1 < 1) || (DAT_0040e418 != 0)) break;
        (*DAT_0040e528)(0);
      }
    }
  }
  FUN_00406ea0(param_1);
  (*DAT_0040e4f0)(&DAT_0040e448);
  (*DAT_0040e4f8)(&DAT_0040e438);
  (*DAT_0040e4e0)(&DAT_0040e430);
  (*DAT_0040e4f0)(&DAT_0040e438);
  (*DAT_0040e518)();
  (*DAT_0040e4f8)(&DAT_0040e420);
  (*DAT_0040e4e0)(&DAT_0040e428);
                    /* WARNING: Could not recover jumptable at 0x00407257. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_0040e4f0)(&DAT_0040e420);
  return;
}


// Function: FUN_00407280

void FUN_00407280(undefined8 param_1,undefined8 param_2)

{
  FUN_00406dc0(param_1,1,param_2,FUN_00406690);
  return;
}


// Function: FUN_004072a0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_004072a0(undefined8 param_1,undefined8 param_2)

{
  undefined8 uVar1;
  
  DAT_0040e540 = dlsym(param_1,"Tcl_Init");
  if (DAT_0040e540 == 0) {
    FUN_00403400("Cannot dlsym for Tcl_Init\n");
    uVar1 = 0xffffffff;
  }
  else {
    DAT_0040e538 = dlsym(param_1,"Tcl_CreateInterp");
    if (DAT_0040e538 == 0) {
      FUN_00403400("Cannot dlsym for Tcl_CreateInterp\n");
      uVar1 = 0xffffffff;
    }
    else {
      DAT_0040e530 = dlsym(param_1,"Tcl_FindExecutable");
      if (DAT_0040e530 == 0) {
        FUN_00403400("Cannot dlsym for Tcl_FindExecutable\n");
        uVar1 = 0xffffffff;
      }
      else {
        DAT_0040e528 = dlsym(param_1,"Tcl_DoOneEvent");
        if (DAT_0040e528 == 0) {
          FUN_00403400("Cannot dlsym for Tcl_DoOneEvent\n");
          uVar1 = 0xffffffff;
        }
        else {
          DAT_0040e520 = dlsym(param_1,"Tcl_Finalize");
          if (DAT_0040e520 == 0) {
            FUN_00403400("Cannot dlsym for Tcl_Finalize\n");
            uVar1 = 0xffffffff;
          }
          else {
            DAT_0040e518 = dlsym(param_1,"Tcl_FinalizeThread");
            if (DAT_0040e518 == 0) {
              FUN_00403400("Cannot dlsym for Tcl_FinalizeThread\n");
              uVar1 = 0xffffffff;
            }
            else {
              DAT_0040e510 = dlsym(param_1,"Tcl_DeleteInterp");
              if (DAT_0040e510 == 0) {
                FUN_00403400("Cannot dlsym for Tcl_DeleteInterp\n");
                uVar1 = 0xffffffff;
              }
              else {
                DAT_0040e508 = dlsym(param_1,"Tcl_CreateThread");
                if (DAT_0040e508 == 0) {
                  FUN_00403400("Cannot dlsym for Tcl_CreateThread\n");
                  uVar1 = 0xffffffff;
                }
                else {
                  DAT_0040e500 = dlsym(param_1,"Tcl_GetCurrentThread");
                  if (DAT_0040e500 == 0) {
                    FUN_00403400("Cannot dlsym for Tcl_GetCurrentThread\n");
                    uVar1 = 0xffffffff;
                  }
                  else {
                    DAT_0040e4f8 = dlsym(param_1,"Tcl_MutexLock");
                    if (DAT_0040e4f8 == 0) {
                      FUN_00403400("Cannot dlsym for Tcl_MutexLock\n");
                      uVar1 = 0xffffffff;
                    }
                    else {
                      DAT_0040e4f0 = dlsym(param_1,"Tcl_MutexUnlock");
                      if (DAT_0040e4f0 == 0) {
                        FUN_00403400("Cannot dlsym for Tcl_MutexUnlock\n");
                        uVar1 = 0xffffffff;
                      }
                      else {
                        DAT_0040e4e8 = dlsym(param_1,"Tcl_ConditionFinalize");
                        if (DAT_0040e4e8 == 0) {
                          FUN_00403400("Cannot dlsym for Tcl_ConditionFinalize\n");
                          uVar1 = 0xffffffff;
                        }
                        else {
                          DAT_0040e4e0 = dlsym(param_1,"Tcl_ConditionNotify");
                          if (DAT_0040e4e0 == 0) {
                            FUN_00403400("Cannot dlsym for Tcl_ConditionNotify\n");
                            uVar1 = 0xffffffff;
                          }
                          else {
                            DAT_0040e4d8 = dlsym(param_1,"Tcl_ConditionWait");
                            if (DAT_0040e4d8 == 0) {
                              FUN_00403400("Cannot dlsym for Tcl_ConditionWait\n");
                              uVar1 = 0xffffffff;
                            }
                            else {
                              DAT_0040e4d0 = dlsym(param_1,"Tcl_ThreadQueueEvent");
                              if (DAT_0040e4d0 == 0) {
                                FUN_00403400("Cannot dlsym for Tcl_ThreadQueueEvent\n");
                                uVar1 = 0xffffffff;
                              }
                              else {
                                DAT_0040e4c8 = dlsym(param_1,"Tcl_ThreadAlert");
                                if (DAT_0040e4c8 == 0) {
                                  FUN_00403400("Cannot dlsym for Tcl_ThreadAlert\n");
                                  uVar1 = 0xffffffff;
                                }
                                else {
                                  _DAT_0040e4c0 = dlsym(param_1,"Tcl_GetVar2");
                                  if (_DAT_0040e4c0 == 0) {
                                    FUN_00403400("Cannot dlsym for Tcl_GetVar2\n");
                                    uVar1 = 0xffffffff;
                                  }
                                  else {
                                    DAT_0040e4b8 = dlsym(param_1,"Tcl_SetVar2");
                                    if (DAT_0040e4b8 == 0) {
                                      FUN_00403400("Cannot dlsym for Tcl_SetVar2\n");
                                      uVar1 = 0xffffffff;
                                    }
                                    else {
                                      DAT_0040e4b0 = dlsym(param_1,"Tcl_CreateObjCommand");
                                      if (DAT_0040e4b0 == 0) {
                                        FUN_00403400("Cannot dlsym for Tcl_CreateObjCommand\n");
                                        uVar1 = 0xffffffff;
                                      }
                                      else {
                                        DAT_0040e4a8 = dlsym(param_1,"Tcl_GetString");
                                        if (DAT_0040e4a8 == 0) {
                                          FUN_00403400("Cannot dlsym for Tcl_GetString\n");
                                          uVar1 = 0xffffffff;
                                        }
                                        else {
                                          DAT_0040e4a0 = dlsym(param_1,"Tcl_NewStringObj");
                                          if (DAT_0040e4a0 == 0) {
                                            FUN_00403400("Cannot dlsym for Tcl_NewStringObj\n");
                                            uVar1 = 0xffffffff;
                                          }
                                          else {
                                            DAT_0040e498 = dlsym(param_1,"Tcl_NewByteArrayObj");
                                            if (DAT_0040e498 == 0) {
                                              FUN_00403400("Cannot dlsym for Tcl_NewByteArrayObj\n")
                                              ;
                                              uVar1 = 0xffffffff;
                                            }
                                            else {
                                              DAT_0040e490 = dlsym(param_1,"Tcl_SetVar2Ex");
                                              if (DAT_0040e490 == 0) {
                                                FUN_00403400("Cannot dlsym for Tcl_SetVar2Ex\n");
                                                uVar1 = 0xffffffff;
                                              }
                                              else {
                                                _DAT_0040e488 = dlsym(param_1,"Tcl_GetObjResult");
                                                if (_DAT_0040e488 == 0) {
                                                  FUN_00403400("Cannot dlsym for Tcl_GetObjResult\n"
                                                              );
                                                  uVar1 = 0xffffffff;
                                                }
                                                else {
                                                  DAT_0040e480 = dlsym(param_1,"Tcl_EvalFile");
                                                  if (DAT_0040e480 == 0) {
                                                    FUN_00403400("Cannot dlsym for Tcl_EvalFile\n");
                                                    uVar1 = 0xffffffff;
                                                  }
                                                  else {
                                                    DAT_0040e478 = dlsym(param_1,"Tcl_EvalEx");
                                                    if (DAT_0040e478 == 0) {
                                                      FUN_00403400("Cannot dlsym for Tcl_EvalEx\n");
                                                      uVar1 = 0xffffffff;
                                                    }
                                                    else {
                                                      DAT_0040e470 = dlsym(param_1,"Tcl_EvalObjv");
                                                      if (DAT_0040e470 == 0) {
                                                        FUN_00403400(
                                                  "Cannot dlsym for Tcl_EvalObjv\n");
                                                  uVar1 = 0xffffffff;
                                                  }
                                                  else {
                                                    DAT_0040e468 = dlsym(param_1,"Tcl_Alloc");
                                                    if (DAT_0040e468 == 0) {
                                                      FUN_00403400("Cannot dlsym for Tcl_Alloc\n");
                                                      uVar1 = 0xffffffff;
                                                    }
                                                    else {
                                                      DAT_0040e460 = dlsym(param_1,"Tcl_Free");
                                                      if (DAT_0040e460 == 0) {
                                                        FUN_00403400("Cannot dlsym for Tcl_Free\n");
                                                        uVar1 = 0xffffffff;
                                                      }
                                                      else {
                                                        DAT_0040e458 = dlsym(param_2,"Tk_Init");
                                                        if (DAT_0040e458 == 0) {
                                                          FUN_00403400("Cannot dlsym for Tk_Init\n")
                                                          ;
                                                          uVar1 = 0xffffffff;
                                                        }
                                                        else {
                                                          DAT_0040e450 = dlsym(param_2,
                                                  "Tk_GetNumMainWindows");
                                                  if (DAT_0040e450 == 0) {
                                                    FUN_00403400(
                                                  "Cannot dlsym for Tk_GetNumMainWindows\n");
                                                  uVar1 = 0xffffffff;
                                                  }
                                                  else {
                                                    uVar1 = 0;
                                                  }
                                                  }
                                                  }
                                                  }
                                                  }
                                                  }
                                                  }
                                                }
                                              }
                                            }
                                          }
                                        }
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  return uVar1;
}


// Function: FUN_00407890

void FUN_00407890(void)

{
  return;
}


// Function: FUN_004078a0

void FUN_004078a0(int param_1)

{
  kill(DAT_0040e550,param_1);
  return;
}


// Function: FUN_004078b0

char * FUN_004078b0(char *param_1,char *param_2,char *param_3)

{
  size_t sVar1;
  size_t sVar2;
  char *__dest;
  char *__dest_00;
  long lVar3;
  size_t local_40;
  
  if (param_1 == (char *)0x0) {
    local_40 = 0;
    lVar3 = 1;
  }
  else {
    local_40 = strlen(param_1);
    lVar3 = local_40 + 1;
  }
  sVar1 = 0;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    lVar3 = lVar3 + sVar1;
  }
  sVar2 = 0;
  if (param_3 != (char *)0x0) {
    sVar2 = strlen(param_3);
  }
  __dest = malloc(sVar2 + lVar3);
  if (__dest != (char *)0x0) {
    *__dest = '\0';
    if ((local_40 == 0) || (__dest_00 = stpcpy(__dest,param_1), sVar1 == 0)) {
      if (sVar2 == 0) {
        return __dest;
      }
    }
    else {
      if (sVar2 == 0) {
        return __dest;
      }
      strcpy(__dest_00,param_2);
    }
    strcat(__dest,param_3);
    return __dest;
  }
  return (char *)0x0;
}


// Function: FUN_00407990

int FUN_00407990(undefined8 param_1)

{
  int iVar1;
  char *pcVar2;
  char *pcVar3;
  
  pcVar2 = getenv("LD_LIBRARY_PATH");
  pcVar3 = (char *)0x0;
  if (pcVar2 != (char *)0x0) {
    if (*pcVar2 == '\0') {
      pcVar3 = (char *)0x0;
    }
    else {
      pcVar3 = (char *)__strdup(pcVar2);
      if (pcVar3 != (char *)0x0) {
        setenv("LD_LIBRARY_PATH_ORIG",pcVar3,1);
      }
    }
  }
  pcVar3 = (char *)FUN_004078b0(param_1,&DAT_0040976b,pcVar3);
  iVar1 = setenv("LD_LIBRARY_PATH",pcVar3,1);
  free(pcVar3);
  return iVar1;
}


// Function: FUN_00407a20

undefined8 FUN_00407a20(char *param_1)

{
  char *pcVar1;
  undefined8 uVar2;
  
  pcVar1 = getenv(param_1);
  if ((pcVar1 != (char *)0x0) && (*pcVar1 != '\0')) {
    uVar2 = __strdup(pcVar1);
    return uVar2;
  }
  return 0;
}


// Function: FUN_00407a50

void FUN_00407a50(char *param_1,char *param_2)

{
  setenv(param_1,param_2,1);
  return;
}


// Function: FUN_00407a70

bool FUN_00407a70(char *param_1)

{
  size_t sVar1;
  char *pcVar2;
  
  sVar1 = strlen(param_1);
  if (param_1[sVar1 - 1] != '/') {
    (param_1 + sVar1)[0] = '/';
    (param_1 + sVar1)[1] = '\0';
    sVar1 = sVar1 + 1;
  }
  builtin_strncpy(param_1 + sVar1,"_MEIXXXXXX",0xb);
  pcVar2 = mkdtemp(param_1);
  return pcVar2 != (char *)0x0;
}


// Function: FUN_00407ac0

ulong FUN_00407ac0(char *param_1,char *param_2)

{
  int iVar1;
  ulong uVar2;
  undefined **ppuVar3;
  char *pcVar4;
  
  if (param_2 == (char *)0x0) {
    ppuVar3 = &PTR_s_TMPDIR_0040b0a0;
    pcVar4 = "TMPDIR";
    do {
      pcVar4 = getenv(pcVar4);
      if (((pcVar4 != (char *)0x0) && (*pcVar4 != '\0')) &&
         (pcVar4 = (char *)__strdup(pcVar4), pcVar4 != (char *)0x0)) {
        strcpy(param_1,pcVar4);
        iVar1 = FUN_00407a70(param_1);
        if (iVar1 != 0) {
          return 1;
        }
      }
      pcVar4 = ppuVar3[1];
      ppuVar3 = ppuVar3 + 1;
    } while (pcVar4 != (char *)0x0);
    ppuVar3 = &PTR_DAT_0040b080;
    pcVar4 = "/tmp";
    do {
      strcpy(param_1,pcVar4);
      uVar2 = FUN_00407a70(param_1);
      if ((int)uVar2 != 0) {
        return 1;
      }
      pcVar4 = ppuVar3[1];
      ppuVar3 = ppuVar3 + 1;
    } while (pcVar4 != (char *)0x0);
  }
  else {
    strcpy(param_1,param_2);
    iVar1 = FUN_00407a70(param_1);
    uVar2 = (ulong)(iVar1 != 0);
  }
  return uVar2;
}


// Function: FUN_00407b80

void FUN_00407b80(char *param_1)

{
  int iVar1;
  size_t sVar2;
  DIR *__dirp;
  dirent *pdVar3;
  int iVar4;
  stat sStack_10b8;
  char local_1028 [4112];
  
  strncpy(local_1028,param_1,0x1000);
  sVar2 = strlen(local_1028);
  iVar4 = (int)sVar2;
  if (local_1028[iVar4 + -1] != '/') {
    iVar4 = iVar4 + 1;
    __memcpy_chk(local_1028 + sVar2,&DAT_0040af43,2,0x1001 - sVar2);
  }
  __dirp = opendir(param_1);
  if (__dirp != (DIR *)0x0) {
    pdVar3 = readdir(__dirp);
    if (pdVar3 != (dirent *)0x0) {
LAB_00407c7d:
      do {
        if (pdVar3->d_name[0] == '.') {
          if (pdVar3->d_name[1] != '\0') {
            if ((pdVar3->d_name[1] != '.') || (pdVar3->d_name[2] != '\0')) goto LAB_00407c18;
            pdVar3 = readdir(__dirp);
            if (pdVar3 == (dirent *)0x0) break;
            goto LAB_00407c7d;
          }
        }
        else {
LAB_00407c18:
          local_1028[iVar4] = '\0';
          __strcat_chk(local_1028,pdVar3->d_name,0x1001);
          iVar1 = __lxstat(1,local_1028,&sStack_10b8);
          if (iVar1 == 0) {
            if ((sStack_10b8.st_mode & 0xf000) == 0x4000) {
              FUN_00407b80();
            }
            else {
              unlink(local_1028);
            }
          }
        }
        pdVar3 = readdir(__dirp);
      } while (pdVar3 != (dirent *)0x0);
    }
    closedir(__dirp);
    rmdir(param_1);
  }
  return;
}


// Function: FUN_00407cd0

undefined8 FUN_00407cd0(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  ulong uVar2;
  char *__s;
  size_t sVar3;
  char acStack_2018 [4096];
  char local_1018 [4096];
  
  iVar1 = snprintf(acStack_2018,0x1000,"%s",param_1);
  if ((iVar1 < 0x1000) && (iVar1 = snprintf(local_1018,0x1000,"%s",param_2), iVar1 < 0x1000)) {
    uVar2 = strlen(acStack_2018);
    __s = strtok(local_1018,"/");
    if (__s == (char *)0x0) {
      return 0;
    }
    do {
      sVar3 = strlen(__s);
      uVar2 = uVar2 + 1 + sVar3;
      if (0xffe < uVar2) {
        return 0xffffffff;
      }
      sVar3 = strlen(acStack_2018);
      (acStack_2018 + sVar3)[0] = '/';
      (acStack_2018 + sVar3)[1] = '\0';
      __strcpy_chk(acStack_2018 + sVar3 + 1,__s,local_1018 + -(long)(acStack_2018 + sVar3 + 1));
      __s = strtok((char *)0x0,"/");
      if (__s == (char *)0x0) {
        return 0;
      }
      iVar1 = FUN_004044f0(acStack_2018);
    } while ((iVar1 != 0) || (iVar1 = FUN_00404820(acStack_2018), -1 < iVar1));
  }
  return 0xffffffff;
}


// Function: FUN_00407df0

FILE * FUN_00407df0(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  FILE *pFVar2;
  char *pcVar3;
  char local_1018 [4104];
  
  iVar1 = __snprintf_chk(local_1018,0x1000,1,0x1000,"%s%c%s",param_1);
  if (0xfff < iVar1) {
    return (FILE *)0x0;
  }
  iVar1 = FUN_004044f0(local_1018);
  if (iVar1 == 1) {
    if (DAT_0040e29c == -1) {
      pcVar3 = getenv("PYINSTALLER_STRICT_UNPACK_MODE");
      if (((pcVar3 == (char *)0x0) || (*pcVar3 == '\0')) ||
         (pcVar3 = (char *)__strdup(pcVar3), pcVar3 == (char *)0x0)) {
        DAT_0040e29c = 0;
      }
      else {
        if ((*pcVar3 != '0') || (pcVar3[1] != '\0')) {
          DAT_0040e29c = 1;
          free(pcVar3);
          goto LAB_00407eff;
        }
        DAT_0040e29c = 0;
        free(pcVar3);
      }
    }
    else if (DAT_0040e29c != 0) {
LAB_00407eff:
      FUN_00403400("ERROR: file already exists but should not: %s\n",local_1018);
      return (FILE *)0x0;
    }
    FUN_00403400("WARNING: file already exists but should not: %s\n",local_1018);
    iVar1 = FUN_00407cd0(param_1,param_2);
  }
  else {
    iVar1 = FUN_00407cd0(param_1,param_2);
  }
  if (iVar1 < 0) {
    return (FILE *)0x0;
  }
  pFVar2 = fopen(local_1018,"wb");
  return pFVar2;
}


// Function: FUN_00407f30

undefined8 FUN_00407f30(char *param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  FILE *__stream;
  FILE *__s;
  size_t sVar2;
  undefined8 uVar3;
  undefined1 auStack_1018 [4096];
  
  __stream = fopen(param_1,"rb");
  __s = (FILE *)FUN_00407df0(param_2,param_3);
  if (__stream != (FILE *)0x0) {
    if (__s != (FILE *)0x0) {
      do {
        while( true ) {
          iVar1 = feof(__stream);
          if (iVar1 != 0) {
            uVar3 = 0;
            goto LAB_00407fef;
          }
          sVar2 = fread(auStack_1018,1,0x1000,__stream);
          if (sVar2 != 0) break;
          iVar1 = ferror(__stream);
          if (iVar1 != 0) {
            uVar3 = 0xffffffff;
            clearerr(__stream);
            goto LAB_00407fef;
          }
        }
        sVar2 = fwrite(auStack_1018,1,sVar2,__s);
      } while ((sVar2 != 0) && (iVar1 = ferror(__s), iVar1 == 0));
      uVar3 = 0xffffffff;
      clearerr(__s);
LAB_00407fef:
      iVar1 = fileno(__s);
      fchmod(iVar1,0x1c0);
      fclose(__stream);
      goto LAB_0040800b;
    }
    if (__stream != (FILE *)0x0) {
      fclose(__stream);
    }
  }
  uVar3 = 0xffffffff;
  if (__s == (FILE *)0x0) {
    return 0xffffffff;
  }
LAB_0040800b:
  fclose(__s);
  return uVar3;
}


// Function: FUN_00408050

void FUN_00408050(undefined8 param_1)

{
  dlopen(param_1,0x102);
  return;
}


// Function: FUN_00408070

void FUN_00408070(long param_1)

{
  if (*(char *)(param_1 + 0x3070) != '\0') {
    FUN_00407990(param_1 + 0x3070);
    return;
  }
  FUN_00407990(param_1 + 0x2070);
  return;
}


// Function: FUN_004080a0

int FUN_004080a0(void)

{
  __pid_t _Var1;
  int iVar2;
  char *pcVar3;
  long lVar4;
  char acStack_28 [40];
  
  pcVar3 = getenv("LISTEN_PID");
  if ((pcVar3 != (char *)0x0) && (*pcVar3 != '\0')) {
    lVar4 = __strdup(pcVar3);
    if (lVar4 != 0) {
      _Var1 = getpid();
      __snprintf_chk(acStack_28,0x17,1,0x17,&DAT_0040af53,(long)_Var1);
      iVar2 = setenv("LISTEN_PID",acStack_28,1);
      return iVar2;
    }
  }
  return 0;
}


// Function: FUN_00408110

undefined4 FUN_00408110(void)

{
  return DAT_0040e550;
}


// Function: FUN_00408120

void FUN_00408120(void)

{
  if (DAT_0040e54c == 0) {
    return;
  }
  raise(DAT_0040e548);
  return;
}


// Function: FUN_00408140

undefined8 FUN_00408140(int param_1,long param_2)

{
  void *pvVar1;
  long lVar2;
  undefined8 uVar3;
  int *piVar4;
  char *pcVar5;
  long lVar6;
  ulong uVar7;
  
  pvVar1 = calloc((long)(param_1 + 1),8);
  DAT_0040e554 = 0;
  DAT_0040e558 = pvVar1;
  if (pvVar1 == (void *)0x0) {
    piVar4 = __errno_location();
    pcVar5 = strerror(*piVar4);
    FUN_00403400("LOADER: failed to allocate argv_pyi: %s\n",pcVar5);
    uVar3 = 0xffffffff;
  }
  else {
    uVar7 = 0;
    if (0 < param_1) {
      do {
        lVar2 = __strdup(*(undefined8 *)(param_2 + uVar7 * 8));
        if (lVar2 == 0) {
          piVar4 = __errno_location();
          pcVar5 = strerror(*piVar4);
          FUN_00403400("LOADER: failed to strdup argv[%d]: %s\n",uVar7 & 0xffffffff,pcVar5);
          return 0xffffffff;
        }
        lVar6 = (long)DAT_0040e554;
        uVar7 = uVar7 + 1;
        DAT_0040e554 = DAT_0040e554 + 1;
        *(long *)((long)pvVar1 + lVar6 * 8) = lVar2;
      } while ((long)param_1 != uVar7);
    }
    uVar3 = 0;
  }
  return uVar3;
}


// Function: FUN_00408210

int FUN_00408210(char *param_1,undefined4 param_2,undefined8 param_3)

{
  int iVar1;
  
  iVar1 = FUN_00408140(param_2,param_3);
  if (-1 < iVar1) {
    iVar1 = execvp(param_1,DAT_0040e558);
    return iVar1;
  }
  return -1;
}


// Function: FUN_00408240

uint FUN_00408240(char *param_1,undefined8 param_2,undefined4 param_3,undefined8 param_4)

{
  char *pcVar1;
  char cVar2;
  int iVar3;
  __pid_t _Var4;
  long lVar5;
  uint uVar6;
  int iVar7;
  char **ppcVar8;
  char **ppcVar9;
  code *__handler;
  char **ppcVar10;
  uint local_2c [3];
  
  local_2c[0] = 0;
  iVar3 = FUN_00408140(param_3,param_4);
  ppcVar10 = DAT_0040e558;
  if (iVar3 < 0) {
    if (0 < DAT_0040e554) {
      ppcVar9 = DAT_0040e558 + (ulong)(DAT_0040e554 - 1) + 1;
      ppcVar8 = DAT_0040e558;
      do {
        pcVar1 = *ppcVar8;
        ppcVar8 = ppcVar8 + 1;
        free(pcVar1);
      } while (ppcVar9 != ppcVar8);
    }
  }
  else {
    _Var4 = fork();
    ppcVar10 = DAT_0040e558;
    if (-1 < _Var4) {
      if (_Var4 == 0) {
        FUN_004080a0();
        ppcVar10 = DAT_0040e558;
        iVar3 = execvp(param_1,DAT_0040e558);
        if (iVar3 < 0) {
          if (0 < DAT_0040e554) {
            uVar6 = DAT_0040e554 - 1;
            ppcVar9 = ppcVar10;
            do {
              pcVar1 = *ppcVar9;
              ppcVar9 = ppcVar9 + 1;
              free(pcVar1);
            } while (ppcVar10 + (ulong)uVar6 + 1 != ppcVar9);
          }
          free(ppcVar10);
          DAT_0040e554 = 0;
          DAT_0040e558 = (char **)0x0;
          return 1;
        }
      }
      __handler = FUN_00407890;
      DAT_0040e550 = _Var4;
      lVar5 = FUN_004030e0(param_2,"pyi-bootloader-ignore-signals");
      if (lVar5 == 0) {
        __handler = FUN_004078a0;
      }
      iVar3 = 0;
      do {
        if ((iVar3 != 0x11) && (iVar3 != 0x14)) {
          signal(iVar3,__handler);
        }
        iVar3 = iVar3 + 1;
      } while (iVar3 != 0x41);
      _Var4 = waitpid(DAT_0040e550,(int *)local_2c,0);
      iVar3 = 0;
      do {
        iVar7 = iVar3 + 1;
        signal(iVar3,(__sighandler_t)0x0);
        ppcVar10 = DAT_0040e558;
        iVar3 = iVar7;
      } while (iVar7 != 0x41);
      if (0 < DAT_0040e554) {
        ppcVar9 = DAT_0040e558 + (ulong)(DAT_0040e554 - 1) + 1;
        ppcVar8 = DAT_0040e558;
        do {
          pcVar1 = *ppcVar8;
          ppcVar8 = ppcVar8 + 1;
          free(pcVar1);
        } while (ppcVar8 != ppcVar9);
      }
      free(ppcVar10);
      if (-1 < _Var4) {
        uVar6 = local_2c[0] & 0x7f;
        if (uVar6 == 0) {
          DAT_0040e554 = 0;
          DAT_0040e558 = (char **)0x0;
          return local_2c[0] >> 8 & 0xff;
        }
        cVar2 = (char)((char)uVar6 + '\x01') >> 1;
        DAT_0040e54c = (uint)('\0' < cVar2);
        if ('\0' < cVar2) {
          DAT_0040e548 = uVar6;
        }
      }
      DAT_0040e558 = (char **)0x0;
      DAT_0040e554 = 0;
      return 1;
    }
    if (0 < DAT_0040e554) {
      ppcVar9 = DAT_0040e558 + (ulong)(DAT_0040e554 - 1) + 1;
      ppcVar8 = DAT_0040e558;
      do {
        pcVar1 = *ppcVar8;
        ppcVar8 = ppcVar8 + 1;
        free(pcVar1);
      } while (ppcVar8 != ppcVar9);
    }
  }
  free(ppcVar10);
  DAT_0040e554 = 0;
  DAT_0040e558 = (char **)0x0;
  return 1;
}


// Function: FUN_00408480

undefined8 FUN_00408480(void)

{
  int iVar1;
  void *__ptr;
  void *pvVar2;
  undefined8 uVar3;
  size_t __size;
  
  __ptr = (void *)__strdup();
  iVar1 = DAT_0040e554;
  if (__ptr == (void *)0x0) {
    uVar3 = 0xffffffff;
  }
  else {
    __size = (long)(DAT_0040e554 + 2) * 8;
    pvVar2 = realloc(DAT_0040e558,__size);
    if (pvVar2 == (void *)0x0) {
      free(__ptr);
      uVar3 = 0xffffffff;
    }
    else {
      DAT_0040e554 = iVar1 + 1;
      DAT_0040e558 = pvVar2;
      *(void **)((long)pvVar2 + (__size - 0x10)) = __ptr;
      *(undefined8 *)((long)pvVar2 + (__size - 8)) = 0;
      uVar3 = 0;
    }
  }
  return uVar3;
}


// Function: FUN_00408500

void FUN_00408500(undefined4 *param_1,undefined8 *param_2)

{
  if (param_1 != (undefined4 *)0x0) {
    *param_1 = DAT_0040e554;
  }
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = DAT_0040e558;
  }
  return;
}


// Function: FUN_00408520

void FUN_00408520(void)

{
  undefined8 *puVar1;
  void *__ptr;
  undefined8 *__ptr_00;
  undefined8 *puVar2;
  
  __ptr_00 = DAT_0040e558;
  if (0 < DAT_0040e554) {
    puVar1 = DAT_0040e558 + (ulong)(DAT_0040e554 - 1) + 1;
    puVar2 = DAT_0040e558;
    do {
      __ptr = (void *)*puVar2;
      puVar2 = puVar2 + 1;
      free(__ptr);
    } while (puVar2 != puVar1);
  }
  free(__ptr_00);
  DAT_0040e554 = 0;
  DAT_0040e558 = (undefined8 *)0x0;
  return;
}


// Function: FUN_00408580

long FUN_00408580(FILE *param_1,void *param_2,ulong param_3)

{
  long __off;
  long lVar1;
  int iVar2;
  void *__ptr;
  ulong uVar3;
  ulong uVar4;
  ulong uVar5;
  long lVar6;
  
  __ptr = malloc(0x2000);
  if (((__ptr != (void *)0x0) && (iVar2 = fseeko(param_1,0,2), -1 < iVar2)) &&
     (uVar3 = ftello(param_1), param_3 <= uVar3)) {
    while( true ) {
      uVar5 = 0x2000;
      if (0x1fff < uVar3) {
        uVar5 = uVar3;
      }
      __off = uVar5 - 0x2000;
      uVar3 = uVar3 - __off;
      if (((uVar3 < param_3) || (iVar2 = fseeko(param_1,__off,0), iVar2 < 0)) ||
         (uVar4 = __fread_chk(__ptr,0x2000,1,uVar3,param_1), uVar3 != uVar4)) break;
      lVar1 = (uVar3 - param_3) + 1;
      while (lVar6 = lVar1, lVar6 != 0) {
        iVar2 = memcmp((void *)((long)__ptr + lVar6 + -1),param_2,param_3);
        lVar1 = lVar6 + -1;
        if (iVar2 == 0) {
          lVar6 = (uVar5 - 0x2001) + lVar6;
          goto LAB_0040867b;
        }
      }
      uVar3 = (uVar5 - 0x2001) + param_3;
      if (__off == 0) break;
    }
  }
  lVar6 = 0;
LAB_0040867b:
  free(__ptr);
  return lVar6;
}


// Function: FUN_004086b0

void FUN_004086b0(undefined4 param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  lVar1 = 0;
  _DT_INIT();
  do {
    (*(code *)(&__DT_INIT_ARRAY)[lVar1])(param_1,param_2,param_3);
    lVar1 = lVar1 + 1;
  } while (lVar1 != 1);
  return;
}


// Function: FUN_00408720

void FUN_00408720(void)

{
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

