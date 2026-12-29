
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00104fc8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00104fc8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00104ff8)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fb0)
            (FUN_00101efd,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101190

/* WARNING: Removing unreachable block (ram,0x001011a3) */
/* WARNING: Removing unreachable block (ram,0x001011af) */

void FUN_00101190(void)

{
  return;
}


// Function: FUN_001011c0

/* WARNING: Removing unreachable block (ram,0x001011e4) */
/* WARNING: Removing unreachable block (ram,0x001011f0) */

void FUN_001011c0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_001050c8 == '\0') {
    if (PTR___cxa_finalize_00104fe0 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00105090);
    }
    FUN_00101190();
    DAT_001050c8 = 1;
    return;
  }
  return;
}


// Function: error

void error(uint *param_1,undefined8 param_2)

{
  printf("ERROR: %s (line %d: \"%s\")\n",param_2,(ulong)*param_1,param_1 + 1);
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_00101287

char * FUN_00101287(undefined8 param_1)

{
  char *pcVar1;
  
  pcVar1 = strtok((char *)0x0," ");
  if (pcVar1 != (char *)0x0) {
    return pcVar1;
  }
  error(param_1,"Missing token");
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: FUN_001012da

long FUN_001012da(undefined8 param_1)

{
  int *piVar1;
  char *local_20;
  long local_18;
  char *local_10;
  
  local_10 = (char *)FUN_00101287(param_1);
  local_20 = (char *)0x0;
  piVar1 = __errno_location();
  *piVar1 = 0;
  local_18 = strtol(local_10,&local_20,10);
  if (local_10 == local_20) {
    error(param_1,"Missing immediate value");
  }
  if (*local_20 != '\0') {
    error(param_1,"Bad immediate value");
  }
  return local_18;
}


// Function: FUN_0010136c

undefined8 FUN_0010136c(undefined8 param_1)

{
  int iVar1;
  char *__s;
  size_t sVar2;
  
  __s = (char *)FUN_00101287(param_1);
  sVar2 = strlen(__s);
  if (sVar2 != 2) {
    error(param_1,"Illegal variable: must be 2 characters");
  }
  if (*__s != '$') {
    error(param_1,"Illegal variable: must start with $");
  }
  iVar1 = toupper((int)__s[1]);
  if (iVar1 == 0x44) {
    return 3;
  }
  if (iVar1 < 0x45) {
    if (iVar1 == 0x43) {
      return 2;
    }
    if (iVar1 < 0x44) {
      if (iVar1 == 0x41) {
        return 0;
      }
      if (iVar1 == 0x42) {
        return 1;
      }
    }
  }
  error(param_1,"Illegal variable");
  return 0xffffffff;
}


// Function: FUN_0010143f

undefined8 FUN_0010143f(int *param_1,int *param_2)

{
  ushort *puVar1;
  int iVar2;
  char *pcVar3;
  undefined8 uVar4;
  ushort **ppuVar5;
  size_t sVar6;
  undefined8 local_b0;
  char local_a8 [127];
  undefined1 local_29;
  char *local_28;
  char *local_20;
  
  iVar2 = *param_1;
  *param_1 = iVar2 + 1;
  *param_2 = iVar2;
  local_b0 = param_1;
  pcVar3 = fgets(local_a8,0x7f,stdin);
  if (pcVar3 == (char *)0x0) {
    uVar4 = 0;
  }
  else {
    local_29 = 0;
    while (local_a8[0] != '\0') {
      ppuVar5 = __ctype_b_loc();
      puVar1 = *ppuVar5;
      sVar6 = strlen(local_a8);
      if ((puVar1[local_a8[sVar6 - 1]] & 0x2000) == 0) break;
      sVar6 = strlen(local_a8);
      local_a8[sVar6 - 1] = '\0';
    }
    for (local_20 = local_a8; *local_20 != '\0'; local_20 = local_20 + 1) {
      ppuVar5 = __ctype_b_loc();
      if (((*ppuVar5)[*local_20] & 0x2000) == 0) break;
    }
    strncpy((char *)(local_b0 + 1),local_20,0x7f);
    if (((*local_20 == '\0') || (*local_20 == '#')) || (*local_20 == ';')) {
      param_2[1] = -1;
      uVar4 = 1;
    }
    else {
      local_28 = strtok(local_20," ");
      iVar2 = strcasecmp(local_28,"let");
      if (iVar2 == 0) {
        param_2[1] = 0;
        iVar2 = FUN_0010136c(local_b0);
        param_2[2] = iVar2;
        iVar2 = FUN_001012da(local_b0);
        param_2[3] = iVar2;
      }
      else {
        iVar2 = strcasecmp(local_28,"letv");
        if (iVar2 == 0) {
          param_2[1] = 1;
          iVar2 = FUN_0010136c(local_b0);
          param_2[2] = iVar2;
          iVar2 = FUN_0010136c(local_b0);
          param_2[3] = iVar2;
        }
        else {
          iVar2 = strcasecmp(local_28,"add");
          if (iVar2 == 0) {
            param_2[1] = 2;
            iVar2 = FUN_0010136c(local_b0);
            param_2[2] = iVar2;
            iVar2 = FUN_001012da(local_b0);
            param_2[3] = iVar2;
          }
          else {
            iVar2 = strcasecmp(local_28,"addv");
            if (iVar2 == 0) {
              param_2[1] = 3;
              iVar2 = FUN_0010136c(local_b0);
              param_2[2] = iVar2;
              iVar2 = FUN_0010136c(local_b0);
              param_2[3] = iVar2;
            }
            else {
              iVar2 = strcasecmp(local_28,"sub");
              if (iVar2 == 0) {
                param_2[1] = 4;
                iVar2 = FUN_0010136c(local_b0);
                param_2[2] = iVar2;
                iVar2 = FUN_001012da(local_b0);
                param_2[3] = iVar2;
              }
              else {
                iVar2 = strcasecmp(local_28,"subv");
                if (iVar2 == 0) {
                  param_2[1] = 5;
                  iVar2 = FUN_0010136c(local_b0);
                  param_2[2] = iVar2;
                  iVar2 = FUN_0010136c(local_b0);
                  param_2[3] = iVar2;
                }
                else {
                  iVar2 = strcasecmp(local_28,"mul");
                  if (iVar2 == 0) {
                    param_2[1] = 6;
                    iVar2 = FUN_0010136c(local_b0);
                    param_2[2] = iVar2;
                    iVar2 = FUN_001012da(local_b0);
                    param_2[3] = iVar2;
                  }
                  else {
                    iVar2 = strcasecmp(local_28,"print");
                    if (iVar2 == 0) {
                      param_2[1] = 7;
                      iVar2 = FUN_0010136c(local_b0);
                      param_2[2] = iVar2;
                    }
                    else {
                      iVar2 = strcasecmp(local_28,"printchar");
                      if (iVar2 == 0) {
                        param_2[1] = 8;
                        iVar2 = FUN_0010136c(local_b0);
                        param_2[2] = iVar2;
                      }
                      else {
                        iVar2 = strcasecmp(local_28,"loop");
                        if (iVar2 == 0) {
                          param_2[1] = 9;
                          iVar2 = FUN_0010136c(local_b0);
                          param_2[2] = iVar2;
                        }
                        else {
                          iVar2 = strcasecmp(local_28,"endloop");
                          if (iVar2 == 0) {
                            param_2[1] = 10;
                          }
                          else {
                            iVar2 = strcasecmp(local_28,"if");
                            if (iVar2 == 0) {
                              param_2[1] = 0xb;
                              iVar2 = FUN_0010136c(local_b0);
                              param_2[2] = iVar2;
                            }
                            else {
                              iVar2 = strcasecmp(local_28,"endif");
                              if (iVar2 == 0) {
                                param_2[1] = 0xc;
                              }
                              else {
                                iVar2 = strcasecmp(local_28,"exit");
                                if (iVar2 == 0) {
                                  param_2[1] = 0xd;
                                  iVar2 = FUN_001012da(local_b0);
                                  param_2[2] = iVar2;
                                }
                                else {
                                  error(local_b0,"Unknown command!");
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
      uVar4 = 1;
    }
  }
  return uVar4;
}


// Function: FUN_00101a3c

void FUN_00101a3c(long param_1,int param_2)

{
  uint uVar1;
  void *pvVar2;
  
  while (*(uint *)(param_1 + 0xcc) <= (uint)(*(int *)(param_1 + 200) + param_2)) {
    uVar1 = *(uint *)(param_1 + 0xcc);
    *(int *)(param_1 + 0xcc) = *(int *)(param_1 + 0xcc) * 2;
    if (0x100000 < *(uint *)(param_1 + 0xcc)) {
      error(param_1,"Your code got too long! There\'s a (pretty big) limit!");
    }
    pvVar2 = mremap(*(void **)(param_1 + 0xc0),(ulong)uVar1,(ulong)*(uint *)(param_1 + 0xcc),1);
    *(void **)(param_1 + 0xc0) = pvVar2;
    if (*(long *)(param_1 + 0xc0) == 0) {
      error(param_1,"Failed to remap memory!");
    }
  }
  return;
}


// Function: FUN_00101b1d

void FUN_00101b1d(long param_1,undefined1 param_2)

{
  uint uVar1;
  
  FUN_00101a3c(param_1,1);
  uVar1 = *(uint *)(param_1 + 200);
  *(uint *)(param_1 + 200) = uVar1 + 1;
  *(undefined1 *)(*(long *)(param_1 + 0xc0) + (ulong)uVar1) = param_2;
  return;
}


// Function: FUN_00101b70

void FUN_00101b70(long param_1,undefined2 param_2)

{
  FUN_00101a3c(param_1,2);
  *(undefined2 *)(*(long *)(param_1 + 0xc0) + (ulong)*(uint *)(param_1 + 200)) = param_2;
  *(int *)(param_1 + 200) = *(int *)(param_1 + 200) + 2;
  return;
}


// Function: FUN_00101bce

void FUN_00101bce(long param_1,undefined4 param_2)

{
  FUN_00101a3c(param_1,4);
  *(undefined4 *)(*(long *)(param_1 + 0xc0) + (ulong)*(uint *)(param_1 + 200)) = param_2;
  *(int *)(param_1 + 200) = *(int *)(param_1 + 200) + 4;
  return;
}


// Function: FUN_00101c27

void FUN_00101c27(long param_1,undefined8 param_2)

{
  FUN_00101a3c(param_1,8);
  *(undefined8 *)(*(long *)(param_1 + 0xc0) + (ulong)*(uint *)(param_1 + 200)) = param_2;
  *(int *)(param_1 + 200) = *(int *)(param_1 + 200) + 8;
  return;
}


// Function: FUN_00101c83

undefined8 FUN_00101c83(undefined8 param_1,uint param_2)

{
  if (param_2 == 3) {
    return 3;
  }
  if (param_2 < 4) {
    if (param_2 == 2) {
      return 2;
    }
    if (param_2 < 3) {
      if (param_2 == 0) {
        return 0;
      }
      if (param_2 == 1) {
        return 1;
      }
    }
  }
  error(param_1,"Unknown variable!");
  return 0xffffffff;
}


// Function: FUN_00101cf1

void FUN_00101cf1(undefined8 param_1,undefined4 param_2)

{
  FUN_00101b1d(param_1,0xb8);
  FUN_00101bce(param_1,param_2);
  return;
}


// Function: FUN_00101d25

void FUN_00101d25(undefined8 param_1,undefined4 param_2)

{
  char cVar1;
  
  FUN_00101b1d(param_1,0x4c);
  FUN_00101b1d(param_1,0x89);
  cVar1 = FUN_00101c83(param_1,param_2);
  FUN_00101b1d(param_1,cVar1 << 3 | 0xe7);
  return;
}


// Function: FUN_00101d84

void FUN_00101d84(undefined8 param_1,undefined4 param_2)

{
  FUN_00101b1d(param_1,0xbf);
  FUN_00101bce(param_1,param_2);
  return;
}


// Function: FUN_00101db8

void FUN_00101db8(undefined8 param_1,undefined8 param_2)

{
  FUN_00101b1d(param_1,0x48);
  FUN_00101b1d(param_1,0xbf);
  FUN_00101c27(param_1,param_2);
  return;
}


// Function: FUN_00101e00

void FUN_00101e00(undefined8 param_1,undefined4 param_2)

{
  char cVar1;
  
  FUN_00101b1d(param_1,0x4c);
  FUN_00101b1d(param_1,0x89);
  cVar1 = FUN_00101c83(param_1,param_2);
  FUN_00101b1d(param_1,cVar1 << 3 | 0xe6);
  return;
}


// Function: FUN_00101e5f

void FUN_00101e5f(undefined8 param_1,undefined4 param_2)

{
  FUN_00101b1d(param_1,0xbe);
  FUN_00101bce(param_1,param_2);
  return;
}


// Function: FUN_00101e93

void FUN_00101e93(undefined8 param_1,undefined8 param_2)

{
  FUN_00101b1d(param_1,0x48);
  FUN_00101b1d(param_1,0xb8);
  FUN_00101c27(param_1,param_2);
  FUN_00101b1d(param_1,0xff);
  FUN_00101b1d(param_1,0xd0);
  return;
}


// Function: FUN_00101efd

void FUN_00101efd(void)

{
  byte bVar1;
  char cVar2;
  undefined1 local_108 [4];
  undefined4 local_104;
  uint local_100;
  undefined4 local_fc;
  undefined4 local_f8 [2];
  uint auStack_f0 [31];
  byte local_74;
  byte local_50;
  code *local_38;
  uint local_30;
  undefined4 local_2c;
  int local_1c;
  
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  puts("WELCOME TO RUGDOCTOR! The secure JIT sandbox application!");
  putchar(10);
  puts("GIVE ME YOUR CODE! See README.md for instructions! End with ctrl-d");
  putchar(10);
  puts("GO");
  local_f8[0] = 1;
  local_74 = 0;
  local_50 = 0;
  local_2c = 0x40;
  local_38 = mmap((void *)0x0,0x40,7,0x22,-1,0);
  if (local_38 == (code *)0x0) {
    error(local_f8,"Failed to map memory!");
  }
  memcpy(local_38,&DAT_00103214,3);
  local_30 = 3;
  do {
    cVar2 = FUN_0010143f(local_f8,local_108);
    if (cVar2 == '\0') {
      if (local_50 != 0) {
        error(local_f8,"Unfinished IF statement!");
      }
      if (local_74 != 0) {
        error(local_f8,"Unfinished LOOP statement!");
      }
      FUN_00101b1d(local_f8,0xcc);
      alarm(10);
      puts("Executing your code!");
      puts("------------------------");
                    /* WARNING: Could not recover jumptable at 0x001027fb. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*local_38)(0,0,0,0);
      return;
    }
    switch(local_104) {
    case 0:
      FUN_00101b1d(local_f8,0x41);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | 0xbc);
      FUN_00101bce(local_f8,local_fc);
      break;
    case 1:
      FUN_00101b1d(local_f8,0x4d);
      FUN_00101b1d(local_f8,0x89);
      cVar2 = FUN_00101c83(local_f8,local_fc);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | cVar2 << 3 | 0xe4);
      break;
    case 2:
      FUN_00101b1d(local_f8,0x49);
      FUN_00101b1d(local_f8,0x81);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | 0xc4);
      FUN_00101bce(local_f8,local_fc);
      break;
    case 3:
      FUN_00101b1d(local_f8,0x4d);
      FUN_00101b1d(local_f8,1);
      cVar2 = FUN_00101c83(local_f8,local_fc);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | cVar2 << 3 | 0xe4);
      break;
    case 4:
      FUN_00101b1d(local_f8,0x49);
      FUN_00101b1d(local_f8,0x81);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | 0xec);
      FUN_00101bce(local_f8,local_fc);
      break;
    case 5:
      FUN_00101b1d(local_f8,0x4d);
      FUN_00101b1d(local_f8,0x29);
      cVar2 = FUN_00101c83(local_f8,local_fc);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | cVar2 << 3 | 0xe4);
      break;
    case 6:
      FUN_00101b1d(local_f8,0x4d);
      FUN_00101b1d(local_f8,0x69);
      cVar2 = FUN_00101c83(local_f8,local_100);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | cVar2 << 3 | 0xe4);
      FUN_00101bce(local_f8,local_fc);
      break;
    case 7:
      FUN_00101db8(local_f8,&DAT_00103218);
      FUN_00101e00(local_f8,local_100);
      FUN_00101e93(local_f8,PTR_printf_00104fc0);
      break;
    case 8:
      FUN_00101db8(local_f8,&DAT_0010321c);
      FUN_00101e00(local_f8,local_100);
      FUN_00101e93(local_f8,PTR_printf_00104fc0);
      break;
    case 9:
      if (3 < local_74) {
        error(local_f8,"Too many nested loops!");
      }
      auStack_f0[(long)(int)(uint)local_74 + 0x20] = local_100;
      auStack_f0[(long)(int)(uint)local_74 + 0x24] = local_30;
      local_74 = local_74 + 1;
      break;
    case 10:
      if (local_74 == 0) {
        error(local_f8,"ENDLOOP without LOOP!");
      }
      local_74 = local_74 - 1;
      FUN_00101b1d(local_f8,0x49);
      FUN_00101b1d(local_f8,0xff);
      bVar1 = FUN_00101c83(local_f8,auStack_f0[(long)(int)(uint)local_74 + 0x20]);
      FUN_00101b1d(local_f8,bVar1 | 0xcc);
      local_1c = ((int)(short)auStack_f0[(long)(int)(uint)local_74 + 0x24] - (int)(short)local_30) +
                 -6;
      FUN_00101b1d(local_f8,0xf);
      FUN_00101b1d(local_f8,0x8f);
      FUN_00101bce(local_f8,local_1c);
      break;
    case 0xb:
      if (3 < local_50) {
        error(local_f8,"Too many nested ifs!");
      }
      FUN_00101b1d(local_f8,0x4d);
      FUN_00101b1d(local_f8,0x85);
      cVar2 = FUN_00101c83(local_f8,local_100);
      bVar1 = FUN_00101c83(local_f8,local_100);
      FUN_00101b1d(local_f8,bVar1 | cVar2 << 3 | 0xe4);
      FUN_00101b1d(local_f8,0xf);
      FUN_00101b1d(local_f8,0x84);
      auStack_f0[(long)(int)(uint)local_50 + 0x29] = local_30;
      local_50 = local_50 + 1;
      FUN_00101bce(local_f8,0x5a5a5a5a);
      break;
    case 0xc:
      if (local_50 == 0) {
        error(local_f8,"ENDIF without IF!");
      }
      local_50 = local_50 - 1;
      *(uint *)(local_38 + auStack_f0[(long)(int)(uint)local_50 + 0x29]) =
           ((local_30 & 0xffff) - (auStack_f0[(long)(int)(uint)local_50 + 0x29] & 0xffff)) + -4;
      break;
    case 0xd:
      FUN_00101d84(local_f8,local_100);
      FUN_00101e93(local_f8,PTR_exit_00104fd0);
      break;
    case 0xffffffff:
      break;
    default:
      error(local_f8,"Unknown command!");
    }
  } while( true );
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

