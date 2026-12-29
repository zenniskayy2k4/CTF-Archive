
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f78)();
  return;
}


// Function: FUN_001010e0

undefined8 FUN_001010e0(void)

{
  long in_FS_OFFSET;
  long in_stack_00000108;
  
  perror("fopen");
  if (in_stack_00000108 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 1;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00101100

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_00101100(void)

{
  byte bVar1;
  int iVar2;
  undefined8 uVar3;
  FILE *__stream;
  byte *pbVar4;
  long in_FS_OFFSET;
  double dVar5;
  byte local_138 [264];
  long local_30;
  
  pbVar4 = local_138;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  FUN_00101310();
  iVar2 = FUN_00101630(local_138);
  if (0 < iVar2) {
    dVar5 = (double)(iVar2 * 0xac44) * _DAT_00102088;
    __stream = fopen("out.wav","wb");
    if (__stream == (FILE *)0x0) {
      perror("fopen");
      uVar3 = 1;
      goto LAB_001011dc;
    }
    FUN_001013d0(__stream,(int)dVar5);
    do {
      bVar1 = *pbVar4;
      pbVar4 = pbVar4 + 1;
      FUN_00101590((double)(byte)((bVar1 ^ 0xa5) + 0x11) * _DAT_00102060 + _DAT_00102068,__stream);
    } while (local_138 + iVar2 != pbVar4);
    fclose(__stream);
    puts(&DAT_00102020);
  }
  uVar3 = 0;
LAB_001011dc:
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_00101100,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101240

/* WARNING: Removing unreachable block (ram,0x00101253) */
/* WARNING: Removing unreachable block (ram,0x0010125f) */

void FUN_00101240(void)

{
  return;
}


// Function: FUN_00101270

/* WARNING: Removing unreachable block (ram,0x00101294) */
/* WARNING: Removing unreachable block (ram,0x001012a0) */

void FUN_00101270(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104018 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00103ff8)(PTR_LOOP_00104008);
    }
    FUN_00101240();
    DAT_00104018 = 1;
    return;
  }
  return;
}


// Function: FUN_00101310

void FUN_00101310(void)

{
  long lVar1;
  int iVar2;
  long in_FS_OFFSET;
  timespec local_38;
  timespec local_28;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  lVar1 = ptrace(PTRACE_TRACEME,0,0,0);
  if (lVar1 != -1) {
    clock_gettime(1,&local_38);
    iVar2 = 8000000;
    do {
      iVar2 = iVar2 + -1;
    } while (iVar2 != 0);
    clock_gettime(1,&local_28);
    if (((local_28.tv_sec - local_38.tv_sec) * 1000000000 + local_28.tv_nsec) - local_38.tv_nsec <
        0x8f0d181) {
      if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
        return;
      }
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
  }
                    /* WARNING: Subroutine does not return */
  _exit(1);
}


// Function: FUN_001013d0

/* WARNING: Type propagation algorithm not settling */

void FUN_001013d0(FILE *param_1,int param_2)

{
  long in_FS_OFFSET;
  undefined2 local_28;
  undefined2 local_26;
  undefined2 local_24;
  undefined2 local_22;
  undefined4 local_20;
  int local_1c;
  int local_18 [2];
  long local_10;
  
  local_1c = param_2 * 2 + 0x24;
  local_18[0] = param_2 * 2;
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_26 = 1;
  local_24 = 2;
  local_22 = 0x10;
  local_20 = 0x15888;
  local_28 = 1;
  fwrite(&DAT_00102004,1,4,param_1);
  fwrite(&local_1c,4,1,param_1);
  fwrite("WAVEfmt ",1,8,param_1);
  local_18[1] = 0x10;
  fwrite(local_18 + 1,4,1,param_1);
  fwrite(&local_28,2,1,param_1);
  fwrite(&local_26,2,1,param_1);
  fwrite(&DAT_0010205c,4,1,param_1);
  fwrite(&local_20,4,1,param_1);
  fwrite(&local_24,2,1,param_1);
  fwrite(&local_22,2,1,param_1);
  fwrite(&DAT_00102012,1,4,param_1);
  fwrite(local_18,4,1,param_1);
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00101560

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double FUN_00101560(byte param_1)

{
  return (double)(byte)((param_1 ^ 0xa5) + 0x11) * _DAT_00102060 + _DAT_00102068;
}


// Function: FUN_00101590

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00101590(double param_1,FILE *param_2)

{
  int iVar1;
  long in_FS_OFFSET;
  double dVar2;
  undefined2 local_22;
  long local_20;
  
  iVar1 = 0;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  param_1 = param_1 * _DAT_00102070;
  do {
    dVar2 = (double)iVar1;
    iVar1 = iVar1 + 1;
    dVar2 = sin((dVar2 / _DAT_00102078) * param_1);
    local_22 = (undefined2)(int)(dVar2 * _DAT_00102080);
    fwrite(&local_22,2,1,param_2);
  } while (iVar1 != 0x14ac);
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00101630

int FUN_00101630(long param_1)

{
  int iVar1;
  long lVar2;
  int iVar3;
  
  iVar3 = 0;
  puts("Type your melody (ENTER = save):");
  while( true ) {
    iVar1 = getc(stdin);
    if ((iVar1 == -1) || (iVar1 == 10)) break;
    if (iVar3 != 0xff) {
      lVar2 = (long)iVar3;
      iVar3 = iVar3 + 1;
      *(char *)(param_1 + lVar2) = (char)iVar1;
    }
  }
  *(undefined1 *)(param_1 + iVar3) = 0;
  return iVar3;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

