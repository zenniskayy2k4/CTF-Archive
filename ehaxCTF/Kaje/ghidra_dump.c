
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103fe8)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f98)();
  return;
}


// Function: main

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 main(void)

{
  undefined8 uVar1;
  long in_FS_OFFSET;
  ulong local_58;
  ulong uStack_50;
  ulong local_48;
  ulong uStack_40;
  ulong local_38;
  ulong uStack_30;
  ulong local_28;
  ulong uStack_20;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  uVar1 = gen_entropy();
  gen_keystream(&local_58,uVar1);
  local_38 = _DAT_00102030 ^ local_58;
  uStack_30 = _UNK_00102038 ^ uStack_50;
  local_28 = _DAT_00102040 ^ local_48;
  uStack_20 = _UNK_00102048 ^ uStack_40;
  puts((char *)&local_38);
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011e3) */
/* WARNING: Removing unreachable block (ram,0x001011ef) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101224) */
/* WARNING: Removing unreachable block (ram,0x00101230) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: gen_entropy

ulong gen_entropy(void)

{
  int iVar1;
  FILE *__stream;
  char *pcVar2;
  ulong uVar3;
  long in_FS_OFFSET;
  char acStack_238 [520];
  long local_30;
  
  uVar3 = 0xcd9aadd8d9c9a989;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = access("/.dockerenv",0);
  if (iVar1 != 0) {
    uVar3 = 0x1337133713371337;
  }
  __stream = fopen("/proc/self/mountinfo","r");
  if (__stream != (FILE *)0x0) {
    do {
      pcVar2 = fgets(acStack_238,0x200,__stream);
      if (pcVar2 == (char *)0x0) goto LAB_0010132d;
      pcVar2 = strstr(acStack_238,"overlay");
    } while (pcVar2 == (char *)0x0);
    uVar3 = uVar3 ^ 0xabcdef1234567890;
LAB_0010132d:
    fclose(__stream);
  }
  uVar3 = (uVar3 >> 0x21 ^ uVar3) * -0xae502812aa7333;
  uVar3 = (uVar3 ^ uVar3 >> 0x21) * -0x3b314601e57a13ad;
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3 ^ uVar3 >> 0x21;
}


// Function: gen_keystream

void gen_keystream(long param_1,ulong param_2)

{
  long lVar1;
  ulong uVar2;
  
  lVar1 = 0;
  do {
    uVar2 = (param_2 + lVar1 >> 0x21 ^ param_2 + lVar1) * -0xae502812aa7333;
    param_2 = (uVar2 ^ uVar2 >> 0x21) * -0x3b314601e57a13ad;
    param_2 = param_2 ^ param_2 >> 0x21;
    *(char *)(param_1 + lVar1) = (char)param_2;
    lVar1 = lVar1 + 1;
  } while (lVar1 != 0x20);
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}

