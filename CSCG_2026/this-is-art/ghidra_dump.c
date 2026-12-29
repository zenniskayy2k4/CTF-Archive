
// Function: _FINI_1

void _FINI_1(void)

{
  __cxa_finalize(&PTR_LOOP_00101bf0);
  return;
}


// Function: FUN_00100920

void FUN_00100920(void)

{
  return;
}


// Function: FUN_00100940

void FUN_00100940(code *UNRECOVERED_JUMPTABLE)

{
  if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00100945. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)();
    return;
  }
  return;
}


// Function: FUN_00100950

void FUN_00100950(undefined8 param_1)

{
  __cxa_atexit(FUN_00100940,param_1,&PTR_LOOP_00101bf0);
  return;
}


// Function: FUN_00100970

void FUN_00100970(void)

{
  __register_atfork();
  return;
}


// Function: Java_ch_fossilized_NativeCall_setValue

uint Java_ch_fossilized_NativeCall_setValue
               (undefined8 param_1,undefined8 param_2,uint param_3,undefined4 param_4,
               undefined4 param_5,undefined4 param_6)

{
  undefined8 *puVar1;
  undefined *puVar2;
  uint uVar3;
  long lVar4;
  
  puVar2 = PTR_params_00101db8;
  uVar3 = 0xffffffff;
  if (param_3 < 4) {
    lVar4 = (ulong)param_3 * 0x10;
    puVar1 = (undefined8 *)(PTR_params_00101db8 + lVar4);
    *puVar1 = 0;
    puVar1[1] = 0;
    *(undefined4 *)(puVar2 + lVar4) = param_4;
    *(undefined4 *)(puVar2 + lVar4 + 4) = param_5;
    *(undefined4 *)(puVar2 + lVar4 + 8) = param_6;
    *(undefined4 *)(puVar2 + lVar4 + 0xc) = 0;
    uVar3 = param_3;
  }
  return uVar3;
}


// Function: Java_ch_fossilized_NativeCall_setMemory

uint Java_ch_fossilized_NativeCall_setMemory
               (long *param_1,undefined8 param_2,uint param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  undefined *puVar2;
  int iVar3;
  uint uVar4;
  void *__src;
  void *__dest;
  long lVar5;
  size_t __size;
  long in_FS_OFFSET;
  undefined1 local_39;
  long local_38;
  
  puVar2 = PTR_params_00101db8;
  local_38 = *(long *)(in_FS_OFFSET + 0x28);
  uVar4 = 0xffffffff;
  if (param_3 < 4) {
    lVar5 = (ulong)param_3 * 0x10;
    puVar1 = (undefined8 *)(PTR_params_00101db8 + lVar5);
    *puVar1 = 0;
    puVar1[1] = 0;
    iVar3 = (**(code **)(*param_1 + 0x558))(param_1,param_4);
    __src = (void *)(**(code **)(*param_1 + 0x5c0))(param_1,param_4,&local_39);
    __size = (size_t)iVar3;
    __dest = malloc(__size);
    *(void **)(puVar2 + lVar5 + 8) = __dest;
    memcpy(__dest,__src,__size);
    *(size_t *)(puVar2 + lVar5) = __size;
    uVar4 = param_3;
  }
  if (*(long *)(in_FS_OFFSET + 0x28) == local_38) {
    return uVar4;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: Java_ch_fossilized_NativeCall_getValue

long Java_ch_fossilized_NativeCall_getValue(long *param_1,undefined8 param_2,uint param_3)

{
  undefined4 *puVar1;
  long lVar2;
  long in_FS_OFFSET;
  undefined4 local_28;
  undefined4 uStack_24;
  undefined4 uStack_20;
  undefined4 uStack_1c;
  long local_18;
  
  local_18 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_3 < 4) {
    puVar1 = (undefined4 *)(PTR_params_00101db8 + (ulong)param_3 * 0x10);
    local_28 = *puVar1;
    uStack_24 = puVar1[1];
    uStack_20 = puVar1[2];
    uStack_1c = puVar1[3];
    lVar2 = (**(code **)(*param_1 + 0x598))(param_1,4);
    if (lVar2 != 0) {
      (**(code **)(*param_1 + 0x698))(param_1,lVar2,0,4,&local_28);
    }
  }
  else {
    lVar2 = 0;
  }
  if (*(long *)(in_FS_OFFSET + 0x28) == local_18) {
    return lVar2;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: Java_ch_fossilized_NativeCall_process

undefined8 Java_ch_fossilized_NativeCall_process(undefined8 param_1,undefined8 param_2,int param_3)

{
  undefined8 *puVar1;
  undefined *puVar2;
  
  if (param_3 == 2) {
    if (*PTR_cmd_2_called_00101dc8 == '\0') {
      *PTR_cmd_2_called_00101dc8 = 1;
      puVar2 = PTR_params_00101db8;
      puVar1 = (undefined8 *)(PTR_params_00101db8 + 0x28);
      *(undefined4 *)(PTR_params_00101db8 + 0x30) = *(undefined4 *)*puVar1;
      *(undefined4 *)(puVar2 + 0x34) = ((undefined4 *)*puVar1)[1];
      return 0;
    }
  }
  else if ((param_3 == 1) && (*PTR_cmd_1_called_00101dc0 == '\0')) {
    *PTR_cmd_1_called_00101dc0 = 1;
    puVar2 = PTR_params_00101db8;
    **(undefined4 **)(PTR_params_00101db8 + 8) = *(undefined4 *)(PTR_params_00101db8 + 0x10);
    *(undefined4 *)(*(long *)(puVar2 + 8) + 4) = *(undefined4 *)(puVar2 + 0x14);
    return 0;
  }
  return 0xffffffff;
}


// Function: FUN_00100b80

void FUN_00100b80(void)

{
  (*(code *)PTR_00101de0)();
  return;
}

