
// Function: __pfx_init_module

/* WARNING: Function: __fentry__ replaced with injection: fentry */
/* WARNING: Function: __x86_return_thunk replaced with injection: x86_return_thunk */
/* WARNING: Removing unreachable block (ram,0x00100758) */

undefined8 __pfx_init_module(void)

{
  __register_binfmt(&encfile_fmt,1);
  _printk(&DAT_00100540);
  return 0;
}


// Function: encfile_start

/* WARNING: Function: __fentry__ replaced with injection: fentry */
/* WARNING: Function: __x86_return_thunk replaced with injection: x86_return_thunk */
/* WARNING: Removing unreachable block (ram,0x00100758) */
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

int encfile_start(void)

{
  __register_binfmt(&encfile_fmt,1);
  _printk(&DAT_00100540);
  return 0;
}


// Function: __pfx_cleanup_module

void __pfx_cleanup_module(void)

{
  unregister_binfmt(&encfile_fmt);
  _printk(&DAT_00100570);
  return;
}


// Function: encfile_end

/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void encfile_end(void)

{
  unregister_binfmt(&encfile_fmt);
  _printk(&DAT_00100570);
  return;
}


// Function: __pfx_load_encfile_binary

/* WARNING: Function: __fentry__ replaced with injection: fentry */
/* WARNING: Function: __x86_return_thunk replaced with injection: x86_return_thunk */
/* WARNING: Removing unreachable block (ram,0x001000f0) */

int __pfx_load_encfile_binary(long param_1)

{
  byte bVar1;
  ulong *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  char *__s1;
  ulong uVar6;
  long lVar7;
  uint uVar8;
  long lVar9;
  ulong uVar10;
  undefined8 uVar11;
  ulong uVar12;
  undefined8 *puVar13;
  long in_GS_OFFSET;
  byte abStack_147 [15];
  undefined8 auStack_138 [32];
  long lStack_38;
  
  lStack_38 = *(long *)(&__ref_stack_chk_guard + in_GS_OFFSET);
  puVar13 = auStack_138;
  for (lVar7 = 0x20; lVar7 != 0; lVar7 = lVar7 + -1) {
    *puVar13 = 0;
    puVar13 = puVar13 + 1;
  }
  abStack_147[0] = 0x42;
  abStack_147[1] = 0x53;
  abStack_147[2] = 0x49;
  abStack_147[3] = 0x44;
  abStack_147[4] = 0x45;
  abStack_147[5] = 0x53;
  abStack_147[6] = 0x5f;
  abStack_147[7] = 0x53;
  abStack_147[8] = 0x46;
  abStack_147[9] = 0x5f;
  abStack_147[10] = 0x32;
  abStack_147[0xb] = 0x30;
  abStack_147[0xc] = 0x32;
  abStack_147[0xd] = 0x36;
  abStack_147[0xe] = 0;
  __s1 = strrchr(*(char **)(param_1 + 0x60),0x2e);
  if ((__s1 == (char *)0x0) || (iVar3 = strcmp(__s1,(char *)0x100597), iVar3 != 0)) {
    iVar3 = -8;
  }
  else {
    iVar3 = begin_new_exec(param_1);
    if (iVar3 == 0) {
      puVar2 = *(ulong **)(&const_current_task + in_GS_OFFSET);
      *(undefined4 *)(puVar2 + 0x150) = 0;
      lVar7 = generic_file_llseek(*(undefined8 *)(param_1 + 0x40),0,2);
      generic_file_llseek(*(undefined8 *)(param_1 + 0x40),0,0);
      uVar11 = 0x7ffffffff000;
      *(undefined8 *)(puVar2[0x14a] + 0x280) = 0x10000;
      *(long *)(puVar2[0x14a] + 0x288) = lVar7 + 0x10000;
      if (((*puVar2 & 0x10000000) != 0) &&
         (uVar11 = 0xffffe000, (*(byte *)((long)puVar2 + 0xa83) & 8) != 0)) {
        uVar11 = 0xc0000000;
      }
      iVar4 = setup_arg_pages(param_1,uVar11,0);
      iVar3 = iVar4;
      if ((iVar4 == 0) &&
         (iVar3 = vm_mmap(*(undefined8 *)(param_1 + 0x40),0x10000,lVar7,7,0x12), -1 < iVar3)) {
        lVar9 = 0;
        do {
          if (0xff < (uint)lVar9) {
            __ubsan_handle_out_of_bounds(0x100200);
          }
          *(char *)((long)auStack_138 + lVar9) = (char)lVar9;
          lVar9 = lVar9 + 1;
        } while (lVar9 != 0x100);
        iVar3 = 0;
        lVar9 = 0;
        do {
          uVar5 = (uint)lVar9;
          if (0xff < uVar5) {
            __ubsan_handle_out_of_bounds(0x1001e0);
          }
          bVar1 = *(byte *)((long)auStack_138 + lVar9);
          uVar12 = (ulong)(int)(uVar5 + (int)(((ulong)(long)(int)uVar5 >> 1 & 0x7fffffff) / 7) *
                                        -0xe);
          if (0xe < uVar12) {
            __ubsan_handle_out_of_bounds(0x1001a0);
          }
          uVar6 = (ulong)(int)uVar5;
          iVar3 = (int)((uint)abStack_147[uVar12] + (uint)bVar1 + iVar3) % 0x100;
          if (0xff < uVar6) {
            __ubsan_handle_out_of_bounds(0x100180,uVar6);
          }
          uVar12 = (ulong)iVar3;
          if (0xff < uVar12) {
            __ubsan_handle_out_of_bounds(0x100160,uVar12);
          }
          if (0xff < uVar6) {
            __ubsan_handle_out_of_bounds(0x100140,uVar6);
          }
          *(undefined1 *)((long)auStack_138 + lVar9) = *(undefined1 *)((long)auStack_138 + uVar12);
          if (0xff < uVar12) {
            __ubsan_handle_out_of_bounds(0x100120,uVar12);
          }
          lVar9 = lVar9 + 1;
          *(byte *)((long)auStack_138 + uVar12) = bVar1;
        } while (lVar9 != 0x100);
        if (0 < lVar7) {
          iVar3 = 0;
          uVar12 = 0;
          uVar5 = 0;
          do {
            uVar5 = uVar5 + 1 & 0xff;
            uVar6 = (ulong)(int)uVar5;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x100100,uVar6);
            }
            bVar1 = *(byte *)((long)auStack_138 + uVar6);
            uVar8 = (int)((uint)bVar1 + (int)uVar12) % 0x100;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x1000e0,uVar6);
            }
            uVar10 = (ulong)(int)uVar8;
            if (0xff < uVar10) {
              __ubsan_handle_out_of_bounds(0x1000c0,uVar10);
            }
            uVar12 = (ulong)uVar8;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x1000a0,uVar6);
            }
            *(undefined1 *)((long)auStack_138 + uVar6) = *(undefined1 *)((long)auStack_138 + uVar10)
            ;
            if (0xff < uVar10) {
              __ubsan_handle_out_of_bounds(0x100080,uVar10);
            }
            *(byte *)((long)auStack_138 + uVar10) = bVar1;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x100060,uVar6);
            }
            if (0xff < uVar10) {
              __ubsan_handle_out_of_bounds(0x100040,uVar10);
            }
            __get_user_1();
            __put_user_1();
            iVar3 = iVar3 + 1;
          } while (iVar3 < lVar7);
        }
        start_thread(puVar2[4] + 0x3f48,0x10000,*(undefined8 *)(puVar2[0x14a] + 0x2b0));
        iVar3 = iVar4;
      }
    }
  }
  if (lStack_38 != *(long *)(&__ref_stack_chk_guard + in_GS_OFFSET)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}


// Function: load_encfile_binary

/* WARNING: Function: __fentry__ replaced with injection: fentry */
/* WARNING: Function: __x86_return_thunk replaced with injection: x86_return_thunk */
/* WARNING: Removing unreachable block (ram,0x001000f0) */

int load_encfile_binary(long param_1)

{
  byte bVar1;
  ulong *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  char *__s1;
  ulong uVar6;
  long lVar7;
  uint uVar8;
  long lVar9;
  ulong uVar10;
  undefined8 uVar11;
  ulong uVar12;
  undefined8 *puVar13;
  long in_GS_OFFSET;
  byte local_147 [15];
  undefined8 local_138 [32];
  long local_38;
  
  local_38 = *(long *)(&__ref_stack_chk_guard + in_GS_OFFSET);
  puVar13 = local_138;
  for (lVar7 = 0x20; lVar7 != 0; lVar7 = lVar7 + -1) {
    *puVar13 = 0;
    puVar13 = puVar13 + 1;
  }
  local_147[0] = 0x42;
  local_147[1] = 0x53;
  local_147[2] = 0x49;
  local_147[3] = 0x44;
  local_147[4] = 0x45;
  local_147[5] = 0x53;
  local_147[6] = 0x5f;
  local_147[7] = 0x53;
  local_147[8] = 0x46;
  local_147[9] = 0x5f;
  local_147[10] = 0x32;
  local_147[0xb] = 0x30;
  local_147[0xc] = 0x32;
  local_147[0xd] = 0x36;
  local_147[0xe] = 0;
  __s1 = strrchr(*(char **)(param_1 + 0x60),0x2e);
  if ((__s1 == (char *)0x0) || (iVar3 = strcmp(__s1,(char *)0x100597), iVar3 != 0)) {
    iVar3 = -8;
  }
  else {
    iVar3 = begin_new_exec(param_1);
    if (iVar3 == 0) {
      puVar2 = *(ulong **)(&const_current_task + in_GS_OFFSET);
      *(undefined4 *)(puVar2 + 0x150) = 0;
      lVar7 = generic_file_llseek(*(undefined8 *)(param_1 + 0x40),0,2);
      generic_file_llseek(*(undefined8 *)(param_1 + 0x40),0,0);
      uVar11 = 0x7ffffffff000;
      *(undefined8 *)(puVar2[0x14a] + 0x280) = 0x10000;
      *(long *)(puVar2[0x14a] + 0x288) = lVar7 + 0x10000;
      if (((*puVar2 & 0x10000000) != 0) &&
         (uVar11 = 0xffffe000, (*(byte *)((long)puVar2 + 0xa83) & 8) != 0)) {
        uVar11 = 0xc0000000;
      }
      iVar4 = setup_arg_pages(param_1,uVar11,0);
      iVar3 = iVar4;
      if ((iVar4 == 0) &&
         (iVar3 = vm_mmap(*(undefined8 *)(param_1 + 0x40),0x10000,lVar7,7,0x12), -1 < iVar3)) {
        lVar9 = 0;
        do {
          if (0xff < (uint)lVar9) {
            __ubsan_handle_out_of_bounds(0x100200);
          }
          *(char *)((long)local_138 + lVar9) = (char)lVar9;
          lVar9 = lVar9 + 1;
        } while (lVar9 != 0x100);
        iVar3 = 0;
        lVar9 = 0;
        do {
          uVar5 = (uint)lVar9;
          if (0xff < uVar5) {
            __ubsan_handle_out_of_bounds(0x1001e0);
          }
          bVar1 = *(byte *)((long)local_138 + lVar9);
          uVar12 = (ulong)(int)(uVar5 + (int)(((ulong)(long)(int)uVar5 >> 1 & 0x7fffffff) / 7) *
                                        -0xe);
          if (0xe < uVar12) {
            __ubsan_handle_out_of_bounds(0x1001a0);
          }
          uVar6 = (ulong)(int)uVar5;
          iVar3 = (int)((uint)local_147[uVar12] + (uint)bVar1 + iVar3) % 0x100;
          if (0xff < uVar6) {
            __ubsan_handle_out_of_bounds(0x100180,uVar6);
          }
          uVar12 = (ulong)iVar3;
          if (0xff < uVar12) {
            __ubsan_handle_out_of_bounds(0x100160,uVar12);
          }
          if (0xff < uVar6) {
            __ubsan_handle_out_of_bounds(0x100140,uVar6);
          }
          *(undefined1 *)((long)local_138 + lVar9) = *(undefined1 *)((long)local_138 + uVar12);
          if (0xff < uVar12) {
            __ubsan_handle_out_of_bounds(0x100120,uVar12);
          }
          lVar9 = lVar9 + 1;
          *(byte *)((long)local_138 + uVar12) = bVar1;
        } while (lVar9 != 0x100);
        if (0 < lVar7) {
          iVar3 = 0;
          uVar12 = 0;
          uVar5 = 0;
          do {
            uVar5 = uVar5 + 1 & 0xff;
            uVar6 = (ulong)(int)uVar5;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x100100,uVar6);
            }
            bVar1 = *(byte *)((long)local_138 + uVar6);
            uVar8 = (int)((uint)bVar1 + (int)uVar12) % 0x100;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x1000e0,uVar6);
            }
            uVar10 = (ulong)(int)uVar8;
            if (0xff < uVar10) {
              __ubsan_handle_out_of_bounds(0x1000c0,uVar10);
            }
            uVar12 = (ulong)uVar8;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x1000a0,uVar6);
            }
            *(undefined1 *)((long)local_138 + uVar6) = *(undefined1 *)((long)local_138 + uVar10);
            if (0xff < uVar10) {
              __ubsan_handle_out_of_bounds(0x100080,uVar10);
            }
            *(byte *)((long)local_138 + uVar10) = bVar1;
            if (0xff < uVar6) {
              __ubsan_handle_out_of_bounds(0x100060,uVar6);
            }
            if (0xff < uVar10) {
              __ubsan_handle_out_of_bounds(0x100040,uVar10);
            }
            __get_user_1();
            __put_user_1();
            iVar3 = iVar3 + 1;
          } while (iVar3 < lVar7);
        }
        start_thread(puVar2[4] + 0x3f48,0x10000,*(undefined8 *)(puVar2[0x14a] + 0x2b0));
        iVar3 = iVar4;
      }
    }
  }
  if (local_38 != *(long *)(&__ref_stack_chk_guard + in_GS_OFFSET)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

