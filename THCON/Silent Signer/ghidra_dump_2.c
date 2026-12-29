
// Function: fw_verify

undefined8 fw_verify(void)

{
  longlong lVar1;
  int extraout_var;
  ulonglong *puVar2;
  longlong *plVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong local_20;
  undefined4 local_14;
  ulonglong local_10;
  undefined4 local_4;
  
  local_10 = local_10 & 0xffffffff00000000;
  lVar1 = bpf_map_lookup_elem(fw_ctx,&local_10);
  if ((lVar1 != 0) && (bpf_get_current_pid_tgid(), extraout_var == (int)*(undefined8 *)(lVar1 + 8)))
  {
    lVar1 = bpf_get_current_task();
    bpf_probe_read_kernel(&local_10,4,(void *)(lVar1 + 0x30));
    if ((local_10 & 1) == 0) {
      local_4 = 0;
      puVar2 = (ulonglong *)bpf_map_lookup_elem(fw_inbox,&local_4);
      if (puVar2 != (ulonglong *)0x0) {
        uVar6 = puVar2[2];
        uVar5 = puVar2[1];
        uVar4 = *puVar2;
        local_10 = 0;
        if (uVar4 == 0xff) {
          plVar3 = (longlong *)bpf_map_lookup_elem(fw_seq,&local_4);
          if (plVar3 == (longlong *)0x0) {
            return 0;
          }
          local_10 = (ulonglong)(*plVar3 == 6 && uVar5 == 0xaaf62074aad3ee0e);
        }
        else if (uVar4 < 6) {
          local_14 = (undefined4)uVar4;
          plVar3 = (longlong *)bpf_map_lookup_elem(fw_kdf,&local_14);
          if (plVar3 == (longlong *)0x0) {
            return 0;
          }
          uVar5 = *plVar3 * (uVar6 ^ uVar5);
          local_10 = uVar5 * 0x2000 | uVar5 >> 0x33;
          if ((longlong)uVar4 < 3) {
            uVar5 = 0x66185fcb3af43c42;
            if (uVar4 != 0) {
              if (uVar4 == 1) {
                uVar5 = 0xfb9181fc9d741ac9;
              }
              else {
                uVar5 = 0xf6f76d94d5f19c7c;
              }
            }
          }
          else if (uVar4 == 3) {
            uVar5 = 0x9623be0fa7985447;
          }
          else if (uVar4 == 4) {
            uVar5 = 0xc801d5b2ee724650;
          }
          else {
            uVar5 = 0x9faaf86a914846ee;
          }
          if ((local_10 == uVar5) &&
             (plVar3 = (longlong *)bpf_map_lookup_elem(fw_seq,&local_4), plVar3 != (longlong *)0x0))
          {
            local_20 = *plVar3 + 1;
            bpf_map_update_elem(fw_seq,&local_4,&local_20,0);
          }
        }
        bpf_map_update_elem(fw_outbox,&local_4,&local_10,0);
      }
    }
  }
  return 0;
}


// Function: integrity_watch

undefined8 integrity_watch(longlong param_1)

{
  undefined8 *puVar1;
  int iVar2;
  undefined4 local_24;
  undefined4 local_20;
  undefined4 local_1c;
  undefined4 local_18;
  undefined4 local_14;
  undefined4 local_10;
  undefined4 local_c;
  undefined8 local_8;
  
  if ((*(longlong *)(param_1 + 0x10) == 0x4206) || (*(longlong *)(param_1 + 0x10) == 0x10)) {
    local_24 = 0;
    puVar1 = (undefined8 *)bpf_map_lookup_elem(fw_ctx,&local_24);
    if ((puVar1 != (undefined8 *)0x0) &&
       ((iVar2 = (int)*(undefined8 *)(param_1 + 0x18), iVar2 == (int)*puVar1 ||
        (iVar2 == (int)puVar1[1])))) {
      local_8 = 0xdeadc0dedeadc0de;
      local_c = 0;
      local_10 = 1;
      local_14 = 2;
      local_18 = 3;
      local_1c = 4;
      local_20 = 5;
      bpf_map_update_elem(fw_kdf,&local_c,&local_8,0);
      bpf_map_update_elem(fw_kdf,&local_10,&local_8,0);
      bpf_map_update_elem(fw_kdf,&local_14,&local_8,0);
      bpf_map_update_elem(fw_kdf,&local_18,&local_8,0);
      bpf_map_update_elem(fw_kdf,&local_1c,&local_8,0);
      bpf_map_update_elem(fw_kdf,&local_20,&local_8,0);
    }
  }
  return 0;
}


// Function: bpf_map_lookup_elem

/* WARNING: Control flow encountered bad instruction data */

void bpf_map_lookup_elem(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: bpf_map_update_elem

/* WARNING: Control flow encountered bad instruction data */

void bpf_map_update_elem(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: bpf_get_current_pid_tgid

/* WARNING: Control flow encountered bad instruction data */

void bpf_get_current_pid_tgid(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: bpf_get_current_task

/* WARNING: Control flow encountered bad instruction data */

void bpf_get_current_task(void)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: bpf_probe_read_kernel

/* WARNING: Control flow encountered bad instruction data */

long bpf_probe_read_kernel(void *dst,u32 size,void *unsafe_ptr)

{
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

