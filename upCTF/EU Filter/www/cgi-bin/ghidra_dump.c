
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___004116f8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___004116f8)();
  }
  return iVar1;
}


// Function: __start

void processEntry __start(undefined4 param_1,undefined4 param_2)

{
  undefined1 auStack_20 [16];
  undefined4 local_10;
  undefined4 local_c;
  undefined1 *local_8;
  
  local_8 = auStack_20;
  local_10 = 0;
  local_c = param_1;
  (*(code *)PTR___libc_start_main_00411714)(PTR_main_004116b8,param_2,&stack0x00000004,0);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00400738) */
/* WARNING: Removing unreachable block (ram,0x00400748) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00400784) */
/* WARNING: Removing unreachable block (ram,0x00400794) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    deregister_tm_clones();
    completed_0 = '\x01';
  }
  return;
}


// Function: is_blocked

undefined4 is_blocked(undefined4 param_1)

{
  int iVar1;
  int local_10;
  
  local_10 = 0;
  while( true ) {
    if (*(int *)(PTR_DAT_004116bc + local_10 * 4 + 0x1670) == 0) {
      return 0;
    }
    iVar1 = (*(code *)PTR_strstr_0041171c)
                      (param_1,*(undefined4 *)(PTR_DAT_004116bc + local_10 * 4 + 0x1670));
    if (iVar1 != 0) break;
    local_10 = local_10 + 1;
  }
  return 1;
}


// Function: get_param

undefined * get_param(char *param_1,undefined4 param_2)

{
  int iVar1;
  int iVar2;
  char *local_18;
  uint local_14;
  
  iVar1 = (*(code *)PTR_strlen_004116f0)(param_2);
  local_18 = param_1;
  while( true ) {
    if ((local_18 == (char *)0x0) || (*local_18 == '\0')) {
      return (undefined *)0x0;
    }
    iVar2 = (*(code *)PTR_strncmp_004116e4)(local_18,param_2,iVar1);
    if ((iVar2 == 0) && (local_18[iVar1] == '=')) break;
    local_18 = (char *)(*(code *)PTR_strchr_004116f4)(local_18,0x26);
    if (local_18 != (char *)0x0) {
      local_18 = local_18 + 1;
    }
  }
  local_14 = 0;
  local_18 = local_18 + iVar1 + 1;
  while (((*local_18 != '\0' && (*local_18 != '&')) && (local_14 < 0xfff))) {
    PTR_g_body_1042620__004116c0[local_14 + 0x2744] = *local_18;
    local_18 = local_18 + 1;
    local_14 = local_14 + 1;
  }
  PTR_g_body_1042620__004116c0[local_14 + 0x2744] = 0;
  return PTR_g_body_1042620__004116c0 + 0x2744;
}


// Function: selftest

void selftest(void)

{
  return;
}


// Function: parse_multipart

void parse_multipart(int param_1,int param_2,undefined4 param_3,int param_4)

{
  int iVar1;
  int iVar2;
  
  iVar1 = (*(code *)PTR_memmem_004116e0)
                    (param_1,param_2,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14c4,0xb);
  if (iVar1 != 0) {
    iVar1 = (*(code *)PTR_memmem_004116e0)
                      (iVar1,param_2 - (iVar1 - param_1),
                       PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14d0,4);
    if (iVar1 != 0) {
      iVar1 = iVar1 + 4;
      iVar2 = (*(code *)PTR_memmem_004116e0)
                        (iVar1,param_2 - (iVar1 - param_1),
                         PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14d8,4);
      if (iVar2 != 0) {
        (*(code *)PTR_memcpy_00411704)(param_4,iVar1,iVar2 - iVar1);
        *(undefined1 *)(param_4 + (iVar2 - iVar1)) = 0;
      }
    }
  }
  iVar1 = (*(code *)PTR_memmem_004116e0)
                    (param_1,param_2,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14e0,0xf);
  if (iVar1 != 0) {
    iVar1 = (*(code *)PTR_memmem_004116e0)
                      (iVar1,param_2 - (iVar1 - param_1),
                       PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14d0,4);
    if (iVar1 != 0) {
      iVar1 = iVar1 + 4;
      iVar2 = (*(code *)PTR_memmem_004116e0)
                        (iVar1,param_2 - (iVar1 - param_1),
                         PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14d8,4);
      if (iVar2 != 0) {
        *(int *)PTR_g_id_photo_len_004116c8 = iVar2 - iVar1;
        if ((*(int *)PTR_g_id_photo_len_004116c8 == 0) ||
           (0x100000 < *(uint *)PTR_g_id_photo_len_004116c8)) {
          (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x14f0);
        }
        else {
          (*(code *)PTR_memcpy_00411704)
                    (PTR_g_id_photo_004116cc,iVar1,*(undefined4 *)PTR_g_id_photo_len_004116c8);
        }
      }
    }
  }
  return;
}


// Function: handle_check

void handle_check(undefined4 param_1)

{
  char *pcVar1;
  int iVar2;
  
  pcVar1 = (char *)get_param(param_1,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x150c);
  if ((pcVar1 == (char *)0x0) || (*pcVar1 == '\0')) {
    (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
  }
  else {
    iVar2 = is_blocked(pcVar1);
    if (iVar2 == 0) {
      (*(code *)PTR_printf_00411708)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1574,pcVar1);
    }
    else {
      (*(code *)PTR_printf_00411708)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x153c,pcVar1);
    }
  }
  return;
}


// Function: handle_verify

void handle_verify(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined1 auStack_4c [68];
  
  iVar1 = (*(code *)PTR_getenv_00411700)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x15ac);
  if (iVar1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = (*(code *)PTR_atoi_004116ec)(iVar1);
  }
  if ((iVar1 < 1) || (0x100fff < iVar1)) {
    (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
  }
  else {
    iVar2 = (*(code *)PTR_getenv_00411700)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x15bc);
    if ((iVar2 != 0) &&
       (iVar3 = (*(code *)PTR_strstr_0041171c)(iVar2,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x15cc),
       iVar3 != 0)) {
      iVar2 = (*(code *)PTR_strstr_0041171c)(iVar2,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x15e0);
      if (iVar2 == 0) {
        (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
        return;
      }
      iVar1 = (*(code *)PTR_read_00411710)(0,PTR_g_id_photo_1042624__004116d0 + 0x1744,iVar1);
      if (iVar1 < 1) {
        (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
        return;
      }
      PTR_g_id_photo_1042624__004116d0[iVar1 + 0x1744] = 0;
      parse_multipart(PTR_g_id_photo_1042624__004116d0 + 0x1744,iVar1,iVar2 + 9,auStack_4c,0x40);
      (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x15ec);
      return;
    }
    (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
  }
  return;
}


// Function: main

undefined4 main(void)

{
  undefined *puVar1;
  int iVar2;
  int iVar3;
  
  puVar1 = (undefined *)(*(code *)PTR_getenv_00411700)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x161c)
  ;
  iVar2 = (*(code *)PTR_getenv_00411700)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x162c);
  if (iVar2 == 0) {
    (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
  }
  else {
    iVar3 = (*(code *)PTR_strcmp_00411718)(iVar2,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x163c);
    if (iVar3 == 0) {
      if (puVar1 == (undefined *)0x0) {
        puVar1 = PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1640;
      }
      handle_check(puVar1);
    }
    else {
      iVar2 = (*(code *)PTR_strcmp_00411718)(iVar2,PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1644);
      if (iVar2 == 0) {
        if (puVar1 == (undefined *)0x0) {
          puVar1 = PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1640;
        }
        handle_verify(puVar1);
      }
      else {
        (*(code *)PTR_puts_004116fc)(PTR___DT_MIPS_BASE_ADDRESS_004116c4 + 0x1510);
      }
    }
  }
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

