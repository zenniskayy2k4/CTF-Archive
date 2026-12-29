
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00403fe0)();
  }
  return iVar1;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: _dl_relocate_static_pie

void _dl_relocate_static_pie(void)

{
  return;
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x004010ad) */
/* WARNING: Removing unreachable block (ram,0x004010b7) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x004010ef) */
/* WARNING: Removing unreachable block (ram,0x004010f9) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: rejected_instructions

undefined8 rejected_instructions(void)

{
  undefined8 unaff_RBP;
  
  return unaff_RBP;
}


// Function: main

undefined8 main(void)

{
  undefined8 local_28;
  undefined8 local_20;
  undefined8 local_18;
  undefined8 local_10;
  
  local_28 = 0;
  local_20 = 0;
  local_18 = 0;
  local_10 = 0;
  setbuf(stdout,(char *)0x0);
  puts("SUSPICIOUS STRING DETECTOR");
  puts("ENTER STRING:");
  read(0,&local_28,0x80);
  puts("LOOKS HUMAN MADE... SUSPICIOUS");
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

