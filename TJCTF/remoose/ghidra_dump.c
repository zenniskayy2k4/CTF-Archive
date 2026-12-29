
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101010

void FUN_00101010(void)

{
  code *in_RAX;
  
  (*in_RAX)();
  return;
}


// Function: FUN_00101030

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00101030(void)

{
                    /* WARNING: Could not recover jumptable at 0x00101030. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_DAT_00104018)();
  return;
}


// Function: FUN_00101040

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_00101040(void)

{
                    /* WARNING: Could not recover jumptable at 0x00101040. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_DAT_00104020)();
  return;
}


// Function: FUN_00101050

void FUN_00101050(void)

{
  (*DAT_00103ff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fe0)
            (main,param_2,&stack0x00000008,__libc_csu_init,__libc_csu_fini,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001010a3) */
/* WARNING: Removing unreachable block (ram,0x001010af) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x001010e4) */
/* WARNING: Removing unreachable block (ram,0x001010f0) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (DAT_00103ff8 != 0) {
      FUN_00101050(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: main

undefined8 main(void)

{
  flag();
  return 1;
}


// Function: flag3

void flag3(void)

{
  FUN_00101030(0x6d);
  FUN_00101030(0x30);
  flag4();
  return;
}


// Function: flag

void flag(void)

{
  FUN_00101030(0x74);
  FUN_00101030(0x6a);
  FUN_00101030(99);
  FUN_00101030(0x74);
  FUN_00101040(0x102004);
  flag1();
  return;
}


// Function: flag1

void flag1(void)

{
  FUN_00101030(0x35);
  FUN_00101030(0x6d);
  flag2();
  return;
}


// Function: flag4

void flag4(void)

{
  FUN_00101030(0x30);
  FUN_00101030(0x73);
  FUN_00101010(0x33);
  FUN_00101040(0x102007,0x7d);
  return;
}


// Function: flag2

void flag2(void)

{
  FUN_00101030(0x61);
  FUN_00101030(0x31);
  FUN_00101030(0x31);
  FUN_00101030(0x5f);
  flag3();
  return;
}


// Function: __libc_csu_init

void __libc_csu_init(undefined4 param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  _DT_INIT();
  lVar1 = 0;
  do {
    (*(code *)(&__frame_dummy_init_array_entry)[lVar1])(param_1,param_2,param_3);
    lVar1 = lVar1 + 1;
  } while (lVar1 != 1);
  return;
}


// Function: __libc_csu_fini

void __libc_csu_fini(void)

{
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}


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

