
// Function: FUN_00101e70

/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Instruction at (ram,0x00101ee9) overlaps instruction at (ram,0x00101ee8)
    */
/* WARNING: Removing unreachable block (ram,0x00101ee2) */
/* WARNING: Removing unreachable block (ram,0x00101ee8) */
/* WARNING: Removing unreachable block (ram,0x00101ef2) */

void FUN_00101e70(void)

{
  char *pcVar1;
  char unaff_BL;
  
  setvbuf(*(FILE **)PTR_stdin_00103598,(char *)0x0,2,0);
  setvbuf(*(FILE **)PTR_stdout_001035a0,(char *)0x0,2,0);
  setvbuf(*(FILE **)PTR_stderr_001035a8,(char *)0x0,2,0);
  alarm(0x78);
                    /* WARNING: Call to offcut address within same function */
  pcVar1 = (char *)func_0x00101eff();
  pcVar1[-0x41] = pcVar1[-0x41] + unaff_BL;
  *pcVar1 = *pcVar1 + (char)pcVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: FUN_00102010

/* WARNING: Removing unreachable block (ram,0x00102023) */
/* WARNING: Removing unreachable block (ram,0x0010202f) */

void FUN_00102010(void)

{
  return;
}


// Function: FUN_00102040

/* WARNING: Removing unreachable block (ram,0x00102064) */
/* WARNING: Removing unreachable block (ram,0x00102070) */

void FUN_00102040(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104640 == '\0') {
    if (PTR___cxa_finalize_00103590 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104638);
    }
    FUN_00102010();
    DAT_00104640 = 1;
    return;
  }
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103570)
            (FUN_00101e70,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00102256

undefined4 FUN_00102256(void)

{
  long unaff_RBP;
  
  return *(undefined4 *)(unaff_RBP + -4);
}


// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103578 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103578)();
  }
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}


// Function: FUN_001022d0

void FUN_001022d0(void)

{
  (*(code *)PTR_001035c8)();
  return;
}

