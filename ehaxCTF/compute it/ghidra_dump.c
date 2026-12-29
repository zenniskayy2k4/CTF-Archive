
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103ff0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103ff0)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103fb0)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fe0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001010e3) */
/* WARNING: Removing unreachable block (ram,0x001010ef) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101124) */
/* WARNING: Removing unreachable block (ram,0x00101130) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103fd0 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: main

undefined8 main(int param_1,long param_2)

{
  bool bVar1;
  ostream *poVar2;
  undefined8 uVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  int local_58;
  int local_54;
  double local_18;
  double local_10;
  
  if (param_1 == 3) {
    local_18 = atof(*(char **)(param_2 + 8));
    local_10 = atof(*(char **)(param_2 + 0x10));
    local_58 = 0;
    for (local_54 = 0; local_54 < 0x32; local_54 = local_54 + 1) {
      dVar4 = (local_18 * local_18 * local_18 - local_10 * local_18 * DAT_001020d0 * local_10) -
              DAT_001020d8;
      dVar5 = local_10 * local_18 * DAT_001020d0 * local_18 - local_10 * local_10 * local_10;
      dVar6 = DAT_001020d0 * (local_18 * local_18 - local_10 * local_10);
      dVar7 = local_10 * local_18 * DAT_001020e0;
      dVar8 = dVar7 * dVar7 + dVar6 * dVar6;
      if (dVar8 < DAT_001020e8) break;
      local_18 = local_18 - (dVar5 * dVar7 + dVar4 * dVar6) / dVar8;
      local_10 = local_10 - (dVar5 * dVar6 - dVar4 * dVar7) / dVar8;
      local_58 = local_58 + 1;
      dVar4 = (double)std::abs(local_18 - DAT_001020d8);
      if ((DAT_001020f0 <= dVar4) || (dVar4 = (double)std::abs(local_10), DAT_001020f0 <= dVar4)) {
        bVar1 = false;
      }
      else {
        bVar1 = true;
      }
      if (bVar1) break;
    }
    if (local_58 == 0xc) {
      poVar2 = std::operator<<((ostream *)std::cout,"AUTHORIZATION ACCEPTED: Node Valid.");
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00103fd8);
    }
    else {
      poVar2 = std::operator<<((ostream *)std::cout,"AUTHORIZATION DENIED: Node Invalid.");
      std::ostream::operator<<
                (poVar2,(_func_ostream_ptr_ostream_ptr *)
                        PTR_endl<char,std_char_traits<char>>_00103fd8);
    }
    uVar3 = 0;
  }
  else {
    poVar2 = std::operator<<((ostream *)std::cout,"SYSTEM FAULT: Require X and Y telemetry.");
    std::ostream::operator<<
              (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00103fd8
              );
    poVar2 = std::operator<<((ostream *)std::cout,"Usage: ./validator <real> <imag>");
    std::ostream::operator<<
              (poVar2,(_func_ostream_ptr_ostream_ptr *)PTR_endl<char,std_char_traits<char>>_00103fd8
              );
    uVar3 = 1;
  }
  return uVar3;
}


// Function: abs

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::abs(double) */

ulong std::abs(double param_1)

{
  return (ulong)param_1 & DAT_001020c0;
}


// Function: _fini

void _fini(void)

{
  return;
}

