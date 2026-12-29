
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  call_gmon_start();
  frame_dummy();
  iVar1 = __do_global_ctors_aux();
  return iVar1;
}


// Function: FUN_00102710

void FUN_00102710(void)

{
  (*(code *)PTR_00315230)();
  return;
}


// Function: emutls_alloc

undefined1 * processEntry emutls_alloc(void)

{
  ulong uVar1;
  void *pvVar2;
  long lVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  long *in_RDI;
  undefined1 *puVar6;
  byte bVar7;
  
  bVar7 = 0;
  uVar1 = in_RDI[1];
  if (uVar1 < 9) {
    pvVar2 = malloc(*in_RDI + 8);
    if (pvVar2 != (void *)0x0) {
      *(void **)pvVar2 = pvVar2;
      puVar4 = (undefined1 *)((long)pvVar2 + 8);
LAB_00102a1d:
      puVar5 = (undefined1 *)in_RDI[3];
      lVar3 = *in_RDI;
      puVar6 = puVar4;
      if (puVar5 == (undefined1 *)0x0) {
        for (; lVar3 != 0; lVar3 = lVar3 + -1) {
          *puVar6 = 0;
          puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
        }
      }
      else {
        for (; lVar3 != 0; lVar3 = lVar3 + -1) {
          *puVar6 = *puVar5;
          puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
          puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
        }
      }
      return puVar4;
    }
  }
  else {
    pvVar2 = malloc(uVar1 + 7 + *in_RDI);
    if (pvVar2 != (void *)0x0) {
      puVar4 = (undefined1 *)((long)pvVar2 + uVar1 + 7 & -uVar1);
      *(void **)(puVar4 + -8) = pvVar2;
      goto LAB_00102a1d;
    }
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: get_available_features

/* WARNING: Removing unreachable block (ram,0x00102ae3) */

void get_available_features(ulong param_1,uint param_2,int param_3)

{
  long lVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = param_2 >> 0xf & 1;
  uVar3 = uVar2 | 2;
  if ((param_2 & 0x800000) == 0) {
    uVar3 = uVar2;
  }
  if ((param_2 & 0x2000000) != 0) {
    uVar3 = uVar3 | 8;
  }
  if ((param_2 & 0x4000000) != 0) {
    uVar3 = uVar3 | 0x10;
  }
  if ((param_1 & 0x800000) != 0) {
    uVar3 = uVar3 | 4;
  }
  if ((param_1 & 1) != 0) {
    uVar3 = uVar3 | 0x20;
  }
  if ((param_1 & 0x200) != 0) {
    uVar3 = uVar3 | 0x40;
  }
  if ((param_1 & 0x80000) != 0) {
    uVar3 = uVar3 | 0x80;
  }
  if ((param_1 & 0x100000) != 0) {
    uVar3 = (uint)CONCAT11(1,(char)uVar3);
  }
  if ((param_1 & 0x10000000) != 0) {
    uVar3 = uVar3 | 0x200;
  }
  if (6 < param_3) {
    lVar1 = cpuid_Extended_Feature_Enumeration_info(7);
    if ((*(uint *)(lVar1 + 4) & 0x20) != 0) {
      uVar3 = uVar3 | 0x400;
    }
    *(uint *)(PTR___cpu_model_003151f0 + 0xc) = uVar3;
    return;
  }
  *(uint *)(PTR___cpu_model_003151f0 + 0xc) = uVar3;
  return;
}


// Function: __get_cpuid_output

undefined1  [16]
__get_cpuid_output(uint param_1,undefined4 *param_2,undefined4 *param_3,undefined4 *param_4,
                  uint *param_5)

{
  uint *puVar1;
  undefined4 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined8 uVar5;
  uint uVar6;
  undefined1 auVar7 [16];
  
  uVar6 = param_1 & 0x80000000;
  if (uVar6 == 0) {
    puVar1 = (uint *)cpuid_basic_info(0);
  }
  else if (uVar6 == 1) {
    puVar1 = (uint *)cpuid_Version_info(1);
  }
  else if (uVar6 == 2) {
    puVar1 = (uint *)cpuid_cache_tlb_info(2);
  }
  else if (uVar6 == 3) {
    puVar1 = (uint *)cpuid_serial_info(3);
  }
  else if (uVar6 == 4) {
    puVar1 = (uint *)cpuid_Deterministic_Cache_Parameters_info(4);
  }
  else if (uVar6 == 5) {
    puVar1 = (uint *)cpuid_MONITOR_MWAIT_Features_info(5);
  }
  else if (uVar6 == 6) {
    puVar1 = (uint *)cpuid_Thermal_Power_Management_info(6);
  }
  else if (uVar6 == 7) {
    puVar1 = (uint *)cpuid_Extended_Feature_Enumeration_info(7);
  }
  else if (uVar6 == 9) {
    puVar1 = (uint *)cpuid_Direct_Cache_Access_info(9);
  }
  else if (uVar6 == 10) {
    puVar1 = (uint *)cpuid_Architectural_Performance_Monitoring_info(10);
  }
  else if (uVar6 == 0xb) {
    puVar1 = (uint *)cpuid_Extended_Topology_info(0xb);
  }
  else if (uVar6 == 0xd) {
    puVar1 = (uint *)cpuid_Processor_Extended_States_info(0xd);
  }
  else if (uVar6 == 0xf) {
    puVar1 = (uint *)cpuid_Quality_of_Service_info(0xf);
  }
  else if (uVar6 == 0x80000002) {
    puVar1 = (uint *)cpuid_brand_part1_info(0x80000002);
  }
  else if (uVar6 == 0x80000003) {
    puVar1 = (uint *)cpuid_brand_part2_info(0x80000003);
  }
  else if (uVar6 == 0x80000004) {
    puVar1 = (uint *)cpuid_brand_part3_info(0x80000004);
  }
  else {
    puVar1 = (uint *)cpuid(uVar6);
  }
  uVar6 = puVar1[2];
  uVar5 = 0;
  if (param_1 <= *puVar1) {
    if (param_1 == 0) {
      puVar2 = (undefined4 *)cpuid_basic_info(0);
    }
    else if (param_1 == 1) {
      puVar2 = (undefined4 *)cpuid_Version_info(1);
    }
    else if (param_1 == 2) {
      puVar2 = (undefined4 *)cpuid_cache_tlb_info(2);
    }
    else if (param_1 == 3) {
      puVar2 = (undefined4 *)cpuid_serial_info(3);
    }
    else if (param_1 == 4) {
      puVar2 = (undefined4 *)cpuid_Deterministic_Cache_Parameters_info(4);
    }
    else if (param_1 == 5) {
      puVar2 = (undefined4 *)cpuid_MONITOR_MWAIT_Features_info(5);
    }
    else if (param_1 == 6) {
      puVar2 = (undefined4 *)cpuid_Thermal_Power_Management_info(6);
    }
    else if (param_1 == 7) {
      puVar2 = (undefined4 *)cpuid_Extended_Feature_Enumeration_info(7);
    }
    else if (param_1 == 9) {
      puVar2 = (undefined4 *)cpuid_Direct_Cache_Access_info(9);
    }
    else if (param_1 == 10) {
      puVar2 = (undefined4 *)cpuid_Architectural_Performance_Monitoring_info(10);
    }
    else if (param_1 == 0xb) {
      puVar2 = (undefined4 *)cpuid_Extended_Topology_info(0xb);
    }
    else if (param_1 == 0xd) {
      puVar2 = (undefined4 *)cpuid_Processor_Extended_States_info(0xd);
    }
    else if (param_1 == 0xf) {
      puVar2 = (undefined4 *)cpuid_Quality_of_Service_info(0xf);
    }
    else if (param_1 == 0x80000002) {
      puVar2 = (undefined4 *)cpuid_brand_part1_info(0x80000002);
    }
    else if (param_1 == 0x80000003) {
      puVar2 = (undefined4 *)cpuid_brand_part2_info(0x80000003);
    }
    else if (param_1 == 0x80000004) {
      puVar2 = (undefined4 *)cpuid_brand_part3_info(0x80000004);
    }
    else {
      puVar2 = (undefined4 *)cpuid(param_1);
    }
    uVar3 = puVar2[1];
    uVar6 = puVar2[2];
    uVar4 = puVar2[3];
    *param_2 = *puVar2;
    *param_3 = uVar3;
    uVar5 = 1;
    *param_4 = uVar4;
    *param_5 = uVar6;
  }
  auVar7._8_4_ = uVar6;
  auVar7._0_8_ = uVar5;
  auVar7._12_4_ = 0;
  return auVar7;
}


// Function: __cpu_indicator_init

undefined8 __cpu_indicator_init(void)

{
  undefined *puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_40;
  uint local_3c;
  undefined4 local_38;
  undefined4 local_34;
  
  if (*(int *)PTR___cpu_model_003151f0 != 0) {
    return 0;
  }
  iVar4 = __get_cpuid_output(0,&local_40,&local_3c,&local_38,&local_34);
  uVar3 = local_3c;
  uVar2 = local_40;
  if (((iVar4 == 0) || ((int)local_40 < 1)) ||
     (iVar4 = __get_cpuid_output(1,&local_40,&local_3c,&local_38,&local_34),
     puVar1 = PTR___cpu_model_003151f0, iVar4 == 0)) {
    *(undefined4 *)PTR___cpu_model_003151f0 = 3;
    return 0xffffffff;
  }
  uVar8 = local_40 >> 4 & 0xf;
  uVar6 = local_40 >> 8 & 0xf;
  uVar7 = local_40 >> 0xc & 0xf0;
  uVar5 = local_40 >> 0x14 & 0xff;
  if (uVar3 != 0x756e6547) {
    if (uVar3 != 0x68747541) {
      *(undefined4 *)PTR___cpu_model_003151f0 = 3;
      return 0;
    }
    if (uVar6 == 0xf) {
      uVar6 = uVar5 + 0xf;
      uVar8 = uVar8 + uVar7 * 0x10;
    }
    if (uVar6 == 0x10) {
      if (uVar8 == 4) {
        *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 4;
        *(undefined4 *)(puVar1 + 8) = 5;
      }
      else if (uVar8 == 8) {
        *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 4;
        *(undefined4 *)(puVar1 + 8) = 6;
      }
      else if (uVar8 == 2) {
        *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 4;
        *(undefined4 *)(puVar1 + 8) = 4;
      }
    }
    else if ((uVar6 == 0x15) && (*(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 5, uVar8 < 0x10)) {
      *(undefined4 *)(puVar1 + 8) = 7;
    }
    get_available_features(local_38,local_34,uVar2);
    *(undefined4 *)PTR___cpu_model_003151f0 = 2;
    return 0;
  }
  if (uVar6 == 0xf) {
    uVar6 = uVar5 + 0xf;
    uVar8 = uVar8 + uVar7;
LAB_00102c9a:
    if (((local_3c & 0xff) != 0) || (uVar6 != 6)) goto switchD_00102cb9_caseD_10;
  }
  else {
    if (uVar6 != 6) goto LAB_00102c9a;
    uVar8 = uVar8 + uVar7;
    if ((local_3c & 0xff) != 0) goto switchD_00102cb9_caseD_10;
  }
  switch(uVar8) {
  case 0xf:
  case 0x17:
  case 0x1d:
    *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 2;
    break;
  case 0x1a:
  case 0x1e:
  case 0x1f:
  case 0x2e:
    *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 3;
    *(undefined4 *)(puVar1 + 8) = 1;
    break;
  case 0x1c:
  case 0x26:
    *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 1;
    break;
  case 0x25:
  case 0x2c:
  case 0x2f:
    *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 3;
    *(undefined4 *)(puVar1 + 8) = 2;
    break;
  case 0x2a:
  case 0x2d:
    *(undefined4 *)(PTR___cpu_model_003151f0 + 4) = 3;
    *(undefined4 *)(puVar1 + 8) = 3;
  }
switchD_00102cb9_caseD_10:
  get_available_features(local_38,local_34,uVar2);
  *(undefined4 *)PTR___cpu_model_003151f0 = 1;
  return 0;
}


// Function: call_gmon_start

void call_gmon_start(void)

{
  if (PTR___gmon_start___003151f8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___003151f8)();
  }
  return;
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00102e2d) */
/* WARNING: Removing unreachable block (ram,0x00102e39) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00102e6a) */
/* WARNING: Removing unreachable block (ram,0x00102e76) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

/* WARNING: Removing unreachable block (ram,0x00102ecb) */
/* WARNING: Removing unreachable block (ram,0x00102ed0) */

void __do_global_dtors_aux(void)

{
  if (completed_6285 == '\0') {
    if (PTR___cxa_finalize_00315218 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_6285 = '\x01';
  }
  return;
}


// Function: frame_dummy

void frame_dummy(void)

{
  if ((__JCR_END__ != 0) && (PTR__Jv_RegisterClasses_00315208 != (undefined *)0x0)) {
    (*(code *)PTR__Jv_RegisterClasses_00315208)(&__JCR_END__);
    register_tm_clones();
    return;
  }
  register_tm_clones();
  return;
}


// Function: __multi3

undefined1  [16] __multi3(ulong param_1,long param_2,ulong param_3,long param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = param_1;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = param_3;
  auVar3._0_8_ = SUB168(auVar1 * auVar2,0);
  auVar3._8_8_ = SUB168(auVar1 * auVar2,8) + param_3 * param_2 + param_4 * param_1;
  return auVar3;
}


// Function: __negti2

undefined1  [16] __negti2(long param_1,long param_2)

{
  undefined1 auVar1 [16];
  
  auVar1._0_8_ = -param_1;
  auVar1._8_8_ = -(ulong)(param_1 != 0) - param_2;
  return auVar1;
}


// Function: __lshrti3

undefined1  [16] __lshrti3(ulong param_1,ulong param_2,long param_3)

{
  byte bVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  
  if (param_3 == 0) {
    auVar3._8_8_ = param_2;
    auVar3._0_8_ = param_1;
    return auVar3;
  }
  bVar1 = (byte)(0x40 - param_3);
  if (0 < 0x40 - param_3) {
    auVar2._8_8_ = param_2 >> ((byte)param_3 & 0x3f);
    auVar2._0_8_ = param_2 << (bVar1 & 0x3f) | param_1 >> ((byte)param_3 & 0x3f);
    return auVar2;
  }
  auVar4._8_8_ = 0;
  auVar4._0_8_ = param_2 >> (-bVar1 & 0x3f);
  return auVar4;
}


// Function: __ashlti3

undefined1  [16] __ashlti3(ulong param_1,long param_2,long param_3)

{
  byte bVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  
  if (param_3 == 0) {
    auVar4._8_8_ = param_2;
    auVar4._0_8_ = param_1;
    return auVar4;
  }
  bVar1 = (byte)(0x40 - param_3);
  if (0 < 0x40 - param_3) {
    auVar3._0_8_ = param_1 << ((byte)param_3 & 0x3f);
    auVar3._8_8_ = param_1 >> (bVar1 & 0x3f) | param_2 << ((byte)param_3 & 0x3f);
    return auVar3;
  }
  auVar2._8_8_ = 0;
  auVar2._0_8_ = param_1 << (-bVar1 & 0x3f);
  return auVar2 << 0x40;
}


// Function: __ashrti3

undefined1  [16] __ashrti3(ulong param_1,long param_2,long param_3)

{
  byte bVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  
  if (param_3 == 0) {
    auVar3._8_8_ = param_2;
    auVar3._0_8_ = param_1;
    return auVar3;
  }
  bVar1 = (byte)(0x40 - param_3);
  if (0 < 0x40 - param_3) {
    auVar2._8_8_ = param_2 >> ((byte)param_3 & 0x3f);
    auVar2._0_8_ = param_2 << (bVar1 & 0x3f) | param_1 >> ((byte)param_3 & 0x3f);
    return auVar2;
  }
  auVar4._8_8_ = param_2 >> 0x3f;
  auVar4._0_8_ = param_2 >> (-bVar1 & 0x3f);
  return auVar4;
}


// Function: __cmpti2

long __cmpti2(ulong param_1,long param_2,ulong param_3,long param_4)

{
  long lVar1;
  
  lVar1 = 0;
  if (((param_4 <= param_2) && (lVar1 = 2, param_2 <= param_4)) && (lVar1 = 0, param_3 <= param_1))
  {
    return ~-(ulong)(param_3 < param_1) + 2;
  }
  return lVar1;
}


// Function: __ucmpti2

long __ucmpti2(ulong param_1,ulong param_2,ulong param_3,ulong param_4)

{
  long lVar1;
  
  lVar1 = 0;
  if (((param_4 <= param_2) && (lVar1 = 2, param_2 <= param_4)) && (lVar1 = 0, param_3 <= param_1))
  {
    return ~-(ulong)(param_3 < param_1) + 2;
  }
  return lVar1;
}


// Function: __clear_cache

void __clear_cache(void)

{
  return;
}


// Function: __absvdi2

long __absvdi2(long param_1)

{
  if ((param_1 < 0) && (param_1 = -param_1, param_1 < 0)) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return param_1;
}


// Function: __absvsi2

int __absvsi2(int param_1)

{
  if ((param_1 < 0) && (param_1 = -param_1, param_1 < 0)) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return param_1;
}


// Function: __absvti2

void __absvti2(long param_1,long param_2)

{
  if ((param_2 < 0) && ((long)-(param_2 + (ulong)(param_1 != 0)) < 0)) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return;
}


// Function: __addvdi3

void __addvdi3(long param_1,long param_2)

{
  bool bVar1;
  
  if (param_2 < 0) {
    bVar1 = param_1 < param_1 + param_2;
  }
  else {
    bVar1 = param_1 + param_2 < param_1;
  }
  if (!bVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __addvsi3

void __addvsi3(int param_1,int param_2)

{
  bool bVar1;
  
  if (param_2 < 0) {
    bVar1 = param_1 < param_1 + param_2;
  }
  else {
    bVar1 = param_1 + param_2 < param_1;
  }
  if (!bVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __addvti3

undefined1  [16] __addvti3(ulong param_1,long param_2,ulong param_3,long param_4)

{
  ulong uVar1;
  long lVar2;
  undefined1 auVar3 [16];
  
  uVar1 = param_1 + param_3;
  lVar2 = param_2 + param_4 + (ulong)CARRY8(param_1,param_3);
  if (param_4 < 0) {
    if ((lVar2 <= param_2) && ((lVar2 < param_2 || (uVar1 <= param_1)))) goto LAB_00103230;
  }
  else if ((param_2 <= lVar2) && ((param_2 < lVar2 || (param_1 <= uVar1)))) {
LAB_00103230:
    auVar3._8_8_ = lVar2;
    auVar3._0_8_ = uVar1;
    return auVar3;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __subvdi3

void __subvdi3(long param_1,long param_2)

{
  bool bVar1;
  
  if (param_2 < 0) {
    bVar1 = param_1 - param_2 < param_1;
  }
  else {
    bVar1 = param_1 < param_1 - param_2;
  }
  if (!bVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __subvsi3

void __subvsi3(int param_1,int param_2)

{
  bool bVar1;
  
  if (param_2 < 0) {
    bVar1 = param_1 - param_2 < param_1;
  }
  else {
    bVar1 = param_1 < param_1 - param_2;
  }
  if (!bVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __subvti3

undefined1  [16] __subvti3(ulong param_1,long param_2,ulong param_3,long param_4)

{
  ulong uVar1;
  long lVar2;
  undefined1 auVar3 [16];
  
  uVar1 = param_1 - param_3;
  lVar2 = (param_2 - param_4) - (ulong)(param_1 < param_3);
  if (param_4 < 0) {
    if ((param_2 <= lVar2) && ((param_2 < lVar2 || (param_1 <= uVar1)))) goto LAB_001032f0;
  }
  else if ((lVar2 <= param_2) && ((lVar2 < param_2 || (uVar1 <= param_1)))) {
LAB_001032f0:
    auVar3._8_8_ = lVar2;
    auVar3._0_8_ = uVar1;
    return auVar3;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __mulvdi3

void __mulvdi3(long param_1,long param_2)

{
  if (param_1 * param_2 >> 0x3f == SUB168(SEXT816(param_1) * SEXT816(param_2),8)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __mulvsi3

void __mulvsi3(int param_1,int param_2)

{
  if ((int)((long)param_1 * (long)param_2) >> 0x1f ==
      (int)((ulong)((long)param_1 * (long)param_2) >> 0x20)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __mulvti3

undefined1  [16] __mulvti3(ulong param_1,ulong param_2,ulong param_3,ulong param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  ulong uVar21;
  undefined8 uVar22;
  ulong uVar23;
  long lVar24;
  long lVar25;
  bool bVar26;
  
  if (param_2 == (long)param_1 >> 0x3f) {
    if (param_4 == (long)param_3 >> 0x3f) {
      auVar17._8_8_ = SUB168(SEXT816((long)param_1) * SEXT816((long)param_3),8);
      auVar17._0_8_ = param_1 * param_3;
      return auVar17;
    }
    auVar3._8_8_ = 0;
    auVar3._0_8_ = param_3;
    auVar11._8_8_ = 0;
    auVar11._0_8_ = param_1;
    uVar23 = SUB168(auVar3 * auVar11,8);
    auVar4._8_8_ = 0;
    auVar4._0_8_ = param_4;
    auVar12._8_8_ = 0;
    auVar12._0_8_ = param_1;
    lVar24 = SUB168(auVar4 * auVar12,8);
    uVar21 = SUB168(auVar4 * auVar12,0);
    if ((long)param_4 < 0) {
      lVar24 = lVar24 - param_1;
    }
    if ((long)param_1 < 0) {
      bVar26 = uVar21 < param_3;
      uVar21 = uVar21 - param_3;
      lVar24 = (lVar24 - param_4) - (ulong)bVar26;
    }
    lVar25 = uVar21 + uVar23;
    auVar18._8_8_ = lVar25;
    auVar18._0_8_ = SUB168(auVar3 * auVar11,0);
    if (lVar25 >> 0x3f == lVar24 + (ulong)CARRY8(uVar21,uVar23)) {
      return auVar18;
    }
  }
  else {
    if (param_4 == (long)param_3 >> 0x3f) {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_1;
      auVar9._8_8_ = 0;
      auVar9._0_8_ = param_3;
      uVar23 = SUB168(auVar1 * auVar9,8);
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_2;
      auVar10._8_8_ = 0;
      auVar10._0_8_ = param_3;
      lVar24 = SUB168(auVar2 * auVar10,8);
      uVar21 = SUB168(auVar2 * auVar10,0);
      if ((long)param_2 < 0) {
        lVar24 = lVar24 - param_3;
      }
      if ((long)param_3 < 0) {
        bVar26 = uVar21 < param_1;
        uVar21 = uVar21 - param_1;
        lVar24 = (lVar24 - param_2) - (ulong)bVar26;
      }
      lVar25 = uVar23 + uVar21;
      if (lVar25 >> 0x3f == lVar24 + (ulong)CARRY8(uVar23,uVar21)) {
        auVar19._8_8_ = lVar25;
        auVar19._0_8_ = SUB168(auVar1 * auVar9,0);
        return auVar19;
      }
      goto LAB_00103467;
    }
    if ((long)param_2 < 0) {
      if ((long)param_4 < 0) {
        if ((param_2 != 0xffffffffffffffff) || (param_4 != 0xffffffffffffffff)) goto LAB_00103467;
        auVar8._8_8_ = 0;
        auVar8._0_8_ = param_3;
        auVar16._8_8_ = 0;
        auVar16._0_8_ = param_1;
        uVar22 = SUB168(auVar8 * auVar16,0);
        lVar24 = (SUB168(auVar8 * auVar16,8) - param_1) - param_3;
        if (lVar24 < 0) goto LAB_00103467;
        goto LAB_00103490;
      }
      if ((param_2 != 0xffffffffffffffff) || (param_4 != 0)) goto LAB_00103467;
      auVar6._8_8_ = 0;
      auVar6._0_8_ = param_1;
      auVar14._8_8_ = 0;
      auVar14._0_8_ = param_3;
      uVar22 = SUB168(auVar6 * auVar14,0);
      lVar24 = SUB168(auVar6 * auVar14,8) - param_3;
    }
    else {
      if (-1 < (long)param_4) {
        if (((param_2 == 0) && (param_4 == 0)) &&
           (auVar5._8_8_ = 0, auVar5._0_8_ = param_1, auVar13._8_8_ = 0, auVar13._0_8_ = param_3,
           -1 < SUB168(auVar5 * auVar13,8))) {
          return auVar5 * auVar13;
        }
        goto LAB_00103467;
      }
      if ((param_2 != 0) || (param_4 != 0xffffffffffffffff)) goto LAB_00103467;
      auVar7._8_8_ = 0;
      auVar7._0_8_ = param_3;
      auVar15._8_8_ = 0;
      auVar15._0_8_ = param_1;
      uVar22 = SUB168(auVar7 * auVar15,0);
      lVar24 = SUB168(auVar7 * auVar15,8) - param_1;
    }
    if (lVar24 < 0) {
LAB_00103490:
      auVar20._8_8_ = lVar24;
      auVar20._0_8_ = uVar22;
      return auVar20;
    }
  }
LAB_00103467:
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __negvdi2

void __negvdi2(long param_1)

{
  bool bVar1;
  
  bVar1 = SUB81((ulong)-param_1 >> 0x3f,0);
  if (-1 < param_1) {
    bVar1 = 0 < -param_1;
  }
  if (bVar1 == false) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __negvsi2

void __negvsi2(int param_1)

{
  bool bVar1;
  
  bVar1 = SUB41((uint)-param_1 >> 0x1f,0);
  if (-1 < param_1) {
    bVar1 = 0 < -param_1;
  }
  if (bVar1 == false) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __negvti2

void __negvti2(long param_1,long param_2)

{
  char cVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  
  lVar2 = param_2 + (ulong)(param_1 != 0);
  lVar3 = -lVar2;
  if (param_2 < 0) {
    cVar1 = (char)((ulong)lVar3 >> 0x38);
  }
  else {
    uVar4 = lVar3 >> 0x3f;
    cVar1 = (char)((uVar4 + lVar2) - (ulong)(uVar4 < (ulong)-param_1) >> 0x38);
  }
  if (-1 < cVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: __ffsdi2

int __ffsdi2(ulong param_1)

{
  int iVar1;
  
  iVar1 = 0;
  if (param_1 != 0) {
    iVar1 = 0;
    for (; (param_1 & 1) == 0; param_1 = param_1 >> 1 | 0x8000000000000000) {
      iVar1 = iVar1 + 1;
    }
    iVar1 = iVar1 + 1;
  }
  return iVar1;
}


// Function: __ffsti2

int __ffsti2(ulong param_1,ulong param_2)

{
  int iVar1;
  int iVar2;
  
  iVar2 = 1;
  if (param_1 == 0) {
    if (param_2 == 0) {
      return 0;
    }
    iVar2 = 0x41;
    param_1 = param_2;
  }
  iVar1 = 0;
  for (; (param_1 & 1) == 0; param_1 = param_1 >> 1 | 0x8000000000000000) {
    iVar1 = iVar1 + 1;
  }
  return iVar2 + iVar1;
}


// Function: __clzdi2

ulong __clzdi2(ulong param_1)

{
  ulong uVar1;
  
  uVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> uVar1 == 0; uVar1 = uVar1 - 1) {
    }
  }
  return uVar1 ^ 0x3f;
}


// Function: __clzti2

int __clzti2(ulong param_1,ulong param_2)

{
  long lVar1;
  int iVar2;
  
  if (param_2 != 0) {
    param_1 = param_2;
  }
  iVar2 = 0x40;
  if (param_2 != 0) {
    iVar2 = 0;
  }
  lVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  return iVar2 + ((uint)lVar1 ^ 0x3f);
}


// Function: __ctzdi2

long __ctzdi2(ulong param_1)

{
  long lVar1;
  
  lVar1 = 0;
  for (; (param_1 & 1) == 0; param_1 = param_1 >> 1 | 0x8000000000000000) {
    lVar1 = lVar1 + 1;
  }
  return lVar1;
}


// Function: __ctzti2

int __ctzti2(ulong param_1,ulong param_2)

{
  int iVar1;
  int iVar2;
  
  if (param_1 != 0) {
    param_2 = param_1;
  }
  iVar2 = 0x40;
  if (param_1 != 0) {
    iVar2 = 0;
  }
  iVar1 = 0;
  for (; (param_2 & 1) == 0; param_2 = param_2 >> 1 | 0x8000000000000000) {
    iVar1 = iVar1 + 1;
  }
  return iVar2 + iVar1;
}


// Function: __popcountdi2

int __popcountdi2(ulong param_1)

{
  int iVar1;
  byte bVar2;
  int iVar3;
  
  iVar1 = 0;
  iVar3 = 0;
  do {
    bVar2 = (byte)iVar3;
    iVar3 = iVar3 + 8;
    iVar1 = iVar1 + (uint)(byte)PTR___popcount_tab_00315200[param_1 >> (bVar2 & 0x3f) & 0xff];
  } while (iVar3 != 0x40);
  return iVar1;
}


// Function: __popcountti2

int __popcountti2(ulong param_1,ulong param_2)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
  iVar2 = 0;
  uVar3 = 0;
  do {
    bVar1 = (byte)uVar3 & 0x3f;
    uVar4 = (uint)(param_1 >> bVar1) | (uint)(param_2 << 0x40 - bVar1);
    if ((uVar3 & 0x40) != 0) {
      uVar4 = (uint)(param_2 >> ((byte)uVar3 & 0x3f));
    }
    uVar3 = uVar3 + 8;
    iVar2 = iVar2 + (uint)(byte)PTR___popcount_tab_00315200[uVar4 & 0xff];
  } while (uVar3 != 0x80);
  return iVar2;
}


// Function: __paritydi2

uint __paritydi2(ulong param_1)

{
  param_1 = param_1 >> 0x20 ^ param_1;
  param_1 = param_1 >> 0x10 ^ param_1;
  param_1 = param_1 >> 8 ^ param_1;
  return 0x6996 >> (((byte)(param_1 >> 4) ^ (byte)param_1) & 0xf) & 1;
}


// Function: __parityti2

uint __parityti2(ulong param_1,ulong param_2)

{
  ulong uVar1;
  
  uVar1 = (param_2 ^ param_1) >> 0x20 ^ param_2 ^ param_1;
  uVar1 = uVar1 >> 0x10 ^ uVar1;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return 0x6996 >> (((byte)(uVar1 >> 4) ^ (byte)uVar1) & 0xf) & 1;
}


// Function: __powisf2

ulong __powisf2(undefined8 param_1,uint param_2)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  undefined4 uVar4;
  
  uVar4 = (undefined4)((ulong)param_1 >> 0x20);
  fVar2 = (float)param_1;
  uVar1 = ((int)param_2 >> 0x1f ^ param_2) - ((int)param_2 >> 0x1f);
  fVar3 = fVar2;
  if ((uVar1 & 1) == 0) {
    uVar4 = 0;
    fVar3 = DAT_001123c0;
  }
  while (uVar1 = uVar1 >> 1, uVar1 != 0) {
    while (fVar2 = fVar2 * fVar2, (uVar1 & 1) != 0) {
      uVar1 = uVar1 >> 1;
      fVar3 = fVar3 * fVar2;
      if (uVar1 == 0) goto LAB_00103754;
    }
  }
LAB_00103754:
  if (-1 < (int)param_2) {
    return CONCAT44(uVar4,fVar3);
  }
  return (ulong)(uint)(DAT_001123c0 / fVar3);
}


// Function: __powidf2

double __powidf2(double param_1,uint param_2)

{
  uint uVar1;
  double dVar2;
  
  uVar1 = ((int)param_2 >> 0x1f ^ param_2) - ((int)param_2 >> 0x1f);
  dVar2 = param_1;
  if ((uVar1 & 1) == 0) {
    dVar2 = DAT_001123c8;
  }
  while (uVar1 = uVar1 >> 1, uVar1 != 0) {
    while (param_1 = param_1 * param_1, (uVar1 & 1) != 0) {
      uVar1 = uVar1 >> 1;
      dVar2 = dVar2 * param_1;
      if (uVar1 == 0) goto LAB_001037a4;
    }
  }
LAB_001037a4:
  if (-1 < (int)param_2) {
    return dVar2;
  }
  return DAT_001123c8 / dVar2;
}


// Function: __powixf2

void __powixf2(uint param_1)

{
  uint uVar1;
  
  uVar1 = ((int)param_1 >> 0x1f ^ param_1) - ((int)param_1 >> 0x1f);
  while (uVar1 = uVar1 >> 1, uVar1 != 0) {
    while ((uVar1 & 1) != 0) {
      uVar1 = uVar1 >> 1;
      if (uVar1 == 0) goto LAB_00103812;
    }
  }
LAB_00103812:
  if ((int)param_1 < 0) {
    return;
  }
  return;
}


// Function: __mulsc3

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 __mulsc3(float param_1,float param_2,float param_3,float param_4)

{
  bool bVar1;
  float fVar2;
  uint uVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  
  fVar8 = param_1 * param_3;
  fVar7 = param_2 * param_4;
  fVar6 = param_1 * param_4;
  fVar5 = param_2 * param_3;
  fVar2 = fVar8 - fVar7;
  fVar4 = fVar6 + fVar5;
  if ((!NAN(fVar2)) || (!NAN(fVar4))) goto LAB_00103865;
  uVar3 = DAT_001123c0;
  if ((!NAN(param_1 - param_1)) || (NAN(param_1))) {
    if ((NAN(param_2 - param_2)) && (!NAN(param_2))) {
      param_1 = (float)((uint)param_1 & DAT_001123f0);
      goto LAB_00103a51;
    }
    bVar1 = false;
  }
  else {
    param_1 = (float)((uint)param_1 & DAT_001123f0 | _DAT_001123e0);
    if ((!NAN(param_2 - param_2)) || (NAN(param_2))) {
      uVar3 = 0;
    }
LAB_00103a51:
    param_2 = (float)(uVar3 & DAT_00112400 | (uint)param_2 & DAT_001123f0);
    if (NAN(param_3)) {
      param_3 = (float)((uint)param_3 & DAT_001123f0);
    }
    if (NAN(param_4)) {
      param_4 = (float)((uint)param_4 & DAT_001123f0);
    }
    bVar1 = true;
  }
  uVar3 = DAT_001123c0;
  if ((!NAN(param_3 - param_3)) || (NAN(param_3))) {
    if ((NAN(param_4 - param_4)) && (!NAN(param_4))) {
      param_3 = (float)((uint)param_3 & DAT_001123f0);
      goto LAB_001039d2;
    }
    if (!bVar1) {
      if (((((!NAN(fVar8 - fVar8)) || (NAN(fVar8))) && ((!NAN(fVar7 - fVar7) || (NAN(fVar7))))) &&
          ((!NAN(fVar6 - fVar6) || (NAN(fVar6))))) && ((!NAN(fVar5 - fVar5) || (NAN(fVar5)))))
      goto LAB_00103865;
      if (NAN(param_1)) {
        param_1 = (float)((uint)param_1 & DAT_001123f0);
      }
      if (NAN(param_2)) {
        param_2 = (float)((uint)param_2 & DAT_001123f0);
      }
      if (NAN(param_3)) {
        param_3 = (float)((uint)param_3 & DAT_001123f0);
      }
      if (NAN(param_4)) {
        param_4 = (float)((uint)param_4 & DAT_001123f0);
      }
    }
  }
  else {
    param_3 = (float)((uint)param_3 & DAT_001123f0 | _DAT_001123e0);
    if ((!NAN(param_4 - param_4)) || (NAN(param_4))) {
      uVar3 = 0;
    }
LAB_001039d2:
    param_4 = (float)(uVar3 & DAT_00112400 | (uint)param_4 & DAT_001123f0);
    if (NAN(param_1)) {
      param_1 = (float)((uint)param_1 & DAT_001123f0);
    }
    if (NAN(param_2)) {
      param_2 = (float)((uint)param_2 & DAT_001123f0);
    }
  }
  fVar2 = (param_1 * param_3 - param_2 * param_4) * DAT_001123d0;
  fVar4 = (param_1 * param_4 + param_2 * param_3) * DAT_001123d0;
LAB_00103865:
  return CONCAT44(fVar4,fVar2);
}


// Function: __muldc3

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16] __muldc3(double param_1,double param_2,double param_3,double param_4)

{
  bool bVar1;
  ulong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  
  dVar6 = param_1 * param_3;
  dVar5 = param_2 * param_4;
  dVar4 = param_1 * param_4;
  dVar3 = param_2 * param_3;
  auVar7._0_8_ = dVar6 - dVar5;
  auVar7._8_8_ = dVar4 + dVar3;
  if ((!NAN(auVar7._0_8_)) || (!NAN(auVar7._8_8_))) goto LAB_00103b24;
  uVar2 = DAT_001123c8;
  if ((!NAN(param_1 - param_1)) || (NAN(param_1))) {
    if ((NAN(param_2 - param_2)) && (!NAN(param_2))) {
      param_1 = (double)((ulong)param_1 & DAT_00112430);
      goto LAB_00103d32;
    }
    bVar1 = false;
  }
  else {
    param_1 = (double)((ulong)param_1 & DAT_00112430 | (ulong)DAT_00112420);
    if ((!NAN(param_2 - param_2)) || (NAN(param_2))) {
      uVar2 = 0;
    }
LAB_00103d32:
    param_2 = (double)(uVar2 & DAT_00112440 | (ulong)param_2 & DAT_00112430);
    if (NAN(param_3)) {
      param_3 = (double)((ulong)param_3 & DAT_00112430);
    }
    if (NAN(param_4)) {
      param_4 = (double)((ulong)param_4 & DAT_00112430);
    }
    bVar1 = true;
  }
  uVar2 = DAT_001123c8;
  if ((!NAN(param_3 - param_3)) || (NAN(param_3))) {
    if ((!NAN(param_4 - param_4)) || (NAN(param_4))) {
      if (!bVar1) {
        if (((((!NAN(dVar6 - dVar6)) || (NAN(dVar6))) && ((!NAN(dVar5 - dVar5) || (NAN(dVar5))))) &&
            ((!NAN(dVar4 - dVar4) || (NAN(dVar4))))) && ((!NAN(dVar3 - dVar3) || (NAN(dVar3))))) {
LAB_00103b24:
          return auVar7;
        }
        if (NAN(param_1)) {
          param_1 = (double)((ulong)param_1 & DAT_00112430);
        }
        if (NAN(param_2)) {
          param_2 = (double)((ulong)param_2 & DAT_00112430);
        }
        if (NAN(param_3)) {
          param_3 = (double)((ulong)param_3 & DAT_00112430);
        }
        if (NAN(param_4)) {
          param_4 = (double)((ulong)param_4 & DAT_00112430);
        }
      }
      goto LAB_00103c27;
    }
    param_3 = (double)((ulong)param_3 & DAT_00112430);
  }
  else {
    param_3 = (double)((ulong)param_3 & DAT_00112430 | (ulong)DAT_00112420);
    if ((!NAN(param_4 - param_4)) || (NAN(param_4))) {
      uVar2 = 0;
    }
  }
  param_4 = (double)(uVar2 & DAT_00112440 | (ulong)param_4 & DAT_00112430);
  if (NAN(param_1)) {
    param_1 = (double)((ulong)param_1 & DAT_00112430);
  }
  if (NAN(param_2)) {
    param_2 = (double)((ulong)param_2 & DAT_00112430);
  }
LAB_00103c27:
  auVar8._0_8_ = (param_1 * param_3 - param_2 * param_4) * DAT_00112410;
  auVar8._8_8_ = (param_1 * param_4 + param_3 * param_2) * DAT_00112410;
  return auVar8;
}


// Function: __mulxc3

void __mulxc3(void)

{
  return;
}


// Function: __divsc3

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 __divsc3(float param_1,float param_2,float param_3,float param_4)

{
  bool bVar1;
  bool bVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  uint uVar6;
  
  if ((float)((uint)param_4 & DAT_00112400) <= (float)((uint)param_3 & DAT_00112400)) {
    fVar4 = param_4 / param_3;
    fVar5 = param_4 * fVar4 + param_3;
    fVar3 = (param_2 * fVar4 + param_1) / fVar5;
    fVar5 = (param_2 - fVar4 * param_1) / fVar5;
  }
  else {
    fVar4 = param_3 / param_4;
    fVar5 = param_3 * fVar4 + param_4;
    fVar3 = (param_1 * fVar4 + param_2) / fVar5;
    fVar5 = (fVar4 * param_2 - param_1) / fVar5;
  }
  if ((!NAN(fVar3)) || (!NAN(fVar5) && !NAN(fVar5))) goto LAB_0010421b;
  if ((param_3 == 0.0) && (param_4 == 0.0)) {
    if ((!NAN(param_1)) || (!NAN(param_2))) {
      fVar5 = (float)((uint)param_3 & DAT_001123f0 | (uint)DAT_00112450);
      fVar3 = param_1 * fVar5;
      fVar5 = param_2 * fVar5;
      goto LAB_0010421b;
    }
    bVar1 = NAN(param_1 - param_1);
LAB_001042f0:
    if ((!NAN(param_3 - param_3)) || (bVar2 = true, NAN(param_3))) goto LAB_00104303;
  }
  else {
    bVar1 = NAN(param_1 - param_1);
    if ((!bVar1) || (NAN(param_1))) {
      if ((!NAN(param_2 - param_2)) || (bVar2 = false, NAN(param_2))) goto LAB_001042f0;
    }
    else {
      bVar2 = true;
    }
    if (NAN(param_3 - param_3)) goto LAB_001042f0;
    if (!NAN(param_4 - param_4)) {
      uVar6 = 0;
      if (bVar2) {
        uVar6 = DAT_001123c0;
      }
      fVar5 = (float)(uVar6 & DAT_00112400 | (uint)param_1 & DAT_001123f0);
      uVar6 = 0;
      if ((NAN(param_2 - param_2)) && (!NAN(param_2))) {
        uVar6 = DAT_001123c0;
      }
      fVar4 = (float)(~DAT_001123f0 & uVar6 | (uint)param_2 & DAT_001123f0);
      fVar3 = (fVar5 * param_3 + fVar4 * param_4) * DAT_001123d0;
      fVar5 = (fVar4 * param_3 - fVar5 * param_4) * DAT_001123d0;
      goto LAB_0010421b;
    }
LAB_00104303:
    if ((!NAN(param_4 - param_4)) || (NAN(param_4))) goto LAB_0010421b;
    bVar2 = false;
  }
  if ((!bVar1) && (!NAN(param_2 - param_2))) {
    uVar6 = 0;
    if (bVar2) {
      uVar6 = DAT_001123c0;
    }
    fVar5 = (float)(uVar6 & DAT_00112400 | (uint)param_3 & DAT_001123f0);
    if ((!NAN(param_4 - param_4)) || (uVar6 = DAT_001123c0, NAN(param_4))) {
      uVar6 = 0;
    }
    fVar4 = (float)(~DAT_001123f0 & uVar6 | (uint)param_4 & DAT_001123f0);
    fVar3 = (param_1 * fVar5 + param_2 * fVar4) * 0.0;
    fVar5 = (fVar5 * param_2 - param_1 * fVar4) * 0.0;
  }
LAB_0010421b:
  return CONCAT44(fVar5,fVar3);
}


// Function: __divdc3

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16] __divdc3(double param_1,double param_2,double param_3,double param_4)

{
  bool bVar1;
  bool bVar2;
  double dVar3;
  double dVar4;
  ulong uVar5;
  double dVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  
  if ((double)((ulong)param_4 & DAT_00112440) <= (double)((ulong)param_3 & DAT_00112440)) {
    dVar4 = param_4 / param_3;
    dVar6 = param_4 * dVar4 + param_3;
    dVar3 = (param_2 * dVar4 + param_1) / dVar6;
    dVar6 = (param_2 - dVar4 * param_1) / dVar6;
  }
  else {
    dVar4 = param_3 / param_4;
    dVar6 = param_3 * dVar4 + param_4;
    dVar3 = (param_1 * dVar4 + param_2) / dVar6;
    dVar6 = (dVar4 * param_2 - param_1) / dVar6;
  }
  if ((!NAN(dVar3)) || (!NAN(dVar6))) goto LAB_0010452c;
  if ((param_3 == 0.0) && (param_4 == 0.0)) {
    if ((!NAN(param_1)) || (!NAN(param_2))) {
      dVar3 = (double)((ulong)param_3 & DAT_00112430 | (ulong)DAT_00112460);
      auVar8._8_8_ = dVar3 * param_2;
      auVar8._0_8_ = param_1 * dVar3;
      return auVar8;
    }
    bVar1 = NAN(param_1 - param_1);
LAB_001045ff:
    if ((!NAN(param_3 - param_3)) || (bVar2 = true, NAN(param_3))) goto LAB_00104614;
  }
  else {
    bVar1 = NAN(param_1 - param_1);
    if ((!bVar1) || (NAN(param_1))) {
      if ((!NAN(param_2 - param_2)) || (bVar2 = false, NAN(param_2))) goto LAB_001045ff;
    }
    else {
      bVar2 = true;
    }
    if (NAN(param_3 - param_3)) goto LAB_001045ff;
    if (!NAN(param_4 - param_4)) {
      uVar5 = 0;
      if (bVar2) {
        uVar5 = DAT_001123c8;
      }
      dVar3 = (double)(uVar5 & DAT_00112440 | (ulong)param_1 & DAT_00112430);
      if ((!NAN(param_2 - param_2)) || (uVar5 = DAT_001123c8, NAN(param_2))) {
        uVar5 = 0;
      }
      dVar6 = (double)(uVar5 & DAT_00112440 | (ulong)param_2 & DAT_00112430);
      auVar10._0_8_ = (dVar3 * param_3 + dVar6 * param_4) * DAT_00112410;
      auVar10._8_8_ = (dVar6 * param_3 - dVar3 * param_4) * DAT_00112410;
      return auVar10;
    }
LAB_00104614:
    if ((!NAN(param_4 - param_4)) || (NAN(param_4))) goto LAB_0010452c;
    bVar2 = false;
  }
  if ((!bVar1) && (!NAN(param_2 - param_2))) {
    uVar5 = 0;
    if (bVar2) {
      uVar5 = DAT_001123c8;
    }
    dVar3 = (double)(uVar5 & DAT_00112440 | (ulong)param_3 & DAT_00112430);
    if ((!NAN(param_4 - param_4)) || (uVar5 = DAT_001123c8, NAN(param_4))) {
      uVar5 = 0;
    }
    dVar6 = (double)(~DAT_00112430 & uVar5 | (ulong)param_4 & DAT_00112430);
    auVar9._0_8_ = (param_1 * dVar3 + param_2 * dVar6) * 0.0;
    auVar9._8_8_ = (dVar3 * param_2 - dVar6 * param_1) * 0.0;
    return auVar9;
  }
LAB_0010452c:
  auVar7._8_8_ = dVar6;
  auVar7._0_8_ = dVar3;
  return auVar7;
}


// Function: __divxc3

/* WARNING: Type propagation algorithm not settling */

void __divxc3(void)

{
  return;
}


// Function: __bswapsi2

uint __bswapsi2(uint param_1)

{
  return param_1 >> 0x18 | (param_1 & 0xff0000) >> 8 | (param_1 & 0xff00) << 8 | param_1 << 0x18;
}


// Function: __bswapdi2

ulong __bswapdi2(ulong param_1)

{
  return param_1 >> 0x38 | (param_1 & 0xff000000000000) >> 0x28 | (param_1 & 0xff0000000000) >> 0x18
         | (param_1 & 0xff00000000) >> 8 | (param_1 & 0xff000000) << 8 |
         (param_1 & 0xff0000) << 0x18 | (param_1 & 0xff00) << 0x28 | param_1 << 0x38;
}


// Function: __clrsbdi2

int __clrsbdi2(ulong param_1)

{
  long lVar1;
  
  param_1 = param_1 ^ (long)param_1 >> 0x3f;
  if (param_1 == 0) {
    return 0x3f;
  }
  lVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  return ((uint)lVar1 ^ 0x3f) - 1;
}


// Function: __clrsbti2

int __clrsbti2(ulong param_1,ulong param_2)

{
  long lVar1;
  int iVar2;
  
  if ((param_2 == 0) || (param_1 = ~param_1, param_2 == 0xffffffffffffffff)) {
    if (param_1 == 0) {
      return 0x7f;
    }
    iVar2 = 0x40;
  }
  else {
    iVar2 = 0;
    param_1 = (long)param_2 >> 0x3f ^ param_2;
  }
  lVar1 = 0x3f;
  if (param_1 != 0) {
    for (; param_1 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  return iVar2 + -1 + ((uint)lVar1 ^ 0x3f);
}


// Function: __fixunssfdi

long __fixunssfdi(float param_1)

{
  if (param_1 < DAT_00112474) {
    return (long)param_1;
  }
  return (long)(param_1 - DAT_00112474) + -0x8000000000000000;
}


// Function: __fixunsdfdi

long __fixunsdfdi(double param_1)

{
  if (param_1 < DAT_00112478) {
    return (long)param_1;
  }
  return (long)(param_1 - DAT_00112478) + -0x8000000000000000;
}


// Function: __fixunsxfdi

long __fixunsxfdi(void)

{
  longdouble in_stack_00000008;
  
  if (in_stack_00000008 < (longdouble)DAT_00112474) {
    return (long)ROUND(in_stack_00000008);
  }
  return (long)ROUND(in_stack_00000008 - (longdouble)DAT_00112474) + -0x8000000000000000;
}


// Function: __fixsfti

long __fixsfti(float param_1)

{
  long lVar1;
  
  if (0.0 <= param_1) {
    lVar1 = __fixunssfti();
    return lVar1;
  }
  lVar1 = __fixunssfti((uint)param_1 ^ DAT_001123f0);
  return -lVar1;
}


// Function: __fixdfti

long __fixdfti(double param_1)

{
  long lVar1;
  
  if (0.0 <= param_1) {
    lVar1 = __fixunsdfti();
    return lVar1;
  }
  lVar1 = __fixunsdfti((ulong)param_1 ^ DAT_00112430);
  return -lVar1;
}


// Function: __fixxfti

long __fixxfti(void)

{
  long lVar1;
  longdouble in_stack_00000008;
  
  if ((longdouble)0 <= in_stack_00000008) {
    lVar1 = __fixunsxfti();
    return lVar1;
  }
  lVar1 = __fixunsxfti();
  return -lVar1;
}


// Function: __fixunssfti

ulong __fixunssfti(float param_1)

{
  ulong uVar1;
  double dVar2;
  
  dVar2 = DAT_00112480 * (double)param_1;
  if (DAT_00112478 <= dVar2) {
    uVar1 = (long)(dVar2 - DAT_00112478) ^ 0x8000000000000000;
  }
  else {
    uVar1 = (ulong)dVar2;
  }
  dVar2 = (double)param_1 - (double)uVar1 * DAT_00112488;
  if (DAT_00112478 <= dVar2) {
    return (long)(dVar2 - DAT_00112478) ^ 0x8000000000000000;
  }
  return (long)dVar2;
}


// Function: __fixunsdfti

ulong __fixunsdfti(double param_1)

{
  ulong uVar1;
  double dVar2;
  
  dVar2 = DAT_00112480 * param_1;
  if (DAT_00112478 <= dVar2) {
    uVar1 = (long)(dVar2 - DAT_00112478) ^ 0x8000000000000000;
  }
  else {
    uVar1 = (ulong)dVar2;
  }
  param_1 = param_1 - (double)uVar1 * DAT_00112488;
  if (DAT_00112478 <= param_1) {
    return (long)(param_1 - DAT_00112478) ^ 0x8000000000000000;
  }
  return (long)param_1;
}


// Function: __fixunsxfti

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16] __fixunsxfti(void)

{
  ulong uVar1;
  ulong uVar2;
  longdouble in_ST0;
  longdouble lVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  longdouble in_stack_00000008;
  
  if (in_stack_00000008 < (longdouble)0) {
    return ZEXT816(0);
  }
  lVar3 = in_stack_00000008 * (longdouble)_DAT_00112490;
  if ((longdouble)DAT_00112474 <= lVar3) {
    uVar1 = (long)ROUND(lVar3 - (longdouble)DAT_00112474) ^ 0x8000000000000000;
  }
  else {
    uVar1 = (ulong)ROUND(lVar3);
  }
  __floatuntixf(0,uVar1);
  in_stack_00000008 = in_stack_00000008 - in_ST0;
  if ((longdouble)0 <= in_stack_00000008) {
    if ((longdouble)DAT_00112474 <= in_stack_00000008) {
      uVar2 = (long)ROUND(in_stack_00000008 - (longdouble)DAT_00112474) ^ 0x8000000000000000;
    }
    else {
      uVar2 = (ulong)ROUND(in_stack_00000008);
    }
    auVar4._8_8_ = uVar1;
    auVar4._0_8_ = uVar2;
    return auVar4;
  }
  in_stack_00000008 = -in_stack_00000008;
  if ((longdouble)DAT_00112474 <= in_stack_00000008) {
    uVar2 = (long)ROUND(in_stack_00000008 - (longdouble)DAT_00112474) ^ 0x8000000000000000;
  }
  else {
    uVar2 = (ulong)ROUND(in_stack_00000008);
  }
  auVar5._8_8_ = uVar1 - (uVar2 != 0);
  auVar5._0_8_ = -uVar2;
  return auVar5;
}


// Function: __floattisf

float __floattisf(ulong param_1,ulong param_2)

{
  byte bVar1;
  ulong uVar2;
  long lVar3;
  ulong uVar4;
  float fVar5;
  
  if ((long)param_1 >> 0x3f == param_2) {
    return (float)(long)param_1;
  }
  uVar2 = (param_2 ^ (long)param_2 >> 0x3f) - ((long)param_2 >> 0x3f);
  lVar3 = 0x3f;
  if (uVar2 != 0) {
    for (; uVar2 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar3 = (long)(int)((uint)lVar3 ^ 0x3f);
  if (lVar3 == 0) {
    return DAT_00112498;
  }
  uVar4 = 0x41 - lVar3;
  bVar1 = (byte)uVar4;
  uVar2 = param_1 >> (bVar1 & 0x3f) | param_2 << 0x40 - (bVar1 & 0x3f);
  if ((uVar4 & 0x40) != 0) {
    uVar2 = (long)param_2 >> (bVar1 & 0x3f);
  }
  if (param_1 << (0x40 - bVar1 & 0x3f) != 0) {
    uVar2 = uVar2 | 1;
  }
  if (uVar4 == 0x40) {
    return (float)(long)uVar2 * DAT_00112494;
  }
  fVar5 = DAT_00112474;
  if (uVar4 != 0x3f) {
    fVar5 = (float)(1L << (bVar1 & 0x3f));
  }
  return (float)(long)uVar2 * fVar5;
}


// Function: __floattidf

double __floattidf(ulong param_1,ulong param_2)

{
  byte bVar1;
  ulong uVar2;
  long lVar3;
  ulong uVar4;
  double dVar5;
  
  if ((long)param_1 >> 0x3f == param_2) {
    return (double)(long)param_1;
  }
  uVar2 = (param_2 ^ (long)param_2 >> 0x3f) - ((long)param_2 >> 0x3f);
  lVar3 = 0x3f;
  if (uVar2 != 0) {
    for (; uVar2 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar3 = (long)(int)((uint)lVar3 ^ 0x3f);
  if (lVar3 == 0) {
    return DAT_001124a0;
  }
  uVar4 = 0x41 - lVar3;
  bVar1 = (byte)uVar4;
  uVar2 = param_1 >> (bVar1 & 0x3f) | param_2 << 0x40 - (bVar1 & 0x3f);
  if ((uVar4 & 0x40) != 0) {
    uVar2 = (long)param_2 >> (bVar1 & 0x3f);
  }
  if (param_1 << (0x40 - bVar1 & 0x3f) != 0) {
    uVar2 = uVar2 | 1;
  }
  if (uVar4 == 0x40) {
    return (double)(long)uVar2 * DAT_00112488;
  }
  dVar5 = DAT_00112478;
  if (uVar4 != 0x3f) {
    dVar5 = (double)(1L << (bVar1 & 0x3f));
  }
  return (double)(long)uVar2 * dVar5;
}


// Function: __floattixf

void __floattixf(long param_1)

{
  if (-1 < param_1) {
    return;
  }
  return;
}


// Function: __floatuntisf

float __floatuntisf(ulong param_1,ulong param_2)

{
  long lVar1;
  byte bVar2;
  ulong uVar3;
  ulong uVar4;
  float fVar5;
  
  if (param_2 == 0) {
    if (-1 < (long)param_1) {
      return (float)(long)param_1;
    }
    return (float)param_1;
  }
  lVar1 = 0x3f;
  if (param_2 != 0) {
    for (; param_2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  uVar4 = 0x40 - (long)(int)((uint)lVar1 ^ 0x3f);
  bVar2 = (byte)uVar4;
  uVar3 = param_1 >> (bVar2 & 0x3f) | param_2 << 0x40 - (bVar2 & 0x3f);
  if ((uVar4 & 0x40) != 0) {
    uVar3 = param_2 >> (bVar2 & 0x3f);
  }
  if (param_1 << (0x40 - bVar2 & 0x3f) != 0) {
    uVar3 = uVar3 | 1;
  }
  fVar5 = (float)uVar3;
  if (uVar4 != 0x40) {
    if (uVar4 != 0x3f) {
      return fVar5 * (float)(1L << (bVar2 & 0x3f));
    }
    return fVar5 * DAT_00112474;
  }
  return fVar5 * DAT_00112494;
}


// Function: __floatuntidf

double __floatuntidf(ulong param_1,ulong param_2)

{
  long lVar1;
  byte bVar2;
  ulong uVar3;
  ulong uVar4;
  double dVar5;
  
  if (param_2 == 0) {
    if (-1 < (long)param_1) {
      return (double)(long)param_1;
    }
    return (double)param_1;
  }
  lVar1 = 0x3f;
  if (param_2 != 0) {
    for (; param_2 >> lVar1 == 0; lVar1 = lVar1 + -1) {
    }
  }
  uVar4 = 0x40 - (long)(int)((uint)lVar1 ^ 0x3f);
  bVar2 = (byte)uVar4;
  uVar3 = param_1 >> (bVar2 & 0x3f) | param_2 << 0x40 - (bVar2 & 0x3f);
  if ((uVar4 & 0x40) != 0) {
    uVar3 = param_2 >> (bVar2 & 0x3f);
  }
  if (param_1 << (0x40 - bVar2 & 0x3f) != 0) {
    uVar3 = uVar3 | 1;
  }
  dVar5 = (double)uVar3;
  if (uVar4 != 0x40) {
    if (uVar4 != 0x3f) {
      return dVar5 * (double)(1L << (bVar2 & 0x3f));
    }
    return dVar5 * DAT_00112478;
  }
  return dVar5 * DAT_00112488;
}


// Function: __floatuntixf

void __floatuntixf(long param_1)

{
  if (-1 < param_1) {
    return;
  }
  return;
}


// Function: __divti3

undefined1  [16] __divti3(ulong param_1,ulong param_2,ulong param_3,ulong param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  byte bVar9;
  byte bVar10;
  ulong uVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  bool bVar15;
  undefined1 auVar16 [16];
  
  uVar14 = 0;
  if ((long)param_2 < 0) {
    bVar15 = param_1 != 0;
    param_1 = -param_1;
    uVar14 = 0xffffffffffffffff;
    param_2 = -(param_2 + bVar15);
  }
  if ((long)param_4 < 0) {
    bVar15 = param_3 != 0;
    param_3 = -param_3;
    uVar14 = ~uVar14;
    param_4 = -(param_4 + bVar15);
  }
  if (param_4 == 0) {
    if (param_2 < param_3) {
      uVar12 = 0;
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_3;
      auVar4._8_8_ = param_2;
      auVar4._0_8_ = param_1;
      uVar11 = SUB168(auVar4 / auVar1,0);
    }
    else {
      if (param_3 == 0) {
        param_3 = SUB168((ZEXT816(0) << 0x40 | ZEXT816(1)) / ZEXT816(0),0);
      }
      uVar12 = param_2 / param_3;
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_3;
      auVar5._8_8_ = param_2 % param_3;
      auVar5._0_8_ = param_1;
      uVar11 = SUB168(auVar5 / auVar2,0);
    }
    goto LAB_001054ab;
  }
  if (param_4 <= param_2) {
    uVar11 = 0x3f;
    if (param_4 != 0) {
      for (; param_4 >> uVar11 == 0; uVar11 = uVar11 - 1) {
      }
    }
    bVar10 = (byte)(uVar11 ^ 0x3f);
    if ((int)(uVar11 ^ 0x3f) != 0) {
      bVar9 = 0x40 - bVar10;
      auVar3._8_8_ = 0;
      auVar3._0_8_ = param_3 >> (bVar9 & 0x3f) | param_4 << (bVar10 & 0x3f);
      auVar6._8_8_ = param_2 >> (bVar9 & 0x3f);
      auVar6._0_8_ = param_1 >> (bVar9 & 0x3f) | param_2 << (bVar10 & 0x3f);
      uVar11 = SUB168(auVar6 / auVar3,0);
      uVar12 = SUB168(auVar6 % auVar3,0);
      auVar7._8_8_ = 0;
      auVar7._0_8_ = uVar11;
      auVar8._8_8_ = 0;
      auVar8._0_8_ = param_3 << (bVar10 & 0x3f);
      uVar13 = SUB168(auVar7 * auVar8,8);
      if ((uVar12 < uVar13) ||
         ((param_1 << (bVar10 & 0x3f) < SUB168(auVar7 * auVar8,0) && (uVar12 == uVar13)))) {
        uVar11 = uVar11 - 1;
      }
      uVar12 = 0;
      goto LAB_001054ab;
    }
    if ((param_3 <= param_1) || (param_4 < param_2)) {
      uVar12 = 0;
      uVar11 = 1;
      goto LAB_001054ab;
    }
  }
  uVar12 = 0;
  uVar11 = 0;
LAB_001054ab:
  if (uVar14 != 0) {
    bVar15 = uVar11 != 0;
    uVar11 = -uVar11;
    uVar12 = -(uVar12 + bVar15);
  }
  auVar16._8_8_ = uVar12;
  auVar16._0_8_ = uVar11;
  return auVar16;
}


// Function: __modti3

undefined1  [16] __modti3(ulong param_1,ulong param_2,ulong param_3,ulong param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  byte bVar9;
  undefined1 auVar10 [16];
  byte bVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  long lVar15;
  bool bVar16;
  undefined1 auVar17 [16];
  
  lVar15 = 0;
  if ((long)param_2 < 0) {
    bVar16 = param_1 != 0;
    param_1 = -param_1;
    lVar15 = -1;
    param_2 = -(param_2 + bVar16);
  }
  if ((long)param_4 < 0) {
    bVar16 = param_3 != 0;
    param_3 = -param_3;
    param_4 = -(param_4 + bVar16);
  }
  if (param_4 == 0) {
    if (param_2 < param_3) {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_3;
      auVar4._8_8_ = param_2;
      auVar4._0_8_ = param_1;
      param_1 = SUB168(auVar4 % auVar1,0);
    }
    else {
      if (param_3 == 0) {
        param_3 = SUB168((ZEXT816(0) << 0x40 | ZEXT816(1)) / ZEXT816(0),0);
      }
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_3;
      auVar5._8_8_ = param_2 % param_3;
      auVar5._0_8_ = param_1;
      param_1 = SUB168(auVar5 % auVar2,0);
    }
    param_2 = 0;
  }
  else if (param_4 <= param_2) {
    uVar12 = 0x3f;
    if (param_4 != 0) {
      for (; param_4 >> uVar12 == 0; uVar12 = uVar12 - 1) {
      }
    }
    bVar11 = (byte)(uVar12 ^ 0x3f);
    if ((int)(uVar12 ^ 0x3f) == 0) {
      if ((param_3 <= param_1) || (param_4 < param_2)) {
        bVar16 = param_1 < param_3;
        param_1 = param_1 - param_3;
        param_2 = (param_2 - param_4) - (ulong)bVar16;
      }
    }
    else {
      bVar9 = 0x40 - bVar11;
      uVar13 = param_3 << (bVar11 & 0x3f);
      uVar14 = param_3 >> (bVar9 & 0x3f) | param_4 << (bVar11 & 0x3f);
      auVar10._8_8_ = uVar14;
      auVar10._0_8_ = uVar13;
      uVar12 = param_1 << (bVar11 & 0x3f);
      auVar3._8_8_ = 0;
      auVar3._0_8_ = uVar14;
      auVar6._8_8_ = param_2 >> (bVar9 & 0x3f);
      auVar6._0_8_ = param_1 >> (bVar9 & 0x3f) | param_2 << (bVar11 & 0x3f);
      uVar14 = SUB168(auVar6 % auVar3,0);
      auVar7._8_8_ = 0;
      auVar7._0_8_ = SUB168(auVar6 / auVar3,0);
      auVar8._8_8_ = 0;
      auVar8._0_8_ = uVar13;
      auVar7 = auVar7 * auVar8;
      if ((uVar14 < auVar7._8_8_) || ((uVar12 < auVar7._0_8_ && (uVar14 == auVar7._8_8_)))) {
        auVar7 = auVar7 - auVar10;
      }
      param_2 = (uVar14 - auVar7._8_8_) - (ulong)(uVar12 < auVar7._0_8_);
      param_1 = uVar12 - auVar7._0_8_ >> (bVar11 & 0x3f) | param_2 << (bVar9 & 0x3f);
      param_2 = param_2 >> (bVar11 & 0x3f);
    }
  }
  if (lVar15 != 0) {
    bVar16 = param_1 != 0;
    param_1 = -param_1;
    param_2 = -(param_2 + bVar16);
  }
  auVar17._8_8_ = param_2;
  auVar17._0_8_ = param_1;
  return auVar17;
}


// Function: __udivti3

undefined1  [16] __udivti3(ulong param_1,ulong param_2,ulong param_3,ulong param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  byte bVar9;
  byte bVar10;
  ulong uVar11;
  ulong uVar12;
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  
  if (param_4 == 0) {
    if (param_3 <= param_2) {
      if (param_3 == 0) {
        param_3 = SUB168((ZEXT816(0) << 0x40 | ZEXT816(1)) / ZEXT816(0),0);
      }
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_3;
      auVar4._8_8_ = param_2 % param_3;
      auVar4._0_8_ = param_1;
      auVar13._0_8_ = SUB168(auVar4 / auVar1,0);
      auVar13._8_8_ = param_2 / param_3;
      return auVar13;
    }
    auVar2._8_8_ = 0;
    auVar2._0_8_ = param_3;
    auVar5._8_8_ = param_2;
    auVar5._0_8_ = param_1;
    auVar14._0_8_ = SUB168(auVar5 / auVar2,0);
    auVar14._8_8_ = 0;
    return auVar14;
  }
  if (param_2 < param_4) {
    return ZEXT816(0);
  }
  uVar11 = 0x3f;
  if (param_4 != 0) {
    for (; param_4 >> uVar11 == 0; uVar11 = uVar11 - 1) {
    }
  }
  bVar10 = (byte)(uVar11 ^ 0x3f);
  if ((int)(uVar11 ^ 0x3f) == 0) {
    if ((param_1 < param_3) && (param_2 <= param_4)) {
      return ZEXT816(0);
    }
    return ZEXT816(1);
  }
  bVar9 = 0x40 - bVar10;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = param_3 >> (bVar9 & 0x3f) | param_4 << (bVar10 & 0x3f);
  auVar6._8_8_ = param_2 >> (bVar9 & 0x3f);
  auVar6._0_8_ = param_1 >> (bVar9 & 0x3f) | param_2 << (bVar10 & 0x3f);
  auVar15._0_8_ = SUB168(auVar6 / auVar3,0);
  uVar11 = SUB168(auVar6 % auVar3,0);
  auVar7._8_8_ = 0;
  auVar7._0_8_ = auVar15._0_8_;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = param_3 << (bVar10 & 0x3f);
  uVar12 = SUB168(auVar7 * auVar8,8);
  if ((uVar12 <= uVar11) &&
     ((SUB168(auVar7 * auVar8,0) <= param_1 << (bVar10 & 0x3f) || (uVar11 != uVar12)))) {
    auVar15._8_8_ = 0;
    return auVar15;
  }
  auVar16._8_8_ = 0;
  auVar16._0_8_ = auVar15._0_8_ - 1;
  return auVar16;
}


// Function: __umodti3

undefined1  [16] __umodti3(ulong param_1,ulong param_2,ulong param_3,ulong param_4)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  byte bVar9;
  undefined1 auVar10 [16];
  byte bVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  bool bVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  
  if (param_4 == 0) {
    if (param_2 < param_3) {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_3;
      auVar4._8_8_ = param_2;
      auVar4._0_8_ = param_1;
      param_1 = SUB168(auVar4 % auVar1,0);
    }
    else {
      if (param_3 == 0) {
        param_3 = SUB168((ZEXT816(0) << 0x40 | ZEXT816(1)) / ZEXT816(0),0);
      }
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_3;
      auVar5._8_8_ = param_2 % param_3;
      auVar5._0_8_ = param_1;
      param_1 = SUB168(auVar5 % auVar2,0);
    }
    param_2 = 0;
  }
  else {
    if (param_2 < param_4) {
      auVar17._8_8_ = param_2;
      auVar17._0_8_ = param_1;
      return auVar17;
    }
    uVar14 = 0x3f;
    if (param_4 != 0) {
      for (; param_4 >> uVar14 == 0; uVar14 = uVar14 - 1) {
      }
    }
    bVar11 = (byte)(uVar14 ^ 0x3f);
    if ((int)(uVar14 ^ 0x3f) != 0) {
      bVar9 = 0x40 - bVar11;
      uVar12 = param_3 << (bVar11 & 0x3f);
      uVar14 = param_3 >> (bVar9 & 0x3f) | param_4 << (bVar11 & 0x3f);
      auVar10._8_8_ = uVar14;
      auVar10._0_8_ = uVar12;
      uVar13 = param_1 << (bVar11 & 0x3f);
      auVar3._8_8_ = 0;
      auVar3._0_8_ = uVar14;
      auVar6._8_8_ = param_2 >> (bVar9 & 0x3f);
      auVar6._0_8_ = param_1 >> (bVar9 & 0x3f) | param_2 << (bVar11 & 0x3f);
      uVar14 = SUB168(auVar6 % auVar3,0);
      auVar7._8_8_ = 0;
      auVar7._0_8_ = SUB168(auVar6 / auVar3,0);
      auVar8._8_8_ = 0;
      auVar8._0_8_ = uVar12;
      auVar7 = auVar7 * auVar8;
      if ((uVar14 < auVar7._8_8_) || ((uVar13 < auVar7._0_8_ && (uVar14 == auVar7._8_8_)))) {
        auVar7 = auVar7 - auVar10;
      }
      uVar14 = (uVar14 - auVar7._8_8_) - (ulong)(uVar13 < auVar7._0_8_);
      auVar18._0_8_ = uVar13 - auVar7._0_8_ >> (bVar11 & 0x3f) | uVar14 << (bVar9 & 0x3f);
      auVar18._8_8_ = uVar14 >> (bVar11 & 0x3f);
      return auVar18;
    }
    if ((param_3 <= param_1) || (param_4 < param_2)) {
      bVar15 = param_1 < param_3;
      param_1 = param_1 - param_3;
      param_2 = (param_2 - param_4) - (ulong)bVar15;
    }
  }
  auVar16._8_8_ = param_2;
  auVar16._0_8_ = param_1;
  return auVar16;
}


// Function: __udiv_w_sdiv

undefined8 __udiv_w_sdiv(void)

{
  return 0;
}


// Function: __udivmodti4

undefined1  [16]
__udivmodti4(ulong param_1,ulong param_2,ulong param_3,ulong param_4,ulong *param_5)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  byte bVar9;
  undefined1 auVar10 [16];
  byte bVar11;
  undefined8 uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  ulong uVar16;
  bool bVar17;
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  
  if (param_4 == 0) {
    if (param_2 < param_3) {
      auVar1._8_8_ = 0;
      auVar1._0_8_ = param_3;
      auVar4._8_8_ = param_2;
      auVar4._0_8_ = param_1;
      uVar12 = SUB168(auVar4 / auVar1,0);
      uVar14 = SUB168(auVar4 % auVar1,0);
      uVar13 = 0;
    }
    else {
      if (param_3 == 0) {
        param_3 = SUB168((ZEXT816(0) << 0x40 | ZEXT816(1)) / ZEXT816(0),0);
      }
      uVar13 = param_2 / param_3;
      auVar2._8_8_ = 0;
      auVar2._0_8_ = param_3;
      auVar5._8_8_ = param_2 % param_3;
      auVar5._0_8_ = param_1;
      uVar12 = SUB168(auVar5 / auVar2,0);
      uVar14 = SUB168(auVar5 % auVar2,0);
    }
    if (param_5 != (ulong *)0x0) {
      *param_5 = uVar14;
      param_5[1] = 0;
    }
    auVar18._8_8_ = uVar13;
    auVar18._0_8_ = uVar12;
    return auVar18;
  }
  if (param_4 <= param_2) {
    uVar13 = 0x3f;
    if (param_4 != 0) {
      for (; param_4 >> uVar13 == 0; uVar13 = uVar13 - 1) {
      }
    }
    bVar11 = (byte)(uVar13 ^ 0x3f);
    if ((int)(uVar13 ^ 0x3f) != 0) {
      bVar9 = 0x40 - bVar11;
      uVar14 = param_3 << (bVar11 & 0x3f);
      uVar13 = param_3 >> (bVar9 & 0x3f) | param_4 << (bVar11 & 0x3f);
      auVar10._8_8_ = uVar13;
      auVar10._0_8_ = uVar14;
      uVar16 = param_1 << (bVar11 & 0x3f);
      auVar3._8_8_ = 0;
      auVar3._0_8_ = uVar13;
      auVar6._8_8_ = param_2 >> (bVar9 & 0x3f);
      auVar6._0_8_ = param_1 >> (bVar9 & 0x3f) | param_2 << (bVar11 & 0x3f);
      uVar13 = SUB168(auVar6 / auVar3,0);
      uVar15 = SUB168(auVar6 % auVar3,0);
      auVar7._8_8_ = 0;
      auVar7._0_8_ = uVar13;
      auVar8._8_8_ = 0;
      auVar8._0_8_ = uVar14;
      auVar7 = auVar7 * auVar8;
      if ((uVar15 < auVar7._8_8_) || ((uVar16 < auVar7._0_8_ && (auVar7._8_8_ == uVar15)))) {
        uVar13 = uVar13 - 1;
        auVar7 = auVar7 - auVar10;
      }
      if (param_5 != (ulong *)0x0) {
        uVar14 = (uVar15 - auVar7._8_8_) - (ulong)(uVar16 < auVar7._0_8_);
        *param_5 = uVar16 - auVar7._0_8_ >> (bVar11 & 0x3f) | uVar14 << (bVar9 & 0x3f);
        param_5[1] = uVar14 >> (bVar11 & 0x3f);
      }
      auVar20._8_8_ = 0;
      auVar20._0_8_ = uVar13;
      return auVar20;
    }
    if ((param_3 <= param_1) || (uVar13 = 0, param_4 < param_2)) {
      uVar13 = 1;
      bVar17 = param_1 < param_3;
      param_1 = param_1 - param_3;
      param_2 = (param_2 - param_4) - (ulong)bVar17;
    }
    if (param_5 != (ulong *)0x0) {
      *param_5 = param_1;
      param_5[1] = param_2;
    }
    auVar19._8_8_ = 0;
    auVar19._0_8_ = uVar13;
    return auVar19;
  }
  if (param_5 == (ulong *)0x0) {
    return ZEXT816(0);
  }
  *param_5 = param_1;
  param_5[1] = param_2;
  return ZEXT816(0);
}


// Function: __sfp_handle_exceptions

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void __sfp_handle_exceptions(void)

{
  return;
}


// Function: __addtf3

ulong __addtf3(ulong param_1,ulong param_2)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  byte bVar7;
  ushort uVar8;
  uint uVar9;
  uint uVar10;
  ulong uVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  long lVar16;
  ushort uVar17;
  uint uVar18;
  ulong uVar19;
  ulong uVar20;
  ulong uVar21;
  ulong uVar22;
  ulong uVar23;
  ulong uVar24;
  ulong uVar25;
  bool bVar26;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  uVar13 = in_XMM0_Qb & 0xffffffffffff;
  uVar4 = param_1 >> 0x3d;
  uVar14 = uVar13 << 3;
  uVar15 = uVar14 | uVar4;
  uVar8 = (ushort)(in_XMM0_Qb >> 0x30) & 0x7fff;
  uVar21 = (long)in_XMM0_Qb >> 0x3f;
  uVar24 = -uVar21;
  uVar20 = param_1 * 8;
  uVar23 = (ulong)uVar8;
  uVar19 = in_XMM1_Qb & 0xffffffffffff;
  uVar25 = in_XMM1_Qb >> 0x3f;
  uVar17 = (ushort)(in_XMM1_Qb >> 0x30) & 0x7fff;
  uVar11 = param_2 >> 0x3d;
  uVar5 = uVar19 << 3;
  uVar6 = uVar5 | uVar11;
  uVar22 = (ulong)uVar17;
  uVar12 = param_2 * 8;
  uVar9 = (uint)uVar8 - (uint)uVar17;
  uVar10 = (uint)(uVar14 >> 0x20);
  uVar18 = (uint)(uVar5 >> 0x20);
  if (uVar24 == uVar25) {
    if (0 < (int)uVar9) {
      if (uVar22 == 0) {
        if (uVar6 == 0 && uVar12 == 0) goto LAB_00106050;
        uVar9 = uVar9 - 1;
        if (uVar9 == 0) {
          uVar4 = uVar20 + uVar12;
          uVar13 = uVar15 + uVar6 + (ulong)CARRY8(uVar20,uVar12);
          uVar18 = 2;
          uVar22 = uVar23;
          goto LAB_00105ff9;
        }
        uVar18 = 2;
        if (uVar23 == 0x7fff) goto LAB_00106083;
      }
      else {
        if (uVar23 == 0x7fff) goto LAB_001060b0;
        uVar18 = 0;
        uVar6 = uVar6 | 0x8000000000000;
      }
      if ((int)uVar9 < 0x75) {
        bVar7 = (byte)uVar9;
        if ((int)uVar9 < 0x40) {
          uVar12 = uVar6 << (0x40 - bVar7 & 0x3f) | uVar12 >> (bVar7 & 0x3f) |
                   (ulong)(uVar12 << (0x40 - bVar7 & 0x3f) != 0);
          uVar13 = uVar6 >> (bVar7 & 0x3f);
        }
        else {
          lVar16 = 0;
          if (uVar9 != 0x40) {
            lVar16 = uVar6 << (0x80 - bVar7 & 0x3f);
          }
          uVar13 = 0;
          uVar12 = (ulong)(lVar16 != 0 || uVar12 != 0) | uVar6 >> (bVar7 - 0x40 & 0x3f);
        }
      }
      else {
        uVar12 = (ulong)(uVar6 != 0 || uVar12 != 0);
        uVar13 = 0;
      }
      uVar4 = uVar20 + uVar12;
      uVar13 = uVar15 + uVar13 + (ulong)CARRY8(uVar20,uVar12);
      uVar22 = uVar23;
LAB_00105ff9:
      if ((uVar13 & 0x8000000000000) == 0) goto LAB_00106128;
      uVar23 = uVar22 + 1;
      if (uVar23 == 0x7fff) {
        uVar10 = MXCSR & 0x6000;
        if (uVar10 == 0) {
          uVar10 = 0;
          uVar13 = 0;
        }
        else if (uVar10 == 0x4000) {
          uVar10 = (uint)((long)in_XMM0_Qb >> 0x3f) & 7;
          uVar13 = uVar21;
          if (uVar24 != 0) {
            uVar23 = 0x7ffe;
          }
        }
        else if (uVar10 == 0x2000) {
          uVar10 = -(uint)(uVar24 == 0) & 7;
          uVar13 = -(ulong)(uVar24 == 0);
          if (uVar24 == 0) {
            uVar23 = 0x7ffe;
          }
        }
        else {
          uVar10 = 7;
          uVar23 = 0x7ffe;
          uVar13 = 0xffffffffffffffff;
        }
        uVar18 = uVar18 | 0x28;
        uVar4 = uVar13;
      }
      else {
        uVar21 = uVar13 & 0xfff7ffffffffffff;
        uVar6 = uVar4 >> 1 | (ulong)((uint)uVar4 & 1);
        uVar13 = uVar21 >> 1;
        uVar10 = (uint)uVar6 & 7;
        uVar4 = uVar6 | uVar21 << 0x3f;
      }
      goto LAB_00105e80;
    }
    if (uVar9 == 0) {
      uVar21 = uVar23 + 1;
      if (((uint)uVar21 & 0x7fff) < 2) {
        if (uVar23 == 0) {
          if (uVar15 != 0 || uVar20 != 0) {
            if (uVar6 == 0 && uVar12 == 0) goto LAB_0010692a;
            uVar4 = uVar20 + uVar12;
            uVar13 = uVar15 + uVar6 + (ulong)CARRY8(uVar20,uVar12);
            if ((uVar13 & 0x8000000000000) == 0) {
              uVar18 = 2;
              uVar10 = 0;
            }
            else {
              uVar23 = 1;
              uVar13 = uVar13 & 0xfff7ffffffffffff;
              uVar10 = 0;
              uVar18 = 2;
            }
            goto LAB_00105e80;
          }
          if (uVar6 == 0 && uVar12 == 0) goto LAB_001060bc;
          uVar18 = 2;
          uVar22 = uVar23;
        }
        else {
          if (uVar23 == 0x7fff) {
            uVar18 = 0;
            if (uVar15 != 0 || uVar20 != 0) {
              uVar18 = uVar10 >> 0x12 ^ 1;
            }
          }
          else {
            uVar18 = 0;
          }
          if (((uVar22 == 0x7fff) && (uVar6 != 0 || uVar12 != 0)) &&
             ((uVar5 & 0x4000000000000) == 0)) {
            uVar18 = 1;
          }
          if (uVar15 != 0 || uVar20 != 0) {
            bVar26 = uVar6 == 0;
            bVar1 = uVar12 == 0;
            uVar6 = uVar15;
            uVar12 = uVar20;
            if (bVar26 && bVar1) goto LAB_001068d9;
            uVar21 = uVar4 << 0x3d | param_1 & 0x1fffffffffffffff;
            if (uVar13 <= uVar19) {
              uVar23 = uVar11 << 0x3d | param_2 & 0x1fffffffffffffff;
              if (((uVar21 <= uVar23) || (uVar13 != uVar19)) &&
                 ((uVar21 != uVar23 || (uVar13 != uVar19)))) {
                uVar21 = uVar23;
                uVar13 = uVar19;
              }
            }
LAB_001068bf:
            uVar6 = uVar21 >> 0x3d | uVar13 * 8;
            uVar12 = uVar21 * 8;
            goto LAB_001068d9;
          }
          uVar22 = 0x7fff;
        }
        goto LAB_00105eb0;
      }
      uVar23 = uVar15 + uVar6 + (ulong)CARRY8(uVar20,uVar12);
      if (uVar21 != 0x7fff) {
        uVar6 = uVar20 + uVar12 >> 1;
        uVar13 = uVar23 >> 1;
        uVar4 = uVar6 | uVar23 << 0x3f;
        uVar18 = 0;
        uVar10 = (uint)uVar6 & 7;
        uVar23 = uVar21;
        goto LAB_00105e80;
      }
      uVar10 = MXCSR & 0x6000;
      if (uVar10 == 0) {
        uVar23 = 0x7fff;
        uVar13 = 0;
        uVar18 = 0x28;
LAB_001060c0:
        uVar21 = 0;
        uVar12 = 0;
        goto LAB_00105ec4;
      }
      if (uVar10 == 0x4000) {
        if (uVar24 != 0) {
          uVar12 = 0xffffffffffffffff;
          uVar18 = 0x28;
          uVar6 = 0xffffffffffffffff;
          uVar24 = 1;
          uVar22 = 0x7ffe;
          goto LAB_00105eb0;
        }
        uVar23 = 0x7fff;
        uVar13 = 0;
        uVar18 = 0x28;
        goto LAB_001060c0;
      }
      if (uVar10 != 0x2000) {
        uVar13 = 0xffffffffffffffff;
        uVar18 = 0x28;
        uVar23 = 0x7ffe;
        uVar12 = uVar13;
        goto LAB_00105e91;
      }
      if (uVar24 != 0) {
        uVar23 = 0x7fff;
        uVar13 = 0;
        uVar24 = 1;
        uVar18 = 0x28;
        goto LAB_001060c0;
      }
      uVar13 = 0xffffffffffffffff;
      uVar23 = 0x7ffe;
      uVar18 = 0x28;
      uVar12 = 0xffffffffffffffff;
LAB_00106398:
      uVar24 = 0;
      uVar21 = uVar13 & 0x8000000000000;
      goto LAB_00105ec4;
    }
    if (uVar23 != 0) {
      if (uVar22 != 0x7fff) {
        uVar9 = -uVar9;
        uVar18 = 0;
        uVar15 = uVar15 | 0x8000000000000;
LAB_001067ca:
        if ((int)uVar9 < 0x75) {
          bVar7 = (byte)uVar9;
          if ((int)uVar9 < 0x40) {
            uVar13 = uVar15 << (0x40 - bVar7 & 0x3f) | uVar20 >> (bVar7 & 0x3f) |
                     (ulong)(uVar20 << (0x40 - bVar7 & 0x3f) != 0);
            uVar23 = uVar15 >> (bVar7 & 0x3f);
          }
          else {
            lVar16 = 0;
            if (uVar9 != 0x40) {
              lVar16 = uVar15 << (0x80 - bVar7 & 0x3f);
            }
            uVar23 = 0;
            uVar13 = (ulong)(lVar16 != 0 || uVar20 != 0) | uVar15 >> (bVar7 - 0x40 & 0x3f);
          }
        }
        else {
          uVar13 = (ulong)(uVar15 != 0 || uVar20 != 0);
          uVar23 = 0;
        }
        uVar4 = uVar12 + uVar13;
        uVar13 = uVar6 + uVar23 + (ulong)CARRY8(uVar12,uVar13);
        goto LAB_00105ff9;
      }
LAB_00106c23:
      if (uVar6 != 0 || uVar12 != 0) {
        uVar22 = 0x7fff;
        uVar18 = uVar18 >> 0x12 ^ 1;
        goto LAB_00105eb0;
      }
      uVar23 = 0x7fff;
LAB_001060bc:
      uVar13 = 0;
      uVar18 = 0;
      goto LAB_001060c0;
    }
    if (uVar15 == 0 && uVar20 == 0) {
      if (uVar22 == 0x7fff) goto LAB_00106c23;
      uVar18 = 0;
    }
    else {
      uVar9 = uVar9 ^ 0xffffffff;
      if (uVar9 == 0) {
        uVar4 = uVar12 + uVar20;
        uVar13 = uVar15 + uVar6 + (ulong)CARRY8(uVar12,uVar20);
        uVar18 = 2;
        goto LAB_00105ff9;
      }
      uVar18 = 2;
      if (uVar22 != 0x7fff) goto LAB_001067ca;
      if (uVar6 == 0 && uVar12 == 0) {
        uVar23 = 0x7fff;
        goto LAB_00106b00;
      }
      uVar22 = 0x7fff;
      uVar18 = ~-(uint)((uVar5 & 0x4000000000000) == 0) + 3;
    }
LAB_00105eb0:
    uVar21 = uVar6 & 0x8000000000000;
    uVar13 = uVar6;
    uVar23 = uVar22;
  }
  else {
    if ((int)uVar9 < 1) {
      if (uVar9 != 0) {
        if (uVar23 == 0) {
          if (uVar15 == 0 && uVar20 == 0) {
            if (uVar22 == 0x7fff) goto LAB_00106996;
            uVar18 = 0;
            uVar24 = uVar25;
          }
          else {
            uVar9 = uVar9 ^ 0xffffffff;
            if (uVar9 == 0) {
              uVar21 = uVar12 + param_1 * -8;
              uVar13 = (uVar6 - uVar15) - (ulong)(uVar12 < uVar20);
              uVar18 = 2;
              goto LAB_00105dcb;
            }
            uVar18 = 2;
            if (uVar22 != 0x7fff) goto LAB_00106447;
            if (uVar6 == 0 && uVar12 == 0) {
              uVar23 = 0x7fff;
              uVar13 = 0;
              uVar24 = uVar25;
              goto LAB_001060c0;
            }
            uVar18 = ~-(uint)((uVar5 & 0x4000000000000) == 0) + 3;
            uVar22 = 0x7fff;
            uVar24 = uVar25;
          }
        }
        else {
          if (uVar22 != 0x7fff) {
            uVar9 = -uVar9;
            uVar18 = 0;
            uVar15 = uVar15 | 0x8000000000000;
LAB_00106447:
            if ((int)uVar9 < 0x75) {
              bVar7 = (byte)uVar9;
              if ((int)uVar9 < 0x40) {
                uVar13 = uVar15 << (0x40 - bVar7 & 0x3f) | uVar20 >> (bVar7 & 0x3f) |
                         (ulong)(uVar20 << (0x40 - bVar7 & 0x3f) != 0);
                uVar23 = uVar15 >> (bVar7 & 0x3f);
              }
              else {
                lVar16 = 0;
                if (uVar9 != 0x40) {
                  lVar16 = uVar15 << (0x80 - bVar7 & 0x3f);
                }
                uVar23 = 0;
                uVar13 = (ulong)(lVar16 != 0 || uVar20 != 0) | uVar15 >> (bVar7 - 0x40 & 0x3f);
              }
            }
            else {
              uVar13 = (ulong)(uVar15 != 0 || uVar20 != 0);
              uVar23 = 0;
            }
            uVar21 = uVar12 - uVar13;
            uVar13 = (uVar6 - uVar23) - (ulong)(uVar12 < uVar13);
            goto LAB_00105dcb;
          }
LAB_00106996:
          if (uVar6 == 0 && uVar12 == 0) {
            uVar23 = 0x7fff;
            uVar13 = 0;
            uVar18 = 0;
            uVar24 = uVar25;
            goto LAB_001060c0;
          }
          uVar18 = uVar18 >> 0x12 ^ 1;
          uVar22 = 0x7fff;
          uVar24 = uVar25;
        }
        goto LAB_00105eb0;
      }
      if ((uVar8 + 1 & 0x7fff) < 2) {
        if (uVar23 == 0) {
          if (uVar15 == 0 && uVar20 == 0) {
            if (uVar6 == 0 && uVar12 == 0) goto LAB_001064bc;
            uVar18 = 2;
            uVar22 = uVar23;
            uVar24 = uVar25;
          }
          else {
            if (uVar6 != 0 || uVar12 != 0) {
              uVar4 = uVar20 + param_2 * -8;
              uVar13 = (uVar15 - uVar6) - (ulong)(uVar20 < uVar12);
              if ((uVar13 & 0x8000000000000) == 0) {
                if (uVar4 == 0 && uVar13 == 0) {
                  uVar18 = 2;
                  uVar13 = 0;
                  uVar24 = (ulong)((MXCSR & 0x6000) == 0x2000);
                  goto LAB_001060c0;
                }
                uVar10 = 0;
                uVar18 = 2;
              }
              else {
                uVar13 = (uVar6 - uVar15) - (ulong)(uVar12 < uVar20);
                uVar10 = 0;
                uVar18 = 2;
                uVar4 = uVar12 + param_1 * -8;
                uVar24 = uVar25;
              }
              goto LAB_00105e80;
            }
LAB_0010692a:
            uVar18 = 2;
            uVar6 = uVar15;
            uVar12 = uVar20;
            uVar22 = uVar23;
          }
          goto LAB_00105eb0;
        }
        if (uVar23 == 0x7fff) {
          uVar18 = 0;
          if (uVar15 != 0 || uVar20 != 0) {
            uVar18 = uVar10 >> 0x12 ^ 1;
          }
        }
        else {
          uVar18 = 0;
        }
        if (uVar22 == 0x7fff) {
          if (uVar6 == 0 && uVar12 == 0) {
            uVar6 = uVar15;
            uVar12 = uVar20;
            if (uVar15 == 0 && uVar20 == 0) {
              uVar23 = 0x7fff;
              uVar13 = 0x4000000000000;
              uVar18 = 1;
              uVar24 = 1;
              goto LAB_001060c0;
            }
            goto LAB_001068d9;
          }
          if ((uVar5 & 0x4000000000000) == 0) {
            uVar18 = 1;
          }
          if (uVar15 != 0 || uVar20 != 0) goto LAB_00106872;
        }
        else {
          if (uVar15 != 0 || uVar20 != 0) {
            bVar26 = uVar6 != 0;
            bVar1 = uVar12 != 0;
            uVar6 = uVar15;
            uVar12 = uVar20;
            if (bVar26 || bVar1) {
LAB_00106872:
              uVar21 = uVar4 << 0x3d | param_1 & 0x1fffffffffffffff;
              if (uVar13 <= uVar19) {
                uVar23 = uVar11 << 0x3d | param_2 & 0x1fffffffffffffff;
                if (((uVar21 <= uVar23) || (uVar13 != uVar19)) &&
                   ((uVar21 != uVar23 || (uVar13 != uVar19)))) {
                  uVar21 = uVar23;
                  uVar13 = uVar19;
                  uVar24 = uVar25;
                }
              }
              goto LAB_001068bf;
            }
LAB_001068d9:
            uVar22 = 0x7fff;
            goto LAB_00105eb0;
          }
          if (uVar6 == 0 && uVar12 == 0) {
            uVar13 = 0x4000000000000;
            uVar23 = 0x7fff;
            uVar18 = 1;
            uVar24 = 1;
            goto LAB_001060c0;
          }
        }
        uVar22 = 0x7fff;
        uVar24 = uVar25;
        goto LAB_00105eb0;
      }
      uVar21 = uVar20 + param_2 * -8;
      uVar13 = (uVar15 - uVar6) - (ulong)(uVar20 < uVar12);
      if ((uVar13 & 0x8000000000000) == 0) {
        if (uVar21 == 0 && uVar13 == 0) {
LAB_001064bc:
          uVar13 = 0;
          uVar23 = 0;
          uVar18 = 0;
          uVar24 = (ulong)((MXCSR & 0x6000) == 0x2000);
          goto LAB_001060c0;
        }
        uVar18 = 0;
      }
      else {
        uVar18 = 0;
        uVar21 = uVar12 + param_1 * -8;
        uVar13 = (uVar6 - uVar15) - (ulong)(uVar12 < uVar20);
        uVar24 = uVar25;
      }
LAB_00105deb:
      if (uVar13 == 0) {
        lVar16 = 0x3f;
        if (uVar21 != 0) {
          for (; uVar21 >> lVar16 == 0; lVar16 = lVar16 + -1) {
          }
        }
        uVar10 = (uint)lVar16 ^ 0x3f;
        uVar9 = uVar10 + 0x40;
        iVar2 = uVar10 + 0x34;
        if (iVar2 < 0x40) goto LAB_00105e07;
LAB_001062b7:
        uVar4 = 0;
        uVar6 = uVar21 << ((char)uVar9 + 0xb4U & 0x3f);
      }
      else {
        lVar16 = 0x3f;
        if (uVar13 != 0) {
          for (; uVar13 >> lVar16 == 0; lVar16 = lVar16 + -1) {
          }
        }
        uVar9 = (uint)lVar16 ^ 0x3f;
        iVar2 = uVar9 - 0xc;
        if (0x3f < iVar2) goto LAB_001062b7;
LAB_00105e07:
        uVar6 = uVar21 >> (0x4cU - (char)uVar9 & 0x3f) | uVar13 << ((byte)iVar2 & 0x3f);
        uVar4 = uVar21 << ((byte)iVar2 & 0x3f);
      }
      if ((long)uVar23 <= (long)iVar2) {
        iVar2 = iVar2 - (int)uVar23;
        iVar3 = iVar2 + 1;
        bVar7 = (byte)iVar3;
        if (iVar3 < 0x40) {
          uVar13 = uVar6 >> (bVar7 & 0x3f);
          uVar4 = (ulong)(uVar4 << (0x40 - bVar7 & 0x3f) != 0) |
                  uVar4 >> (bVar7 & 0x3f) | uVar6 << (0x40 - bVar7 & 0x3f);
          uVar10 = (uint)uVar4 & 7;
          uVar23 = 0;
        }
        else {
          lVar16 = 0;
          if (iVar3 != 0x40) {
            lVar16 = uVar6 << (0x80 - bVar7 & 0x3f);
          }
          uVar13 = 0;
          uVar4 = (ulong)(lVar16 != 0 || uVar4 != 0) | uVar6 >> ((char)iVar2 - 0x3fU & 0x3f);
          uVar10 = (uint)uVar4 & 7;
          uVar23 = 0;
        }
        goto LAB_00105e80;
      }
      uVar22 = uVar23 - (long)iVar2;
      uVar13 = uVar6 & 0xfff7ffffffffffff;
    }
    else {
      uVar25 = uVar24;
      if (uVar22 == 0) {
        if (uVar6 == 0 && uVar12 == 0) {
LAB_00106050:
          if (uVar23 != 0x7fff) {
            uVar18 = 0;
            uVar6 = uVar15;
            uVar12 = uVar20;
            uVar22 = uVar23;
            goto LAB_00105eb0;
          }
LAB_001060b0:
          if (uVar15 == 0 && uVar20 == 0) goto LAB_001060bc;
          uVar18 = uVar10 >> 0x12 ^ 1;
          uVar6 = uVar15;
          uVar12 = uVar20;
          uVar22 = uVar23;
          goto LAB_00105eb0;
        }
        uVar9 = uVar9 - 1;
        if (uVar9 != 0) {
          uVar18 = 2;
          if (uVar23 == 0x7fff) {
LAB_00106083:
            if (uVar15 == 0 && uVar20 == 0) {
LAB_00106b00:
              uVar18 = 2;
              uVar13 = 0;
              goto LAB_001060c0;
            }
            uVar18 = ~-(uint)((uVar14 & 0x4000000000000) == 0) + 3;
            uVar6 = uVar15;
            uVar12 = uVar20;
            uVar22 = uVar23;
            goto LAB_00105eb0;
          }
          goto LAB_00105d84;
        }
        uVar21 = uVar20 + param_2 * -8;
        uVar13 = (uVar15 - uVar6) - (ulong)(uVar20 < uVar12);
        uVar18 = 2;
        uVar22 = uVar23;
      }
      else {
        if (uVar23 == 0x7fff) goto LAB_001060b0;
        uVar18 = 0;
        uVar6 = uVar6 | 0x8000000000000;
LAB_00105d84:
        if ((int)uVar9 < 0x75) {
          bVar7 = (byte)uVar9;
          if ((int)uVar9 < 0x40) {
            uVar12 = uVar6 << (0x40 - bVar7 & 0x3f) | uVar12 >> (bVar7 & 0x3f) |
                     (ulong)(uVar12 << (0x40 - bVar7 & 0x3f) != 0);
            uVar13 = uVar6 >> (bVar7 & 0x3f);
          }
          else {
            lVar16 = 0;
            if (uVar9 != 0x40) {
              lVar16 = uVar6 << (0x80 - bVar7 & 0x3f);
            }
            uVar13 = 0;
            uVar12 = (ulong)(lVar16 != 0 || uVar12 != 0) | uVar6 >> (bVar7 - 0x40 & 0x3f);
          }
        }
        else {
          uVar12 = (ulong)(uVar6 != 0 || uVar12 != 0);
          uVar13 = 0;
        }
        uVar21 = uVar20 - uVar12;
        uVar13 = (uVar15 - uVar13) - (ulong)(uVar20 < uVar12);
        uVar22 = uVar23;
      }
LAB_00105dcb:
      uVar4 = uVar21;
      uVar24 = uVar25;
      if ((uVar13 & 0x8000000000000) != 0) {
        uVar13 = uVar13 & 0x7ffffffffffff;
        uVar23 = uVar22;
        goto LAB_00105deb;
      }
    }
LAB_00106128:
    uVar10 = (uint)uVar4 & 7;
    uVar23 = uVar22;
LAB_00105e80:
    uVar6 = uVar13;
    uVar12 = uVar4;
    uVar22 = uVar23;
    if (uVar10 == 0) goto LAB_00105eb0;
    uVar18 = uVar18 | 0x20;
LAB_00105e91:
    uVar10 = MXCSR & 0x6000;
    uVar22 = uVar23;
    if (uVar10 == 0x2000) {
      if (uVar24 == 0) goto LAB_00106398;
      uVar6 = uVar13 + (0xfffffffffffffff7 < uVar12);
      uVar12 = uVar12 + 8;
      goto LAB_00105eb0;
    }
    uVar6 = uVar13;
    if (uVar10 == 0x4000) {
      if (uVar24 != 0) goto LAB_00105eb0;
      bVar26 = 0xfffffffffffffff7 < uVar12;
      uVar12 = uVar12 + 8;
      uVar13 = uVar13 + bVar26;
      uVar21 = uVar13 & 0x8000000000000;
    }
    else {
      if ((uVar10 != 0) || (((uint)uVar12 & 0xf) == 4)) goto LAB_00105eb0;
      bVar26 = 0xfffffffffffffffb < uVar12;
      uVar12 = uVar12 + 4;
      uVar13 = uVar13 + bVar26;
      uVar21 = uVar13 & 0x8000000000000;
    }
  }
LAB_00105ec4:
  if (((uVar23 == 0) && (uVar13 != 0 || uVar12 != 0)) &&
     (((uVar18 & 0x20) != 0 || ((MXCSR & 0x800) == 0)))) {
    uVar18 = uVar18 | 0x10;
  }
  if (uVar21 == 0) {
    uVar6 = uVar13 >> 3;
    uVar21 = uVar12 >> 3 | uVar13 << 0x3d;
  }
  else {
    if (uVar23 != 0x7ffe) {
      uVar21 = uVar13 << 0x3d | uVar12 >> 3;
      goto LAB_00105f28;
    }
    uVar10 = MXCSR & 0x6000;
    uVar23 = 0x7fff;
    if (uVar10 == 0) {
      uVar21 = 0;
      uVar6 = 0;
    }
    else if (uVar10 == 0x4000) {
      uVar21 = -uVar24;
      uVar6 = 0x1fffffffffffffff;
      if (uVar24 == 0) {
        uVar6 = 0;
      }
      if (uVar24 != 0) {
        uVar23 = 0x7ffe;
      }
    }
    else if (uVar10 == 0x2000) {
      uVar6 = 0x1fffffffffffffff;
      uVar21 = -(ulong)(uVar24 == 0);
      if (uVar24 != 0) {
        uVar6 = 0;
      }
      if (uVar24 == 0) {
        uVar23 = 0x7ffe;
      }
    }
    else {
      uVar21 = 0xffffffffffffffff;
      uVar6 = 0x1fffffffffffffff;
      uVar23 = 0x7ffe;
    }
    uVar18 = uVar18 | 0x28;
  }
  if ((uVar23 == 0x7fff) && (uVar21 == 0 && uVar6 == 0)) {
    uVar21 = 0;
  }
LAB_00105f28:
  if (uVar18 != 0) {
    __sfp_handle_exceptions();
  }
  return uVar21;
}


// Function: __divtf3

ulong __divtf3(ulong param_1,ulong param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  char cVar9;
  byte bVar10;
  uint uVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  long lVar16;
  ulong uVar17;
  ulong uVar18;
  ulong uVar19;
  long lVar20;
  ulong uVar21;
  ulong uVar22;
  uint uVar23;
  ulong uVar24;
  bool bVar25;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  ulong local_58;
  long local_50;
  
  uVar12 = in_XMM0_Qb & 0xffffffffffff;
  uVar19 = (ulong)((ushort)(in_XMM0_Qb >> 0x30) & 0x7fff);
  if ((in_XMM0_Qb & 0x7fff000000000000) == 0) {
    if (uVar12 == 0 && param_1 == 0) {
      uVar14 = 4;
      uVar12 = 0;
      uVar17 = 0;
      local_58 = 1;
      uVar23 = 0;
    }
    else {
      if (uVar12 == 0) {
        lVar16 = 0x3f;
        if (param_1 != 0) {
          for (; param_1 >> lVar16 == 0; lVar16 = lVar16 + -1) {
          }
        }
        lVar16 = (long)(int)((uint)lVar16 ^ 0x3f) + 0x40;
      }
      else {
        lVar16 = 0x3f;
        if (uVar12 != 0) {
          for (; uVar12 >> lVar16 == 0; lVar16 = lVar16 + -1) {
          }
        }
        lVar16 = (long)(int)((uint)lVar16 ^ 0x3f);
      }
      cVar9 = (char)(lVar16 + -0xf);
      if (lVar16 + -0xf < 0x3d) {
        uVar12 = param_1 >> (0x3dU - cVar9 & 0x3f) | uVar12 << (cVar9 + 3U & 0x3f);
        uVar17 = param_1 << (cVar9 + 3U & 0x3f);
      }
      else {
        uVar17 = 0;
        uVar12 = param_1 << (cVar9 - 0x3dU & 0x3f);
      }
      uVar14 = 0;
      local_58 = 0;
      uVar19 = -lVar16 - 0x3fef;
      uVar23 = 2;
    }
  }
  else if (uVar19 == 0x7fff) {
    if (uVar12 == 0 && param_1 == 0) {
      uVar14 = 8;
      uVar12 = 0;
      local_58 = 2;
      uVar23 = 0;
      uVar17 = 0;
    }
    else {
      uVar14 = 0xc;
      local_58 = 3;
      uVar23 = (uint)(uVar12 >> 0x2f) ^ 1;
      uVar17 = param_1;
    }
  }
  else {
    uVar19 = uVar19 - 0x3fff;
    uVar14 = 0;
    local_58 = 0;
    uVar23 = 0;
    uVar12 = (uVar12 | 0x1000000000000) * 8 | param_1 >> 0x3d;
    uVar17 = param_1 << 3;
  }
  uVar13 = in_XMM1_Qb & 0xffffffffffff;
  uVar15 = (ulong)((ushort)(in_XMM1_Qb >> 0x30) & 0x7fff);
  if ((in_XMM1_Qb & 0x7fff000000000000) == 0) {
    if (uVar13 == 0 && param_2 == 0) {
      uVar13 = 0;
      uVar21 = 0;
      uVar18 = 1;
    }
    else {
      if (uVar13 == 0) {
        lVar16 = 0x3f;
        if (param_2 != 0) {
          for (; param_2 >> lVar16 == 0; lVar16 = lVar16 + -1) {
          }
        }
        lVar16 = (long)(int)((uint)lVar16 ^ 0x3f) + 0x40;
      }
      else {
        lVar16 = 0x3f;
        if (uVar13 != 0) {
          for (; uVar13 >> lVar16 == 0; lVar16 = lVar16 + -1) {
          }
        }
        lVar16 = (long)(int)((uint)lVar16 ^ 0x3f);
      }
      cVar9 = (char)(lVar16 + -0xf);
      if (lVar16 + -0xf < 0x3d) {
        uVar13 = param_2 >> (0x3dU - cVar9 & 0x3f) | uVar13 << (cVar9 + 3U & 0x3f);
        uVar21 = param_2 << (cVar9 + 3U & 0x3f);
      }
      else {
        uVar21 = 0;
        uVar13 = param_2 << (cVar9 - 0x3dU & 0x3f);
      }
      uVar23 = uVar23 | 2;
      uVar18 = 0;
      uVar15 = -lVar16 - 0x3fef;
    }
  }
  else if (uVar15 == 0x7fff) {
    if (uVar13 == 0 && param_2 == 0) {
      uVar13 = 0;
      uVar21 = 0;
      uVar18 = 2;
    }
    else {
      uVar18 = 3;
      uVar21 = param_2;
      if ((in_XMM1_Qb & 0x800000000000) == 0) {
        uVar23 = uVar23 | 1;
      }
    }
  }
  else {
    uVar15 = uVar15 - 0x3fff;
    uVar18 = 0;
    uVar13 = (uVar13 | 0x1000000000000) * 8 | param_2 >> 0x3d;
    uVar21 = param_2 << 3;
  }
  uVar24 = (ulong)(((uint)(in_XMM1_Qb >> 0x20) ^ (uint)(in_XMM0_Qb >> 0x20)) >> 0x1f);
  switch(uVar14 | uVar18) {
  default:
    local_50 = uVar19 - uVar15;
    if ((uVar13 < uVar12) || ((uVar21 < uVar17 && (uVar12 == uVar13)))) {
      uVar14 = uVar12 << 0x3f;
      uVar12 = uVar12 >> 1;
      uVar19 = uVar17 << 0x3f;
      uVar17 = uVar17 >> 1 | uVar14;
    }
    else {
      local_50 = local_50 + -1;
      uVar19 = 0;
    }
    uVar15 = uVar21 >> 0x34 | uVar13 << 0xc;
    uVar22 = uVar21 * 0x1000;
    auVar1._8_8_ = 0;
    auVar1._0_8_ = uVar15;
    auVar3._8_8_ = uVar12;
    auVar3._0_8_ = uVar17;
    uVar12 = SUB168(auVar3 / auVar1,0);
    uVar17 = SUB168(auVar3 % auVar1,0);
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar12;
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar22;
    uVar18 = SUB168(auVar5 * auVar7,8);
    uVar14 = SUB168(auVar5 * auVar7,0);
    if ((uVar17 < uVar18) || ((uVar13 = uVar12, uVar19 < uVar14 && (uVar18 == uVar17)))) {
      uVar13 = uVar12 - 1;
      bVar25 = CARRY8(uVar22,uVar19);
      uVar19 = uVar22 + uVar19;
      uVar17 = uVar15 + uVar17 + (ulong)bVar25;
      if (((uVar15 < uVar17) || ((uVar22 <= uVar19 && (uVar17 == uVar15)))) &&
         ((uVar17 < uVar18 || ((uVar19 < uVar14 && (uVar18 == uVar17)))))) {
        bVar25 = CARRY8(uVar22,uVar19);
        uVar19 = uVar22 + uVar19;
        uVar17 = uVar15 + uVar17 + (ulong)bVar25;
        uVar13 = uVar12 - 2;
      }
    }
    uVar12 = (uVar17 - uVar18) - (ulong)(uVar19 < uVar14);
    uVar17 = 0xffffffffffffffff;
    if (uVar12 != uVar15) {
      auVar2._8_8_ = 0;
      auVar2._0_8_ = uVar15;
      auVar4._8_8_ = uVar12;
      auVar4._0_8_ = uVar19 - uVar14;
      uVar19 = SUB168(auVar4 / auVar2,0);
      uVar12 = SUB168(auVar4 % auVar2,0);
      auVar6._8_8_ = 0;
      auVar6._0_8_ = uVar19;
      auVar8._8_8_ = 0;
      auVar8._0_8_ = uVar22;
      uVar18 = SUB168(auVar6 * auVar8,8);
      uVar14 = SUB168(auVar6 * auVar8,0);
      if ((uVar12 < uVar18) ||
         ((bVar25 = uVar14 != 0, uVar17 = uVar19, bVar25 && (uVar18 == uVar12)))) {
        uVar17 = uVar19 - 1;
        uVar12 = uVar15 + uVar12;
        if (((uVar15 < uVar12) || (uVar12 == uVar15)) &&
           ((uVar12 < uVar18 || ((uVar22 < uVar14 && (uVar18 == uVar12)))))) {
          uVar17 = uVar19 - 2;
          uVar12 = uVar15 + uVar12 + (ulong)CARRY8(uVar22,uVar22);
          bVar25 = uVar14 + uVar21 * -0x2000 != 0;
        }
        else {
          bVar25 = uVar14 != uVar22;
        }
      }
      if ((uVar12 != uVar18) || (bVar25)) {
        uVar17 = uVar17 | 1;
      }
    }
    goto LAB_00107395;
  case 1:
    uVar23 = uVar23 | 4;
  case 8:
  case 9:
switchD_00106ee3_caseD_8:
    uVar17 = 0;
    break;
  case 2:
  case 4:
  case 6:
    uVar17 = 0;
    break;
  case 3:
  case 7:
  case 0xb:
    goto switchD_00106ee3_caseD_3;
  case 5:
  case 10:
    uVar23 = uVar23 | 1;
    uVar17 = 0;
    break;
  case 0xc:
  case 0xd:
  case 0xe:
    uVar13 = uVar12;
    uVar21 = uVar17;
    uVar18 = local_58;
    in_XMM1_Qb = in_XMM0_Qb;
switchD_00106ee3_caseD_3:
    uVar17 = uVar21;
    uVar24 = in_XMM1_Qb >> 0x3f;
    if (uVar18 == 2) goto switchD_00106ee3_caseD_8;
    if (uVar18 == 3) break;
    if (uVar18 == 1) {
      uVar17 = 0;
      break;
    }
LAB_00107395:
    lVar16 = local_50 + 0x3fff;
    if (lVar16 < 1) {
      lVar16 = -0x3ffe - local_50;
      if (lVar16 < 0x75) {
        bVar10 = (byte)lVar16;
        if (lVar16 < 0x40) {
          uVar12 = uVar13 << (0x40 - bVar10 & 0x3f) | uVar17 >> (bVar10 & 0x3f) |
                   (ulong)(uVar17 << (0x40 - bVar10 & 0x3f) != 0);
          uVar19 = uVar13 >> (bVar10 & 0x3f);
        }
        else {
          lVar20 = 0;
          if (lVar16 != 0x40) {
            lVar20 = uVar13 << (0x80 - bVar10 & 0x3f);
          }
          uVar19 = 0;
          uVar12 = (ulong)(lVar20 != 0 || uVar17 != 0) | uVar13 >> (bVar10 - 0x40 & 0x3f);
        }
        if ((uVar12 & 7) != 0) {
          uVar23 = uVar23 | 0x20;
          uVar11 = MXCSR & 0x6000;
          if (uVar11 == 0x2000) {
            if (uVar24 != 0) {
LAB_00107785:
              bVar25 = 0xfffffffffffffff7 < uVar12;
              uVar12 = uVar12 + 8;
              uVar19 = uVar19 + bVar25;
            }
          }
          else if (uVar11 == 0x4000) {
            if (uVar24 == 0) goto LAB_00107785;
          }
          else if ((uVar11 == 0) && (((uint)uVar12 & 0xf) != 4)) {
            bVar25 = 0xfffffffffffffffb < uVar12;
            uVar12 = uVar12 + 4;
            uVar19 = uVar19 + bVar25;
          }
        }
        if ((uVar19 & 0x8000000000000) == 0) {
          uVar17 = uVar19 << 0x3d | uVar12 >> 3;
        }
        else {
          uVar23 = uVar23 | 0x20;
          uVar17 = 0;
        }
        if (((uVar23 & 0x20) == 0) && ((MXCSR & 0x800) != 0)) break;
        uVar23 = uVar23 | 0x10;
      }
      else {
        if (uVar13 == 0 && uVar17 == 0) {
LAB_00107680:
          uVar17 = 0;
        }
        else {
          uVar23 = uVar23 | 0x20;
          uVar11 = MXCSR & 0x6000;
          if (uVar11 != 0x2000) {
            if (uVar11 == 0x4000) {
              if (uVar24 == 0) goto LAB_001077f1;
            }
            else if (uVar11 == 0) {
              uVar17 = 0;
              goto LAB_00107685;
            }
            goto LAB_00107680;
          }
          if (uVar24 == 0) goto LAB_00107680;
LAB_001077f1:
          uVar17 = 1;
        }
LAB_00107685:
        uVar23 = uVar23 | 0x10;
      }
    }
    else {
      if ((uVar17 & 7) != 0) {
        uVar23 = uVar23 | 0x20;
        uVar11 = MXCSR & 0x6000;
        if (uVar11 == 0x2000) {
          if (uVar24 != 0) {
LAB_001076ba:
            bVar25 = 0xfffffffffffffff7 < uVar17;
            uVar17 = uVar17 + 8;
            uVar13 = uVar13 + bVar25;
          }
        }
        else if (uVar11 == 0x4000) {
          if (uVar24 == 0) goto LAB_001076ba;
        }
        else if ((uVar11 == 0) && (((uint)uVar17 & 0xf) != 4)) {
          bVar25 = 0xfffffffffffffffb < uVar17;
          uVar17 = uVar17 + 4;
          uVar13 = uVar13 + bVar25;
        }
      }
      if ((uVar13 & 0x10000000000000) != 0) {
        uVar13 = uVar13 & 0xffefffffffffffff;
        lVar16 = local_50 + 0x4000;
      }
      if (lVar16 < 0x7fff) {
        uVar17 = uVar13 << 0x3d | uVar17 >> 3;
        break;
      }
      uVar11 = MXCSR & 0x6000;
      if (uVar11 == 0x2000) {
        uVar17 = -(ulong)(uVar24 == 0);
      }
      else if (uVar11 == 0x4000) {
        uVar17 = ~-(ulong)(uVar24 == 0);
      }
      else {
        uVar17 = ~-(ulong)(uVar11 == 0);
      }
      uVar23 = uVar23 | 0x28;
    }
    goto LAB_00107534;
  case 0xf:
    if ((uVar12 <= uVar13) && ((uVar17 <= uVar21 || (uVar12 != uVar13)))) {
      uVar17 = uVar21;
    }
  }
  if (uVar23 != 0) {
LAB_00107534:
    __sfp_handle_exceptions(uVar23);
  }
  return uVar17;
}


// Function: __multf3

void __multf3(ulong param_1,ulong param_2)

{
  char cVar1;
  ulong uVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  ulong uVar7;
  ulong uVar8;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  uVar3 = in_XMM0_Qb & 0xffffffffffff;
  if ((in_XMM0_Qb & 0x7fff000000000000) == 0) {
    if (uVar3 == 0 && param_1 == 0) {
      uVar6 = 4;
      uVar3 = 0;
      uVar5 = 0;
    }
    else {
      if (uVar3 == 0) {
        lVar4 = 0x3f;
        if (param_1 != 0) {
          for (; param_1 >> lVar4 == 0; lVar4 = lVar4 + -1) {
          }
        }
        lVar4 = (long)(int)((uint)lVar4 ^ 0x3f) + 0x40;
      }
      else {
        lVar4 = 0x3f;
        if (uVar3 != 0) {
          for (; uVar3 >> lVar4 == 0; lVar4 = lVar4 + -1) {
          }
        }
        lVar4 = (long)(int)((uint)lVar4 ^ 0x3f);
      }
      cVar1 = (char)(lVar4 + -0xf);
      if (lVar4 + -0xf < 0x3d) {
        uVar3 = param_1 >> (0x3dU - cVar1 & 0x3f) | uVar3 << (cVar1 + 3U & 0x3f);
        uVar5 = param_1 << (cVar1 + 3U & 0x3f);
      }
      else {
        uVar5 = 0;
        uVar3 = param_1 << (cVar1 - 0x3dU & 0x3f);
      }
      uVar6 = 0;
    }
  }
  else if (((ushort)(in_XMM0_Qb >> 0x30) & 0x7fff) == 0x7fff) {
    if (uVar3 == 0 && param_1 == 0) {
      uVar6 = 8;
      uVar3 = 0;
      uVar5 = 0;
    }
    else {
      uVar6 = 0xc;
      uVar5 = param_1;
    }
  }
  else {
    uVar6 = 0;
    uVar3 = (uVar3 | 0x1000000000000) * 8 | param_1 >> 0x3d;
    uVar5 = param_1 << 3;
  }
  uVar7 = in_XMM1_Qb & 0xffffffffffff;
  uVar2 = (ulong)((ushort)(in_XMM1_Qb >> 0x30) & 0x7fff);
  if ((in_XMM1_Qb & 0x7fff000000000000) == 0) {
    if (uVar7 == 0 && param_2 == 0) {
      uVar7 = 0;
      uVar8 = 1;
    }
    else {
      if (uVar7 == 0) {
        lVar4 = 0x3f;
        if (param_2 != 0) {
          for (; param_2 >> lVar4 == 0; lVar4 = lVar4 + -1) {
          }
        }
        lVar4 = (long)(int)((uint)lVar4 ^ 0x3f) + 0x40;
      }
      else {
        lVar4 = 0x3f;
        if (uVar7 != 0) {
          for (; uVar7 >> lVar4 == 0; lVar4 = lVar4 + -1) {
          }
        }
        lVar4 = (long)(int)((uint)lVar4 ^ 0x3f);
      }
      cVar1 = (char)(lVar4 + -0xf);
      if (lVar4 + -0xf < 0x3d) {
        uVar7 = param_2 >> (0x3dU - cVar1 & 0x3f) | uVar7 << (cVar1 + 3U & 0x3f);
      }
      else {
        uVar7 = param_2 << (cVar1 - 0x3dU & 0x3f);
      }
      uVar8 = 0;
      uVar2 = -lVar4 - 0x3fef;
    }
  }
  else if (uVar2 == 0x7fff) {
    if (uVar7 == 0 && param_2 == 0) {
      uVar7 = 0;
      uVar8 = 2;
    }
    else {
      uVar8 = 3;
    }
  }
  else {
    uVar2 = uVar2 - 0x3fff;
    uVar8 = 0;
    uVar7 = (uVar7 | 0x1000000000000) * 8 | param_2 >> 0x3d;
  }
                    /* WARNING: Could not recover jumptable at 0x00107976. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)((long)&DAT_00112574 + (long)(int)(&DAT_00112574)[uVar6 | uVar8]))
            (((uint)(in_XMM0_Qb >> 0x20) ^ (uint)(in_XMM1_Qb >> 0x20)) >> 0x1f,uVar7,
             in_XMM1_Qb >> 0x3f,uVar2,uVar5,uVar3);
  return;
}


// Function: __negtf2

ulong __negtf2(ulong param_1)

{
  char cVar1;
  byte bVar2;
  ulong uVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  bool bVar9;
  ulong in_XMM0_Qb;
  
  uVar4 = in_XMM0_Qb & 0xffffffffffff;
  uVar5 = (ulong)((ushort)(in_XMM0_Qb >> 0x30) & 0x7fff);
  if ((in_XMM0_Qb & 0x7fff000000000000) == 0) {
    if (uVar4 == 0 && param_1 == 0) {
      return 0;
    }
    if (uVar4 == 0) {
      lVar7 = 0x3f;
      if (param_1 != 0) {
        for (; param_1 >> lVar7 == 0; lVar7 = lVar7 + -1) {
        }
      }
      lVar7 = (long)(int)((uint)lVar7 ^ 0x3f) + 0x40;
    }
    else {
      lVar7 = 0x3f;
      if (uVar4 != 0) {
        for (; uVar4 >> lVar7 == 0; lVar7 = lVar7 + -1) {
        }
      }
      lVar7 = (long)(int)((uint)lVar7 ^ 0x3f);
    }
    cVar1 = (char)(lVar7 + -0xf);
    if (lVar7 + -0xf < 0x3d) {
      uVar4 = param_1 >> (0x3dU - cVar1 & 0x3f) | uVar4 << (cVar1 + 3U & 0x3f);
      uVar3 = param_1 << (cVar1 + 3U & 0x3f);
    }
    else {
      uVar4 = param_1 << (cVar1 - 0x3dU & 0x3f);
      uVar3 = 0;
    }
    lVar8 = -lVar7 + -0x3fef;
    uVar5 = -lVar7 + 0x10;
    if ((long)uVar5 < 1) goto LAB_0010835b;
  }
  else {
    if (uVar5 == 0x7fff) {
      if (uVar4 == 0 && param_1 == 0) {
        return 0;
      }
      return param_1;
    }
    uVar3 = param_1 << 3;
    uVar4 = (uVar4 | 0x1000000000000) << 3 | param_1 >> 0x3d;
    lVar8 = uVar5 - 0x3fff;
    if (uVar5 == 0) {
LAB_0010835b:
      lVar8 = -0x3ffe - lVar8;
      if (0x74 < lVar8) {
        if (uVar3 == 0 && uVar4 == 0) {
          return 0;
        }
        return 0;
      }
      bVar2 = (byte)lVar8;
      if (lVar8 < 0x40) {
        uVar6 = uVar4 >> (bVar2 & 0x3f);
        uVar5 = uVar4 << (0x40 - bVar2 & 0x3f) | uVar3 >> (bVar2 & 0x3f) |
                (ulong)(uVar3 << (0x40 - bVar2 & 0x3f) != 0);
      }
      else {
        lVar7 = 0;
        if (lVar8 != 0x40) {
          lVar7 = uVar4 << (0x80 - bVar2 & 0x3f);
        }
        uVar6 = 0;
        uVar5 = (ulong)(lVar7 != 0 || uVar3 != 0) | uVar4 >> (bVar2 - 0x40 & 0x3f);
      }
      if (((uVar5 & 7) != 0) && (((uint)uVar5 & 0xf) != 4)) {
        bVar9 = 0xfffffffffffffffb < uVar5;
        uVar5 = uVar5 + 4;
        uVar6 = uVar6 + bVar9;
      }
      if ((uVar6 & 0x8000000000000) != 0) {
        return 0;
      }
      return uVar6 << 0x3d | uVar5 >> 3;
    }
  }
  if (((uVar3 & 7) != 0) && (((uint)uVar3 & 0xf) != 4)) {
    bVar9 = 0xfffffffffffffffb < uVar3;
    uVar3 = uVar3 + 4;
    uVar4 = uVar4 + bVar9;
  }
  if ((uVar4 & 0x10000000000000) != 0) {
    uVar5 = lVar8 + 0x4000;
    uVar4 = uVar4 & 0xffefffffffffffff;
  }
  if (0x7ffe < (long)uVar5) {
    return 0;
  }
  return uVar4 << 0x3d | uVar3 >> 3;
}


// Function: __subtf3

ulong __subtf3(ulong param_1,ulong param_2)

{
  bool bVar1;
  int iVar2;
  int iVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  byte bVar7;
  ushort uVar8;
  uint uVar9;
  ulong uVar10;
  ulong uVar11;
  uint uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  ulong uVar16;
  long lVar17;
  ushort uVar18;
  uint uVar19;
  ulong uVar20;
  ulong uVar21;
  ulong uVar22;
  ulong uVar23;
  ulong uVar24;
  bool bVar25;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  uVar13 = in_XMM0_Qb & 0xffffffffffff;
  uVar4 = param_1 >> 0x3d;
  uVar14 = uVar13 << 3;
  uVar15 = uVar14 | uVar4;
  uVar23 = -((long)in_XMM0_Qb >> 0x3f);
  uVar8 = (ushort)(in_XMM0_Qb >> 0x30) & 0x7fff;
  uVar21 = param_1 * 8;
  uVar20 = in_XMM1_Qb & 0xffffffffffff;
  uVar22 = (ulong)uVar8;
  uVar5 = uVar20 << 3;
  uVar18 = (ushort)(in_XMM1_Qb >> 0x30) & 0x7fff;
  uVar10 = param_2 >> 0x3d;
  uVar24 = in_XMM1_Qb >> 0x3f;
  uVar16 = (ulong)uVar18;
  uVar6 = uVar5 | uVar10;
  uVar11 = param_2 * 8;
  if ((uVar16 != 0x7fff) || (uVar6 == 0 && uVar11 == 0)) {
    uVar24 = uVar24 ^ 1;
  }
  uVar9 = (uint)uVar8 - (uint)uVar18;
  uVar12 = (uint)(uVar14 >> 0x20);
  uVar19 = (uint)(uVar5 >> 0x20);
  if (uVar23 == uVar24) {
    if (0 < (int)uVar9) {
      if (uVar16 == 0) {
        if (uVar6 == 0 && uVar11 == 0) goto LAB_00108958;
        uVar9 = uVar9 - 1;
        if (uVar9 == 0) {
          uVar4 = uVar21 + uVar11;
          uVar13 = uVar15 + uVar6 + (ulong)CARRY8(uVar21,uVar11);
          uVar19 = 2;
          uVar16 = uVar22;
          goto LAB_001088e1;
        }
        uVar19 = 2;
        if (uVar22 == 0x7fff) goto LAB_00108993;
      }
      else {
        if (uVar22 == 0x7fff) goto LAB_001089c0;
        uVar19 = 0;
        uVar6 = uVar6 | 0x8000000000000;
      }
      if ((int)uVar9 < 0x75) {
        bVar7 = (byte)uVar9;
        if ((int)uVar9 < 0x40) {
          uVar11 = uVar6 << (0x40 - bVar7 & 0x3f) | uVar11 >> (bVar7 & 0x3f) |
                   (ulong)(uVar11 << (0x40 - bVar7 & 0x3f) != 0);
          uVar13 = uVar6 >> (bVar7 & 0x3f);
        }
        else {
          lVar17 = 0;
          if (uVar9 != 0x40) {
            lVar17 = uVar6 << (0x80 - bVar7 & 0x3f);
          }
          uVar13 = 0;
          uVar11 = (ulong)(lVar17 != 0 || uVar11 != 0) | uVar6 >> (bVar7 - 0x40 & 0x3f);
        }
      }
      else {
        uVar11 = (ulong)(uVar6 != 0 || uVar11 != 0);
        uVar13 = 0;
      }
      uVar4 = uVar21 + uVar11;
      uVar13 = uVar15 + uVar13 + (ulong)CARRY8(uVar21,uVar11);
      uVar16 = uVar22;
LAB_001088e1:
      if ((uVar13 & 0x8000000000000) == 0) goto LAB_00108a38;
      uVar22 = uVar16 + 1;
      if (uVar22 == 0x7fff) {
        uVar12 = MXCSR & 0x6000;
        if (uVar12 == 0) {
          uVar12 = 0;
          uVar13 = 0;
        }
        else if (uVar12 == 0x4000) {
          uVar12 = ~-(uint)(uVar23 == 0) & 7;
          uVar13 = ~-(ulong)(uVar23 == 0);
          if (uVar23 != 0) {
            uVar22 = 0x7ffe;
          }
        }
        else if (uVar12 == 0x2000) {
          uVar12 = -(uint)(uVar23 == 0) & 7;
          uVar13 = -(ulong)(uVar23 == 0);
          if (uVar23 == 0) {
            uVar22 = 0x7ffe;
          }
        }
        else {
          uVar12 = 7;
          uVar13 = 0xffffffffffffffff;
          uVar22 = 0x7ffe;
        }
        uVar19 = uVar19 | 0x28;
        uVar4 = uVar13;
      }
      else {
        uVar6 = uVar13 & 0xfff7ffffffffffff;
        uVar11 = uVar4 >> 1 | (ulong)((uint)uVar4 & 1);
        uVar13 = uVar6 >> 1;
        uVar12 = (uint)uVar11 & 7;
        uVar4 = uVar11 | uVar6 << 0x3f;
      }
      goto LAB_00108768;
    }
    if (uVar9 == 0) {
      uVar24 = uVar22 + 1;
      if (((uint)uVar24 & 0x7fff) < 2) {
        if (uVar22 == 0) {
          if (uVar15 != 0 || uVar21 != 0) {
            if (uVar6 == 0 && uVar11 == 0) goto LAB_00109220;
            uVar4 = uVar21 + uVar11;
            uVar13 = uVar15 + uVar6 + (ulong)CARRY8(uVar21,uVar11);
            if ((uVar13 & 0x8000000000000) == 0) {
              uVar19 = 2;
              uVar12 = 0;
            }
            else {
              uVar22 = 1;
              uVar13 = uVar13 & 0xfff7ffffffffffff;
              uVar12 = 0;
              uVar19 = 2;
            }
            goto LAB_00108768;
          }
          if (uVar6 == 0 && uVar11 == 0) goto LAB_001089cc;
          uVar19 = 2;
          uVar16 = uVar22;
        }
        else {
          if (uVar22 == 0x7fff) {
            uVar19 = 0;
            if (uVar15 != 0 || uVar21 != 0) {
              uVar19 = uVar12 >> 0x12 ^ 1;
            }
          }
          else {
            uVar19 = 0;
          }
          if (((uVar16 == 0x7fff) && (uVar6 != 0 || uVar11 != 0)) &&
             ((uVar5 & 0x4000000000000) == 0)) {
            uVar19 = 1;
          }
          if (uVar15 != 0 || uVar21 != 0) {
            bVar25 = uVar6 == 0;
            bVar1 = uVar11 == 0;
            uVar6 = uVar15;
            uVar11 = uVar21;
            if (bVar25 && bVar1) goto LAB_001091cf;
            uVar22 = uVar4 << 0x3d | param_1 & 0x1fffffffffffffff;
            if ((uVar13 <= uVar20) &&
               ((uVar6 = uVar10 << 0x3d | param_2 & 0x1fffffffffffffff, uVar22 <= uVar6 ||
                (uVar13 != uVar20)))) {
              uVar22 = uVar6;
              uVar13 = uVar20;
            }
LAB_001091b5:
            uVar6 = uVar22 >> 0x3d | uVar13 * 8;
            uVar11 = uVar22 * 8;
            goto LAB_001091cf;
          }
          uVar16 = 0x7fff;
        }
        goto LAB_001087a0;
      }
      uVar22 = uVar15 + uVar6 + (ulong)CARRY8(uVar21,uVar11);
      if (uVar24 != 0x7fff) {
        uVar6 = uVar21 + uVar11 >> 1;
        uVar13 = uVar22 >> 1;
        uVar4 = uVar6 | uVar22 << 0x3f;
        uVar19 = 0;
        uVar12 = (uint)uVar6 & 7;
        uVar22 = uVar24;
        goto LAB_00108768;
      }
      uVar12 = MXCSR & 0x6000;
      if (uVar12 == 0) {
        uVar22 = 0x7fff;
        uVar6 = 0;
        uVar19 = 0x28;
LAB_001089d0:
        uVar13 = 0;
        uVar11 = 0;
        goto LAB_001087b4;
      }
      if (uVar12 == 0x4000) {
        if (uVar23 != 0) {
          uVar11 = 0xffffffffffffffff;
          uVar23 = 1;
          uVar6 = 0xffffffffffffffff;
          uVar19 = 0x28;
          uVar16 = 0x7ffe;
          goto LAB_001087a0;
        }
        uVar22 = 0x7fff;
        uVar6 = 0;
        uVar19 = 0x28;
        goto LAB_001089d0;
      }
      if (uVar12 != 0x2000) {
        uVar6 = 0xffffffffffffffff;
        uVar19 = 0x28;
        uVar16 = 0x7ffe;
        uVar11 = uVar6;
        goto LAB_00108779;
      }
      if (uVar23 != 0) {
        uVar22 = 0x7fff;
        uVar6 = 0;
        uVar23 = 1;
        uVar19 = 0x28;
        goto LAB_001089d0;
      }
      uVar6 = 0xffffffffffffffff;
      uVar16 = 0x7ffe;
      uVar19 = 0x28;
      uVar11 = 0xffffffffffffffff;
LAB_00108c98:
      uVar23 = 0;
      uVar13 = uVar6 & 0x8000000000000;
      uVar22 = uVar16;
      goto LAB_001087b4;
    }
    if (uVar22 != 0) {
      if (uVar16 != 0x7fff) {
        uVar9 = -uVar9;
        uVar19 = 0;
        uVar15 = uVar15 | 0x8000000000000;
LAB_001090d1:
        if ((int)uVar9 < 0x75) {
          bVar7 = (byte)uVar9;
          if ((int)uVar9 < 0x40) {
            uVar13 = uVar15 << (0x40 - bVar7 & 0x3f) | uVar21 >> (bVar7 & 0x3f) |
                     (ulong)(uVar21 << (0x40 - bVar7 & 0x3f) != 0);
            uVar22 = uVar15 >> (bVar7 & 0x3f);
          }
          else {
            lVar17 = 0;
            if (uVar9 != 0x40) {
              lVar17 = uVar15 << (0x80 - bVar7 & 0x3f);
            }
            uVar22 = 0;
            uVar13 = (ulong)(lVar17 != 0 || uVar21 != 0) | uVar15 >> (bVar7 - 0x40 & 0x3f);
          }
        }
        else {
          uVar13 = (ulong)(uVar15 != 0 || uVar21 != 0);
          uVar22 = 0;
        }
        uVar4 = uVar11 + uVar13;
        uVar13 = uVar6 + uVar22 + (ulong)CARRY8(uVar11,uVar13);
        goto LAB_001088e1;
      }
LAB_00109516:
      if (uVar6 != 0 || uVar11 != 0) {
        uVar16 = 0x7fff;
        uVar19 = uVar19 >> 0x12 ^ 1;
        goto LAB_001087a0;
      }
      uVar22 = 0x7fff;
LAB_001089cc:
      uVar6 = 0;
      uVar19 = 0;
      goto LAB_001089d0;
    }
    if (uVar15 == 0 && uVar21 == 0) {
      if (uVar16 == 0x7fff) goto LAB_00109516;
      uVar19 = 0;
    }
    else {
      uVar9 = uVar9 ^ 0xffffffff;
      if (uVar9 == 0) {
        uVar4 = uVar11 + uVar21;
        uVar13 = uVar15 + uVar6 + (ulong)CARRY8(uVar11,uVar21);
        uVar19 = 2;
        goto LAB_001088e1;
      }
      uVar19 = 2;
      if (uVar16 != 0x7fff) goto LAB_001090d1;
      if (uVar6 == 0 && uVar11 == 0) {
        uVar22 = 0x7fff;
        goto LAB_00109400;
      }
      uVar16 = 0x7fff;
      uVar19 = ~-(uint)((uVar5 & 0x4000000000000) == 0) + 3;
    }
LAB_001087a0:
    uVar13 = uVar6 & 0x8000000000000;
    uVar22 = uVar16;
  }
  else {
    if ((int)uVar9 < 1) {
      if (uVar9 != 0) {
        if (uVar22 == 0) {
          if (uVar15 == 0 && uVar21 == 0) {
            if (uVar16 == 0x7fff) goto LAB_0010928e;
            uVar19 = 0;
            uVar23 = uVar24;
          }
          else {
            uVar9 = uVar9 ^ 0xffffffff;
            if (uVar9 == 0) {
              uVar5 = uVar11 + param_1 * -8;
              uVar13 = (uVar6 - uVar15) - (ulong)(uVar11 < uVar21);
              uVar19 = 2;
              goto LAB_001086b3;
            }
            uVar19 = 2;
            if (uVar16 != 0x7fff) goto LAB_00108d47;
            if (uVar6 == 0 && uVar11 == 0) {
              uVar22 = 0x7fff;
              uVar6 = 0;
              uVar23 = uVar24;
              goto LAB_001089d0;
            }
            uVar19 = ~-(uint)((uVar5 & 0x4000000000000) == 0) + 3;
            uVar16 = 0x7fff;
            uVar23 = uVar24;
          }
        }
        else {
          if (uVar16 != 0x7fff) {
            uVar9 = -uVar9;
            uVar19 = 0;
            uVar15 = uVar15 | 0x8000000000000;
LAB_00108d47:
            if ((int)uVar9 < 0x75) {
              bVar7 = (byte)uVar9;
              if ((int)uVar9 < 0x40) {
                uVar13 = uVar15 << (0x40 - bVar7 & 0x3f) | uVar21 >> (bVar7 & 0x3f) |
                         (ulong)(uVar21 << (0x40 - bVar7 & 0x3f) != 0);
                uVar22 = uVar15 >> (bVar7 & 0x3f);
              }
              else {
                lVar17 = 0;
                if (uVar9 != 0x40) {
                  lVar17 = uVar15 << (0x80 - bVar7 & 0x3f);
                }
                uVar22 = 0;
                uVar13 = (ulong)(lVar17 != 0 || uVar21 != 0) | uVar15 >> (bVar7 - 0x40 & 0x3f);
              }
            }
            else {
              uVar13 = (ulong)(uVar15 != 0 || uVar21 != 0);
              uVar22 = 0;
            }
            uVar5 = uVar11 - uVar13;
            uVar13 = (uVar6 - uVar22) - (ulong)(uVar11 < uVar13);
            goto LAB_001086b3;
          }
LAB_0010928e:
          if (uVar6 == 0 && uVar11 == 0) {
            uVar22 = 0x7fff;
            uVar6 = 0;
            uVar19 = 0;
            uVar23 = uVar24;
            goto LAB_001089d0;
          }
          uVar19 = uVar19 >> 0x12 ^ 1;
          uVar16 = 0x7fff;
          uVar23 = uVar24;
        }
        goto LAB_001087a0;
      }
      if ((uVar8 + 1 & 0x7fff) < 2) {
        if (uVar22 == 0) {
          if (uVar15 == 0 && uVar21 == 0) {
            if (uVar6 == 0 && uVar11 == 0) goto LAB_00108dbc;
            uVar19 = 2;
            uVar16 = uVar22;
            uVar23 = uVar24;
          }
          else {
            if (uVar6 != 0 || uVar11 != 0) {
              uVar4 = uVar21 + param_2 * -8;
              uVar13 = (uVar15 - uVar6) - (ulong)(uVar21 < uVar11);
              if ((uVar13 & 0x8000000000000) == 0) {
                if (uVar4 == 0 && uVar13 == 0) {
                  uVar19 = 2;
                  uVar6 = 0;
                  uVar23 = (ulong)((MXCSR & 0x6000) == 0x2000);
                  goto LAB_001089d0;
                }
                uVar12 = 0;
                uVar19 = 2;
              }
              else {
                uVar13 = (uVar6 - uVar15) - (ulong)(uVar11 < uVar21);
                uVar12 = 0;
                uVar19 = 2;
                uVar4 = uVar11 + param_1 * -8;
                uVar23 = uVar24;
              }
              goto LAB_00108768;
            }
LAB_00109220:
            uVar19 = 2;
            uVar6 = uVar15;
            uVar11 = uVar21;
            uVar16 = uVar22;
          }
          goto LAB_001087a0;
        }
        if (uVar22 == 0x7fff) {
          uVar19 = 0;
          if (uVar15 != 0 || uVar21 != 0) {
            uVar19 = uVar12 >> 0x12 ^ 1;
          }
        }
        else {
          uVar19 = 0;
        }
        if (uVar16 == 0x7fff) {
          if (uVar6 == 0 && uVar11 == 0) {
            uVar6 = uVar15;
            uVar11 = uVar21;
            if (uVar15 == 0 && uVar21 == 0) {
              uVar22 = 0x7fff;
              uVar6 = 0x4000000000000;
              uVar19 = 1;
              uVar23 = 1;
              goto LAB_001089d0;
            }
            goto LAB_001091cf;
          }
          if ((uVar5 & 0x4000000000000) == 0) {
            uVar19 = 1;
          }
          if (uVar15 != 0 || uVar21 != 0) goto LAB_00109179;
        }
        else {
          if (uVar15 != 0 || uVar21 != 0) {
            bVar25 = uVar6 != 0;
            bVar1 = uVar11 != 0;
            uVar6 = uVar15;
            uVar11 = uVar21;
            if (bVar25 || bVar1) {
LAB_00109179:
              uVar22 = uVar4 << 0x3d | param_1 & 0x1fffffffffffffff;
              if ((uVar13 <= uVar20) &&
                 ((uVar6 = uVar10 << 0x3d | param_2 & 0x1fffffffffffffff, uVar22 <= uVar6 ||
                  (uVar13 != uVar20)))) {
                uVar22 = uVar6;
                uVar13 = uVar20;
                uVar23 = uVar24;
              }
              goto LAB_001091b5;
            }
LAB_001091cf:
            uVar16 = 0x7fff;
            goto LAB_001087a0;
          }
          if (uVar6 == 0 && uVar11 == 0) {
            uVar6 = 0x4000000000000;
            uVar22 = 0x7fff;
            uVar19 = 1;
            uVar23 = 1;
            goto LAB_001089d0;
          }
        }
        uVar16 = 0x7fff;
        uVar23 = uVar24;
        goto LAB_001087a0;
      }
      uVar5 = uVar21 + param_2 * -8;
      uVar13 = (uVar15 - uVar6) - (ulong)(uVar21 < uVar11);
      if ((uVar13 & 0x8000000000000) == 0) {
        if (uVar5 == 0 && uVar13 == 0) {
LAB_00108dbc:
          uVar6 = 0;
          uVar22 = 0;
          uVar19 = 0;
          uVar23 = (ulong)((MXCSR & 0x6000) == 0x2000);
          goto LAB_001089d0;
        }
        uVar19 = 0;
      }
      else {
        uVar19 = 0;
        uVar5 = uVar11 + param_1 * -8;
        uVar13 = (uVar6 - uVar15) - (ulong)(uVar11 < uVar21);
        uVar23 = uVar24;
      }
LAB_001086d3:
      if (uVar13 == 0) {
        lVar17 = 0x3f;
        if (uVar5 != 0) {
          for (; uVar5 >> lVar17 == 0; lVar17 = lVar17 + -1) {
          }
        }
        uVar12 = ((uint)lVar17 ^ 0x3f) + 0x40;
      }
      else {
        lVar17 = 0x3f;
        if (uVar13 != 0) {
          for (; uVar13 >> lVar17 == 0; lVar17 = lVar17 + -1) {
          }
        }
        uVar12 = (uint)lVar17 ^ 0x3f;
      }
      iVar2 = uVar12 - 0xc;
      if (iVar2 < 0x40) {
        uVar6 = uVar5 >> (0x4cU - (char)uVar12 & 0x3f) | uVar13 << ((byte)iVar2 & 0x3f);
        uVar4 = uVar5 << ((byte)iVar2 & 0x3f);
      }
      else {
        uVar4 = 0;
        uVar6 = uVar5 << ((char)uVar12 + 0xb4U & 0x3f);
      }
      if ((long)uVar22 <= (long)iVar2) {
        iVar2 = iVar2 - (int)uVar22;
        iVar3 = iVar2 + 1;
        bVar7 = (byte)iVar3;
        if (iVar3 < 0x40) {
          uVar13 = uVar6 >> (bVar7 & 0x3f);
          uVar4 = (ulong)(uVar4 << (0x40 - bVar7 & 0x3f) != 0) |
                  uVar4 >> (bVar7 & 0x3f) | uVar6 << (0x40 - bVar7 & 0x3f);
          uVar12 = (uint)uVar4 & 7;
          uVar22 = 0;
        }
        else {
          lVar17 = 0;
          if (iVar3 != 0x40) {
            lVar17 = uVar6 << (0x80 - bVar7 & 0x3f);
          }
          uVar13 = 0;
          uVar4 = (ulong)(lVar17 != 0 || uVar4 != 0) | uVar6 >> ((char)iVar2 - 0x3fU & 0x3f);
          uVar12 = (uint)uVar4 & 7;
          uVar22 = 0;
        }
        goto LAB_00108768;
      }
      uVar16 = uVar22 - (long)iVar2;
      uVar13 = uVar6 & 0xfff7ffffffffffff;
    }
    else {
      uVar24 = uVar23;
      if (uVar16 == 0) {
        if (uVar6 == 0 && uVar11 == 0) {
LAB_00108958:
          if (uVar22 != 0x7fff) {
            uVar19 = 0;
            uVar6 = uVar15;
            uVar11 = uVar21;
            uVar16 = uVar22;
            goto LAB_001087a0;
          }
LAB_001089c0:
          if (uVar15 == 0 && uVar21 == 0) goto LAB_001089cc;
          uVar19 = uVar12 >> 0x12 ^ 1;
          uVar6 = uVar15;
          uVar11 = uVar21;
          uVar16 = uVar22;
          goto LAB_001087a0;
        }
        uVar9 = uVar9 - 1;
        if (uVar9 != 0) {
          uVar19 = 2;
          if (uVar22 == 0x7fff) {
LAB_00108993:
            if (uVar15 == 0 && uVar21 == 0) {
LAB_00109400:
              uVar19 = 2;
              uVar6 = 0;
              goto LAB_001089d0;
            }
            uVar19 = ~-(uint)((uVar14 & 0x4000000000000) == 0) + 3;
            uVar6 = uVar15;
            uVar11 = uVar21;
            uVar16 = uVar22;
            goto LAB_001087a0;
          }
          goto LAB_0010866c;
        }
        uVar5 = uVar21 + param_2 * -8;
        uVar13 = (uVar15 - uVar6) - (ulong)(uVar21 < uVar11);
        uVar19 = 2;
        uVar16 = uVar22;
      }
      else {
        if (uVar22 == 0x7fff) goto LAB_001089c0;
        uVar19 = 0;
        uVar6 = uVar6 | 0x8000000000000;
LAB_0010866c:
        if ((int)uVar9 < 0x75) {
          bVar7 = (byte)uVar9;
          if ((int)uVar9 < 0x40) {
            uVar11 = uVar6 << (0x40 - bVar7 & 0x3f) | uVar11 >> (bVar7 & 0x3f) |
                     (ulong)(uVar11 << (0x40 - bVar7 & 0x3f) != 0);
            uVar13 = uVar6 >> (bVar7 & 0x3f);
          }
          else {
            lVar17 = 0;
            if (uVar9 != 0x40) {
              lVar17 = uVar6 << (0x80 - bVar7 & 0x3f);
            }
            uVar13 = 0;
            uVar11 = (ulong)(lVar17 != 0 || uVar11 != 0) | uVar6 >> (bVar7 - 0x40 & 0x3f);
          }
        }
        else {
          uVar11 = (ulong)(uVar6 != 0 || uVar11 != 0);
          uVar13 = 0;
        }
        uVar5 = uVar21 - uVar11;
        uVar13 = (uVar15 - uVar13) - (ulong)(uVar21 < uVar11);
        uVar16 = uVar22;
      }
LAB_001086b3:
      uVar4 = uVar5;
      uVar23 = uVar24;
      if ((uVar13 & 0x8000000000000) != 0) {
        uVar13 = uVar13 & 0x7ffffffffffff;
        uVar22 = uVar16;
        goto LAB_001086d3;
      }
    }
LAB_00108a38:
    uVar12 = (uint)uVar4 & 7;
    uVar22 = uVar16;
LAB_00108768:
    uVar6 = uVar13;
    uVar11 = uVar4;
    uVar16 = uVar22;
    if (uVar12 == 0) goto LAB_001087a0;
    uVar19 = uVar19 | 0x20;
LAB_00108779:
    uVar12 = MXCSR & 0x6000;
    if (uVar12 == 0x2000) {
      if (uVar23 == 0) goto LAB_00108c98;
      uVar6 = uVar6 + (0xfffffffffffffff7 < uVar11);
      uVar11 = uVar11 + 8;
      goto LAB_001087a0;
    }
    uVar22 = uVar16;
    if (uVar12 == 0x4000) {
      if (uVar23 != 0) goto LAB_001087a0;
      bVar25 = 0xfffffffffffffff7 < uVar11;
      uVar11 = uVar11 + 8;
      uVar6 = uVar6 + bVar25;
      uVar13 = uVar6 & 0x8000000000000;
    }
    else {
      if ((uVar12 != 0) || (((uint)uVar11 & 0xf) == 4)) goto LAB_001087a0;
      bVar25 = 0xfffffffffffffffb < uVar11;
      uVar11 = uVar11 + 4;
      uVar6 = uVar6 + bVar25;
      uVar13 = uVar6 & 0x8000000000000;
    }
  }
LAB_001087b4:
  if (((uVar22 == 0) && (uVar6 != 0 || uVar11 != 0)) &&
     (((uVar19 & 0x20) != 0 || ((MXCSR & 0x800) == 0)))) {
    uVar19 = uVar19 | 0x10;
  }
  if (uVar13 == 0) {
    uVar16 = uVar6 >> 3;
    uVar13 = uVar6 << 0x3d | uVar11 >> 3;
  }
  else {
    if (uVar22 != 0x7ffe) {
      uVar13 = uVar6 << 0x3d | uVar11 >> 3;
      goto LAB_00108815;
    }
    uVar12 = MXCSR & 0x6000;
    uVar22 = 0x7fff;
    if (uVar12 == 0) {
      uVar13 = 0;
      uVar16 = 0;
    }
    else if (uVar12 == 0x4000) {
      uVar16 = 0x1fffffffffffffff;
      if (uVar23 == 0) {
        uVar16 = 0;
      }
      uVar13 = ~-(ulong)(uVar23 == 0);
      if (uVar23 != 0) {
        uVar22 = 0x7ffe;
      }
    }
    else if (uVar12 == 0x2000) {
      uVar16 = 0x1fffffffffffffff;
      uVar13 = -(ulong)(uVar23 == 0);
      if (uVar23 != 0) {
        uVar16 = 0;
      }
      if (uVar23 == 0) {
        uVar22 = 0x7ffe;
      }
    }
    else {
      uVar13 = 0xffffffffffffffff;
      uVar16 = 0x1fffffffffffffff;
      uVar22 = 0x7ffe;
    }
    uVar19 = uVar19 | 0x28;
  }
  if ((uVar22 == 0x7fff) && (uVar16 == 0 && uVar13 == 0)) {
    uVar13 = 0;
  }
LAB_00108815:
  if (uVar19 != 0) {
    __sfp_handle_exceptions();
  }
  return uVar13;
}


// Function: __unordtf2

bool __unordtf2(long param_1,long param_2)

{
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  if ((((ushort)(in_XMM0_Qb >> 0x30) & 0x7fff) == 0x7fff) &&
     ((in_XMM0_Qb & 0xffffffffffff) != 0 || param_1 != 0)) {
    return true;
  }
  if (((ushort)(in_XMM1_Qb >> 0x30) & 0x7fff) != 0x7fff) {
    return false;
  }
  return (in_XMM1_Qb & 0xffffffffffff) != 0 || param_2 != 0;
}


// Function: __fixtfsi

ulong __fixtfsi(long param_1)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  ulong uVar4;
  ulong uVar5;
  byte bVar6;
  ulong uVar7;
  ulong in_XMM0_Qb;
  
  uVar7 = in_XMM0_Qb & 0xffffffffffff;
  uVar5 = in_XMM0_Qb >> 0x30 & 0x7fff;
  if (uVar5 < 0x3fff) {
    uVar3 = 0;
    uVar2 = 0;
    if (uVar5 == 0) {
      if (uVar7 == 0 && param_1 == 0) {
        return 0;
      }
      bVar6 = 0x22;
      goto LAB_0010977d;
    }
  }
  else {
    if (uVar5 < 0x401e) {
      cVar1 = (char)(in_XMM0_Qb >> 0x30);
      uVar4 = (uVar7 | 0x1000000000000) >> (0x2fU - cVar1 & 0x3f);
      uVar5 = uVar4 & 0xffffffff;
      if ((long)in_XMM0_Qb < 0) {
        uVar5 = (ulong)(uint)-(int)uVar4;
      }
      uVar3 = (uint)uVar5;
      bVar6 = ~-((uVar7 | 0x1000000000000) << (cVar1 + 0x11U & 0x3f) == 0 && param_1 == 0) & 0x20;
      if (bVar6 == 0) {
        return uVar5;
      }
      goto LAB_0010977d;
    }
    uVar3 = 0x7fffffff - (int)((long)in_XMM0_Qb >> 0x3f);
    if (((uVar5 != 0x401e) || (-1 < (long)in_XMM0_Qb)) || (uVar7 >> 0x11 != 0)) {
      bVar6 = 1;
      goto LAB_0010977d;
    }
    uVar2 = uVar3;
    if ((in_XMM0_Qb & 0x1ffff) == 0 && param_1 == 0) {
      return (ulong)uVar3;
    }
  }
  uVar3 = uVar2;
  bVar6 = 0x20;
LAB_0010977d:
  __sfp_handle_exceptions(bVar6);
  return (ulong)uVar3;
}


// Function: __fixunstfsi

ulong __fixunstfsi(long param_1)

{
  char cVar1;
  ulong uVar2;
  ulong uVar3;
  undefined8 uVar4;
  ulong in_XMM0_Qb;
  
  uVar2 = in_XMM0_Qb >> 0x30 & 0x7fff;
  if (uVar2 < 0x3fff) {
    if (uVar2 == 0) {
      if ((in_XMM0_Qb & 0xffffffffffff) == 0 && param_1 == 0) {
        return 0;
      }
      uVar2 = 0;
      uVar4 = 0x22;
    }
    else {
      uVar2 = 0;
      uVar4 = 0x20;
    }
  }
  else if ((long)in_XMM0_Qb < 0) {
    uVar2 = 0xffffffff;
    uVar4 = 1;
  }
  else if (uVar2 < 0x401f) {
    uVar3 = in_XMM0_Qb & 0xffffffffffff | 0x1000000000000;
    cVar1 = (char)(in_XMM0_Qb >> 0x30);
    uVar2 = uVar3 >> (0x2fU - cVar1 & 0x3f);
    if (uVar3 << (cVar1 + 0x11U & 0x3f) == 0 && param_1 == 0) {
      return uVar2;
    }
    uVar4 = 0x20;
  }
  else {
    uVar2 = 0;
    uVar4 = 1;
  }
  __sfp_handle_exceptions(uVar4);
  return uVar2 & 0xffffffff;
}


// Function: __floatsitf

long __floatsitf(uint param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 == 0) {
    lVar2 = 0;
  }
  else {
    if ((int)param_1 < 0) {
      param_1 = -param_1;
    }
    lVar2 = 0x3f;
    if ((ulong)param_1 != 0) {
      for (; param_1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    iVar1 = 0x403e - ((uint)lVar2 ^ 0x3f);
    if (0x406f - (long)iVar1 < 0x40) {
      lVar2 = (ulong)param_1 << (0x6fU - (char)iVar1 & 0x3f);
    }
    else {
      lVar2 = 0;
    }
  }
  return lVar2;
}


// Function: __floatunsitf

long __floatunsitf(uint param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 == 0) {
    lVar2 = 0;
  }
  else {
    lVar2 = 0x3f;
    if ((ulong)param_1 != 0) {
      for (; param_1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    iVar1 = 0x403e - ((uint)lVar2 ^ 0x3f);
    if (0x406f - (long)iVar1 < 0x40) {
      lVar2 = (ulong)param_1 << (0x6fU - (char)iVar1 & 0x3f);
    }
    else {
      lVar2 = 0;
    }
  }
  return lVar2;
}


// Function: __fixtfdi

ulong __fixtfdi(ulong param_1)

{
  char cVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  byte bVar5;
  long lVar6;
  bool bVar7;
  ulong in_XMM0_Qb;
  
  uVar3 = in_XMM0_Qb & 0xffffffffffff;
  uVar4 = in_XMM0_Qb >> 0x30 & 0x7fff;
  if (uVar4 < 0x3fff) {
    uVar2 = 0;
    if (uVar4 == 0) {
      if (uVar3 == 0 && param_1 == 0) {
        return 0;
      }
      bVar5 = 0x22;
      goto LAB_00109b60;
    }
  }
  else {
    if (uVar4 < 0x403e) {
      uVar3 = uVar3 | 0x1000000000000;
      cVar1 = (char)(in_XMM0_Qb >> 0x30);
      if ((long)(0x406f - uVar4) < 0x40) {
        bVar7 = param_1 << (cVar1 - 0x2fU & 0x3f) != 0;
        uVar2 = param_1 >> (0x6fU - cVar1 & 0x3f) | uVar3 << (cVar1 - 0x2fU & 0x3f);
      }
      else {
        if (0x406f - uVar4 == 0x40) {
          lVar6 = 0;
        }
        else {
          lVar6 = uVar3 << (cVar1 + 0x11U & 0x3f);
        }
        bVar7 = lVar6 != 0 || param_1 != 0;
        uVar2 = uVar3 >> (0x2fU - cVar1 & 0x3f);
      }
      if ((long)in_XMM0_Qb < 0) {
        uVar2 = -uVar2;
      }
      bVar5 = -bVar7 & 0x20;
      if (bVar5 == 0) {
        return uVar2;
      }
      goto LAB_00109b60;
    }
    uVar2 = 0x7fffffffffffffff - ((long)in_XMM0_Qb >> 0x3f);
    if (((uVar4 != 0x403e) || (-1 < (long)in_XMM0_Qb)) || (uVar3 != 0 || param_1 >> 0x31 != 0)) {
      bVar5 = 1;
      goto LAB_00109b60;
    }
    if ((param_1 & 0x1ffffffffffff) == 0) {
      return uVar2;
    }
  }
  bVar5 = 0x20;
LAB_00109b60:
  __sfp_handle_exceptions(bVar5);
  return uVar2;
}


// Function: __fixunstfdi

ulong __fixunstfdi(ulong param_1)

{
  char cVar1;
  ulong uVar2;
  long lVar3;
  ulong uVar4;
  undefined8 uVar5;
  bool bVar6;
  ulong in_XMM0_Qb;
  
  uVar2 = in_XMM0_Qb >> 0x30 & 0x7fff;
  if (uVar2 < 0x3fff) {
    if (uVar2 == 0) {
      uVar4 = 0;
      if ((in_XMM0_Qb & 0xffffffffffff) == 0 && param_1 == 0) {
        return 0;
      }
      uVar5 = 0x22;
    }
    else {
      uVar4 = 0;
      uVar5 = 0x20;
    }
  }
  else if ((long)in_XMM0_Qb < 0) {
    uVar4 = 0xffffffffffffffff;
    uVar5 = 1;
  }
  else if (uVar2 < 0x403f) {
    cVar1 = (char)(in_XMM0_Qb >> 0x30);
    uVar4 = in_XMM0_Qb & 0xffffffffffff | 0x1000000000000;
    if ((long)(0x406f - uVar2) < 0x40) {
      bVar6 = param_1 << (cVar1 - 0x2fU & 0x3f) != 0;
      uVar4 = param_1 >> (0x6fU - cVar1 & 0x3f) | uVar4 << (cVar1 - 0x2fU & 0x3f);
    }
    else {
      if (0x406f - uVar2 == 0x40) {
        lVar3 = 0;
      }
      else {
        lVar3 = uVar4 << (cVar1 + 0x11U & 0x3f);
      }
      bVar6 = lVar3 != 0 || param_1 != 0;
      uVar4 = uVar4 >> (0x2fU - cVar1 & 0x3f);
    }
    if (!bVar6) {
      return uVar4;
    }
    uVar5 = 0x20;
  }
  else {
    uVar4 = 0;
    uVar5 = 1;
  }
  __sfp_handle_exceptions(uVar5);
  return uVar4;
}


// Function: __floatditf

long __floatditf(ulong param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 == 0) {
    lVar2 = 0;
  }
  else {
    if ((long)param_1 < 0) {
      param_1 = -param_1;
    }
    lVar2 = 0x3f;
    if (param_1 != 0) {
      for (; param_1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    iVar1 = 0x403e - ((uint)lVar2 ^ 0x3f);
    if (0x406f - (long)iVar1 < 0x40) {
      lVar2 = param_1 << (0x6fU - (char)iVar1 & 0x3f);
    }
    else {
      lVar2 = 0;
    }
  }
  return lVar2;
}


// Function: __floatunditf

long __floatunditf(ulong param_1)

{
  int iVar1;
  long lVar2;
  
  if (param_1 == 0) {
    lVar2 = 0;
  }
  else {
    lVar2 = 0x3f;
    if (param_1 != 0) {
      for (; param_1 >> lVar2 == 0; lVar2 = lVar2 + -1) {
      }
    }
    iVar1 = 0x403e - ((uint)lVar2 ^ 0x3f);
    if (0x406f - (long)iVar1 < 0x40) {
      lVar2 = param_1 << (0x6fU - (char)iVar1 & 0x3f);
    }
    else {
      lVar2 = 0;
    }
  }
  return lVar2;
}


// Function: __fixtfti

undefined1  [16] __fixtfti(ulong param_1)

{
  char cVar1;
  ulong uVar2;
  long lVar3;
  ulong uVar4;
  byte bVar5;
  byte bVar6;
  ushort uVar7;
  ulong uVar8;
  ulong uVar9;
  bool bVar10;
  ulong in_XMM0_Qb;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  
  uVar2 = in_XMM0_Qb & 0xffffffffffff;
  cVar1 = (char)(in_XMM0_Qb >> 0x30);
  uVar4 = in_XMM0_Qb >> 0x30 & 0x7fff;
  if (uVar4 < 0x3fff) {
    uVar9 = 0;
    uVar8 = 0;
    if (uVar4 == 0) {
      if (uVar2 == 0 && param_1 == 0) goto LAB_0010a038;
      bVar5 = 0x22;
    }
    else {
      bVar5 = 0x20;
    }
  }
  else if (uVar4 < 0x407e) {
    uVar2 = uVar2 | 0x1000000000000;
    if (uVar4 < 0x406f) {
      if ((long)(0x406f - uVar4) < 0x40) {
        bVar10 = param_1 << (cVar1 - 0x2fU & 0x3f) != 0;
        uVar8 = uVar2 >> (0x6fU - cVar1 & 0x3f);
        uVar9 = param_1 >> (0x6fU - cVar1 & 0x3f) | uVar2 << (cVar1 - 0x2fU & 0x3f);
      }
      else {
        if (0x406f - uVar4 == 0x40) {
          lVar3 = 0;
        }
        else {
          lVar3 = uVar2 << (cVar1 + 0x11U & 0x3f);
        }
        bVar10 = lVar3 != 0 || param_1 != 0;
        uVar9 = uVar2 >> (0x2fU - cVar1 & 0x3f);
        uVar8 = 0;
      }
      bVar5 = -bVar10 & 0x20;
    }
    else {
      uVar7 = ((ushort)(in_XMM0_Qb >> 0x30) & 0x7fff) + 0xbf91;
      bVar6 = (byte)uVar7;
      bVar5 = bVar6 & 0x3f;
      uVar4 = param_1 << (bVar6 & 0x3f);
      uVar9 = uVar4;
      uVar8 = uVar2 << bVar5 | param_1 >> 0x40 - bVar5;
      if ((uVar7 & 0x40) != 0) {
        uVar9 = 0;
        uVar8 = uVar4;
      }
      bVar5 = 0;
    }
    if ((long)in_XMM0_Qb < 0) {
      bVar10 = uVar9 != 0;
      uVar9 = -uVar9;
      uVar8 = -(uVar8 + bVar10);
    }
    if (bVar5 == 0) {
      auVar12._8_8_ = uVar8;
      auVar12._0_8_ = uVar9;
      return auVar12;
    }
  }
  else {
    lVar3 = ((long)in_XMM0_Qb >> 0x3f) + 1;
    uVar9 = -lVar3;
    uVar8 = (-0x8000000000000000 - (lVar3 >> 0x3f)) - (ulong)(lVar3 != 0);
    if (((uVar4 == 0x407e) && ((long)in_XMM0_Qb < 0)) && (uVar2 == 0 && param_1 == 0))
    goto LAB_0010a038;
    bVar5 = 1;
  }
  __sfp_handle_exceptions(bVar5);
LAB_0010a038:
  auVar11._8_8_ = uVar8;
  auVar11._0_8_ = uVar9;
  return auVar11;
}


// Function: __fixunstfti

undefined1  [16] __fixunstfti(ulong param_1)

{
  byte bVar1;
  char cVar2;
  ulong uVar3;
  ulong uVar4;
  long lVar5;
  byte bVar6;
  ushort uVar7;
  ulong uVar8;
  ulong uVar9;
  undefined8 uVar10;
  bool bVar11;
  ulong in_XMM0_Qb;
  undefined1 auVar12 [16];
  
  uVar4 = in_XMM0_Qb >> 0x30 & 0x7fff;
  if (uVar4 < 0x3fff) {
    uVar3 = 0;
    uVar8 = 0;
    if (uVar4 == 0) {
      if ((in_XMM0_Qb & 0xffffffffffff) == 0 && param_1 == 0) goto LAB_0010a250;
      uVar10 = 0x22;
    }
    else {
      uVar10 = 0x20;
    }
  }
  else if ((long)in_XMM0_Qb < 0) {
    uVar3 = 0xffffffffffffffff;
    uVar8 = 0xffffffffffffffff;
    uVar10 = 1;
  }
  else if (uVar4 < 0x407f) {
    uVar9 = in_XMM0_Qb & 0xffffffffffff | 0x1000000000000;
    if (0x406e < uVar4) {
      uVar7 = ((ushort)(in_XMM0_Qb >> 0x30) & 0x7fff) + 0xbf91;
      bVar6 = (byte)uVar7;
      bVar1 = bVar6 & 0x3f;
      uVar4 = param_1 << (bVar6 & 0x3f);
      uVar3 = uVar4;
      uVar8 = uVar9 << bVar1 | param_1 >> 0x40 - bVar1;
      if ((uVar7 & 0x40) != 0) {
        uVar3 = 0;
        uVar8 = uVar4;
      }
      goto LAB_0010a250;
    }
    cVar2 = (char)(in_XMM0_Qb >> 0x30);
    if ((long)(0x406f - uVar4) < 0x40) {
      bVar11 = param_1 << (cVar2 - 0x2fU & 0x3f) != 0;
      uVar8 = uVar9 >> (0x6fU - cVar2 & 0x3f);
      uVar3 = param_1 >> (0x6fU - cVar2 & 0x3f) | uVar9 << (cVar2 - 0x2fU & 0x3f);
    }
    else {
      lVar5 = 0;
      if (0x406f - uVar4 != 0x40) {
        lVar5 = uVar9 << (cVar2 + 0x11U & 0x3f);
      }
      bVar11 = lVar5 != 0 || param_1 != 0;
      uVar3 = uVar9 >> (0x2fU - cVar2 & 0x3f);
      uVar8 = 0;
    }
    if (!bVar11) goto LAB_0010a250;
    uVar10 = 0x20;
  }
  else {
    uVar3 = 0;
    uVar8 = 0;
    uVar10 = 1;
  }
  __sfp_handle_exceptions(uVar10);
LAB_0010a250:
  auVar12._8_8_ = uVar8;
  auVar12._0_8_ = uVar3;
  return auVar12;
}


// Function: __floattitf

ulong __floattitf(ulong param_1,ulong param_2)

{
  byte bVar1;
  char cVar2;
  ulong uVar3;
  ulong uVar4;
  byte bVar5;
  uint uVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  int iVar10;
  long lVar11;
  bool bVar12;
  
  if (param_2 == 0 && param_1 == 0) {
    return 0;
  }
  if ((long)param_2 < 0) {
    bVar12 = param_1 != 0;
    param_1 = -param_1;
    param_2 = -(param_2 + bVar12);
  }
  if (param_2 == 0) {
    lVar11 = 0x3f;
    if (param_1 != 0) {
      for (; param_1 >> lVar11 == 0; lVar11 = lVar11 + -1) {
      }
    }
    uVar6 = ((uint)lVar11 ^ 0x3f) + 0x40;
  }
  else {
    lVar11 = 0x3f;
    if (param_2 != 0) {
      for (; param_2 >> lVar11 == 0; lVar11 = lVar11 + -1) {
      }
    }
    uVar6 = (uint)lVar11 ^ 0x3f;
  }
  iVar10 = -uVar6 + 0x407e;
  lVar11 = (long)iVar10;
  cVar2 = (char)iVar10;
  if (lVar11 < 0x4070) {
    if (0x406f - lVar11 < 0x40) {
      return param_1 << (0x6fU - cVar2 & 0x3f);
    }
    return 0;
  }
  uVar8 = param_2;
  if (0x4072 < lVar11) {
    uVar6 = -uVar6 + 0xc;
    bVar5 = (byte)uVar6;
    bVar1 = bVar5 & 0x3f;
    uVar9 = param_2 >> (bVar5 & 0x3f);
    uVar8 = uVar9;
    uVar7 = param_1 >> bVar1 | param_2 << 0x40 - bVar1;
    if ((uVar6 & 0x40) != 0) {
      uVar8 = 0;
      uVar7 = uVar9;
    }
    bVar5 = (byte)(0x40f2U - iVar10);
    bVar1 = bVar5 & 0x3f;
    uVar3 = param_1 << (bVar5 & 0x3f);
    uVar4 = uVar3;
    uVar9 = param_2 << bVar1 | param_1 >> 0x40 - bVar1;
    if ((0x40f2U - iVar10 & 0x40) != 0) {
      uVar4 = 0;
      uVar9 = uVar3;
    }
    param_1 = (uVar4 != 0 || uVar9 != 0) | uVar7;
  }
  if (-lVar11 != -0x4072 && -1 < -lVar11 + 0x4072) {
    uVar8 = param_1 >> (cVar2 - 0x32U & 0x3f) | uVar8 << (0x72U - cVar2 & 0x3f);
    param_1 = param_1 << (0x72U - cVar2 & 0x3f);
  }
  iVar10 = 0;
  uVar8 = uVar8 & 0xfff7ffffffffffff;
  if (((param_1 & 7) != 0) && (iVar10 = 0x20, ((uint)param_1 & 0xf) != 4)) {
    bVar12 = 0xfffffffffffffffb < param_1;
    param_1 = param_1 + 4;
    uVar8 = uVar8 + bVar12;
  }
  if ((uVar8 & 0x8000000000000) == 0) {
    uVar7 = uVar8 << 0x3d | param_1 >> 3;
    if ((lVar11 == 0x7fff) && (uVar7 == 0 && uVar8 >> 3 == 0)) {
      uVar7 = 0;
    }
  }
  else {
    if (lVar11 == 0x7ffe) {
      iVar10 = 0x28;
      uVar7 = 0;
      goto LAB_0010a6f3;
    }
    uVar7 = uVar8 << 0x3d | param_1 >> 3;
  }
  if (iVar10 == 0) {
    return uVar7;
  }
LAB_0010a6f3:
  __sfp_handle_exceptions(iVar10);
  return uVar7;
}


// Function: __floatuntitf

ulong __floatuntitf(ulong param_1,ulong param_2)

{
  byte bVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  ulong uVar5;
  ulong uVar6;
  ulong uVar7;
  int iVar8;
  ulong uVar9;
  ulong uVar10;
  long lVar11;
  bool bVar12;
  
  if (param_2 == 0 && param_1 == 0) {
    return 0;
  }
  if (param_2 == 0) {
    lVar11 = 0x3f;
    if (param_1 != 0) {
      for (; param_1 >> lVar11 == 0; lVar11 = lVar11 + -1) {
      }
    }
    uVar4 = ((uint)lVar11 ^ 0x3f) + 0x40;
  }
  else {
    lVar11 = 0x3f;
    if (param_2 != 0) {
      for (; param_2 >> lVar11 == 0; lVar11 = lVar11 + -1) {
      }
    }
    uVar4 = (uint)lVar11 ^ 0x3f;
  }
  iVar8 = -uVar4 + 0x407e;
  lVar11 = (long)iVar8;
  cVar2 = (char)iVar8;
  if (lVar11 < 0x4070) {
    if (0x406f - lVar11 < 0x40) {
      return param_1 << (0x6fU - cVar2 & 0x3f);
    }
    return 0;
  }
  uVar6 = param_2;
  if (0x4072 < lVar11) {
    uVar4 = -uVar4 + 0xc;
    bVar3 = (byte)uVar4;
    bVar1 = bVar3 & 0x3f;
    uVar7 = param_2 >> (bVar3 & 0x3f);
    uVar6 = uVar7;
    uVar5 = param_1 >> bVar1 | param_2 << 0x40 - bVar1;
    if ((uVar4 & 0x40) != 0) {
      uVar6 = 0;
      uVar5 = uVar7;
    }
    bVar3 = (byte)(0x40f2U - iVar8);
    bVar1 = bVar3 & 0x3f;
    uVar9 = param_1 << (bVar3 & 0x3f);
    uVar10 = uVar9;
    uVar7 = param_2 << bVar1 | param_1 >> 0x40 - bVar1;
    if ((0x40f2U - iVar8 & 0x40) != 0) {
      uVar10 = 0;
      uVar7 = uVar9;
    }
    param_1 = (uVar10 != 0 || uVar7 != 0) | uVar5;
  }
  if (-lVar11 != -0x4072 && -1 < -lVar11 + 0x4072) {
    uVar6 = param_1 >> (cVar2 - 0x32U & 0x3f) | uVar6 << (0x72U - cVar2 & 0x3f);
    param_1 = param_1 << (0x72U - cVar2 & 0x3f);
  }
  iVar8 = 0;
  uVar6 = uVar6 & 0xfff7ffffffffffff;
  if (((param_1 & 7) != 0) && (iVar8 = 0x20, ((uint)param_1 & 0xf) != 4)) {
    bVar12 = 0xfffffffffffffffb < param_1;
    param_1 = param_1 + 4;
    uVar6 = uVar6 + bVar12;
  }
  if ((uVar6 & 0x8000000000000) == 0) {
    uVar5 = uVar6 << 0x3d | param_1 >> 3;
    if ((lVar11 == 0x7fff) && (uVar5 == 0 && uVar6 >> 3 == 0)) {
      uVar5 = 0;
    }
  }
  else {
    if (lVar11 == 0x7ffe) {
      iVar8 = 0x28;
      uVar5 = 0;
      goto LAB_0010aa9c;
    }
    uVar5 = uVar6 << 0x3d | param_1 >> 3;
  }
  if (iVar8 == 0) {
    return uVar5;
  }
LAB_0010aa9c:
  __sfp_handle_exceptions(iVar8);
  return uVar5;
}


// Function: __extendsftf2

long __extendsftf2(uint param_1)

{
  ulong uVar1;
  uint uVar2;
  ulong uVar3;
  long lVar4;
  undefined8 uVar5;
  
  uVar3 = (ulong)(param_1 & 0x7fffff);
  uVar2 = param_1 >> 0x17 & 0xff;
  if ((uVar2 + 1 & 0xff) < 2) {
    if (uVar2 == 0) {
      if (uVar3 != 0) {
        uVar1 = 0x3f;
        if (uVar3 != 0) {
          for (; (param_1 & 0x7fffff) >> uVar1 == 0; uVar1 = uVar1 - 1) {
          }
        }
        if ((int)(uVar1 ^ 0x3f) < 0xf) {
          lVar4 = uVar3 << ((char)(uVar1 ^ 0x3f) + 0x31U & 0x3f);
        }
        else {
          lVar4 = 0;
        }
        uVar5 = 2;
LAB_0010ac39:
        __sfp_handle_exceptions(uVar5);
        return lVar4;
      }
    }
    else if (uVar3 != 0) {
      lVar4 = 0;
      if ((param_1 & 0x400000) != 0) {
        return 0;
      }
      uVar5 = 1;
      goto LAB_0010ac39;
    }
  }
  return 0;
}


// Function: __extenddftf2

long __extenddftf2(ulong param_1)

{
  ulong uVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  undefined8 uVar5;
  
  uVar4 = param_1 & 0xfffffffffffff;
  uVar2 = (uint)(param_1 >> 0x34) & 0x7ff;
  if ((uVar2 + 1 & 0x7ff) < 2) {
    if (uVar2 == 0) {
      if (uVar4 == 0) {
        return 0;
      }
      uVar1 = 0x3f;
      if (uVar4 != 0) {
        for (; uVar4 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      if ((int)(uVar1 ^ 0x3f) < 0xf) {
        lVar3 = uVar4 << ((char)(uVar1 ^ 0x3f) + 0x31U & 0x3f);
      }
      else {
        lVar3 = 0;
      }
      uVar5 = 2;
    }
    else {
      if (uVar4 == 0) {
        return 0;
      }
      lVar3 = uVar4 << 0x3c;
      if ((param_1 & 0x8000000000000) != 0) {
        return lVar3;
      }
      uVar5 = 1;
    }
    __sfp_handle_exceptions(uVar5);
  }
  else {
    lVar3 = uVar4 << 0x3c;
  }
  return lVar3;
}


// Function: __extendxftf2

long __extendxftf2(void)

{
  undefined8 uVar1;
  unkbyte10 in_stack_00000008;
  ulong local_18;
  ushort uStack_10;
  
  uStack_10 = (ushort)((unkuint10)in_stack_00000008 >> 0x40);
  local_18 = (ulong)in_stack_00000008;
  if (((uStack_10 & 0x7fff) + 1 & 0x7fff) < 2) {
    if ((uStack_10 & 0x7fff) == 0) {
      if (local_18 == 0) {
        return 0;
      }
      uVar1 = 2;
    }
    else {
      if (local_18 == 0) {
        return 0;
      }
      if ((local_18 & 0x4000000000000000) != 0) {
        return local_18 << 0x31;
      }
      uVar1 = 1;
    }
    __sfp_handle_exceptions(uVar1);
  }
  return local_18 << 0x31;
}


// Function: __trunctfsf2

uint __trunctfsf2(ulong param_1)

{
  char cVar1;
  bool bVar2;
  long lVar3;
  uint uVar4;
  ulong uVar5;
  long lVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  uint uVar10;
  ulong uVar11;
  undefined4 in_XMM0_Dc;
  uint in_XMM0_Dd;
  
  uVar7 = (CONCAT44(in_XMM0_Dd,in_XMM0_Dc) & 0xffffffffffff) << 3;
  uVar4 = in_XMM0_Dd >> 0x10 & 0x7fff;
  uVar5 = (ulong)uVar4;
  lVar3 = (long)(int)in_XMM0_Dd >> 0x1f;
  uVar8 = uVar7 | param_1 >> 0x3d;
  uVar11 = param_1 << 3;
  if ((uVar4 + 1 & 0x7fff) < 2) {
    if (uVar5 == 0) {
      if (uVar8 != 0 || uVar11 != 0) {
        bVar2 = true;
        uVar10 = 0x22;
        uVar5 = CONCAT71((uint7)(uint3)(uVar4 >> 8),1);
        uVar9 = 0;
        goto LAB_0010b1e1;
      }
      uVar9 = 0;
      uVar10 = 0;
    }
    else {
      if (uVar11 != 0 || uVar8 != 0) {
        uVar10 = 0;
        if (uVar5 == 0x7fff) {
          uVar10 = (uint)(uVar7 >> 0x32) ^ 1;
        }
        bVar2 = false;
        uVar9 = 0xff;
        uVar5 = uVar7 >> 0x19 & 0xfffffffffffffff8 | 0x2000000;
        goto LAB_0010b1d0;
      }
      uVar9 = 0xff;
      uVar10 = 0;
    }
LAB_0010b2f2:
    uVar5 = 0;
  }
  else {
    uVar9 = uVar5 - 0x3f80;
    if ((long)uVar9 < 0xff) {
      if ((long)uVar9 < 1) {
        if ((long)uVar9 < -0x17) {
          bVar2 = true;
          uVar10 = 0x20;
          uVar5 = 1;
          uVar9 = 0;
          goto LAB_0010b1e1;
        }
        uVar8 = uVar8 | 0x8000000000000;
        cVar1 = (char)uVar9;
        if ((long)(0x3fda - uVar5) < 0x40) {
          bVar2 = true;
          uVar10 = 0;
          uVar5 = uVar11 >> (0x5aU - cVar1 & 0x3f) | uVar8 << (cVar1 - 0x1aU & 0x3f) |
                  (ulong)(uVar11 << (cVar1 - 0x1aU & 0x3f) != 0);
          uVar9 = 0;
        }
        else {
          lVar6 = 0;
          if (0x3fda - uVar5 != 0x40) {
            lVar6 = uVar8 << (cVar1 + 0x26U & 0x3f);
          }
          bVar2 = true;
          uVar9 = 0;
          uVar10 = 0;
          uVar5 = (ulong)(lVar6 != 0 || uVar11 != 0) | uVar8 >> (0x1aU - cVar1 & 0x3f);
        }
      }
      else {
        bVar2 = false;
        uVar10 = 0;
        uVar5 = (ulong)(((uVar7 & 0x1ffffff) != 0 || param_1 >> 0x3d != 0) || uVar11 != 0) |
                uVar7 >> 0x19;
      }
LAB_0010b1d0:
      if ((uVar5 & 7) != 0) {
        uVar10 = uVar10 | 0x20;
LAB_0010b1e1:
        if ((MXCSR & 0x6000) == 0x2000) goto LAB_0010b2d0;
LAB_0010b1ed:
        if ((MXCSR & 0x6000) == 0x4000) {
          if (lVar3 == 0) {
            uVar5 = uVar5 + 8;
          }
        }
        else if (((MXCSR & 0x6000) == 0) && (((uint)uVar5 & 0xf) != 4)) {
          uVar5 = uVar5 + 4;
        }
      }
    }
    else {
      uVar4 = MXCSR & 0x6000;
      if (uVar4 == 0) {
LAB_0010b2e8:
        uVar9 = 0xff;
        uVar10 = 0x28;
        goto LAB_0010b2f2;
      }
      if (uVar4 == 0x4000) {
        if (lVar3 == 0) goto LAB_0010b2e8;
      }
      else if ((uVar4 == 0x2000) && (lVar3 != 0)) goto LAB_0010b2e8;
      bVar2 = false;
      uVar10 = 0x28;
      uVar5 = 0xffffffffffffffff;
      uVar9 = 0xfe;
      if (uVar4 != 0x2000) goto LAB_0010b1ed;
LAB_0010b2d0:
      uVar5 = uVar5 + lVar3 * -8;
    }
    if (((uVar5 != 0) && (bVar2)) && (((uVar10 & 0x20) != 0 || ((MXCSR & 0x800) == 0)))) {
      uVar10 = uVar10 | 0x10;
    }
    if ((uVar5 & 0x4000000) != 0) {
      uVar7 = uVar9 + 1;
      uVar5 = (uVar5 & 0xfffffffffbffffff) >> 3;
      if (uVar7 == 0xff) {
        uVar5 = 0;
        uVar7 = 0xffffffff;
        uVar4 = MXCSR & 0x6000;
        if (uVar4 != 0) {
          if (uVar4 == 0x4000) {
            uVar7 = (ulong)(-(uint)(lVar3 == 0) | 0xfffffffe);
            if (lVar3 != 0) {
              uVar5 = 0x1fffffffffffffff;
            }
          }
          else {
            uVar7 = 0xfffffffe;
            uVar5 = 0x1fffffffffffffff;
            if ((uVar4 == 0x2000) && (uVar7 = (ulong)(0xffffffff - (lVar3 == 0)), lVar3 != 0)) {
              uVar5 = 0;
            }
          }
        }
        uVar10 = uVar10 | 0x28;
      }
      goto LAB_0010b30e;
    }
  }
  uVar5 = uVar5 >> 3;
  uVar7 = uVar9 & 0xffffffff;
  if ((uVar5 != 0) && (uVar9 == 0xff)) {
    uVar5 = uVar5 | 0x400000;
  }
LAB_0010b30e:
  uVar4 = (uint)uVar5 & 0x7fffff | ((uint)uVar7 & 0xff) << 0x17 | in_XMM0_Dd & 0x80000000;
  if (uVar10 != 0) {
    __sfp_handle_exceptions(uVar4);
  }
  return uVar4;
}


// Function: __trunctfdf2

ulong __trunctfdf2(ulong param_1)

{
  ushort uVar1;
  char cVar2;
  bool bVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  uint uVar7;
  uint uVar8;
  long lVar9;
  uint uVar10;
  long lVar12;
  long lVar13;
  ulong in_XMM0_Qb;
  ulong uVar11;
  
  uVar1 = (ushort)(in_XMM0_Qb >> 0x30);
  uVar10 = uVar1 & 0x7fff;
  uVar11 = (ulong)uVar10;
  uVar4 = (in_XMM0_Qb & 0xffffffffffff) << 3;
  lVar13 = -((long)in_XMM0_Qb >> 0x3f);
  uVar6 = param_1 * 8;
  uVar5 = uVar4 | param_1 >> 0x3d;
  if ((uVar10 + 1 & 0x7fff) < 2) {
    if (uVar11 == 0) {
      if (uVar5 != 0 || uVar6 != 0) {
        bVar3 = true;
        uVar10 = 0x22;
        uVar6 = 1;
        lVar9 = 0;
        goto LAB_0010b5e2;
      }
      lVar9 = 0;
      uVar10 = 0;
    }
    else {
      if (uVar5 != 0 || uVar6 != 0) {
        uVar10 = 0;
        if (uVar11 == 0x7fff) {
          uVar10 = (uint)(uVar4 >> 0x32) ^ 1;
        }
        bVar3 = false;
        uVar6 = uVar5 << 4 | uVar6 >> 0x3c & 0xfffffffffffffff8 | 0x40000000000000;
        lVar9 = 0x7ff;
        goto LAB_0010b5d1;
      }
      lVar9 = 0x7ff;
      uVar10 = 0;
    }
LAB_0010b6d2:
    uVar6 = 0;
  }
  else {
    lVar9 = uVar11 - 0x3c00;
    if (lVar9 < 0x7ff) {
      if (lVar9 < 1) {
        if (lVar9 < -0x34) {
          bVar3 = true;
          uVar10 = 0x20;
          uVar6 = 1;
          lVar9 = 0;
          goto LAB_0010b5e2;
        }
        uVar5 = uVar5 | 0x8000000000000;
        cVar2 = (char)lVar9;
        if ((long)(0x3c3d - uVar11) < 0x40) {
          bVar3 = true;
          uVar10 = 0;
          uVar6 = uVar6 >> (0x3dU - cVar2 & 0x3f) | uVar5 << (cVar2 + 3U & 0x3f) |
                  (ulong)(uVar6 << (cVar2 + 3U & 0x3f) != 0);
          lVar9 = 0;
        }
        else {
          lVar12 = 0;
          if (0x3c3d - uVar11 != 0x40) {
            lVar12 = uVar5 << (cVar2 + 0x43U & 0x3f);
          }
          bVar3 = true;
          lVar9 = 0;
          uVar10 = 0;
          uVar6 = (ulong)(lVar12 != 0 || uVar6 != 0) | uVar5 >> (-cVar2 - 3U & 0x3f);
        }
      }
      else {
        bVar3 = false;
        uVar10 = 0;
        uVar6 = uVar5 << 4 | (ulong)((param_1 & 0x1ffffffffffffff) != 0) | uVar6 >> 0x3c;
      }
LAB_0010b5d1:
      if ((uVar6 & 7) != 0) {
        uVar10 = uVar10 | 0x20;
LAB_0010b5e2:
        if ((MXCSR & 0x6000) == 0x2000) goto LAB_0010b6af;
LAB_0010b5ee:
        if ((MXCSR & 0x6000) == 0x4000) {
          if (lVar13 == 0) {
            uVar6 = uVar6 + 8;
          }
        }
        else if (((MXCSR & 0x6000) == 0) && (((uint)uVar6 & 0xf) != 4)) {
          uVar6 = uVar6 + 4;
        }
      }
    }
    else {
      uVar8 = MXCSR & 0x6000;
      if (uVar8 == 0) {
LAB_0010b6c8:
        lVar9 = 0x7ff;
        uVar10 = 0x28;
        goto LAB_0010b6d2;
      }
      if (uVar8 == 0x4000) {
        if (lVar13 == 0) goto LAB_0010b6c8;
      }
      else if ((uVar8 == 0x2000) && (lVar13 != 0)) goto LAB_0010b6c8;
      bVar3 = false;
      uVar10 = 0x28;
      uVar6 = 0xffffffffffffffff;
      lVar9 = 0x7fe;
      if (uVar8 != 0x2000) goto LAB_0010b5ee;
LAB_0010b6af:
      uVar6 = uVar6 + ((long)in_XMM0_Qb >> 0x3f) * -8;
    }
    if (((uVar6 != 0) && (bVar3)) && (((uVar10 & 0x20) != 0 || ((MXCSR & 0x800) == 0)))) {
      uVar10 = uVar10 | 0x10;
    }
    if ((uVar6 & 0x80000000000000) != 0) {
      if (lVar9 + 1 == 0x7ff) {
        uVar8 = MXCSR & 0x6000;
        if (uVar8 == 0) {
          uVar7 = 0x7ff;
          uVar6 = 0;
        }
        else if (uVar8 == 0x4000) {
          uVar6 = 0x1fffffffffffffff;
          uVar7 = (uint)(ushort)(((short)uVar1 >> 0xf) + 0x7ff);
          if (lVar13 == 0) {
            uVar6 = 0;
          }
        }
        else {
          uVar7 = 0x7fe;
          uVar6 = 0x1fffffffffffffff;
          if ((uVar8 == 0x2000) && (uVar7 = (uint)(ushort)(0x7ff - (lVar13 == 0)), lVar13 != 0)) {
            uVar6 = 0;
          }
        }
        uVar10 = uVar10 | 0x28;
      }
      else {
        uVar6 = (uVar6 & 0xff7fffffffffffff) >> 3;
        uVar7 = (uint)((ushort)(lVar9 + 1) & 0x7ff);
      }
      goto LAB_0010b6fa;
    }
  }
  uVar6 = uVar6 >> 3;
  uVar7 = (uint)((ushort)lVar9 & 0x7ff);
  if ((uVar6 != 0) && (lVar9 == 0x7ff)) {
    uVar6 = uVar6 | 0x8000000000000;
  }
LAB_0010b6fa:
  uVar6 = uVar6 & 0xfffffffffffff | (ulong)(uVar7 & 0x7ff) << 0x34 | lVar13 << 0x3f;
  if (uVar10 != 0) {
    __sfp_handle_exceptions(uVar6);
  }
  return uVar6;
}


// Function: __trunctfxf2

void __trunctfxf2(ulong param_1)

{
  ulong uVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  ulong uVar5;
  ulong uVar6;
  ulong uVar7;
  uint uVar8;
  ushort uVar9;
  bool bVar10;
  ulong in_XMM0_Qb;
  
  uVar9 = (ushort)(in_XMM0_Qb >> 0x30) & 0x7fff;
  uVar6 = (in_XMM0_Qb & 0xffffffffffff) << 3;
  uVar1 = (ulong)uVar9;
  uVar7 = uVar6 | param_1 >> 0x3d;
  uVar5 = param_1 * 8;
  if ((uVar9 + 1 & 0x7fff) < 2) {
    if (uVar1 == 0) {
      if (uVar7 == 0 && uVar5 == 0) {
LAB_0010bcf5:
        uVar8 = 0;
        goto LAB_0010bb05;
      }
      uVar8 = 2;
      uVar6 = uVar6 >> 0x31;
      uVar5 = uVar7 << 0xf | (ulong)((param_1 & 0x3fffffffffff) != 0) | uVar5 >> 0x31;
    }
    else {
      if (uVar7 == 0 && uVar5 == 0) {
        uVar1 = 0x7fff;
        goto LAB_0010bcf5;
      }
      uVar8 = 0;
      if (uVar1 == 0x7fff) {
        uVar8 = (uint)(uVar6 >> 0x32) ^ 1;
      }
      uVar1 = 0x7fff;
      uVar6 = uVar6 >> 0x31 | 2;
      uVar5 = uVar7 << 0xf | uVar5 >> 0x31 & 0xfffffffffffffff8;
    }
LAB_0010ba29:
    if ((uVar5 & 7) != 0) {
      uVar8 = uVar8 | 0x20;
LAB_0010ba3b:
      uVar4 = MXCSR & 0x6000;
      if (uVar4 == 0x2000) {
        if ((long)in_XMM0_Qb < 0) {
LAB_0010bd09:
          bVar10 = 0xfffffffffffffff7 < uVar5;
          uVar5 = uVar5 + 8;
          uVar6 = uVar6 + bVar10;
        }
      }
      else if (uVar4 == 0x4000) {
        if (-1 < (long)in_XMM0_Qb) goto LAB_0010bd09;
      }
      else if ((uVar4 == 0) && (((uint)uVar5 & 0xf) != 4)) {
        bVar10 = 0xfffffffffffffffb < uVar5;
        uVar5 = uVar5 + 4;
        uVar6 = uVar6 + bVar10;
        uVar4 = (uint)uVar6 & 4;
        goto joined_r0x0010ba64;
      }
    }
  }
  else {
    if (uVar1 != 0x7fff) {
      if (uVar1 == 0) {
        bVar2 = (char)uVar9 + 0xe;
        bVar3 = 0x32 - (char)uVar9;
        uVar8 = 0;
        uVar5 = (uVar7 | 0x8000000000000) << (bVar2 & 0x3f) | uVar5 >> (bVar3 & 0x3f) |
                (ulong)(uVar5 << (bVar2 & 0x3f) != 0);
        uVar6 = (uVar7 | 0x8000000000000) >> (bVar3 & 0x3f);
      }
      else {
        uVar6 = uVar6 >> 0x31;
        uVar8 = 0;
        uVar5 = uVar7 << 0xf | (ulong)((param_1 & 0x3fffffffffff) != 0) | uVar5 >> 0x31;
      }
      goto LAB_0010ba29;
    }
    uVar8 = MXCSR & 0x6000;
    if (uVar8 == 0) {
LAB_0010bb00:
      uVar8 = 0x28;
LAB_0010bb05:
      uVar4 = 0;
      uVar6 = 0;
      uVar5 = 0;
      goto joined_r0x0010ba64;
    }
    if (uVar8 == 0x4000) {
      uVar8 = 0x28;
      if (-1 < (long)in_XMM0_Qb) goto LAB_0010bb05;
      uVar5 = 0xffffffffffffffff;
      uVar1 = CONCAT71((uint7)(byte)(uVar9 >> 8),0xfe);
      uVar6 = 0xffffffffffffffff;
    }
    else {
      if (uVar8 != 0x2000) {
        uVar5 = 0xffffffffffffffff;
        uVar8 = 0x28;
        uVar1 = 0x7ffe;
        uVar6 = uVar5;
        goto LAB_0010ba3b;
      }
      if ((long)in_XMM0_Qb < 0) goto LAB_0010bb00;
      uVar5 = 0xffffffffffffffff;
      uVar1 = 0x7ffe;
      uVar8 = 0x28;
      uVar6 = uVar5;
    }
  }
  uVar4 = (uint)uVar6 & 4;
joined_r0x0010ba64:
  if (((uVar1 == 0) && (uVar6 != 0 || uVar5 != 0)) &&
     (((uVar8 & 0x20) != 0 || ((MXCSR & 0x800) == 0)))) {
    uVar8 = uVar8 | 0x10;
  }
  if ((uVar4 != 0) && (uVar1 == 0x7ffe)) {
    uVar8 = uVar8 | 0x28;
  }
  if (uVar8 != 0) {
    __sfp_handle_exceptions();
  }
  return;
}


// Function: __getf2

ulong __getf2(ulong param_1,ulong param_2)

{
  ushort uVar1;
  ushort uVar2;
  ulong uVar3;
  ulong uVar4;
  long lVar5;
  bool bVar6;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  uVar4 = in_XMM0_Qb & 0xffffffffffff;
  uVar2 = (ushort)(in_XMM0_Qb >> 0x30) & 0x7fff;
  lVar5 = -((long)in_XMM0_Qb >> 0x3f);
  uVar3 = in_XMM1_Qb & 0xffffffffffff;
  uVar1 = (ushort)(in_XMM1_Qb >> 0x30) & 0x7fff;
  if ((uVar2 == 0x7fff) && (uVar4 != 0 || param_1 != 0)) {
LAB_0010bf38:
    if ((in_XMM0_Qb & 0x800000000000) == 0) goto LAB_0010bf47;
    if (uVar1 != 0x7fff) {
      return 0xfffffffffffffffe;
    }
LAB_0010bfc0:
    if (param_2 == 0 && uVar3 == 0) {
      return 0xfffffffffffffffe;
    }
  }
  else {
    if ((uVar1 != 0x7fff) || (uVar3 == 0 && param_2 == 0)) {
      bVar6 = (in_XMM0_Qb & 0x7fff000000000000) == 0;
      if (((in_XMM1_Qb & 0x7fff000000000000) == 0) && (uVar3 == 0 && param_2 == 0)) {
        if (bVar6 && (uVar4 == 0 && param_1 == 0)) {
          return 0;
        }
      }
      else {
        if (bVar6 && (uVar4 == 0 && param_1 == 0)) {
          return -(ulong)(-((long)in_XMM1_Qb >> 0x3f) == 0) | 1;
        }
        if ((lVar5 == -((long)in_XMM1_Qb >> 0x3f)) && (uVar2 <= uVar1)) {
          if (uVar1 <= uVar2) {
            if ((uVar3 < uVar4) || ((uVar4 == uVar3 && (param_2 < param_1)))) goto LAB_0010bf1a;
            if (uVar3 <= uVar4) {
              if (uVar4 != uVar3) {
                return 0;
              }
              if (param_2 <= param_1) {
                return 0;
              }
            }
          }
          return -(ulong)(lVar5 == 0) | 1;
        }
      }
LAB_0010bf1a:
      return (ulong)(-(uint)(lVar5 == 0) & 2) - 1;
    }
    if (uVar2 == 0x7fff) {
      if (param_1 != 0 || uVar4 != 0) goto LAB_0010bf38;
      goto LAB_0010bfc0;
    }
  }
  if ((in_XMM1_Qb & 0x800000000000) != 0) {
    return 0xfffffffffffffffe;
  }
LAB_0010bf47:
  __sfp_handle_exceptions(1);
  return 0xfffffffffffffffe;
}


// Function: __letf2

ulong __letf2(ulong param_1,ulong param_2)

{
  ushort uVar1;
  ushort uVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  bool bVar6;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  uVar5 = in_XMM0_Qb & 0xffffffffffff;
  uVar2 = (ushort)(in_XMM0_Qb >> 0x30) & 0x7fff;
  lVar4 = -((long)in_XMM0_Qb >> 0x3f);
  uVar3 = in_XMM1_Qb & 0xffffffffffff;
  uVar1 = (ushort)(in_XMM1_Qb >> 0x30) & 0x7fff;
  if ((uVar2 == 0x7fff) && (uVar5 != 0 || param_1 != 0)) {
LAB_0010c110:
    if ((in_XMM0_Qb & 0x800000000000) == 0) goto LAB_0010c160;
    if (uVar1 != 0x7fff) {
      return 2;
    }
LAB_0010c127:
    if (param_2 == 0 && uVar3 == 0) {
      return 2;
    }
  }
  else {
    if ((uVar1 != 0x7fff) || (uVar3 == 0 && param_2 == 0)) {
      bVar6 = (in_XMM0_Qb & 0x7fff000000000000) == 0;
      if (((in_XMM1_Qb & 0x7fff000000000000) == 0) && (uVar3 == 0 && param_2 == 0)) {
        if (bVar6 && (uVar5 == 0 && param_1 == 0)) {
          return 0;
        }
      }
      else {
        if (bVar6 && (uVar5 == 0 && param_1 == 0)) {
          return -(ulong)(-((long)in_XMM1_Qb >> 0x3f) == 0) | 1;
        }
        if ((lVar4 == -((long)in_XMM1_Qb >> 0x3f)) && (uVar2 <= uVar1)) {
          if (uVar1 <= uVar2) {
            if ((uVar3 < uVar5) || ((uVar5 == uVar3 && (param_2 < param_1)))) goto LAB_0010c0da;
            if (uVar3 <= uVar5) {
              if (uVar5 != uVar3) {
                return 0;
              }
              if (param_2 <= param_1) {
                return 0;
              }
            }
          }
          return -(ulong)(lVar4 == 0) | 1;
        }
      }
LAB_0010c0da:
      return (ulong)(-(uint)(lVar4 == 0) & 2) - 1;
    }
    if (uVar2 == 0x7fff) {
      if (param_1 != 0 || uVar5 != 0) goto LAB_0010c110;
      goto LAB_0010c127;
    }
  }
  if ((in_XMM1_Qb & 0x800000000000) != 0) {
    return 2;
  }
LAB_0010c160:
  __sfp_handle_exceptions(1);
  return 2;
}


// Function: __eqtf2

ushort __eqtf2(long param_1,long param_2)

{
  ushort uVar1;
  ushort uVar2;
  ulong uVar3;
  ulong uVar4;
  ulong in_XMM0_Qb;
  ulong in_XMM1_Qb;
  
  uVar4 = in_XMM0_Qb & 0xffffffffffff;
  uVar1 = (ushort)(in_XMM0_Qb >> 0x30) & 0x7fff;
  uVar3 = in_XMM1_Qb & 0xffffffffffff;
  uVar2 = (ushort)(in_XMM1_Qb >> 0x30) & 0x7fff;
  if ((uVar1 == 0x7fff) && (uVar4 != 0 || param_1 != 0)) {
LAB_0010c298:
    if ((in_XMM0_Qb & 0x800000000000) == 0) goto LAB_0010c2a7;
  }
  else if (uVar2 == 0x7fff) {
    if ((uVar3 == 0 && param_2 == 0) && (uVar1 == 0x7fff)) goto LAB_0010c2d0;
LAB_0010c268:
    if ((uVar1 == 0x7fff) && (param_1 != 0 || uVar4 != 0)) goto LAB_0010c298;
  }
  else {
    if (uVar1 != uVar2) goto LAB_0010c268;
LAB_0010c2d0:
    if ((uVar4 != uVar3) || (param_1 != param_2)) goto LAB_0010c268;
    if ((byte)(in_XMM0_Qb >> 0x3f) == (byte)-(char)((long)in_XMM1_Qb >> 0x3f)) {
      return 0;
    }
    if ((in_XMM0_Qb & 0x7fff000000000000) != 0) goto LAB_0010c268;
    if (uVar4 == 0 && param_1 == 0) {
      return uVar1;
    }
  }
  if (((uVar2 != 0x7fff) || (param_2 == 0 && uVar3 == 0)) || ((in_XMM1_Qb & 0x800000000000) != 0)) {
    return 1;
  }
LAB_0010c2a7:
  __sfp_handle_exceptions(1);
  return 1;
}


// Function: __divtc3_compat

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 *
__divtc3_compat(ulong param_1,ulong param_2,ulong param_3,ulong param_4,undefined8 *param_5)

{
  bool bVar1;
  long lVar2;
  bool bVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  ulong uVar7;
  undefined8 extraout_XMM0_Qb;
  undefined8 extraout_XMM0_Qb_00;
  undefined8 extraout_XMM0_Qb_01;
  undefined8 extraout_XMM0_Qb_02;
  undefined8 extraout_XMM0_Qb_03;
  undefined8 extraout_XMM0_Qb_04;
  undefined8 extraout_XMM0_Qb_05;
  undefined8 extraout_XMM0_Qb_06;
  undefined8 extraout_XMM0_Qb_07;
  undefined8 extraout_XMM0_Qb_08;
  ulong uVar8;
  ulong uVar9;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined8 local_38;
  undefined8 uStack_30;
  
  lVar2 = __letf2(_DAT_001125d0 & param_3,_DAT_001125d0 & param_4);
  if (lVar2 < 0) {
    uVar4 = __divtf3(param_3,param_4);
    uVar5 = __multf3(param_3,uVar4);
    uVar5 = __addtf3(uVar5,param_4);
    uVar6 = __multf3(param_1,uVar4);
    uVar6 = __addtf3(uVar6,param_2);
    local_48 = __divtf3(uVar6,uVar5);
    uVar4 = __multf3(param_2,uVar4);
    uVar4 = __subtf3(uVar4,param_1);
    local_38 = __divtf3(uVar4,uVar5);
    uStack_40 = extraout_XMM0_Qb;
    uStack_30 = extraout_XMM0_Qb_00;
  }
  else {
    uVar4 = __divtf3(param_4,param_3);
    uVar5 = __multf3(param_4,uVar4);
    uVar5 = __addtf3(uVar5,param_3);
    uVar6 = __multf3(param_2,uVar4);
    uVar6 = __addtf3(uVar6,param_1);
    local_48 = __divtf3(uVar6,uVar5);
    uVar4 = __multf3(param_1,uVar4);
    uVar4 = __subtf3(param_2,uVar4);
    local_38 = __divtf3(uVar4,uVar5);
    uStack_40 = extraout_XMM0_Qb_01;
    uStack_30 = extraout_XMM0_Qb_02;
  }
  lVar2 = __eqtf2(local_48,local_48);
  if ((lVar2 == 0) || (lVar2 = __eqtf2(local_38,local_38), lVar2 == 0)) goto LAB_0010c41f;
  lVar2 = __eqtf2(param_3,0);
  if ((lVar2 == 0) && (lVar2 = __eqtf2(param_4,0), lVar2 == 0)) {
    lVar2 = __eqtf2(param_1,param_1);
    if ((lVar2 == 0) || (lVar2 = __eqtf2(param_2,param_2), lVar2 == 0)) {
      uVar8 = ~_DAT_001125f0 & _DAT_001125e0 | param_3 & _DAT_001125f0;
      local_48 = __multf3(uVar8,param_1);
      local_38 = __multf3(param_2,uVar8);
      uStack_40 = extraout_XMM0_Qb_03;
      uStack_30 = extraout_XMM0_Qb_04;
      goto LAB_0010c41f;
    }
    uVar4 = __subtf3(param_1,param_1);
    lVar2 = __eqtf2(uVar4,uVar4);
    bVar3 = lVar2 != 0;
LAB_0010c79c:
    uVar4 = __subtf3(param_3,param_3);
    lVar2 = __eqtf2(uVar4,uVar4);
    if (lVar2 == 0) goto LAB_0010c7d3;
    bVar1 = true;
    lVar2 = __eqtf2(param_3,param_3);
    if (lVar2 != 0) goto LAB_0010c7d3;
  }
  else {
    uVar4 = __subtf3(param_1,param_1);
    lVar2 = __eqtf2(uVar4,uVar4);
    bVar3 = lVar2 != 0;
    if (bVar3) {
      bVar1 = true;
      lVar2 = __eqtf2(param_1,param_1);
      if (lVar2 != 0) goto LAB_0010c5b9;
    }
    else {
LAB_0010c5b9:
      uVar4 = __subtf3(param_2,param_2);
      lVar2 = __eqtf2(uVar4,uVar4);
      if ((lVar2 == 0) || (lVar2 = __eqtf2(param_2,param_2), lVar2 != 0)) goto LAB_0010c79c;
      bVar1 = false;
    }
    uVar4 = __subtf3(param_3,param_3);
    lVar2 = __eqtf2(uVar4,uVar4);
    if (lVar2 != 0) goto LAB_0010c79c;
    uVar4 = __subtf3(param_4,param_4);
    lVar2 = __eqtf2(uVar4,uVar4);
    uVar8 = _DAT_001125f0;
    if (lVar2 == 0) {
      uVar9 = 0;
      if (bVar1) {
        uVar9 = _DAT_001125c0;
      }
      uVar9 = ~_DAT_001125f0 & uVar9 | param_1 & _DAT_001125f0;
      uVar4 = __subtf3(param_2,param_2);
      lVar2 = __eqtf2(uVar4,uVar4);
      if ((lVar2 == 0) || (lVar2 = __eqtf2(param_2,param_2), uVar7 = _DAT_001125c0, lVar2 != 0)) {
        uVar7 = 0;
      }
      uVar8 = ~uVar8 & uVar7 | param_2 & uVar8;
      uVar4 = __multf3(uVar9,param_3);
      uVar5 = __multf3(uVar8,param_4);
      uVar4 = __addtf3(uVar4,uVar5);
      local_48 = __multf3(_DAT_001125e0,uVar4);
      uVar4 = __multf3(uVar8,param_3);
      uVar5 = __multf3(uVar9,param_4);
      uVar4 = __subtf3(uVar4,uVar5);
      local_38 = __multf3(_DAT_001125e0,uVar4);
      uStack_40 = extraout_XMM0_Qb_05;
      uStack_30 = extraout_XMM0_Qb_06;
      goto LAB_0010c41f;
    }
LAB_0010c7d3:
    uVar4 = __subtf3(param_4,param_4);
    lVar2 = __eqtf2(uVar4,uVar4);
    if ((lVar2 == 0) || (lVar2 = __eqtf2(param_4,param_4), lVar2 != 0)) goto LAB_0010c41f;
    bVar1 = false;
  }
  if (!bVar3) {
    uVar4 = __subtf3(param_2,param_2);
    lVar2 = __eqtf2(uVar4,uVar4);
    uVar8 = _DAT_001125f0;
    if (lVar2 == 0) {
      uVar9 = 0;
      if (bVar1) {
        uVar9 = _DAT_001125c0;
      }
      uVar9 = ~_DAT_001125f0 & uVar9 | param_3 & _DAT_001125f0;
      uVar4 = __subtf3(param_4,param_4);
      lVar2 = __eqtf2(uVar4,uVar4);
      if ((lVar2 == 0) || (lVar2 = __eqtf2(param_4,param_4), uVar7 = _DAT_001125c0, lVar2 != 0)) {
        uVar7 = 0;
      }
      uVar8 = ~uVar8 & uVar7 | param_4 & uVar8;
      uVar4 = __multf3(param_1,uVar9);
      uVar5 = __multf3(param_2,uVar8);
      uVar4 = __addtf3(uVar4,uVar5);
      local_48 = __multf3(uVar4,0);
      uVar4 = __multf3(param_2,uVar9);
      uVar5 = __multf3(param_1,uVar8);
      uVar4 = __subtf3(uVar4,uVar5);
      local_38 = __multf3(uVar4,0);
      uStack_40 = extraout_XMM0_Qb_07;
      uStack_30 = extraout_XMM0_Qb_08;
    }
  }
LAB_0010c41f:
  *param_5 = local_48;
  param_5[1] = uStack_40;
  param_5[2] = local_38;
  param_5[3] = uStack_30;
  return param_5;
}


// Function: __multc3_compat

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 *
__multc3_compat(ulong param_1,ulong param_2,ulong param_3,ulong param_4,undefined8 *param_5)

{
  bool bVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  ulong uVar10;
  undefined8 extraout_XMM0_Qb;
  undefined8 extraout_XMM0_Qb_00;
  undefined8 extraout_XMM0_Qb_01;
  undefined8 extraout_XMM0_Qb_02;
  ulong local_e8;
  ulong local_d8;
  ulong local_c8;
  ulong local_b8;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  ulong local_48;
  
  uVar5 = __multf3();
  uVar6 = __multf3(param_2,param_4);
  uVar7 = __multf3(param_1,param_4);
  uVar8 = __multf3(param_2,param_3);
  local_a8 = __subtf3(uVar5,uVar6);
  local_98 = __addtf3(uVar7,uVar8);
  lVar2 = __eqtf2(local_a8,local_a8);
  uStack_a0 = extraout_XMM0_Qb;
  uStack_90 = extraout_XMM0_Qb_00;
  if (lVar2 == 0) goto LAB_0010ca58;
  lVar2 = __eqtf2(local_98,local_98);
  if (lVar2 == 0) goto LAB_0010ca58;
  uVar9 = __subtf3(param_1,param_1);
  lVar2 = __eqtf2(uVar9,uVar9);
  local_c8 = param_3;
  local_b8 = param_4;
  if (lVar2 == 0) {
LAB_0010ce31:
    uVar9 = __subtf3(param_2,param_2);
    lVar2 = __eqtf2(uVar9,uVar9);
    if (lVar2 != 0) {
      lVar2 = __eqtf2(param_2,param_2);
      if (lVar2 == 0) {
        local_48 = _DAT_001125f0;
        local_e8 = param_1 & _DAT_001125f0;
        uVar10 = _DAT_001125c0;
        goto LAB_0010cb3b;
      }
    }
    bVar1 = false;
    local_e8 = param_1;
    local_d8 = param_2;
  }
  else {
    lVar2 = __eqtf2(param_1,param_1);
    uVar10 = _DAT_001125c0;
    if (lVar2 != 0) goto LAB_0010ce31;
    local_e8 = param_1 & _DAT_001125f0 | _DAT_001125c0;
    local_48 = _DAT_001125f0;
    uVar9 = __subtf3(param_2,param_2);
    lVar2 = __eqtf2(uVar9,uVar9);
    if (lVar2 == 0) {
LAB_0010cb37:
      uVar10 = 0;
    }
    else {
      lVar2 = __eqtf2(param_2,param_2);
      if (lVar2 != 0) goto LAB_0010cb37;
    }
LAB_0010cb3b:
    local_d8 = uVar10 & _DAT_001125d0 | param_2 & local_48;
    lVar2 = __eqtf2(param_3,param_3);
    if (lVar2 != 0) {
      local_c8 = param_3 & local_48;
    }
    bVar1 = true;
    lVar2 = __eqtf2(param_4,param_4);
    if (lVar2 != 0) {
      bVar1 = true;
      local_b8 = param_4 & local_48;
    }
  }
  lVar2 = __eqtf2(local_c8,local_c8);
  uVar9 = __subtf3(local_c8,local_c8);
  lVar3 = __eqtf2(uVar9,uVar9);
  uVar10 = _DAT_001125c0;
  if ((lVar3 == 0) || (lVar2 != 0)) {
    lVar3 = __eqtf2(local_b8,local_b8);
    uVar9 = __subtf3(local_b8,local_b8);
    lVar4 = __eqtf2(uVar9,uVar9);
    if ((lVar4 != 0) && (lVar3 == 0)) {
      local_c8 = local_c8 & _DAT_001125f0;
      local_48 = _DAT_001125f0;
      uVar10 = _DAT_001125c0;
      goto LAB_0010cebf;
    }
    if (!bVar1) {
      uVar9 = __subtf3(uVar5,uVar5);
      lVar4 = __eqtf2(uVar9,uVar9);
      if (lVar4 == 0) {
LAB_0010cc6e:
        uVar5 = __subtf3(uVar6,uVar6);
        lVar4 = __eqtf2(uVar5,uVar5);
        if (lVar4 != 0) {
          lVar4 = __eqtf2(uVar6,uVar6);
          if (lVar4 == 0) goto LAB_0010cd15;
        }
        uVar5 = __subtf3(uVar7,uVar7);
        lVar4 = __eqtf2(uVar5,uVar5);
        if (lVar4 != 0) {
          lVar4 = __eqtf2(uVar7,uVar7);
          if (lVar4 == 0) goto LAB_0010cd15;
        }
        uVar5 = __subtf3(uVar8,uVar8);
        lVar4 = __eqtf2(uVar5,uVar5);
        if (lVar4 == 0) goto LAB_0010ca58;
        lVar4 = __eqtf2(uVar8,uVar8);
        if (lVar4 != 0) goto LAB_0010ca58;
      }
      else {
        lVar4 = __eqtf2(uVar5,uVar5);
        if (lVar4 != 0) goto LAB_0010cc6e;
      }
LAB_0010cd15:
      lVar4 = __eqtf2(local_e8,local_e8);
      if (lVar4 != 0) {
        local_e8 = local_e8 & _DAT_001125f0;
      }
      lVar4 = __eqtf2(local_d8,local_d8);
      if (lVar4 != 0) {
        local_d8 = local_d8 & _DAT_001125f0;
      }
      if (lVar2 != 0) {
        local_c8 = local_c8 & _DAT_001125f0;
      }
      if (lVar3 != 0) {
        local_b8 = local_b8 & _DAT_001125f0;
      }
    }
  }
  else {
    local_c8 = local_c8 & _DAT_001125f0 | _DAT_001125c0;
    local_48 = _DAT_001125f0;
    uVar5 = __subtf3(local_b8,local_b8);
    lVar2 = __eqtf2(uVar5,uVar5);
    if (lVar2 != 0) {
      lVar2 = __eqtf2(local_b8,local_b8);
      if (lVar2 == 0) goto LAB_0010cebf;
    }
    uVar10 = 0;
LAB_0010cebf:
    local_b8 = uVar10 & _DAT_001125d0 | local_b8 & local_48;
    lVar2 = __eqtf2(local_e8,local_e8);
    if (lVar2 != 0) {
      local_e8 = local_e8 & local_48;
    }
    lVar2 = __eqtf2(local_d8,local_d8);
    if (lVar2 != 0) {
      local_d8 = local_d8 & local_48;
    }
  }
  uVar5 = __multf3(local_e8,local_c8);
  uVar6 = __multf3(local_d8,local_b8);
  uVar5 = __subtf3(uVar5,uVar6);
  local_a8 = __multf3(_DAT_001125e0,uVar5);
  uVar5 = __multf3(local_e8,local_b8);
  uVar6 = __multf3(local_d8,local_c8);
  uVar5 = __addtf3(uVar5,uVar6);
  local_98 = __multf3(_DAT_001125e0,uVar5);
  uStack_a0 = extraout_XMM0_Qb_01;
  uStack_90 = extraout_XMM0_Qb_02;
LAB_0010ca58:
  *param_5 = local_a8;
  param_5[1] = uStack_a0;
  param_5[2] = local_98;
  param_5[3] = uStack_90;
  return param_5;
}


// Function: __powitf2_compat

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void __powitf2_compat(undefined8 param_1,uint param_2)

{
  uint uVar1;
  undefined8 local_38;
  
  uVar1 = ((int)param_2 >> 0x1f ^ param_2) - ((int)param_2 >> 0x1f);
  local_38 = param_1;
  if ((uVar1 & 1) == 0) {
    local_38 = _DAT_001125c0;
  }
  while (uVar1 = uVar1 >> 1, uVar1 != 0) {
    while( true ) {
      param_1 = __multf3(param_1,param_1);
      if ((uVar1 & 1) == 0) break;
      local_38 = __multf3(local_38,param_1);
      uVar1 = uVar1 >> 1;
      if (uVar1 == 0) goto LAB_0010d02d;
    }
  }
LAB_0010d02d:
  if ((int)param_2 < 0) {
    __divtf3(_DAT_001125c0,local_38);
  }
  return;
}


// Function: __enable_execute_stack

void __enable_execute_stack(void)

{
  return;
}


// Function: read_sleb128

void read_sleb128(byte *param_1,ulong *param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  ulong uVar4;
  
  uVar4 = 0;
  uVar3 = 0;
  do {
    bVar1 = *param_1;
    bVar2 = (byte)uVar3;
    uVar3 = uVar3 + 7;
    uVar4 = uVar4 | (ulong)(bVar1 & 0x7f) << (bVar2 & 0x3f);
    param_1 = param_1 + 1;
  } while ((char)bVar1 < '\0');
  if ((uVar3 < 0x40) && ((bVar1 & 0x40) != 0)) {
    uVar4 = uVar4 | -1L << ((byte)uVar3 & 0x3f);
  }
  *param_2 = uVar4;
  return;
}


// Function: init_dwarf_reg_size_table

void init_dwarf_reg_size_table(void)

{
  dwarf_reg_size_table = 8;
  DAT_003153c1 = 8;
  DAT_003153c2 = 8;
  DAT_003153c3 = 8;
  DAT_003153c4 = 8;
  DAT_003153c5 = 8;
  DAT_003153c6 = 8;
  DAT_003153c7 = 8;
  DAT_003153c8 = 8;
  DAT_003153c9 = 8;
  DAT_003153ca = 8;
  DAT_003153cb = 8;
  DAT_003153cc = 8;
  DAT_003153cd = 8;
  DAT_003153ce = 8;
  DAT_003153cf = 8;
  DAT_003153d0 = 8;
  return;
}


// Function: uw_install_context_1

long uw_install_context_1(long param_1,long param_2)

{
  undefined8 *__src;
  undefined8 *puVar1;
  long lVar2;
  undefined8 local_28 [2];
  
  if ((((*(byte *)(param_2 + 199) & 0x40) == 0) || (*(char *)(param_2 + 0xdf) == '\0')) &&
     (*(long *)(param_2 + 0x38) == 0)) {
    if (DAT_003153c7 != '\b') goto LAB_0010d18c;
    if ((*(byte *)(param_2 + 199) & 0x40) != 0) {
      *(undefined1 *)(param_2 + 0xdf) = 0;
    }
    *(undefined8 **)(param_2 + 0x38) = local_28;
    local_28[0] = *(undefined8 *)(param_2 + 0x90);
  }
  lVar2 = 0;
  do {
    while( true ) {
      puVar1 = *(undefined8 **)(param_1 + lVar2 * 8);
      __src = *(undefined8 **)(param_2 + lVar2 * 8);
      if (*(char *)(param_1 + 0xd8 + lVar2) != '\0') goto LAB_0010d18c;
      if (*(char *)(param_2 + 0xd8 + lVar2) != '\0') break;
      if (((__src != (void *)0x0) && (puVar1 != (undefined8 *)0x0)) && (__src != puVar1)) {
        memcpy(puVar1,__src,(ulong)(byte)(&dwarf_reg_size_table)[lVar2]);
      }
LAB_0010d1ef:
      lVar2 = lVar2 + 1;
      if (lVar2 == 0x11) goto LAB_0010d1fd;
    }
    if (puVar1 == (undefined8 *)0x0) goto LAB_0010d1ef;
    if ((&dwarf_reg_size_table)[lVar2] != '\b') goto LAB_0010d18c;
    lVar2 = lVar2 + 1;
    *puVar1 = __src;
  } while (lVar2 != 0x11);
LAB_0010d1fd:
  if (((*(byte *)(param_1 + 199) & 0x40) != 0) && (*(char *)(param_1 + 0xdf) != '\0')) {
    return 0;
  }
  if (*(long *)(param_1 + 0x38) != 0) {
    return 0;
  }
  puVar1 = *(undefined8 **)(param_2 + 0x38);
  if (((*(byte *)(param_2 + 199) & 0x40) == 0) || (*(char *)(param_2 + 0xdf) == '\0')) {
    if (DAT_003153c7 != '\b') {
LAB_0010d18c:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    puVar1 = (undefined8 *)*puVar1;
  }
  return (long)puVar1 + (*(long *)(param_2 + 0xd0) - *(long *)(param_1 + 0x90));
}


// Function: _Unwind_GetGR

undefined8 * _Unwind_GetGR(long param_1,int param_2)

{
  undefined8 *puVar1;
  long lVar2;
  
  if (param_2 < 0x12) {
    lVar2 = (long)param_2;
    puVar1 = *(undefined8 **)(param_1 + lVar2 * 8);
    if (((*(byte *)(param_1 + 199) & 0x40) != 0) && (*(char *)(param_1 + 0xd8 + lVar2) != '\0')) {
      return puVar1;
    }
    if ((&dwarf_reg_size_table)[lVar2] == '\b') {
      return (undefined8 *)*puVar1;
    }
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: _Unwind_GetCFA

undefined8 _Unwind_GetCFA(long param_1)

{
  return *(undefined8 *)(param_1 + 0x90);
}


// Function: _Unwind_SetGR

void _Unwind_SetGR(long param_1,int param_2,undefined8 param_3)

{
  long lVar1;
  
  if (param_2 < 0x12) {
    lVar1 = (long)param_2;
    if (((*(byte *)(param_1 + 199) & 0x40) != 0) && (*(char *)(param_1 + 0xd8 + lVar1) != '\0')) {
      *(undefined8 *)(param_1 + lVar1 * 8) = param_3;
      return;
    }
    if ((&dwarf_reg_size_table)[lVar1] == '\b') {
      **(undefined8 **)(param_1 + lVar1 * 8) = param_3;
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: _Unwind_GetIP

undefined8 _Unwind_GetIP(long param_1)

{
  return *(undefined8 *)(param_1 + 0x98);
}


// Function: _Unwind_GetIPInfo

undefined8 _Unwind_GetIPInfo(long param_1,uint *param_2)

{
  *param_2 = (uint)((ulong)*(undefined8 *)(param_1 + 0xc0) >> 0x3f);
  return *(undefined8 *)(param_1 + 0x98);
}


// Function: _Unwind_SetIP

void _Unwind_SetIP(long param_1,undefined8 param_2)

{
  *(undefined8 *)(param_1 + 0x98) = param_2;
  return;
}


// Function: _Unwind_GetLanguageSpecificData

undefined8 _Unwind_GetLanguageSpecificData(long param_1)

{
  return *(undefined8 *)(param_1 + 0xa0);
}


// Function: _Unwind_GetRegionStart

undefined8 _Unwind_GetRegionStart(long param_1)

{
  return *(undefined8 *)(param_1 + 0xb8);
}


// Function: _Unwind_FindEnclosingFunction

undefined8 _Unwind_FindEnclosingFunction(long param_1)

{
  long lVar1;
  undefined1 auStack_28 [16];
  undefined8 local_18;
  
  lVar1 = _Unwind_Find_FDE(param_1 + -1,auStack_28);
  if (lVar1 == 0) {
    local_18 = 0;
  }
  return local_18;
}


// Function: _Unwind_GetDataRelBase

undefined8 _Unwind_GetDataRelBase(long param_1)

{
  return *(undefined8 *)(param_1 + 0xb0);
}


// Function: _Unwind_GetTextRelBase

undefined8 _Unwind_GetTextRelBase(long param_1)

{
  return *(undefined8 *)(param_1 + 0xa8);
}


// Function: execute_cfa_program

void execute_cfa_program(uint *param_1,uint *param_2,long param_3,undefined8 *param_4)

{
  ushort *puVar1;
  ulong *puVar2;
  byte bVar3;
  byte *pbVar4;
  long lVar5;
  uint *puVar6;
  uint *puVar7;
  uint **ppuVar8;
  byte bVar9;
  ulong uVar10;
  undefined8 *puVar11;
  uint *puVar12;
  uint uVar13;
  ulong uVar14;
  byte bVar15;
  uint uVar16;
  uint *puVar17;
  uint *puVar18;
  byte bVar19;
  uint *local_78;
  uint *local_70;
  uint *local_68;
  undefined8 local_60;
  uint *local_58;
  ulong *local_50;
  ulong local_40 [2];
  
  bVar19 = 0;
  ppuVar8 = &local_78;
  param_4[0x24] = 0;
  if ((param_1 < param_2) &&
     (uVar10 = param_4[0x29],
     uVar10 < (ulong)(*(long *)(param_3 + 0x98) - (*(long *)(param_3 + 0xc0) >> 0x3f)))) {
    local_50 = local_40;
    puVar6 = &switchD_0010d499::switchdataD_00112600;
    puVar12 = (uint *)0x0;
    do {
      bVar15 = (byte)*param_1;
      puVar17 = (uint *)((long)param_1 + 1);
      bVar9 = bVar15 & 0xc0;
      if (bVar9 == 0x40) {
        param_4[0x29] = (ulong)(bVar15 & 0x3f) * param_4[0x2c] + uVar10;
        param_1 = puVar17;
        goto LAB_0010d4b8;
      }
      if (bVar9 == 0x80) {
        uVar10 = 0;
        bVar9 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar3 = bVar9 & 0x3f;
          bVar9 = bVar9 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar3;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        lVar5 = param_4[0x2b];
        if ((ulong)(bVar15 & 0x3f) < 0x12) {
          *(undefined4 *)(param_4 + (ulong)(bVar15 & 0x3f) * 2 + 1) = 1;
          param_4[(ulong)(bVar15 & 0x3f) * 2] = uVar10 * lVar5;
        }
        goto LAB_0010d4b8;
      }
      if (bVar9 == 0xc0) {
        if ((ulong)(bVar15 & 0x3f) < 0x12) {
          *(undefined4 *)(param_4 + (ulong)(bVar15 & 0x3f) * 2 + 1) = 0;
          param_1 = puVar17;
        }
        else {
switchD_0010d499_caseD_10d57e:
          param_1 = puVar17;
        }
        goto LAB_0010d4b8;
      }
      if (0x2f < bVar15) goto switchD_0010d499_caseD_10d579;
      switch((byte *)((long)puVar6 + (long)(int)puVar6[bVar15])) {
      case (byte *)0x10d579:
        goto switchD_0010d499_caseD_10d579;
      case (byte *)0x10d57e:
        goto switchD_0010d499_caseD_10d57e;
      case (byte *)0x10d586:
        bVar15 = *(byte *)(param_4 + 0x2e);
        uVar10 = (ulong)bVar15;
        if (bVar15 == 0xff) goto switchD_0010d499_caseD_10d579;
        uVar13 = (uint)bVar15;
        uVar16 = uVar13 & 0x70;
        bVar15 = (byte)uVar16;
        if (bVar15 == 0x20) {
          local_60 = (uint *)(CONCAT44(local_60._4_4_,uVar13) & 0xffffffff00000070);
          local_58 = (uint *)CONCAT44(local_58._4_4_,uVar13);
          *(undefined8 *)((long)ppuVar8 + -8) = 0x10de5a;
          local_70 = puVar12;
          local_68 = puVar6;
          puVar18 = (uint *)_Unwind_GetTextRelBase();
LAB_0010d5d9:
          uVar10 = (ulong)local_58 & 0xffffffff;
          puVar6 = local_68;
          puVar12 = local_70;
          uVar16 = (uint)local_60;
        }
        else {
          if (0x20 < bVar15) {
            if (bVar15 == 0x40) {
              local_60 = (uint *)(CONCAT44(local_60._4_4_,uVar13) & 0xffffffff00000070);
              local_58 = (uint *)CONCAT44(local_58._4_4_,uVar13);
              *(undefined8 *)((long)ppuVar8 + -8) = 0x10de3d;
              local_70 = puVar12;
              local_68 = puVar6;
              puVar18 = (uint *)_Unwind_GetRegionStart();
            }
            else {
              if (bVar15 == 0x50) goto LAB_0010dd71;
              if (bVar15 != 0x30) goto switchD_0010d499_caseD_10d579;
              local_60 = (uint *)(CONCAT44(local_60._4_4_,uVar13) & 0xffffffff00000070);
              local_58 = (uint *)CONCAT44(local_58._4_4_,uVar13);
              *(undefined8 *)((long)ppuVar8 + -8) = 0x10d5d9;
              local_70 = puVar12;
              local_68 = puVar6;
              puVar18 = (uint *)_Unwind_GetDataRelBase();
            }
            goto LAB_0010d5d9;
          }
          if ((bVar15 != 0) && (bVar15 != 0x10)) goto switchD_0010d499_caseD_10d579;
LAB_0010dd71:
          puVar18 = (uint *)0x0;
        }
        if ((char)uVar10 == 'P') {
          puVar17 = param_1 + 2;
          param_1 = (uint *)((undefined8 *)((ulong)puVar17 & 0xfffffffffffffff8) + 1);
          pbVar4 = *(byte **)((ulong)puVar17 & 0xfffffffffffffff8);
        }
        else {
          switch((uint)uVar10 & 0xf) {
          case 0:
          case 4:
          case 0xc:
            puVar2 = (ulong *)((long)param_1 + 1);
            param_1 = (uint *)((long)param_1 + 9);
            uVar14 = *puVar2;
            break;
          case 1:
            uVar14 = 0;
            bVar15 = 0;
            puVar7 = puVar17;
            do {
              param_1 = (uint *)((long)puVar7 + 1);
              uVar13 = *puVar7;
              bVar9 = bVar15 & 0x3f;
              bVar15 = bVar15 + 7;
              uVar14 = uVar14 | (ulong)((byte)uVar13 & 0x7f) << bVar9;
              puVar7 = param_1;
            } while ((char)(byte)uVar13 < '\0');
            break;
          case 2:
            uVar14 = (ulong)*(ushort *)((long)param_1 + 1);
            param_1 = (uint *)((long)param_1 + 3);
            break;
          case 3:
            uVar14 = (ulong)*(uint *)((long)param_1 + 1);
            param_1 = (uint *)((long)param_1 + 5);
            break;
          default:
switchD_0010d499_caseD_10d579:
                    /* WARNING: Subroutine does not return */
            *(undefined8 *)((long)ppuVar8 + -8) = 0x10d57e;
            abort();
          case 9:
            local_60 = (uint *)CONCAT44(local_60._4_4_,uVar16);
            local_58 = (uint *)CONCAT44(local_58._4_4_,(uint)uVar10);
            *(undefined8 *)((long)ppuVar8 + -8) = 0x10dda4;
            local_78 = puVar12;
            local_70 = puVar6;
            local_68 = puVar18;
            param_1 = (uint *)read_sleb128(puVar17,local_50);
            uVar10 = (ulong)local_58 & 0xffffffff;
            uVar14 = local_40[0];
            puVar6 = local_70;
            puVar12 = local_78;
            puVar18 = local_68;
            uVar16 = (uint)local_60;
            break;
          case 10:
            pbVar4 = (byte *)((long)param_1 + 1);
            param_1 = (uint *)((long)param_1 + 3);
            uVar14 = (long)*(short *)pbVar4;
            break;
          case 0xb:
            pbVar4 = (byte *)((long)param_1 + 1);
            param_1 = (uint *)((long)param_1 + 5);
            uVar14 = (long)*(int *)pbVar4;
          }
          pbVar4 = (byte *)0x0;
          if (uVar14 != 0) {
            if ((char)uVar16 == '\x10') {
              puVar18 = puVar17;
            }
            pbVar4 = (byte *)((long)puVar18 + uVar14);
            if ((char)uVar10 < '\0') {
              pbVar4 = *(byte **)pbVar4;
            }
          }
        }
        param_4[0x29] = pbVar4;
        break;
      case (byte *)0x10d617:
        pbVar4 = (byte *)((long)param_1 + 1);
        param_1 = (uint *)((long)param_1 + 2);
        param_4[0x29] = (ulong)*pbVar4 * param_4[0x2c] + uVar10;
        break;
      case (byte *)0x10d636:
        puVar1 = (ushort *)((long)param_1 + 1);
        param_1 = (uint *)((long)param_1 + 3);
        param_4[0x29] = (ulong)*puVar1 * param_4[0x2c] + uVar10;
        break;
      case (byte *)0x10d655:
        puVar17 = (uint *)((long)param_1 + 1);
        param_1 = (uint *)((long)param_1 + 5);
        param_4[0x29] = (ulong)*puVar17 * param_4[0x2c] + uVar10;
        break;
      case (byte *)0x10d673:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        uVar14 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar14 = uVar14 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        lVar5 = param_4[0x2b];
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 1;
          param_4[uVar10 * 2] = uVar14 * lVar5;
        }
        break;
      case (byte *)0x10d6f7:
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        goto LAB_0010d71c;
      case (byte *)0x10d738:
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 6;
        }
        break;
      case (byte *)0x10d778:
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
LAB_0010d71c:
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 0;
        }
        break;
      case (byte *)0x10d7a1:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        uVar14 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar14 = uVar14 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 2;
          param_4[uVar10 * 2] = uVar14;
        }
        break;
      case (byte *)0x10d80f:
        if (puVar12 == (uint *)0x0) {
          puVar18 = (uint *)((ulong)((long)ppuVar8 + -0x151) & 0xfffffffffffffff0);
          ppuVar8 = (uint **)((long)ppuVar8 + -0x160);
        }
        else {
          puVar18 = puVar12;
          puVar12 = *(uint **)(puVar12 + 0x48);
        }
        puVar11 = param_4;
        puVar7 = puVar18;
        for (lVar5 = 0x29; lVar5 != 0; lVar5 = lVar5 + -1) {
          *(undefined8 *)puVar7 = *puVar11;
          puVar11 = puVar11 + (ulong)bVar19 * -2 + 1;
          puVar7 = puVar7 + (ulong)bVar19 * -4 + 2;
        }
        param_4[0x24] = puVar18;
        param_1 = puVar17;
        break;
      case (byte *)0x10d83f:
        puVar18 = (uint *)param_4[0x24];
        puVar7 = puVar18;
        puVar11 = param_4;
        for (lVar5 = 0x29; lVar5 != 0; lVar5 = lVar5 + -1) {
          *puVar11 = *(undefined8 *)puVar7;
          puVar7 = puVar7 + (ulong)bVar19 * -4 + 2;
          puVar11 = puVar11 + (ulong)bVar19 * -2 + 1;
        }
        *(uint **)(puVar18 + 0x48) = puVar12;
        param_1 = puVar17;
        puVar12 = puVar18;
        break;
      case (byte *)0x10d866:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        param_4[0x26] = uVar10;
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        param_4[0x25] = uVar10;
        *(undefined4 *)(param_4 + 0x28) = 1;
        break;
      case (byte *)0x10d8d3:
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        param_4[0x26] = uVar10;
        *(undefined4 *)(param_4 + 0x28) = 1;
        break;
      case (byte *)0x10d913:
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        param_4[0x25] = uVar10;
        break;
      case (byte *)0x10d948:
        param_4[0x27] = puVar17;
        *(undefined4 *)(param_4 + 0x28) = 2;
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        param_1 = (uint *)((long)puVar18 + uVar10);
        break;
      case (byte *)0x10d986:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 3;
          param_4[uVar10 * 2] = puVar18;
        }
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar17 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = puVar17;
        } while ((char)(byte)uVar16 < '\0');
        param_1 = (uint *)((long)puVar17 + uVar10);
        break;
      case (byte *)0x10d9f6:
        local_58 = (uint *)0x0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          local_58 = (uint *)((ulong)local_58 | (ulong)((byte)uVar16 & 0x7f) << bVar9);
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        *(undefined8 *)((long)ppuVar8 + -8) = 0x10da36;
        local_68 = puVar6;
        local_60 = puVar12;
        param_1 = (uint *)read_sleb128(puVar18,local_50);
        lVar5 = param_4[0x2b];
        puVar6 = local_68;
        puVar12 = local_60;
        if (local_58 < (uint *)0x12) {
          *(undefined4 *)(param_4 + (long)local_58 * 2 + 1) = 1;
          param_4[(long)local_58 * 2] = lVar5 * local_40[0];
        }
        break;
      case (byte *)0x10da74:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        param_4[0x26] = uVar10;
        *(undefined8 *)((long)ppuVar8 + -8) = 0x10dab9;
        local_60 = puVar6;
        local_58 = puVar12;
        param_1 = (uint *)read_sleb128(puVar18,local_50);
        *(undefined4 *)(param_4 + 0x28) = 1;
        param_4[0x25] = local_40[0] * param_4[0x2b];
        puVar6 = local_60;
        puVar12 = local_58;
        break;
      case (byte *)0x10dae7:
        *(undefined8 *)((long)ppuVar8 + -8) = 0x10dafb;
        local_60 = puVar12;
        local_58 = puVar6;
        param_1 = (uint *)read_sleb128(puVar17,local_50);
        param_4[0x25] = local_40[0] * param_4[0x2b];
        puVar6 = local_58;
        puVar12 = local_60;
        break;
      case (byte *)0x10db1e:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        uVar14 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar14 = uVar14 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        lVar5 = param_4[0x2b];
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 4;
          param_4[uVar10 * 2] = uVar14 * lVar5;
        }
        break;
      case (byte *)0x10db97:
        local_58 = (uint *)0x0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          local_58 = (uint *)((ulong)local_58 | (ulong)((byte)uVar16 & 0x7f) << bVar9);
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        *(undefined8 *)((long)ppuVar8 + -8) = 0x10dbd6;
        local_68 = puVar6;
        local_60 = puVar12;
        param_1 = (uint *)read_sleb128(puVar18,local_50);
        lVar5 = param_4[0x2b];
        puVar6 = local_68;
        puVar12 = local_60;
        if (local_58 < (uint *)0x12) {
          *(undefined4 *)(param_4 + (long)local_58 * 2 + 1) = 4;
          param_4[(long)local_58 * 2] = lVar5 * local_40[0];
        }
        break;
      case (byte *)0x10dc14:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 5;
          param_4[uVar10 * 2] = puVar18;
        }
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar17 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = puVar17;
        } while ((char)(byte)uVar16 < '\0');
        param_1 = (uint *)((long)puVar17 + uVar10);
        break;
      case (byte *)0x10dc86:
        uVar10 = 0;
        bVar15 = 0;
        do {
          puVar18 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = puVar18;
        } while ((char)(byte)uVar16 < '\0');
        uVar14 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar18 + 1);
          uVar16 = *puVar18;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar14 = uVar14 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar18 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        lVar5 = param_4[0x2b];
        if (uVar10 < 0x12) {
          *(undefined4 *)(param_4 + uVar10 * 2 + 1) = 1;
          param_4[uVar10 * 2] = -(uVar14 * lVar5);
        }
        break;
      case (byte *)0x10dd0a:
        uVar10 = 0;
        bVar15 = 0;
        do {
          param_1 = (uint *)((long)puVar17 + 1);
          uVar16 = *puVar17;
          bVar9 = bVar15 & 0x3f;
          bVar15 = bVar15 + 7;
          uVar10 = uVar10 | (ulong)((byte)uVar16 & 0x7f) << bVar9;
          puVar17 = param_1;
        } while ((char)(byte)uVar16 < '\0');
        *(ulong *)(param_3 + 0xd0) = uVar10;
      }
LAB_0010d4b8:
    } while ((param_1 < param_2) &&
            (uVar10 = param_4[0x29],
            uVar10 < (ulong)(*(long *)(param_3 + 0x98) - (*(long *)(param_3 + 0xc0) >> 0x3f))));
  }
  return;
}


// Function: execute_stack_op

ulong execute_stack_op(byte *param_1,byte *param_2,long param_3,ulong param_4)

{
  byte bVar1;
  uint *puVar2;
  ulong uVar3;
  byte bVar4;
  byte *pbVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte *pbVar9;
  uint uVar10;
  ulong uVar11;
  uint uVar12;
  long lVar13;
  uint uVar14;
  undefined8 *puVar15;
  byte *pbVar16;
  byte *pbVar17;
  byte *pbVar18;
  ulong local_248;
  byte *local_240;
  ulong local_238 [65];
  
  local_238[0] = param_4;
  if (param_1 < param_2) {
    uVar10 = 1;
    do {
      bVar6 = *param_1;
      pbVar9 = param_1 + 1;
      if (0xee < (byte)(bVar6 - 3)) goto switchD_0010def0_caseD_4;
      uVar14 = (uint)bVar6;
      uVar12 = uVar10;
      switch(bVar6) {
      case 3:
      case 0xe:
      case 0xf:
        pbVar16 = *(byte **)(param_1 + 1);
        pbVar9 = param_1 + 9;
        break;
      default:
        goto switchD_0010def0_caseD_4;
      case 6:
      case 0x19:
      case 0x1f:
      case 0x20:
      case 0x23:
      case 0x94:
        if (uVar10 == 0) goto switchD_0010def0_caseD_4;
        uVar12 = uVar10 - 1;
        puVar2 = (uint *)local_238[(int)uVar12];
        if (bVar6 == 0x1f) {
          pbVar16 = (byte *)-(long)puVar2;
        }
        else if (bVar6 < 0x20) {
          if (bVar6 == 6) {
            pbVar16 = *(byte **)puVar2;
          }
          else {
            if (bVar6 != 0x19) goto switchD_0010def0_caseD_4;
            pbVar16 = (byte *)(((ulong)puVar2 ^ (long)puVar2 >> 0x3f) - ((long)puVar2 >> 0x3f));
          }
        }
        else if (bVar6 == 0x23) {
          uVar11 = 0;
          bVar6 = 0;
          pbVar5 = pbVar9;
          do {
            pbVar9 = pbVar5 + 1;
            bVar7 = *pbVar5;
            bVar8 = bVar6 & 0x3f;
            bVar6 = bVar6 + 7;
            uVar11 = uVar11 | (ulong)(bVar7 & 0x7f) << bVar8;
            pbVar5 = pbVar9;
          } while ((char)bVar7 < '\0');
          pbVar16 = (byte *)((long)puVar2 + uVar11);
        }
        else if (bVar6 == 0x94) {
          bVar6 = param_1[1];
          pbVar9 = param_1 + 2;
          if (bVar6 == 2) {
            pbVar16 = (byte *)(ulong)(ushort)*puVar2;
          }
          else if (bVar6 < 3) {
            if (bVar6 != 1) goto switchD_0010def0_caseD_4;
            pbVar16 = (byte *)(ulong)(byte)*puVar2;
          }
          else if (bVar6 == 4) {
            pbVar16 = (byte *)(ulong)*puVar2;
          }
          else {
            if (bVar6 != 8) goto switchD_0010def0_caseD_4;
            pbVar16 = *(byte **)puVar2;
          }
        }
        else {
          if (bVar6 != 0x20) goto switchD_0010def0_caseD_4;
          pbVar16 = (byte *)~(ulong)puVar2;
        }
        break;
      case 8:
        pbVar16 = (byte *)(ulong)param_1[1];
        pbVar9 = param_1 + 2;
        break;
      case 9:
        pbVar16 = (byte *)(long)(char)param_1[1];
        pbVar9 = param_1 + 2;
        break;
      case 10:
        pbVar16 = (byte *)(ulong)*(ushort *)(param_1 + 1);
        pbVar9 = param_1 + 3;
        break;
      case 0xb:
        pbVar16 = (byte *)(long)*(short *)(param_1 + 1);
        pbVar9 = param_1 + 3;
        break;
      case 0xc:
        pbVar16 = (byte *)(ulong)*(uint *)(param_1 + 1);
        pbVar9 = param_1 + 5;
        break;
      case 0xd:
        pbVar16 = (byte *)(long)*(int *)(param_1 + 1);
        pbVar9 = param_1 + 5;
        break;
      case 0x10:
        pbVar16 = (byte *)0x0;
        bVar6 = 0;
        pbVar5 = pbVar9;
        do {
          pbVar9 = pbVar5 + 1;
          bVar7 = *pbVar5;
          bVar8 = bVar6 & 0x3f;
          bVar6 = bVar6 + 7;
          pbVar16 = (byte *)((ulong)pbVar16 | (ulong)(bVar7 & 0x7f) << bVar8);
          pbVar5 = pbVar9;
        } while ((char)bVar7 < '\0');
        break;
      case 0x11:
        pbVar9 = (byte *)read_sleb128(pbVar9,&local_240);
        pbVar16 = local_240;
        break;
      case 0x12:
        if (uVar10 == 0) goto switchD_0010def0_caseD_4;
        pbVar16 = (byte *)local_238[(int)(uVar10 - 1)];
        break;
      case 0x13:
        if (uVar10 != 0) {
          uVar10 = uVar10 - 1;
          goto LAB_0010df1a;
        }
        goto switchD_0010def0_caseD_4;
      case 0x14:
        if ((int)uVar10 < 2) goto switchD_0010def0_caseD_4;
        pbVar16 = (byte *)local_238[(int)(uVar10 - 2)];
        break;
      case 0x15:
        local_248 = (ulong)param_1[1];
        pbVar9 = param_1 + 2;
        if ((long)(int)(uVar10 - 1) <= (long)local_248) goto switchD_0010def0_caseD_4;
        pbVar16 = (byte *)local_238[(long)(int)(uVar10 - 1) - local_248];
        break;
      case 0x16:
        if (1 < (int)uVar10) {
          uVar11 = local_238[(int)(uVar10 - 1)];
          local_238[(int)(uVar10 - 1)] = local_238[(int)(uVar10 - 2)];
          local_238[(int)(uVar10 - 2)] = uVar11;
          goto LAB_0010df1a;
        }
        goto switchD_0010def0_caseD_4;
      case 0x17:
        if (2 < (int)uVar10) {
          uVar11 = local_238[(int)(uVar10 - 1)];
          uVar3 = local_238[(int)(uVar10 - 3)];
          local_238[(int)(uVar10 - 1)] = local_238[(int)(uVar10 - 2)];
          local_238[(int)(uVar10 - 2)] = uVar3;
          local_238[(int)(uVar10 - 3)] = uVar11;
          goto LAB_0010df1a;
        }
        goto switchD_0010def0_caseD_4;
      case 0x1a:
      case 0x1b:
      case 0x1c:
      case 0x1d:
      case 0x1e:
      case 0x21:
      case 0x22:
      case 0x24:
      case 0x25:
      case 0x26:
      case 0x27:
      case 0x29:
      case 0x2a:
      case 0x2b:
      case 0x2c:
      case 0x2d:
      case 0x2e:
        if ((int)uVar10 < 2) goto switchD_0010def0_caseD_4;
        uVar12 = uVar10 - 2;
        uVar11 = local_238[(int)(uVar10 - 1)];
        uVar3 = local_238[(int)uVar12];
        bVar7 = (byte)uVar11;
        switch(bVar6) {
        case 0x1a:
          pbVar16 = (byte *)(uVar11 & uVar3);
          break;
        case 0x1b:
          pbVar16 = (byte *)((long)uVar3 / (long)uVar11);
          break;
        case 0x1c:
          pbVar16 = (byte *)(uVar3 - uVar11);
          break;
        case 0x1d:
          pbVar16 = (byte *)(uVar3 % uVar11);
          break;
        case 0x1e:
          pbVar16 = (byte *)(uVar11 * uVar3);
          break;
        default:
          goto switchD_0010def0_caseD_4;
        case 0x21:
          pbVar16 = (byte *)(uVar11 | uVar3);
          break;
        case 0x22:
          pbVar16 = (byte *)(uVar11 + uVar3);
          break;
        case 0x24:
          pbVar16 = (byte *)(uVar3 << (bVar7 & 0x3f));
          break;
        case 0x25:
          pbVar16 = (byte *)(uVar3 >> (bVar7 & 0x3f));
          break;
        case 0x26:
          pbVar16 = (byte *)((long)uVar3 >> (bVar7 & 0x3f));
          break;
        case 0x27:
          pbVar16 = (byte *)(uVar11 ^ uVar3);
          break;
        case 0x29:
          pbVar16 = (byte *)(ulong)(uVar3 == uVar11);
          break;
        case 0x2a:
          pbVar16 = (byte *)(ulong)((long)uVar11 <= (long)uVar3);
          break;
        case 0x2b:
          pbVar16 = (byte *)(ulong)((long)uVar11 < (long)uVar3);
          break;
        case 0x2c:
          pbVar16 = (byte *)(ulong)((long)uVar3 <= (long)uVar11);
          break;
        case 0x2d:
          pbVar16 = (byte *)(ulong)((long)uVar3 < (long)uVar11);
          break;
        case 0x2e:
          pbVar16 = (byte *)(ulong)(uVar3 != uVar11);
        }
        break;
      case 0x28:
        if (uVar10 != 0) {
          uVar10 = uVar10 - 1;
          pbVar9 = param_1 + 3;
          if (local_238[(int)uVar10] != 0) {
            pbVar9 = pbVar9 + *(short *)(param_1 + 1);
          }
          goto LAB_0010df1a;
        }
        goto switchD_0010def0_caseD_4;
      case 0x2f:
        pbVar9 = param_1 + (long)*(short *)(param_1 + 1) + 3;
        goto LAB_0010df1a;
      case 0x30:
      case 0x31:
      case 0x32:
      case 0x33:
      case 0x34:
      case 0x35:
      case 0x36:
      case 0x37:
      case 0x38:
      case 0x39:
      case 0x3a:
      case 0x3b:
      case 0x3c:
      case 0x3d:
      case 0x3e:
      case 0x3f:
      case 0x40:
      case 0x41:
      case 0x42:
      case 0x43:
      case 0x44:
      case 0x45:
      case 0x46:
      case 0x47:
      case 0x48:
      case 0x49:
      case 0x4a:
      case 0x4b:
      case 0x4c:
      case 0x4d:
      case 0x4e:
      case 0x4f:
        pbVar16 = (byte *)(ulong)(uVar14 - 0x30);
        break;
      case 0x50:
      case 0x51:
      case 0x52:
      case 0x53:
      case 0x54:
      case 0x55:
      case 0x56:
      case 0x57:
      case 0x58:
      case 0x59:
      case 0x5a:
      case 0x5b:
      case 0x5c:
      case 0x5d:
      case 0x5e:
      case 0x5f:
      case 0x60:
      case 0x61:
      case 0x62:
      case 99:
      case 100:
      case 0x65:
      case 0x66:
      case 0x67:
      case 0x68:
      case 0x69:
      case 0x6a:
      case 0x6b:
      case 0x6c:
      case 0x6d:
      case 0x6e:
      case 0x6f:
        if (0x11 < (int)(uVar14 - 0x50)) goto switchD_0010def0_caseD_4;
        lVar13 = (long)(int)(uVar14 - 0x50);
        pbVar16 = *(byte **)(param_3 + lVar13 * 8);
        if (((*(byte *)(param_3 + 199) & 0x40) == 0) || (*(char *)(param_3 + 0xd8 + lVar13) == '\0')
           ) {
          if ((&dwarf_reg_size_table)[lVar13] != '\b') goto switchD_0010def0_caseD_4;
          pbVar16 = *(byte **)pbVar16;
        }
        break;
      case 0x70:
      case 0x71:
      case 0x72:
      case 0x73:
      case 0x74:
      case 0x75:
      case 0x76:
      case 0x77:
      case 0x78:
      case 0x79:
      case 0x7a:
      case 0x7b:
      case 0x7c:
      case 0x7d:
      case 0x7e:
      case 0x7f:
      case 0x80:
      case 0x81:
      case 0x82:
      case 0x83:
      case 0x84:
      case 0x85:
      case 0x86:
      case 0x87:
      case 0x88:
      case 0x89:
      case 0x8a:
      case 0x8b:
      case 0x8c:
      case 0x8d:
      case 0x8e:
      case 0x8f:
        pbVar9 = (byte *)read_sleb128(pbVar9,&local_248);
        if ((int)(uVar14 - 0x70) < 0x12) {
          lVar13 = (long)(int)(uVar14 - 0x70);
          puVar15 = *(undefined8 **)(param_3 + lVar13 * 8);
          if (((*(byte *)(param_3 + 199) & 0x40) == 0) ||
             (*(char *)(param_3 + 0xd8 + lVar13) == '\0')) {
            if ((&dwarf_reg_size_table)[lVar13] != '\b') {
                    /* WARNING: Subroutine does not return */
              abort();
            }
LAB_0010e165:
            puVar15 = (undefined8 *)*puVar15;
          }
          goto LAB_0010e168;
        }
        goto switchD_0010def0_caseD_4;
      case 0x90:
        uVar11 = 0;
        bVar6 = 0;
        pbVar5 = pbVar9;
        do {
          pbVar9 = pbVar5 + 1;
          bVar7 = *pbVar5;
          bVar8 = bVar6 & 0x3f;
          bVar6 = bVar6 + 7;
          uVar11 = uVar11 | (ulong)(bVar7 & 0x7f) << bVar8;
          pbVar5 = pbVar9;
        } while ((char)bVar7 < '\0');
        if (0x11 < (int)uVar11) goto switchD_0010def0_caseD_4;
        lVar13 = (long)(int)uVar11;
        pbVar16 = *(byte **)(param_3 + lVar13 * 8);
        if (((*(byte *)(param_3 + 199) & 0x40) == 0) || (*(char *)(param_3 + 0xd8 + lVar13) == '\0')
           ) {
          if ((&dwarf_reg_size_table)[lVar13] != '\b') goto switchD_0010def0_caseD_4;
LAB_0010e1d4:
          pbVar16 = *(byte **)pbVar16;
        }
        break;
      case 0x92:
        uVar11 = 0;
        bVar6 = 0;
        do {
          pbVar5 = pbVar9 + 1;
          bVar7 = *pbVar9;
          bVar8 = bVar6 & 0x3f;
          bVar6 = bVar6 + 7;
          uVar11 = uVar11 | (ulong)(bVar7 & 0x7f) << bVar8;
          pbVar9 = pbVar5;
        } while ((char)bVar7 < '\0');
        pbVar9 = (byte *)read_sleb128(pbVar5,&local_248);
        if (0x11 < (int)uVar11) goto switchD_0010def0_caseD_4;
        lVar13 = (long)(int)uVar11;
        puVar15 = *(undefined8 **)(param_3 + lVar13 * 8);
        if (((*(byte *)(param_3 + 199) & 0x40) == 0) || (*(char *)(param_3 + 0xd8 + lVar13) == '\0')
           ) {
          if ((&dwarf_reg_size_table)[lVar13] == '\b') goto LAB_0010e165;
          goto switchD_0010def0_caseD_4;
        }
LAB_0010e168:
        pbVar16 = (byte *)((long)puVar15 + local_248);
        break;
      case 0x96:
        goto LAB_0010df1a;
      case 0xf1:
        bVar6 = param_1[1];
        if (bVar6 == 0xff) goto switchD_0010def0_caseD_4;
        bVar7 = bVar6 & 0x70;
        if (bVar7 == 0x20) {
          pbVar5 = (byte *)_Unwind_GetTextRelBase(param_3);
        }
        else if (bVar7 < 0x21) {
          if ((bVar7 != 0) && (bVar7 != 0x10)) goto switchD_0010def0_caseD_4;
LAB_0010e4e0:
          pbVar5 = (byte *)0x0;
        }
        else if (bVar7 == 0x40) {
          pbVar5 = (byte *)_Unwind_GetRegionStart(param_3);
        }
        else {
          if (bVar7 == 0x50) goto LAB_0010e4e0;
          if (bVar7 != 0x30) goto switchD_0010def0_caseD_4;
          pbVar5 = (byte *)_Unwind_GetDataRelBase(param_3);
        }
        pbVar18 = param_1 + 2;
        if (bVar6 == 0x50) {
          pbVar16 = *(byte **)((ulong)(param_1 + 9) & 0xfffffffffffffff8);
          pbVar9 = (byte *)((long *)((ulong)(param_1 + 9) & 0xfffffffffffffff8) + 1);
        }
        else {
          switch(bVar6 & 0xf) {
          case 0:
          case 4:
          case 0xc:
            pbVar9 = param_1 + 10;
            pbVar17 = *(byte **)(param_1 + 2);
            break;
          case 1:
            pbVar17 = (byte *)0x0;
            bVar8 = 0;
            pbVar16 = pbVar18;
            do {
              pbVar9 = pbVar16 + 1;
              bVar1 = *pbVar16;
              bVar4 = bVar8 & 0x3f;
              bVar8 = bVar8 + 7;
              pbVar17 = (byte *)((ulong)pbVar17 | (ulong)(bVar1 & 0x7f) << bVar4);
              pbVar16 = pbVar9;
            } while ((char)bVar1 < '\0');
            break;
          case 2:
            pbVar17 = (byte *)(ulong)*(ushort *)(param_1 + 2);
            pbVar9 = param_1 + 4;
            break;
          case 3:
            pbVar17 = (byte *)(ulong)*(uint *)(param_1 + 2);
            pbVar9 = param_1 + 6;
            break;
          default:
            goto switchD_0010def0_caseD_4;
          case 9:
            pbVar9 = (byte *)read_sleb128(pbVar18,&local_240);
            pbVar17 = local_240;
            break;
          case 10:
            pbVar9 = param_1 + 4;
            pbVar17 = (byte *)(long)*(short *)(param_1 + 2);
            break;
          case 0xb:
            pbVar9 = param_1 + 6;
            pbVar17 = (byte *)(long)*(int *)(param_1 + 2);
          }
          pbVar16 = (byte *)0x0;
          if (pbVar17 != (byte *)0x0) {
            if (bVar7 != 0x10) {
              pbVar18 = pbVar5;
            }
            pbVar16 = pbVar17 + (long)pbVar18;
            if ((char)bVar6 < '\0') goto LAB_0010e1d4;
          }
        }
      }
      if (0x3f < uVar12) goto switchD_0010def0_caseD_4;
      uVar10 = uVar12 + 1;
      local_238[(int)uVar12] = (ulong)pbVar16;
LAB_0010df1a:
      param_1 = pbVar9;
    } while (pbVar9 < param_2);
    if (uVar10 == 0) {
switchD_0010def0_caseD_4:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    param_4 = local_238[(int)(uVar10 - 1)];
  }
  return param_4;
}


// Function: uw_update_context_1

void uw_update_context_1(undefined8 *param_1,long param_2)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  undefined8 *puVar4;
  byte bVar5;
  long lVar6;
  undefined4 *puVar7;
  undefined8 *puVar8;
  ulong uVar9;
  undefined8 *puVar10;
  byte *pbVar11;
  byte *pbVar12;
  byte *pbVar13;
  undefined8 local_138 [2];
  undefined8 local_128 [7];
  undefined8 *local_f0;
  byte bStack_61;
  char acStack_50 [7];
  char local_49;
  
  puVar8 = param_1;
  puVar10 = local_128;
  for (lVar6 = 0x1e; lVar6 != 0; lVar6 = lVar6 + -1) {
    *puVar10 = *puVar8;
    puVar8 = puVar8 + 1;
    puVar10 = puVar10 + 1;
  }
  if ((((bStack_61 & 0x40) == 0) || (local_49 == '\0')) && (local_f0 == (undefined8 *)0x0)) {
    if (DAT_003153c7 != '\b') goto LAB_0010e8a0;
    if ((bStack_61 & 0x40) != 0) {
      local_49 = '\0';
    }
    local_f0 = local_138;
    local_138[0] = param_1[0x12];
  }
  if ((*(byte *)((long)param_1 + 199) & 0x40) != 0) {
    *(undefined1 *)((long)param_1 + 0xdf) = 0;
  }
  param_1[7] = 0;
  if (*(int *)(param_2 + 0x140) == 1) {
    iVar3 = (int)*(undefined8 *)(param_2 + 0x130);
    if (0x11 < iVar3) goto LAB_0010e8a0;
    puVar8 = (undefined8 *)local_128[iVar3];
    if (((bStack_61 & 0x40) == 0) || (acStack_50[iVar3] == '\0')) {
      if ((&dwarf_reg_size_table)[iVar3] != '\b') goto LAB_0010e8a0;
      puVar8 = (undefined8 *)*puVar8;
    }
    lVar6 = (long)puVar8 + *(long *)(param_2 + 0x128);
  }
  else {
    if (*(int *)(param_2 + 0x140) != 2) {
LAB_0010e8a0:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    uVar9 = 0;
    bVar5 = 0;
    pbVar13 = *(byte **)(param_2 + 0x138);
    do {
      pbVar11 = pbVar13 + 1;
      bVar1 = *pbVar13;
      bVar2 = bVar5 & 0x3f;
      bVar5 = bVar5 + 7;
      uVar9 = uVar9 | (ulong)(bVar1 & 0x7f) << bVar2;
      pbVar13 = pbVar11;
    } while ((char)bVar1 < '\0');
    lVar6 = execute_stack_op(pbVar11,pbVar11 + uVar9,local_128,0);
  }
  param_1[0x12] = lVar6;
  puVar8 = param_1 + 0x1b;
  puVar7 = (undefined4 *)(param_2 + 8);
  pbVar13 = &dwarf_reg_size_table;
  puVar10 = param_1;
LAB_0010e868:
  switch(*puVar7) {
  default:
    goto switchD_0010e876_caseD_0;
  case 1:
    puVar4 = (undefined8 *)(lVar6 + *(long *)(puVar7 + -2));
    uVar9 = param_1[0x18];
    break;
  case 2:
    iVar3 = (int)*(undefined8 *)(puVar7 + -2);
    if (acStack_50[iVar3] != '\0') {
      if (0x11 < iVar3) goto LAB_0010e8a0;
      puVar4 = (undefined8 *)local_128[iVar3];
      if ((bStack_61 & 0x40) != 0) goto LAB_0010e9ad;
      if ((&dwarf_reg_size_table)[iVar3] != '\b') goto LAB_0010e8a0;
      puVar4 = (undefined8 *)*puVar4;
      goto LAB_0010e9ad;
    }
    puVar4 = (undefined8 *)local_128[iVar3];
    uVar9 = param_1[0x18];
    break;
  case 3:
    uVar9 = 0;
    bVar5 = 0;
    pbVar11 = *(byte **)(puVar7 + -2);
    do {
      pbVar12 = pbVar11 + 1;
      bVar1 = *pbVar11;
      bVar2 = bVar5 & 0x3f;
      bVar5 = bVar5 + 7;
      uVar9 = uVar9 | (ulong)(bVar1 & 0x7f) << bVar2;
      pbVar11 = pbVar12;
    } while ((char)bVar1 < '\0');
    puVar4 = (undefined8 *)execute_stack_op(pbVar12,pbVar12 + uVar9,local_128,lVar6);
    uVar9 = param_1[0x18];
    break;
  case 4:
    puVar4 = (undefined8 *)(lVar6 + *(long *)(puVar7 + -2));
    bVar5 = *pbVar13;
    goto joined_r0x0010e8b5;
  case 5:
    uVar9 = 0;
    bVar5 = 0;
    pbVar11 = *(byte **)(puVar7 + -2);
    do {
      pbVar12 = pbVar11 + 1;
      bVar1 = *pbVar11;
      bVar2 = bVar5 & 0x3f;
      bVar5 = bVar5 + 7;
      uVar9 = uVar9 | (ulong)(bVar1 & 0x7f) << bVar2;
      pbVar11 = pbVar12;
    } while ((char)bVar1 < '\0');
    puVar4 = (undefined8 *)execute_stack_op(pbVar12,pbVar12 + uVar9,local_128,lVar6);
LAB_0010e9ad:
    bVar5 = *pbVar13;
joined_r0x0010e8b5:
    if (bVar5 < 9) {
      *(undefined1 *)puVar8 = 1;
      goto LAB_0010e8bb;
    }
    goto LAB_0010e8a0;
  }
  if ((uVar9 & 0x4000000000000000) != 0) {
    *(undefined1 *)puVar8 = 0;
  }
LAB_0010e8bb:
  *puVar10 = puVar4;
switchD_0010e876_caseD_0:
  puVar8 = (undefined8 *)((long)puVar8 + 1);
  puVar7 = puVar7 + 4;
  puVar10 = puVar10 + 1;
  pbVar13 = pbVar13 + 1;
  if (puVar8 == (undefined8 *)((long)param_1 + 0xea)) {
    if (*(char *)(param_2 + 0x173) == '\0') {
      param_1[0x18] = param_1[0x18] & 0x7fffffffffffffff;
    }
    else {
      param_1[0x18] = param_1[0x18] | 0x8000000000000000;
    }
    return;
  }
  goto LAB_0010e868;
}


// Function: uw_update_context

void uw_update_context(long param_1,long param_2)

{
  int iVar1;
  long lVar2;
  undefined8 *puVar3;
  
  uw_update_context_1();
  if (*(int *)(param_2 + 8 + *(long *)(param_2 + 0x168) * 0x10) == 6) {
    *(undefined8 *)(param_1 + 0x98) = 0;
    return;
  }
  iVar1 = (int)*(long *)(param_2 + 0x168);
  if (iVar1 < 0x12) {
    lVar2 = (long)iVar1;
    puVar3 = *(undefined8 **)(param_1 + lVar2 * 8);
    if (((*(byte *)(param_1 + 199) & 0x40) == 0) || (*(char *)(param_1 + 0xd8 + lVar2) == '\0')) {
      if ((&dwarf_reg_size_table)[lVar2] != '\b') goto LAB_0010eb74;
      puVar3 = (undefined8 *)*puVar3;
    }
    *(undefined8 **)(param_1 + 0x98) = puVar3;
    return;
  }
LAB_0010eb74:
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: uw_frame_state_for

undefined8 uw_frame_state_for(long param_1,long *param_2)

{
  byte bVar1;
  long lVar2;
  byte bVar3;
  bool bVar4;
  bool bVar5;
  char cVar6;
  byte bVar7;
  uint *puVar8;
  size_t sVar9;
  byte *pbVar10;
  ulong *puVar11;
  ulong *puVar12;
  byte bVar13;
  ulong uVar14;
  byte *pbVar15;
  byte bVar16;
  int iVar17;
  uint uVar18;
  byte *pbVar20;
  long lVar21;
  ulong *puVar22;
  ulong *puVar23;
  byte *pbVar24;
  char *__s;
  ulong *puVar25;
  long *plVar26;
  long *plVar27;
  uint *puVar28;
  byte *local_78;
  long local_48;
  ulong local_40 [2];
  ulong uVar19;
  
  uVar19 = 0x180;
  bVar4 = false;
  iVar17 = 0x180;
  if (((ulong)param_2 & 1) == 0) {
    plVar26 = param_2;
    bVar5 = false;
    if (((ulong)param_2 & 2) != 0) goto LAB_0010f2b8;
LAB_0010ebe0:
    uVar18 = (uint)uVar19;
  }
  else {
    plVar26 = (long *)((long)param_2 + 1);
    *(undefined1 *)param_2 = 0;
    uVar19 = 0x17f;
    bVar4 = true;
    iVar17 = 0x17f;
    bVar5 = true;
    if (((ulong)plVar26 & 2) == 0) goto LAB_0010ebe0;
LAB_0010f2b8:
    bVar4 = bVar5;
    uVar18 = iVar17 - 2;
    uVar19 = (ulong)uVar18;
    *(undefined2 *)plVar26 = 0;
    plVar26 = (long *)((long)plVar26 + 2);
  }
  if (((ulong)plVar26 & 4) != 0) {
    *(undefined4 *)plVar26 = 0;
    uVar19 = (ulong)(uVar18 - 4);
    plVar26 = (long *)((long)plVar26 + 4);
  }
  for (uVar14 = uVar19 >> 3; uVar14 != 0; uVar14 = uVar14 - 1) {
    *plVar26 = 0;
    plVar26 = plVar26 + 1;
  }
  if ((uVar19 & 4) != 0) {
    *(undefined4 *)plVar26 = 0;
    plVar26 = (long *)((long)plVar26 + 4);
  }
  plVar27 = plVar26;
  if ((uVar19 & 2) != 0) {
    plVar27 = (long *)((long)plVar26 + 2);
    *(undefined2 *)plVar26 = 0;
  }
  if (bVar4) {
    *(undefined1 *)plVar27 = 0;
  }
  *(undefined8 *)(param_1 + 0xd0) = 0;
  *(undefined8 *)(param_1 + 0xa0) = 0;
  if (*(long *)(param_1 + 0x98) == 0) {
    return 5;
  }
  puVar8 = (uint *)_Unwind_Find_FDE((*(long *)(param_1 + 0x98) + -1) -
                                    (*(long *)(param_1 + 0xc0) >> 0x3f));
  if (puVar8 == (uint *)0x0) {
    lVar21 = *(long *)(param_1 + 0x90);
    if (**(char **)(param_1 + 0x98) != 'H') {
      return 5;
    }
    if (*(long *)(*(char **)(param_1 + 0x98) + 1) != 0x50f0000000fc0c7) {
      return 5;
    }
    lVar2 = *(long *)(lVar21 + 0xa0);
    *(undefined4 *)(param_2 + 0x28) = 1;
    param_2[0x26] = 7;
    *(undefined4 *)(param_2 + 1) = 1;
    *(undefined4 *)(param_2 + 3) = 1;
    *(undefined4 *)(param_2 + 5) = 1;
    *(undefined4 *)(param_2 + 7) = 1;
    *param_2 = (lVar21 + 0x90) - lVar2;
    param_2[0x25] = lVar2 - lVar21;
    *(undefined4 *)(param_2 + 9) = 1;
    *(undefined4 *)(param_2 + 0xb) = 1;
    *(undefined4 *)(param_2 + 0xd) = 1;
    param_2[2] = (lVar21 + 0x88) - lVar2;
    param_2[0x10] = (lVar21 + 0x28) - lVar2;
    *(undefined4 *)(param_2 + 0x11) = 1;
    *(undefined4 *)(param_2 + 0x13) = 1;
    *(undefined4 *)(param_2 + 0x15) = 1;
    param_2[4] = (lVar21 + 0x98) - lVar2;
    param_2[0x12] = (lVar21 + 0x30) - lVar2;
    *(undefined4 *)(param_2 + 0x17) = 1;
    *(undefined4 *)(param_2 + 0x19) = 1;
    *(undefined4 *)(param_2 + 0x1b) = 1;
    param_2[6] = (lVar21 + 0x80) - lVar2;
    param_2[0x14] = (lVar21 + 0x38) - lVar2;
    *(undefined4 *)(param_2 + 0x1d) = 1;
    *(undefined4 *)(param_2 + 0x1f) = 1;
    param_2[8] = (lVar21 + 0x70) - lVar2;
    param_2[0x16] = (lVar21 + 0x40) - lVar2;
    param_2[10] = (lVar21 + 0x68) - lVar2;
    param_2[0x18] = (lVar21 + 0x48) - lVar2;
    param_2[0xc] = (lVar21 + 0x78) - lVar2;
    param_2[0x1a] = (lVar21 + 0x50) - lVar2;
    param_2[0x1c] = (lVar21 + 0x58) - lVar2;
    param_2[0x1e] = (lVar21 + 0x60) - lVar2;
    *(undefined4 *)(param_2 + 0x21) = 1;
    param_2[0x20] = (lVar21 + 0xa8) - lVar2;
    param_2[0x2d] = 0x10;
    *(undefined1 *)((long)param_2 + 0x173) = 1;
    return 0;
  }
  param_2[0x29] = *(long *)(param_1 + 0xb8);
  puVar28 = (uint *)((long)puVar8 + (4 - (long)(int)puVar8[1]));
  __s = (char *)((long)puVar28 + 9);
  sVar9 = strlen(__s);
  pbVar10 = (byte *)((long)puVar28 + sVar9 + 10);
  if ((*(char *)((long)puVar28 + 9) == 'e') && (*(char *)((long)puVar28 + 10) == 'h')) {
    lVar21 = *(long *)pbVar10;
    __s = (char *)((long)puVar28 + 0xb);
    pbVar10 = pbVar10 + 8;
    param_2[0x2f] = lVar21;
  }
  if (3 < (byte)puVar28[2]) {
    if (*pbVar10 != 8) {
      return 3;
    }
    if (pbVar10[1] != 0) {
      return 3;
    }
    pbVar10 = pbVar10 + 2;
  }
  uVar19 = 0;
  bVar7 = 0;
  do {
    bVar16 = *pbVar10;
    bVar13 = bVar7 & 0x3f;
    bVar7 = bVar7 + 7;
    uVar19 = uVar19 | (ulong)(bVar16 & 0x7f) << bVar13;
    pbVar10 = pbVar10 + 1;
  } while ((char)bVar16 < '\0');
  param_2[0x2c] = uVar19;
  pbVar10 = (byte *)read_sleb128();
  uVar19 = 0;
  bVar7 = 0;
  param_2[0x2b] = local_48;
  if ((char)puVar28[2] == '\x01') {
    pbVar20 = pbVar10 + 1;
    param_2[0x2d] = (ulong)*pbVar10;
  }
  else {
    do {
      pbVar20 = pbVar10 + 1;
      bVar16 = *pbVar10;
      bVar13 = bVar7 & 0x3f;
      bVar7 = bVar7 + 7;
      uVar19 = uVar19 | (ulong)(bVar16 & 0x7f) << bVar13;
      pbVar10 = pbVar20;
    } while ((char)bVar16 < '\0');
    param_2[0x2d] = uVar19;
  }
  *(undefined1 *)((long)param_2 + 0x171) = 0xff;
  cVar6 = *__s;
  pbVar10 = (byte *)0x0;
  if (cVar6 == 'z') {
    bVar7 = 0;
    pbVar24 = pbVar20;
    do {
      pbVar20 = pbVar24 + 1;
      bVar16 = *pbVar24;
      bVar13 = bVar7 & 0x3f;
      bVar7 = bVar7 + 7;
      pbVar10 = (byte *)((ulong)pbVar10 | (ulong)(bVar16 & 0x7f) << bVar13);
      pbVar24 = pbVar20;
    } while ((char)bVar16 < '\0');
    *(undefined1 *)((long)param_2 + 0x172) = 1;
    pbVar10 = pbVar10 + (long)pbVar20;
    cVar6 = __s[1];
    __s = __s + 1;
  }
  while (__s = __s + 1, cVar6 != '\0') {
    if (cVar6 == 'L') {
      bVar7 = *pbVar20;
      pbVar20 = pbVar20 + 1;
      *(byte *)((long)param_2 + 0x171) = bVar7;
    }
    else if (cVar6 == 'R') {
      bVar7 = *pbVar20;
      pbVar20 = pbVar20 + 1;
      *(byte *)(param_2 + 0x2e) = bVar7;
    }
    else if (cVar6 == 'P') {
      bVar7 = *pbVar20;
      if (bVar7 == 0xff) goto switchD_0010ef76_caseD_5;
      bVar16 = bVar7 & 0x70;
      if (bVar16 == 0x20) {
        local_78 = (byte *)_Unwind_GetTextRelBase(param_1);
      }
      else if (bVar16 < 0x21) {
        if ((bVar16 != 0) && (bVar16 != 0x10)) goto switchD_0010ef76_caseD_5;
LAB_0010f1e8:
        local_78 = (byte *)0x0;
      }
      else if (bVar16 == 0x40) {
        local_78 = (byte *)_Unwind_GetRegionStart(param_1);
      }
      else {
        if (bVar16 == 0x50) goto LAB_0010f1e8;
        if (bVar16 != 0x30) goto switchD_0010ef76_caseD_5;
        local_78 = (byte *)_Unwind_GetDataRelBase(param_1);
      }
      pbVar24 = pbVar20 + 1;
      if (bVar7 == 0x50) {
        pbVar24 = pbVar20 + 8;
        pbVar20 = (byte *)((long *)((ulong)pbVar24 & 0xfffffffffffffff8) + 1);
        pbVar15 = *(byte **)((ulong)pbVar24 & 0xfffffffffffffff8);
      }
      else {
        switch(bVar7 & 0xf) {
        case 0:
        case 4:
        case 0xc:
          puVar23 = (ulong *)(pbVar20 + 1);
          pbVar20 = pbVar20 + 9;
          uVar19 = *puVar23;
          break;
        case 1:
          uVar19 = 0;
          bVar13 = 0;
          pbVar15 = pbVar24;
          do {
            pbVar20 = pbVar15 + 1;
            bVar1 = *pbVar15;
            bVar3 = bVar13 & 0x3f;
            bVar13 = bVar13 + 7;
            uVar19 = uVar19 | (ulong)(bVar1 & 0x7f) << bVar3;
            pbVar15 = pbVar20;
          } while ((char)bVar1 < '\0');
          break;
        case 2:
          uVar19 = (ulong)*(ushort *)(pbVar20 + 1);
          pbVar20 = pbVar20 + 3;
          break;
        case 3:
          uVar19 = (ulong)*(uint *)(pbVar20 + 1);
          pbVar20 = pbVar20 + 5;
          break;
        default:
          goto switchD_0010ef76_caseD_5;
        case 9:
          pbVar20 = (byte *)read_sleb128(pbVar24,local_40);
          uVar19 = local_40[0];
          break;
        case 10:
          pbVar15 = pbVar20 + 1;
          pbVar20 = pbVar20 + 3;
          uVar19 = (long)*(short *)pbVar15;
          break;
        case 0xb:
          pbVar15 = pbVar20 + 1;
          pbVar20 = pbVar20 + 5;
          uVar19 = (long)*(int *)pbVar15;
        }
        pbVar15 = (byte *)0x0;
        if (uVar19 != 0) {
          if (bVar16 != 0x10) {
            pbVar24 = local_78;
          }
          pbVar15 = pbVar24 + uVar19;
          if ((char)bVar7 < '\0') {
            pbVar15 = *(byte **)pbVar15;
          }
        }
      }
      param_2[0x2a] = (long)pbVar15;
    }
    else {
      pbVar24 = pbVar10;
      if (cVar6 != 'S') goto LAB_0010f283;
      *(undefined1 *)((long)param_2 + 0x173) = 1;
    }
    cVar6 = *__s;
  }
  pbVar24 = pbVar20;
  if (pbVar10 == (byte *)0x0) {
LAB_0010f283:
    pbVar10 = pbVar24;
    if (pbVar24 == (byte *)0x0) {
      return 3;
    }
  }
  execute_cfa_program(pbVar10,(long)puVar28 + (ulong)*puVar28 + 4,param_1);
  if (*(byte *)(param_2 + 0x2e) == 0xff) {
    lVar21 = 0;
  }
  else {
    bVar7 = *(byte *)(param_2 + 0x2e) & 7;
    if (bVar7 == 2) {
      lVar21 = 4;
    }
    else {
      if (bVar7 < 3) {
        if (bVar7 != 0) goto switchD_0010ef76_caseD_5;
      }
      else {
        if (bVar7 == 3) {
          lVar21 = 8;
          goto LAB_0010eecb;
        }
        if (bVar7 != 4) goto switchD_0010ef76_caseD_5;
      }
      lVar21 = 0x10;
    }
  }
LAB_0010eecb:
  puVar22 = (ulong *)((long)puVar8 + lVar21 + 8);
  puVar23 = (ulong *)0x0;
  if (*(char *)((long)param_2 + 0x172) != '\0') {
    uVar19 = 0;
    bVar7 = 0;
    puVar23 = puVar22;
    do {
      puVar22 = (ulong *)((long)puVar23 + 1);
      uVar14 = *puVar23;
      bVar16 = bVar7 & 0x3f;
      bVar7 = bVar7 + 7;
      uVar19 = uVar19 | (ulong)((byte)uVar14 & 0x7f) << bVar16;
      puVar23 = puVar22;
    } while ((char)(byte)uVar14 < '\0');
    puVar23 = (ulong *)((long)puVar22 + uVar19);
  }
  bVar7 = *(byte *)((long)param_2 + 0x171);
  if (bVar7 == 0xff) goto LAB_0010f432;
  bVar16 = bVar7 & 0x70;
  if (bVar16 == 0x20) {
    puVar11 = (ulong *)_Unwind_GetTextRelBase();
  }
  else if (bVar16 < 0x21) {
    if ((bVar16 != 0) && (bVar16 != 0x10)) goto switchD_0010ef76_caseD_5;
LAB_0010f516:
    puVar11 = (ulong *)0x0;
  }
  else if (bVar16 == 0x40) {
    puVar11 = (ulong *)_Unwind_GetRegionStart();
  }
  else {
    if (bVar16 == 0x50) goto LAB_0010f516;
    if (bVar16 != 0x30) goto switchD_0010ef76_caseD_5;
    puVar11 = (ulong *)_Unwind_GetDataRelBase();
  }
  if (bVar7 == 0x50) {
    plVar26 = (long *)((ulong)((long)puVar22 + 7) & 0xfffffffffffffff8);
    pbVar10 = (byte *)*plVar26;
    puVar12 = (ulong *)(plVar26 + 1);
  }
  else {
    switch(bVar7 & 0xf) {
    case 0:
    case 4:
    case 0xc:
      local_40[0] = *puVar22;
      puVar12 = puVar22 + 1;
      break;
    case 1:
      local_40[0] = 0;
      bVar16 = 0;
      puVar25 = puVar22;
      do {
        puVar12 = (ulong *)((long)puVar25 + 1);
        uVar19 = *puVar25;
        bVar13 = bVar16 & 0x3f;
        bVar16 = bVar16 + 7;
        local_40[0] = local_40[0] | (ulong)((byte)uVar19 & 0x7f) << bVar13;
        puVar25 = puVar12;
      } while ((char)(byte)uVar19 < '\0');
      break;
    case 2:
      local_40[0] = (ulong)(ushort)*puVar22;
      puVar12 = (ulong *)((long)puVar22 + 2);
      break;
    case 3:
      local_40[0] = (ulong)(uint)*puVar22;
      puVar12 = (ulong *)((long)puVar22 + 4);
      break;
    default:
switchD_0010ef76_caseD_5:
                    /* WARNING: Subroutine does not return */
      abort();
    case 9:
      puVar12 = (ulong *)read_sleb128(puVar22,local_40);
      break;
    case 10:
      local_40[0] = (ulong)(short)(ushort)*puVar22;
      puVar12 = (ulong *)((long)puVar22 + 2);
      break;
    case 0xb:
      local_40[0] = (ulong)(int)(uint)*puVar22;
      puVar12 = (ulong *)((long)puVar22 + 4);
    }
    pbVar10 = (byte *)0x0;
    if (local_40[0] != 0) {
      if ((bVar7 & 0x70) == 0x10) {
        puVar11 = puVar22;
      }
      pbVar10 = (byte *)((long)puVar11 + local_40[0]);
      if ((char)bVar7 < '\0') {
        pbVar10 = *(byte **)pbVar10;
      }
    }
  }
  puVar22 = puVar12;
  *(byte **)(param_1 + 0xa0) = pbVar10;
LAB_0010f432:
  if (puVar23 == (ulong *)0x0) {
    puVar23 = puVar22;
  }
  execute_cfa_program(puVar23,(long)puVar8 + (ulong)*puVar8 + 4,param_1,param_2);
  return 0;
}


// Function: uw_init_context_1

void uw_init_context_1(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  ulong uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  ulong uVar5;
  bool bVar6;
  undefined8 unaff_retaddr;
  undefined8 local_1b8 [2];
  undefined1 local_1a8 [296];
  undefined8 local_80;
  undefined8 local_78;
  undefined4 local_68;
  
  uVar5 = 0xf0;
  iVar1 = 0xf0;
  bVar6 = ((ulong)param_1 & 1) != 0;
  puVar4 = param_1;
  if (bVar6) {
    *(undefined1 *)param_1 = 0;
    uVar5 = 0xef;
    iVar1 = 0xef;
    puVar4 = (undefined8 *)((long)param_1 + 1);
  }
  puVar3 = puVar4;
  if (((ulong)puVar4 & 2) != 0) {
    puVar3 = (undefined8 *)((long)puVar4 + 2);
    uVar5 = (ulong)(iVar1 - 2);
    *(undefined2 *)puVar4 = 0;
  }
  if (((ulong)puVar3 & 4) != 0) {
    *(undefined4 *)puVar3 = 0;
    uVar5 = (ulong)((int)uVar5 - 4);
    puVar3 = (undefined8 *)((long)puVar3 + 4);
  }
  for (uVar2 = uVar5 >> 3; uVar2 != 0; uVar2 = uVar2 - 1) {
    *puVar3 = 0;
    puVar3 = puVar3 + 1;
  }
  if ((uVar5 & 4) != 0) {
    *(undefined4 *)puVar3 = 0;
    puVar3 = (undefined8 *)((long)puVar3 + 4);
  }
  puVar4 = puVar3;
  if ((uVar5 & 2) != 0) {
    puVar4 = (undefined8 *)((long)puVar3 + 2);
    *(undefined2 *)puVar3 = 0;
  }
  if (bVar6) {
    *(undefined1 *)puVar4 = 0;
  }
  param_1[0x13] = unaff_retaddr;
  param_1[0x18] = 0x4000000000000000;
  iVar1 = uw_frame_state_for(param_1,local_1a8);
  if (iVar1 != 0) {
LAB_0010f658:
                    /* WARNING: Subroutine does not return */
    abort();
  }
  if (((PTR___pthread_key_create_003151e0 == (undefined *)0x0) ||
      (iVar1 = pthread_once(&once_regsizes_8389,init_dwarf_reg_size_table), iVar1 != 0)) &&
     (dwarf_reg_size_table == '\0')) {
    DAT_003153c7 = '\b';
    dwarf_reg_size_table = '\b';
    DAT_003153c1 = 8;
    DAT_003153c2 = 8;
    DAT_003153c3 = 8;
    DAT_003153c4 = 8;
    DAT_003153c5 = 8;
    DAT_003153c6 = 8;
    DAT_003153c8 = 8;
    DAT_003153c9 = 8;
    DAT_003153ca = 8;
    DAT_003153cb = 8;
    DAT_003153cc = 8;
    DAT_003153cd = 8;
    DAT_003153ce = 8;
    DAT_003153cf = 8;
    DAT_003153d0 = 8;
  }
  else if (DAT_003153c7 != '\b') goto LAB_0010f658;
  if ((*(byte *)((long)param_1 + 199) & 0x40) != 0) {
    *(undefined1 *)((long)param_1 + 0xdf) = 0;
  }
  param_1[7] = local_1b8;
  local_68 = 1;
  local_78 = 7;
  local_80 = 0;
  local_1b8[0] = param_2;
  uw_update_context_1(param_1,local_1a8);
  param_1[0x13] = param_3;
  return;
}


// Function: _Unwind_RaiseException_Phase2

undefined8 _Unwind_RaiseException_Phase2(undefined8 *param_1,long param_2)

{
  int iVar1;
  long lVar2;
  uint uVar3;
  undefined1 auStack_1a8 [336];
  code *local_58;
  
  do {
    iVar1 = uw_frame_state_for(param_2,auStack_1a8);
    lVar2 = _Unwind_GetCFA(param_2);
    uVar3 = (uint)(param_1[3] == lVar2 + (*(long *)(param_2 + 0xc0) >> 0x3f));
    if (iVar1 != 0) {
      return 2;
    }
    if (local_58 != (code *)0x0) {
      iVar1 = (*local_58)(1,uVar3 << 2 | 2,*param_1,param_1,param_2);
      if (iVar1 == 7) {
        return 7;
      }
      if (iVar1 != 8) {
        return 2;
      }
    }
    if (uVar3 != 0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    uw_update_context(param_2,auStack_1a8);
  } while( true );
}


// Function: _Unwind_ForcedUnwind_Phase2

undefined4 _Unwind_ForcedUnwind_Phase2(undefined8 *param_1,undefined8 param_2)

{
  code *pcVar1;
  undefined8 uVar2;
  int iVar3;
  undefined1 auStack_1b8 [336];
  code *local_68;
  
  pcVar1 = (code *)param_1[2];
  uVar2 = param_1[3];
  while( true ) {
    iVar3 = uw_frame_state_for(param_2,auStack_1b8);
    if ((iVar3 != 5) && (iVar3 != 0)) {
      return 2;
    }
    if (iVar3 == 5) {
      iVar3 = (*pcVar1)(1,0x1a,*param_1,param_1,param_2,uVar2);
      if (iVar3 != 0) {
        return 2;
      }
      return 5;
    }
    iVar3 = (*pcVar1)(1,10,*param_1,param_1,param_2,uVar2);
    if (iVar3 != 0) break;
    if (local_68 != (code *)0x0) {
      iVar3 = (*local_68)(1,10,*param_1,param_1,param_2);
      if (iVar3 == 7) {
        return 7;
      }
      if (iVar3 != 8) {
        return 2;
      }
    }
    uw_update_context(param_2,auStack_1b8);
  }
  return 2;
}


// Function: __frame_state_for

long __frame_state_for(long param_1,long param_2)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  char cVar4;
  undefined8 *puVar5;
  undefined8 auStack_288 [19];
  long local_1f0;
  undefined8 local_1c8;
  undefined8 local_1b8;
  undefined8 local_198;
  undefined4 local_190 [72];
  undefined8 local_70;
  undefined2 local_68;
  int local_58;
  undefined2 local_30;
  undefined8 local_20;
  
  local_1f0 = param_1 + 1;
  puVar5 = auStack_288;
  for (lVar2 = 0x1e; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar5 = 0;
    puVar5 = puVar5 + 1;
  }
  local_1c8 = 0x4000000000000000;
  iVar1 = uw_frame_state_for(auStack_288,&local_198);
  if ((iVar1 != 0) || (local_58 == 2)) {
    return 0;
  }
  puVar3 = local_190;
  lVar2 = 0;
  do {
    while( true ) {
      cVar4 = (char)*puVar3;
      *(char *)(param_2 + 0xb4 + lVar2) = cVar4;
      if ((cVar4 != '\x01') && (cVar4 != '\x02')) break;
      puVar5 = (undefined8 *)(puVar3 + -2);
      puVar3 = puVar3 + 4;
      *(undefined8 *)(param_2 + 0x20 + lVar2 * 8) = *puVar5;
      lVar2 = lVar2 + 1;
      if (lVar2 == 0x12) goto LAB_0010fa04;
    }
    *(undefined8 *)(param_2 + 0x20 + lVar2 * 8) = 0;
    lVar2 = lVar2 + 1;
    puVar3 = puVar3 + 4;
  } while (lVar2 != 0x12);
LAB_0010fa04:
  *(undefined8 *)(param_2 + 0x10) = local_70;
  *(undefined2 *)(param_2 + 0xb0) = local_68;
  *(undefined2 *)(param_2 + 0xb2) = local_30;
  *(undefined8 *)(param_2 + 0x18) = local_1b8;
  *(undefined8 *)(param_2 + 8) = local_20;
  return param_2;
}


// Function: _Unwind_DebugHook

void _Unwind_DebugHook(void)

{
  return;
}


// Function: _Unwind_RaiseException

undefined8 _Unwind_RaiseException(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 in_RAX;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  byte bVar7;
  undefined8 unaff_retaddr;
  undefined8 local_3a8 [30];
  undefined8 local_2b8 [18];
  undefined8 local_228;
  undefined8 local_220;
  long local_1f8;
  undefined1 local_1c8 [336];
  code *local_78;
  undefined8 local_40;
  undefined8 local_38;
  
  bVar7 = 0;
  local_40 = in_RAX;
  local_38 = param_3;
  uw_init_context_1(local_3a8,&stack0x00000008,unaff_retaddr);
  puVar5 = local_3a8;
  puVar6 = local_2b8;
  for (lVar3 = 0x1e; lVar3 != 0; lVar3 = lVar3 + -1) {
    *puVar6 = *puVar5;
    puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
    puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
  }
  while( true ) {
    iVar1 = uw_frame_state_for(local_2b8,local_1c8);
    if (iVar1 == 5) {
      return 5;
    }
    if (iVar1 != 0) break;
    if (local_78 != (code *)0x0) {
      iVar1 = (*local_78)(1,1,*param_1,param_1,local_2b8);
      if (iVar1 == 6) {
        param_1[2] = 0;
        lVar3 = _Unwind_GetCFA(local_2b8);
        puVar5 = local_3a8;
        puVar6 = local_2b8;
        for (lVar4 = 0x1e; lVar4 != 0; lVar4 = lVar4 + -1) {
          *puVar6 = *puVar5;
          puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
          puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
        }
        param_1[3] = lVar3 + (local_1f8 >> 0x3f);
        uVar2 = _Unwind_RaiseException_Phase2(param_1,local_2b8);
        if ((int)uVar2 == 7) {
          lVar3 = uw_install_context_1(local_3a8,local_2b8);
          _Unwind_DebugHook(local_228,local_220);
          *(undefined8 *)(&stack0x00000000 + lVar3) = local_220;
          return local_40;
        }
        return uVar2;
      }
      if (iVar1 != 8) {
        return 3;
      }
    }
    uw_update_context(local_2b8,local_1c8);
  }
  return 3;
}


// Function: _Unwind_ForcedUnwind

undefined8 _Unwind_ForcedUnwind(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 in_RAX;
  undefined8 uVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  byte bVar5;
  undefined8 unaff_retaddr;
  undefined8 local_228 [30];
  undefined8 local_138 [18];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_40;
  undefined8 local_38;
  
  bVar5 = 0;
  local_40 = in_RAX;
  local_38 = param_3;
  uw_init_context_1(local_228,&stack0x00000008,unaff_retaddr);
  *(undefined8 *)(param_1 + 0x18) = param_3;
  *(undefined8 *)(param_1 + 0x10) = param_2;
  puVar3 = local_228;
  puVar4 = local_138;
  for (lVar2 = 0x1e; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar4 = *puVar3;
    puVar3 = puVar3 + (ulong)bVar5 * -2 + 1;
    puVar4 = puVar4 + (ulong)bVar5 * -2 + 1;
  }
  uVar1 = _Unwind_ForcedUnwind_Phase2(param_1,local_138);
  if ((int)uVar1 != 7) {
    return uVar1;
  }
  lVar2 = uw_install_context_1(local_228,local_138);
  _Unwind_DebugHook(local_a8,local_a0);
  *(undefined8 *)(&stack0x00000000 + lVar2) = local_a0;
  return local_40;
}


// Function: _Unwind_Resume

undefined1  [16] _Unwind_Resume(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined1 auVar1 [16];
  int iVar2;
  undefined8 in_RAX;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  byte bVar7;
  undefined8 unaff_retaddr;
  undefined8 local_228 [30];
  undefined8 local_138 [18];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_40;
  undefined8 local_38;
  
  bVar7 = 0;
  local_40 = in_RAX;
  local_38 = param_3;
  uw_init_context_1(local_228,&stack0x00000008,unaff_retaddr);
  lVar3 = *(long *)(param_1 + 0x10);
  puVar5 = local_228;
  puVar6 = local_138;
  for (lVar4 = 0x1e; lVar4 != 0; lVar4 = lVar4 + -1) {
    *puVar6 = *puVar5;
    puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
    puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
  }
  if (lVar3 == 0) {
    iVar2 = _Unwind_RaiseException_Phase2();
  }
  else {
    iVar2 = _Unwind_ForcedUnwind_Phase2(param_1,local_138);
  }
  if (iVar2 != 7) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  lVar3 = uw_install_context_1(local_228,local_138);
  _Unwind_DebugHook(local_a8,local_a0);
  *(undefined8 *)(&stack0x00000000 + lVar3) = local_a0;
  auVar1._8_8_ = local_38;
  auVar1._0_8_ = local_40;
  return auVar1;
}


// Function: _Unwind_Resume_or_Rethrow

undefined1  [16] _Unwind_Resume_or_Rethrow(long param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 in_RAX;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  byte bVar5;
  undefined1 auVar6 [16];
  undefined8 unaff_retaddr;
  undefined8 local_228 [30];
  undefined8 local_138 [18];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_40;
  undefined8 local_38;
  
  bVar5 = 0;
  local_38 = param_3;
  if (*(long *)(param_1 + 0x10) == 0) {
    auVar6 = _Unwind_RaiseException();
    return auVar6;
  }
  local_40 = in_RAX;
  uw_init_context_1(local_228,&stack0x00000008,unaff_retaddr);
  puVar3 = local_228;
  puVar4 = local_138;
  for (lVar2 = 0x1e; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar4 = *puVar3;
    puVar3 = puVar3 + (ulong)bVar5 * -2 + 1;
    puVar4 = puVar4 + (ulong)bVar5 * -2 + 1;
  }
  iVar1 = _Unwind_ForcedUnwind_Phase2(param_1,local_138);
  if (iVar1 != 7) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  lVar2 = uw_install_context_1(local_228,local_138);
  _Unwind_DebugHook(local_a8,local_a0);
  *(undefined8 *)(&stack0x00000000 + lVar2) = local_a0;
  auVar6._8_8_ = local_38;
  auVar6._0_8_ = local_40;
  return auVar6;
}


// Function: _Unwind_DeleteException

void _Unwind_DeleteException(long param_1)

{
  if (*(code **)(param_1 + 8) != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x0010fe71. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(param_1 + 8))(1,param_1);
    return;
  }
  return;
}


// Function: _Unwind_Backtrace

undefined8 _Unwind_Backtrace(code *param_1,undefined8 param_2)

{
  int iVar1;
  int iVar2;
  undefined8 unaff_retaddr;
  undefined1 local_2a8 [240];
  undefined1 local_1b8 [392];
  
  uw_init_context_1(local_2a8,&stack0x00000008,unaff_retaddr);
  while (((iVar2 = uw_frame_state_for(local_2a8,local_1b8), iVar2 == 5 || (iVar2 == 0)) &&
         (iVar1 = (*param_1)(local_2a8,param_2), iVar1 == 0))) {
    if (iVar2 == 5) {
      return 5;
    }
    uw_update_context(local_2a8,local_1b8);
  }
  return 3;
}


// Function: read_sleb128

void read_sleb128(byte *param_1,ulong *param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  ulong uVar4;
  
  uVar4 = 0;
  uVar3 = 0;
  do {
    bVar1 = *param_1;
    bVar2 = (byte)uVar3;
    uVar3 = uVar3 + 7;
    uVar4 = uVar4 | (ulong)(bVar1 & 0x7f) << (bVar2 & 0x3f);
    param_1 = param_1 + 1;
  } while ((char)bVar1 < '\0');
  if ((uVar3 < 0x40) && ((bVar1 & 0x40) != 0)) {
    uVar4 = uVar4 | -1L << ((byte)uVar3 & 0x3f);
  }
  *param_2 = uVar4;
  return;
}


// Function: fde_unencoded_compare

int fde_unencoded_compare(undefined8 param_1,long param_2,long param_3)

{
  int iVar1;
  
  iVar1 = 1;
  if (*(ulong *)(param_2 + 8) <= *(ulong *)(param_3 + 8)) {
    iVar1 = -(uint)(*(ulong *)(param_2 + 8) < *(ulong *)(param_3 + 8));
  }
  return iVar1;
}


// Function: frame_downheap

void frame_downheap(undefined8 param_1,code *param_2,long param_3,int param_4,int param_5)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined8 *puVar7;
  
  while( true ) {
    iVar6 = param_4 * 2 + 1;
    if (param_5 <= iVar6) {
      return;
    }
    iVar4 = param_4 * 2 + 2;
    if (iVar4 < param_5) {
      lVar2 = ((long)iVar6 + 1) * 8;
      puVar7 = (undefined8 *)(param_3 + -8 + lVar2);
      iVar5 = (*param_2)(param_1,*puVar7,*(undefined8 *)(param_3 + ((long)iVar6 + 1) * 8));
      if (iVar5 < 0) {
        puVar7 = (undefined8 *)(param_3 + lVar2);
        iVar6 = iVar4;
      }
    }
    else {
      puVar7 = (undefined8 *)(param_3 + (long)iVar6 * 8);
    }
    puVar1 = (undefined8 *)(param_3 + (long)param_4 * 8);
    iVar4 = (*param_2)(param_1,*puVar1,*puVar7);
    if (-1 < iVar4) break;
    uVar3 = *puVar1;
    *puVar1 = *puVar7;
    *puVar7 = uVar3;
    param_4 = iVar6;
  }
  return;
}


// Function: frame_heapsort

void frame_heapsort(undefined8 param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  ulong uVar2;
  undefined8 uVar3;
  int iVar4;
  undefined8 *puVar5;
  int local_40;
  
  lVar1 = param_3 + 0x10;
  uVar2 = *(ulong *)(param_3 + 8);
  iVar4 = (int)(uVar2 >> 1);
  while (iVar4 = iVar4 + -1, -1 < iVar4) {
    frame_downheap(param_1,param_2,lVar1,iVar4,uVar2 & 0xffffffff);
  }
  local_40 = (int)uVar2;
  local_40 = local_40 + -1;
  puVar5 = (undefined8 *)(lVar1 + (long)local_40 * 8);
  if (0 < local_40) {
    do {
      uVar3 = *(undefined8 *)(param_3 + 0x10);
      *(undefined8 *)(param_3 + 0x10) = *puVar5;
      *puVar5 = uVar3;
      frame_downheap(param_1,param_2,lVar1,0,local_40);
      local_40 = local_40 + -1;
      puVar5 = puVar5 + -1;
    } while (local_40 != 0);
  }
  return;
}


// Function: size_of_encoded_value

undefined8 size_of_encoded_value(byte param_1)

{
  if (param_1 == 0xff) {
    return 0;
  }
  param_1 = param_1 & 7;
  if (param_1 == 2) {
    return 2;
  }
  if (param_1 < 3) {
    if (param_1 != 0) goto LAB_00110145;
  }
  else {
    if (param_1 == 3) {
      return 4;
    }
    if (param_1 != 4) {
LAB_00110145:
                    /* WARNING: Subroutine does not return */
      abort();
    }
  }
  return 8;
}


// Function: read_encoded_value_with_base

uint * read_encoded_value_with_base(byte param_1,uint *param_2,uint *param_3,undefined8 *param_4)

{
  byte bVar1;
  uint uVar2;
  uint *puVar3;
  uint *puVar4;
  undefined8 *puVar5;
  byte bVar6;
  byte *local_20;
  
  if (param_1 != 0x50) {
    switch(param_1 & 0xf) {
    case 0:
    case 4:
    case 0xc:
      local_20 = *(byte **)param_3;
      puVar4 = param_3 + 2;
      break;
    case 1:
      local_20 = (byte *)0x0;
      bVar6 = 0;
      puVar3 = param_3;
      do {
        puVar4 = (uint *)((long)puVar3 + 1);
        uVar2 = *puVar3;
        bVar1 = bVar6 & 0x3f;
        bVar6 = bVar6 + 7;
        local_20 = (byte *)((ulong)local_20 | (ulong)((byte)uVar2 & 0x7f) << bVar1);
        puVar3 = puVar4;
      } while ((char)(byte)uVar2 < '\0');
      break;
    case 2:
      local_20 = (byte *)(ulong)(ushort)*param_3;
      puVar4 = (uint *)((long)param_3 + 2);
      break;
    case 3:
      local_20 = (byte *)(ulong)*param_3;
      puVar4 = param_3 + 1;
      break;
    default:
                    /* WARNING: Subroutine does not return */
      abort();
    case 9:
      puVar4 = (uint *)read_sleb128(param_3,&local_20);
      break;
    case 10:
      local_20 = (byte *)(long)(short)(ushort)*param_3;
      puVar4 = (uint *)((long)param_3 + 2);
      break;
    case 0xb:
      local_20 = (byte *)(long)(int)*param_3;
      puVar4 = param_3 + 1;
    }
    if (local_20 != (byte *)0x0) {
      if ((param_1 & 0x70) != 0x10) {
        param_3 = param_2;
      }
      local_20 = local_20 + (long)param_3;
      if ((char)param_1 < '\0') {
        local_20 = *(byte **)local_20;
      }
    }
    *param_4 = local_20;
    return puVar4;
  }
  puVar5 = (undefined8 *)((ulong)((long)param_3 + 7U) & 0xfffffffffffffff8);
  *param_4 = *puVar5;
  return (uint *)(puVar5 + 1);
}


// Function: get_cie_encoding

byte get_cie_encoding(long param_1)

{
  byte bVar1;
  size_t sVar2;
  byte *pbVar3;
  byte *pbVar4;
  char cVar5;
  char *pcVar6;
  char *pcVar7;
  undefined1 auStack_28 [8];
  undefined1 local_20 [16];
  
  sVar2 = strlen((char *)(param_1 + 9));
  pcVar6 = (char *)(param_1 + 10 + sVar2);
  if (3 < *(byte *)(param_1 + 8)) {
    if (*pcVar6 != '\b') {
      return 0xff;
    }
    if (pcVar6[1] != '\0') {
      return 0xff;
    }
    pcVar6 = pcVar6 + 2;
  }
  if (*(char *)(param_1 + 9) != 'z') {
    return 0;
  }
  do {
    pcVar7 = pcVar6 + 1;
    cVar5 = *pcVar6;
    pcVar6 = pcVar7;
  } while (cVar5 < '\0');
  pbVar3 = (byte *)read_sleb128(pcVar7,local_20);
  if (*(char *)(param_1 + 8) == '\x01') {
    pbVar4 = pbVar3 + 1;
  }
  else {
    do {
      pbVar4 = pbVar3 + 1;
      bVar1 = *pbVar3;
      pbVar3 = pbVar4;
    } while ((char)bVar1 < '\0');
  }
  pcVar6 = (char *)(param_1 + 10);
  do {
    pbVar3 = pbVar4 + 1;
    bVar1 = *pbVar4;
    pbVar4 = pbVar3;
  } while ((char)bVar1 < '\0');
  cVar5 = *(char *)(param_1 + 10);
  while (cVar5 != 'R') {
    while (cVar5 != 'P') {
      if (cVar5 != 'L') {
        return 0;
      }
      pcVar6 = pcVar6 + 1;
      cVar5 = *pcVar6;
      pbVar3 = pbVar3 + 1;
      if (cVar5 == 'R') goto LAB_00110380;
    }
    pcVar6 = pcVar6 + 1;
    pbVar3 = (byte *)read_encoded_value_with_base(*pbVar3 & 0x7f,0,pbVar3 + 1,auStack_28);
    cVar5 = *pcVar6;
  }
LAB_00110380:
  return *pbVar3;
}


// Function: base_from_object.isra.3

undefined8 base_from_object_isra_3(byte param_1,undefined8 *param_2,undefined8 *param_3)

{
  if (param_1 != 0xff) {
    param_1 = param_1 & 0x70;
    if (param_1 == 0x20) {
      return *param_2;
    }
    if (param_1 < 0x21) {
      if ((param_1 != 0) && (param_1 != 0x10)) goto LAB_001103f3;
    }
    else {
      if (param_1 == 0x30) {
        return *param_3;
      }
      if (param_1 != 0x50) {
LAB_001103f3:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
  }
  return 0;
}


// Function: fde_single_encoding_compare

int fde_single_encoding_compare(long param_1,long param_2,long param_3)

{
  undefined1 uVar1;
  int iVar2;
  undefined8 uVar3;
  ulong local_38;
  ulong local_30;
  
  uVar1 = (undefined1)(*(ushort *)(param_1 + 0x20) >> 3);
  uVar3 = base_from_object_isra_3(uVar1,param_1 + 8,param_1 + 0x10);
  read_encoded_value_with_base(uVar1,uVar3,param_2 + 8,&local_38);
  read_encoded_value_with_base((char)(*(ushort *)(param_1 + 0x20) >> 3),uVar3,param_3 + 8,&local_30)
  ;
  iVar2 = 1;
  if (local_38 <= local_30) {
    iVar2 = -(uint)(local_38 < local_30);
  }
  return iVar2;
}


// Function: linear_search_fdes

uint * linear_search_fdes(long param_1,uint *param_2,long param_3)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  ulong local_48;
  ulong local_40 [2];
  
  lVar8 = 0;
  bVar1 = (byte)(*(ushort *)(param_1 + 0x20) >> 3);
  uVar2 = (uint)bVar1;
  uVar4 = base_from_object_isra_3(bVar1,param_1 + 8,param_1 + 0x10);
  if (*param_2 != 0) {
    do {
      if (param_2[1] != 0) {
        if (((*(byte *)(param_1 + 0x20) & 4) != 0) &&
           (lVar7 = (long)param_2 + (4 - (long)(int)param_2[1]), lVar8 != lVar7)) {
          uVar2 = get_cie_encoding(lVar7);
          uVar4 = base_from_object_isra_3((char)uVar2,param_1 + 8,param_1 + 0x10);
          lVar8 = lVar7;
        }
        if (uVar2 == 0) {
          local_48 = *(ulong *)(param_2 + 2);
          local_40[0] = *(ulong *)(param_2 + 4);
          if ((local_48 != 0) && (param_3 - local_48 < local_40[0])) {
            return param_2;
          }
        }
        else {
          uVar5 = read_encoded_value_with_base(uVar2 & 0xff,uVar4,param_2 + 2,&local_48);
          read_encoded_value_with_base(uVar2 & 0xf,0,uVar5,local_40);
          uVar3 = size_of_encoded_value(uVar2 & 0xff);
          uVar6 = 0xffffffffffffffff;
          if (uVar3 < 8) {
            uVar6 = (1L << ((char)uVar3 * '\b' & 0x3fU)) - 1;
          }
          if (((uVar6 & local_48) != 0) && (param_3 - local_48 < local_40[0])) {
            return param_2;
          }
        }
      }
      param_2 = (uint *)((long)param_2 + (ulong)*param_2 + 4);
    } while (*param_2 != 0);
  }
  return (uint *)0x0;
}


// Function: fde_mixed_encoding_compare

int fde_mixed_encoding_compare(long param_1,long param_2,long param_3)

{
  undefined1 uVar1;
  int iVar2;
  undefined8 uVar3;
  ulong local_38;
  ulong local_30;
  
  uVar1 = get_cie_encoding((param_2 + 4) - (long)*(int *)(param_2 + 4));
  uVar3 = base_from_object_isra_3(uVar1,param_1 + 8,param_1 + 0x10);
  read_encoded_value_with_base(uVar1,uVar3,param_2 + 8,&local_38);
  uVar1 = get_cie_encoding((param_3 + 4) - (long)*(int *)(param_3 + 4));
  uVar3 = base_from_object_isra_3(uVar1,param_1 + 8,param_1 + 0x10);
  read_encoded_value_with_base(uVar1,uVar3,param_3 + 8,&local_30);
  iVar2 = 1;
  if (local_38 <= local_30) {
    iVar2 = -(uint)(local_38 < local_30);
  }
  return iVar2;
}


// Function: classify_object_over_fdes

long classify_object_over_fdes(ulong *param_1,uint *param_2)

{
  ushort uVar1;
  uint uVar2;
  undefined8 uVar3;
  long lVar4;
  long lVar5;
  uint uVar6;
  ulong uVar7;
  long local_50;
  ulong local_40 [2];
  
  if (*param_2 == 0) {
    local_50 = 0;
  }
  else {
    uVar3 = 0;
    uVar2 = 0;
    local_50 = 0;
    lVar4 = 0;
    do {
      lVar5 = lVar4;
      if (param_2[1] != 0) {
        uVar6 = uVar2 & 0xff;
        lVar5 = (long)param_2 + (4 - (long)(int)param_2[1]);
        if (lVar4 != lVar5) {
          uVar2 = get_cie_encoding(lVar5);
          if (uVar2 == 0xff) {
            return -1;
          }
          uVar6 = uVar2 & 0xff;
          uVar3 = base_from_object_isra_3(uVar6,param_1 + 1,param_1 + 2);
          uVar1 = (ushort)param_1[4];
          if ((uVar1 & 0x7f8) == 0x7f8) {
            *(ushort *)(param_1 + 4) = uVar1 & 0xf807 | (ushort)((uVar2 & 0xff) << 3);
          }
          else if (uVar2 != (byte)(uVar1 >> 3)) {
            *(byte *)(param_1 + 4) = (byte)param_1[4] | 4;
          }
        }
        read_encoded_value_with_base(uVar6,uVar3,param_2 + 2,local_40);
        uVar6 = size_of_encoded_value(uVar6);
        uVar7 = 0xffffffffffffffff;
        if (uVar6 < 8) {
          uVar7 = (1L << ((char)uVar6 * '\b' & 0x3fU)) - 1;
        }
        if (((uVar7 & local_40[0]) != 0) && (local_50 = local_50 + 1, local_40[0] < *param_1)) {
          *param_1 = local_40[0];
        }
      }
      param_2 = (uint *)((long)param_2 + (ulong)*param_2 + 4);
      lVar4 = lVar5;
    } while (*param_2 != 0);
  }
  return local_50;
}


// Function: add_fdes

void add_fdes(long param_1,long *param_2,uint *param_3)

{
  long lVar1;
  uint uVar2;
  uint uVar3;
  undefined8 uVar4;
  ulong uVar5;
  long lVar6;
  long lVar7;
  ulong local_40 [2];
  
  lVar7 = 0;
  uVar2 = (uint)(byte)(*(ushort *)(param_1 + 0x20) >> 3);
  uVar4 = base_from_object_isra_3(uVar2,param_1 + 8,param_1 + 0x10);
  uVar3 = *param_3;
  do {
    while( true ) {
      if (uVar3 == 0) {
        return;
      }
      if (param_3[1] != 0) break;
LAB_00110921:
      param_3 = (uint *)((long)param_3 + (ulong)*param_3 + 4);
      uVar3 = *param_3;
    }
    if (((*(byte *)(param_1 + 0x20) & 4) != 0) &&
       (lVar6 = (long)param_3 + (4 - (long)(int)param_3[1]), lVar7 != lVar6)) {
      uVar2 = get_cie_encoding(lVar6);
      uVar4 = base_from_object_isra_3((char)uVar2,param_1 + 8,param_1 + 0x10);
      lVar7 = lVar6;
    }
    if (uVar2 == 0) {
      if (*(long *)(param_3 + 2) != 0) goto LAB_00110907;
      goto LAB_00110921;
    }
    read_encoded_value_with_base(uVar2 & 0xff,uVar4,param_3 + 2,local_40);
    uVar3 = size_of_encoded_value(uVar2 & 0xff);
    uVar5 = 0xffffffffffffffff;
    if (uVar3 < 8) {
      uVar5 = (1L << ((char)uVar3 * '\b' & 0x3fU)) - 1;
    }
    if ((local_40[0] & uVar5) != 0) {
LAB_00110907:
      lVar6 = *param_2;
      if (lVar6 != 0) {
        lVar1 = *(long *)(lVar6 + 8);
        *(long *)(lVar6 + 8) = lVar1 + 1;
        *(uint **)(lVar6 + 0x10 + lVar1 * 8) = param_3;
      }
      goto LAB_00110921;
    }
    param_3 = (uint *)((long)param_3 + (ulong)*param_3 + 4);
    uVar3 = *param_3;
  } while( true );
}


// Function: search_object

long search_object(ulong *param_1,ulong param_2)

{
  size_t __size;
  long lVar1;
  ulong uVar2;
  void *pvVar3;
  byte bVar4;
  undefined1 uVar5;
  ushort uVar6;
  uint uVar7;
  int iVar8;
  long lVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  long *plVar15;
  code *pcVar16;
  ulong uVar17;
  ulong *puVar18;
  ulong *puVar19;
  ulong uVar20;
  ulong *local_80;
  ulong local_78;
  ulong *local_68;
  ulong local_50;
  ulong *local_48;
  void *local_40;
  
  bVar4 = (byte)param_1[4];
  if ((bVar4 & 1) != 0) goto LAB_00110a20;
  uVar7 = (uint)param_1[4] >> 0xb;
  local_78 = (ulong)uVar7;
  if (uVar7 == 0) {
    if ((bVar4 & 2) == 0) {
      local_78 = classify_object_over_fdes(param_1);
      if (local_78 != 0xffffffffffffffff) goto LAB_00110c98;
LAB_00110afc:
      param_1[4] = 0;
      *(undefined2 *)(param_1 + 4) = 0x7f8;
      param_1[3] = (ulong)&terminator_8131;
    }
    else {
      plVar15 = (long *)param_1[3];
      local_78 = 0;
      if (*plVar15 == 0) {
        *(uint *)(param_1 + 4) = (uint)param_1[4] & 0x7ff;
      }
      else {
        do {
          lVar9 = classify_object_over_fdes(param_1);
          if (lVar9 == -1) goto LAB_00110afc;
          plVar15 = plVar15 + 1;
          local_78 = local_78 + lVar9;
        } while (*plVar15 != 0);
LAB_00110c98:
        uVar7 = (uint)local_78 & 0x1fffff;
        if (local_78 == uVar7) {
          *(uint *)(param_1 + 4) = (uint)param_1[4] & 0x7ff | uVar7 << 0xb;
        }
        else {
          *(uint *)(param_1 + 4) = (uint)param_1[4] & 0x7ff;
        }
        if (local_78 != 0) goto LAB_00110cc2;
      }
    }
  }
  else {
LAB_00110cc2:
    __size = local_78 * 8 + 0x10;
    local_68 = malloc(__size);
    local_48 = local_68;
    if (local_68 != (ulong *)0x0) {
      local_68[1] = 0;
      local_40 = malloc(__size);
      if (local_40 != (void *)0x0) {
        *(undefined8 *)((long)local_40 + 8) = 0;
      }
      if ((param_1[4] & 2) == 0) {
        add_fdes(param_1,&local_48,param_1[3]);
LAB_00110d49:
        local_68 = local_48;
        if (local_48 != (ulong *)0x0) goto LAB_00110d5b;
      }
      else {
        plVar15 = (long *)param_1[3];
        if (*plVar15 != 0) {
          do {
            plVar15 = plVar15 + 1;
            add_fdes(param_1);
          } while (*plVar15 != 0);
          goto LAB_00110d49;
        }
LAB_00110d5b:
        if (local_78 != local_68[1]) goto LAB_00111132;
      }
      pvVar3 = local_40;
      pcVar16 = fde_mixed_encoding_compare;
      if (((param_1[4] & 4) == 0) && (pcVar16 = fde_unencoded_compare, (param_1[4] & 0x7f8) != 0)) {
        pcVar16 = fde_single_encoding_compare;
      }
      if (local_40 == (void *)0x0) {
        frame_heapsort(param_1);
      }
      else {
        uVar17 = local_68[1];
        if (uVar17 == 0) {
          lVar9 = 0;
          uVar13 = 0;
          puVar19 = local_68;
        }
        else {
          puVar19 = &marker_8025;
          local_80 = (ulong *)0x0;
          puVar18 = local_68 + 2;
LAB_00110de0:
          uVar13 = (long)local_80 + 1;
          *(ulong **)((long)pvVar3 + (long)local_80 * 8 + 0x10) = puVar19;
          if (uVar13 != uVar17) {
            puVar19 = puVar18;
            local_80 = (ulong *)uVar13;
            if (puVar18 != &marker_8025) {
              do {
                iVar8 = (*pcVar16)(param_1,puVar18[1],*puVar19);
                if (-1 < iVar8) {
                  puVar18 = puVar18 + 1;
                  goto LAB_00110de0;
                }
                uVar13 = (long)puVar19 - (long)(local_68 + 2) & 0xfffffffffffffff8;
                puVar19 = *(ulong **)((long)pvVar3 + uVar13 + 0x10);
                *(undefined8 *)((long)pvVar3 + uVar13 + 0x10) = 0;
              } while (puVar19 != &marker_8025);
            }
            puVar19 = &marker_8025;
            puVar18 = puVar18 + 1;
            goto LAB_00110de0;
          }
          lVar9 = 0;
          uVar13 = 0;
          uVar12 = 0;
          do {
            if (*(long *)((long)pvVar3 + uVar12 * 8 + 0x10) == 0) {
              *(ulong *)((long)pvVar3 + lVar9 * 8 + 0x10) = local_68[uVar12 + 2];
              lVar9 = lVar9 + 1;
            }
            else {
              local_68[uVar13 + 2] = local_68[uVar12 + 2];
              uVar13 = uVar13 + 1;
            }
            uVar12 = uVar12 + 1;
            puVar19 = local_48;
          } while (uVar12 != uVar17);
        }
        local_68[1] = uVar13;
        *(long *)((long)pvVar3 + 8) = lVar9;
        if (local_78 != *(long *)((long)local_40 + 8) + puVar19[1]) {
LAB_00111132:
                    /* WARNING: Subroutine does not return */
          abort();
        }
        frame_heapsort(param_1);
        pvVar3 = local_40;
        puVar19 = local_48;
        local_78 = *(long *)((long)local_40 + 8);
        if (local_78 != 0) {
          local_80 = local_48 + local_78;
          uVar17 = local_48[1];
          do {
            lVar9 = local_78 + -1;
            uVar13 = *(ulong *)((long)pvVar3 + lVar9 * 8 + 0x10);
            while (uVar17 != 0) {
              iVar8 = (*pcVar16)(param_1,puVar19[uVar17 + 1],uVar13);
              if (iVar8 < 1) goto LAB_00111055;
              local_80[uVar17 + 1] = puVar19[uVar17 + 1];
              uVar17 = uVar17 - 1;
            }
            uVar17 = 0;
LAB_00111055:
            local_80 = local_80 + -1;
            puVar19[local_78 + 1 + uVar17] = uVar13;
            local_78 = lVar9;
          } while (lVar9 != 0);
          puVar19[1] = puVar19[1] + *(long *)((long)pvVar3 + 8);
        }
        free(local_40);
      }
      *local_48 = param_1[3];
      param_1[3] = (ulong)local_48;
      *(byte *)(param_1 + 4) = (byte)param_1[4] | 1;
    }
  }
  if (param_2 < *param_1) {
    return 0;
  }
  bVar4 = (byte)param_1[4];
  if ((bVar4 & 1) == 0) {
    if ((bVar4 & 2) == 0) {
      lVar9 = linear_search_fdes(param_1,param_1[3],param_2);
      return lVar9;
    }
    plVar15 = (long *)param_1[3];
    lVar9 = *plVar15;
    while( true ) {
      if (lVar9 == 0) {
        return 0;
      }
      lVar9 = linear_search_fdes(param_1,lVar9,param_2);
      if (lVar9 != 0) break;
      plVar15 = plVar15 + 1;
      lVar9 = *plVar15;
    }
    return lVar9;
  }
LAB_00110a20:
  if ((bVar4 & 4) == 0) {
    if (((ushort)param_1[4] & 0x7f8) == 0) {
      uVar13 = param_1[3];
      uVar12 = *(ulong *)(uVar13 + 8);
      uVar17 = 0;
      while (uVar17 < uVar12) {
        uVar14 = uVar12 + uVar17 >> 1;
        lVar9 = *(long *)(uVar13 + 0x10 + uVar14 * 8);
        lVar1 = *(long *)(lVar9 + 0x10);
        uVar20 = *(ulong *)(lVar9 + 8);
        while (uVar2 = uVar14, param_2 < uVar20) {
          if (uVar2 <= uVar17) {
            return 0;
          }
          uVar14 = uVar2 + uVar17 >> 1;
          lVar9 = *(long *)(uVar13 + 0x10 + uVar14 * 8);
          lVar1 = *(long *)(lVar9 + 0x10);
          uVar12 = uVar2;
          uVar20 = *(ulong *)(lVar9 + 8);
        }
        if (param_2 < uVar20 + lVar1) {
          return lVar9;
        }
        uVar17 = uVar2 + 1;
      }
    }
    else {
      uVar17 = param_1[3];
      uVar6 = (ushort)param_1[4] >> 3;
      uVar5 = (undefined1)uVar6;
      uVar10 = base_from_object_isra_3(uVar5,param_1 + 1,param_1 + 2);
      uVar13 = *(ulong *)(uVar17 + 8);
      if (uVar13 != 0) {
        uVar12 = 0;
        do {
          uVar20 = uVar12 + uVar13 >> 1;
          lVar9 = *(long *)(uVar17 + 0x10 + uVar20 * 8);
          uVar11 = read_encoded_value_with_base(uVar5,uVar10,lVar9 + 8,&local_50);
          read_encoded_value_with_base(uVar6 & 0xf,0,uVar11,&local_48);
          if (local_50 <= param_2) {
            if (param_2 < local_50 + (long)local_48) {
              return lVar9;
            }
            uVar12 = uVar20 + 1;
            uVar20 = uVar13;
          }
          uVar13 = uVar20;
        } while (uVar12 < uVar20);
      }
    }
  }
  else {
    uVar17 = param_1[3];
    uVar13 = *(ulong *)(uVar17 + 8);
    if (uVar13 != 0) {
      uVar12 = 0;
      do {
        uVar20 = uVar13 + uVar12 >> 1;
        lVar9 = *(long *)(uVar17 + 0x10 + uVar20 * 8);
        bVar4 = get_cie_encoding((lVar9 + 4) - (long)*(int *)(lVar9 + 4));
        uVar10 = base_from_object_isra_3(bVar4,param_1 + 1,param_1 + 2);
        uVar10 = read_encoded_value_with_base(bVar4,uVar10,lVar9 + 8,&local_50);
        read_encoded_value_with_base(bVar4 & 0xf,0,uVar10,&local_48);
        if (local_50 <= param_2) {
          if (param_2 < local_50 + (long)local_48) {
            return lVar9;
          }
          uVar12 = uVar20 + 1;
          uVar20 = uVar13;
        }
        uVar13 = uVar20;
      } while (uVar12 < uVar20);
    }
  }
  return 0;
}


// Function: base_from_cb_data.isra.4

undefined8 base_from_cb_data_isra_4(byte param_1,undefined8 *param_2,undefined8 *param_3)

{
  if (param_1 != 0xff) {
    param_1 = param_1 & 0x70;
    if (param_1 == 0x20) {
      return *param_2;
    }
    if (param_1 < 0x21) {
      if ((param_1 != 0) && (param_1 != 0x10)) goto LAB_00111173;
    }
    else {
      if (param_1 == 0x30) {
        return *param_3;
      }
      if (param_1 != 0x50) {
LAB_00111173:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
  }
  return 0;
}


// Function: _Unwind_IteratePhdrCallback

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 _Unwind_IteratePhdrCallback(ulong *param_1,ulong param_2,ulong *param_3)

{
  char cVar1;
  int iVar2;
  bool bVar3;
  ulong *puVar4;
  ulong *puVar5;
  undefined1 uVar6;
  byte bVar7;
  uint uVar8;
  undefined8 uVar9;
  ulong uVar10;
  undefined8 uVar11;
  int *piVar12;
  long lVar13;
  undefined8 *puVar14;
  ulong uVar15;
  ulong uVar16;
  char *pcVar17;
  int *piVar18;
  int *piVar19;
  int *piVar20;
  ulong uVar21;
  char *pcVar22;
  ulong *puVar23;
  ulong *puVar24;
  ulong *local_80;
  undefined8 local_78;
  ulong local_70;
  long local_68;
  ulong local_60;
  ulong local_58;
  undefined8 local_50;
  undefined8 local_48;
  
  puVar24 = frame_hdr_cache_head;
  piVar12 = (int *)param_1[2];
  uVar10 = *param_1;
  if (((int)param_3[5] == 0) || (param_2 < 0x30)) {
    if (param_2 < 0x1a) {
      return 0xffffffff;
    }
  }
  else {
    if ((param_1[4] != adds_8287) || (param_1[5] != subs_8288)) {
      puVar14 = &DAT_00315430;
      adds_8287 = param_1[4];
      subs_8288 = param_1[5];
      do {
        puVar14[-6] = 0;
        puVar14[-5] = 0;
        puVar14[-1] = puVar14;
        puVar14 = puVar14 + 6;
      } while (puVar14 != &unseen_objects);
      _DAT_00315578 = 0;
      puVar23 = (ulong *)0x0;
      *(undefined4 *)(param_3 + 5) = 0;
      local_80 = (ulong *)0x0;
      frame_hdr_cache_head = &frame_hdr_cache;
      goto LAB_001111ef;
    }
    if (frame_hdr_cache_head != (ulong *)0x0) {
      puVar4 = (ulong *)0x0;
      puVar5 = frame_hdr_cache_head;
      do {
        puVar23 = puVar5;
        local_80 = puVar4;
        if ((*puVar23 <= *param_3) && (*param_3 < puVar23[1])) {
          uVar10 = puVar23[2];
          piVar19 = (int *)puVar23[3];
          if (frame_hdr_cache_head != puVar23) {
            frame_hdr_cache_head = puVar23;
            local_80[5] = puVar23[5];
            puVar23[5] = (ulong)puVar24;
          }
          goto LAB_0011128f;
        }
      } while ((puVar23[1] != 0 || *puVar23 != 0) &&
              (puVar4 = puVar23, puVar5 = (ulong *)puVar23[5], (ulong *)puVar23[5] != (ulong *)0x0))
      ;
      goto LAB_001111ef;
    }
  }
  puVar23 = (ulong *)0x0;
  local_80 = (ulong *)0x0;
LAB_001111ef:
  lVar13 = (ulong)(ushort)param_1[3] - 1;
  if (lVar13 == -1) {
    return 0;
  }
  uVar15 = 0;
  uVar16 = 0;
  bVar3 = false;
  piVar20 = (int *)0x0;
  piVar18 = (int *)0x0;
LAB_00111243:
  do {
    iVar2 = *piVar12;
    piVar19 = piVar18;
    if (iVar2 == 1) {
      uVar21 = uVar10 + *(long *)(piVar12 + 4);
      if (uVar21 <= *param_3) {
        if (*param_3 < uVar21 + *(long *)(piVar12 + 10)) {
          bVar3 = true;
          uVar16 = uVar21;
          uVar15 = uVar21 + *(long *)(piVar12 + 10);
        }
        lVar13 = lVar13 + -1;
        piVar12 = piVar12 + 0xe;
        if (lVar13 == -1) break;
        goto LAB_00111243;
      }
    }
    else {
      piVar19 = piVar12;
      if ((iVar2 != 0x6474e550) && (piVar19 = piVar18, iVar2 == 2)) {
        piVar20 = piVar12;
      }
    }
    lVar13 = lVar13 + -1;
    piVar12 = piVar12 + 0xe;
    piVar18 = piVar19;
  } while (lVar13 != -1);
  if (!bVar3) {
    return 0;
  }
  if (0x2f < param_2) {
    puVar24 = frame_hdr_cache_head;
    if ((local_80 != (ulong *)0x0) && (puVar23 != (ulong *)0x0)) {
      local_80[5] = puVar23[5];
      puVar24 = puVar23;
      puVar23[5] = (ulong)frame_hdr_cache_head;
      frame_hdr_cache_head = puVar24;
      puVar24 = puVar23;
    }
    puVar24[2] = uVar10;
    puVar24[3] = (ulong)piVar19;
    puVar24[4] = (ulong)piVar20;
    *puVar24 = uVar16;
    puVar24[1] = uVar15;
  }
LAB_0011128f:
  if (piVar19 == (int *)0x0) {
    return 0;
  }
  pcVar17 = (char *)(uVar10 + *(long *)(piVar19 + 4));
  if (*pcVar17 != '\x01') {
    return 1;
  }
  cVar1 = pcVar17[1];
  puVar24 = param_3 + 1;
  puVar23 = param_3 + 2;
  uVar9 = base_from_cb_data_isra_4(cVar1,puVar24,puVar23);
  uVar9 = read_encoded_value_with_base(cVar1,uVar9,pcVar17 + 4,&local_78);
  cVar1 = pcVar17[2];
  if ((cVar1 != -1) && (pcVar17[3] == ';')) {
    uVar11 = base_from_cb_data_isra_4(cVar1,puVar24,puVar23);
    piVar12 = (int *)read_encoded_value_with_base(cVar1,uVar11,uVar9,&local_70);
    if (local_70 == 0) {
      return 1;
    }
    if (((ulong)piVar12 & 3) == 0) {
      pcVar22 = (char *)*param_3;
      if (pcVar22 < pcVar17 + *piVar12) {
        return 1;
      }
      local_70 = local_70 - 1;
      piVar19 = piVar12 + local_70 * 2;
      if (pcVar17 + *piVar19 <= pcVar22) {
LAB_001115ed:
        pcVar22 = pcVar17 + piVar19[1];
        bVar7 = get_cie_encoding(pcVar22 + (4 - (long)*(int *)(pcVar22 + 4)));
        uVar8 = size_of_encoded_value(bVar7);
        read_encoded_value_with_base(bVar7 & 0xf,0,pcVar22 + (ulong)uVar8 + 8,&local_68);
        iVar2 = *piVar19;
        if ((char *)*param_3 < pcVar17 + iVar2 + local_68) {
          param_3[4] = (ulong)pcVar22;
        }
        param_3[3] = (ulong)(pcVar17 + iVar2);
        return 1;
      }
      if (local_70 != 0) {
        uVar10 = 0;
        do {
          uVar16 = local_70 + uVar10 >> 1;
          piVar19 = piVar12 + uVar16 * 2;
          uVar15 = uVar10;
          if ((pcVar17 + *piVar19 <= pcVar22) &&
             (lVar13 = uVar16 * 2, uVar15 = uVar16 + 1, uVar16 = local_70,
             pcVar22 < pcVar17 + piVar12[lVar13 + 2])) {
            if (uVar10 < local_70) goto LAB_001115ed;
            break;
          }
          local_70 = uVar16;
          uVar10 = uVar15;
        } while (uVar15 < uVar16);
      }
                    /* WARNING: Subroutine does not return */
      abort();
    }
  }
  local_60 = param_3[1];
  local_68 = 0;
  local_48 = 4;
  local_58 = param_3[2];
  local_50 = local_78;
  uVar10 = linear_search_fdes(&local_68,local_78,*param_3);
  param_3[4] = uVar10;
  if (uVar10 != 0) {
    uVar6 = get_cie_encoding((uVar10 + 4) - (long)*(int *)(uVar10 + 4));
    uVar9 = base_from_cb_data_isra_4(uVar6,puVar24,puVar23);
    read_encoded_value_with_base(uVar6,uVar9,param_3[4] + 8,&local_70);
    param_3[3] = local_70;
  }
  return 1;
}


// Function: __register_frame_info_bases

void __register_frame_info_bases
               (int *param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  bool bVar2;
  
  if ((param_1 != (int *)0x0) && (*param_1 != 0)) {
    bVar2 = PTR___pthread_key_create_003151e0 != (undefined *)0x0;
    param_2[4] = 0;
    *param_2 = 0xffffffffffffffff;
    param_2[1] = param_3;
    param_2[2] = param_4;
    param_2[3] = param_1;
    *(undefined2 *)(param_2 + 4) = 0x7f8;
    if (bVar2) {
      pthread_mutex_lock((pthread_mutex_t *)object_mutex);
      puVar1 = param_2;
      param_2[5] = unseen_objects;
      unseen_objects = puVar1;
      pthread_mutex_unlock((pthread_mutex_t *)object_mutex);
      return;
    }
    puVar1 = param_2;
    param_2[5] = unseen_objects;
    unseen_objects = puVar1;
  }
  return;
}


// Function: __register_frame_info

void __register_frame_info(undefined8 param_1,undefined8 param_2)

{
  __register_frame_info_bases(param_1,param_2,0,0);
  return;
}


// Function: __register_frame

void __register_frame(int *param_1)

{
  void *pvVar1;
  
  if (*param_1 == 0) {
    return;
  }
  pvVar1 = malloc(0x30);
  __register_frame_info(param_1,pvVar1);
  return;
}


// Function: __register_frame_info_table_bases

void __register_frame_info_table_bases
               (undefined8 param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 *puVar1;
  bool bVar2;
  
  param_2[4] = 0;
  *(undefined1 *)(param_2 + 4) = 2;
  *(ushort *)(param_2 + 4) = *(ushort *)(param_2 + 4) | 0x7f8;
  bVar2 = PTR___pthread_key_create_003151e0 != (undefined *)0x0;
  *param_2 = 0xffffffffffffffff;
  param_2[1] = param_3;
  param_2[2] = param_4;
  param_2[3] = param_1;
  if (bVar2) {
    pthread_mutex_lock((pthread_mutex_t *)object_mutex);
    puVar1 = param_2;
    param_2[5] = unseen_objects;
    unseen_objects = puVar1;
    pthread_mutex_unlock((pthread_mutex_t *)object_mutex);
    return;
  }
  puVar1 = param_2;
  param_2[5] = unseen_objects;
  unseen_objects = puVar1;
  return;
}


// Function: __register_frame_info_table

void __register_frame_info_table(undefined8 param_1,undefined8 param_2)

{
  __register_frame_info_table_bases(param_1,param_2,0,0);
  return;
}


// Function: __register_frame_table

void __register_frame_table(undefined8 param_1)

{
  void *pvVar1;
  
  pvVar1 = malloc(0x30);
  __register_frame_info_table(param_1,pvVar1);
  return;
}


// Function: __deregister_frame_info_bases

long __deregister_frame_info_bases(int *param_1)

{
  undefined *puVar1;
  long lVar2;
  undefined8 *puVar3;
  long lVar4;
  
  puVar1 = PTR___pthread_key_create_003151e0;
  if ((param_1 == (int *)0x0) || (*param_1 == 0)) {
    return 0;
  }
  if (PTR___pthread_key_create_003151e0 != (undefined *)0x0) {
    pthread_mutex_lock((pthread_mutex_t *)object_mutex);
  }
  if (unseen_objects == 0) {
LAB_00111832:
    lVar4 = seen_objects;
    if (seen_objects != 0) {
      puVar3 = &seen_objects;
      do {
        if ((*(byte *)(lVar4 + 0x20) & 1) == 0) {
          if (*(int **)(lVar4 + 0x18) == param_1) goto LAB_00111872;
        }
        else if ((int *)**(undefined8 **)(lVar4 + 0x18) == param_1) {
          *puVar3 = *(undefined8 *)(lVar4 + 0x28);
          free(*(void **)(lVar4 + 0x18));
          break;
        }
        puVar3 = (undefined8 *)(lVar4 + 0x28);
        lVar4 = *(long *)(lVar4 + 0x28);
      } while (lVar4 != 0);
    }
  }
  else {
    lVar4 = unseen_objects;
    if (*(int **)(unseen_objects + 0x18) == param_1) {
      puVar3 = &unseen_objects;
    }
    else {
      do {
        lVar2 = lVar4;
        lVar4 = *(long *)(lVar2 + 0x28);
        if (lVar4 == 0) goto LAB_00111832;
      } while (*(int **)(lVar4 + 0x18) != param_1);
      puVar3 = (undefined8 *)(lVar2 + 0x28);
    }
LAB_00111872:
    *puVar3 = *(undefined8 *)(lVar4 + 0x28);
  }
  if (puVar1 != (undefined *)0x0) {
    pthread_mutex_unlock((pthread_mutex_t *)object_mutex);
  }
  if (lVar4 == 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return lVar4;
}


// Function: __deregister_frame

void __deregister_frame(int *param_1)

{
  void *__ptr;
  
  if (*param_1 == 0) {
    return;
  }
  __ptr = (void *)__deregister_frame_info();
  free(__ptr);
  return;
}


// Function: _Unwind_Find_FDE

long _Unwind_Find_FDE(ulong param_1,ulong *param_2)

{
  undefined *puVar1;
  undefined1 uVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  ulong *puVar6;
  ulong *puVar7;
  ulong *puVar8;
  ulong local_58;
  ulong local_50;
  ulong local_48;
  ulong local_40;
  long local_38;
  undefined4 local_30;
  
  puVar1 = PTR___pthread_key_create_003151e0;
  puVar7 = seen_objects;
  if (PTR___pthread_key_create_003151e0 != (undefined *)0x0) {
    pthread_mutex_lock((pthread_mutex_t *)object_mutex);
    puVar7 = seen_objects;
  }
  for (; puVar7 != (ulong *)0x0; puVar7 = (ulong *)puVar7[5]) {
    if (*puVar7 <= param_1) {
      lVar5 = search_object(puVar7,param_1);
      if (lVar5 != 0) goto LAB_00111999;
      break;
    }
  }
  do {
    puVar7 = unseen_objects;
    if (unseen_objects == (ulong *)0x0) {
      lVar5 = 0;
      break;
    }
    unseen_objects = (ulong *)unseen_objects[5];
    lVar5 = search_object(puVar7,param_1);
    puVar6 = seen_objects;
    if ((seen_objects == (ulong *)0x0) || (*seen_objects < *puVar7)) {
      puVar8 = (ulong *)&seen_objects;
    }
    else {
      do {
        puVar8 = puVar6 + 5;
        puVar6 = (ulong *)puVar6[5];
        if (puVar6 == (ulong *)0x0) {
          puVar7[5] = 0;
          *puVar8 = (ulong)puVar7;
          goto joined_r0x00111a8c;
        }
      } while (*puVar7 <= *puVar6);
    }
    puVar7[5] = (ulong)puVar6;
    *puVar8 = (ulong)puVar7;
joined_r0x00111a8c:
  } while (lVar5 == 0);
LAB_00111999:
  if (puVar1 != (undefined *)0x0) {
    pthread_mutex_unlock((pthread_mutex_t *)object_mutex);
  }
  if (lVar5 == 0) {
    local_50 = 0;
    local_48 = 0;
    local_40 = 0;
    local_38 = 0;
    local_30 = 1;
    local_58 = param_1;
    iVar3 = dl_iterate_phdr(_Unwind_IteratePhdrCallback,&local_58);
    if (iVar3 < 0) {
      local_38 = 0;
    }
    else if (local_38 != 0) {
      *param_2 = local_50;
      param_2[1] = local_48;
      param_2[2] = local_40;
    }
  }
  else {
    *param_2 = puVar7[1];
    param_2[1] = puVar7[2];
    uVar2 = (undefined1)((ushort)puVar7[4] >> 3);
    if ((puVar7[4] & 4) != 0) {
      uVar2 = get_cie_encoding((lVar5 + 4) - (long)*(int *)(lVar5 + 4));
    }
    uVar4 = base_from_object_isra_3(uVar2,puVar7 + 1,puVar7 + 2);
    read_encoded_value_with_base(uVar2,uVar4,lVar5 + 8,&local_58);
    param_2[2] = local_58;
    local_38 = lVar5;
  }
  return local_38;
}


// Function: base_of_encoded_value

undefined8 base_of_encoded_value(byte param_1,undefined8 param_2)

{
  byte bVar1;
  undefined8 uVar2;
  
  if (param_1 == 0xff) {
    return 0;
  }
  bVar1 = param_1 & 0x70;
  if (bVar1 == 0x20) {
    uVar2 = _Unwind_GetTextRelBase(param_2);
    return uVar2;
  }
  if (bVar1 < 0x21) {
    if ((param_1 & 0x70) == 0) {
      return 0;
    }
    if (bVar1 == 0x10) {
      return 0;
    }
  }
  else {
    if (bVar1 == 0x40) {
      uVar2 = _Unwind_GetRegionStart(param_2);
      return uVar2;
    }
    if (bVar1 == 0x50) {
      return 0;
    }
    if (bVar1 == 0x30) {
      uVar2 = _Unwind_GetDataRelBase(param_2);
      return uVar2;
    }
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: read_encoded_value_with_base

/* WARNING: Type propagation algorithm not settling */

uint * read_encoded_value_with_base(byte param_1,uint *param_2,uint *param_3,undefined8 *param_4)

{
  uint *puVar1;
  undefined8 *puVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  byte *pbVar7;
  uint *puVar2;
  
  if (param_1 != 0x50) {
    switch(param_1 & 0xf) {
    case 0:
    case 4:
    case 0xc:
      pbVar7 = *(byte **)param_3;
      puVar1 = param_3 + 2;
      break;
    case 1:
      pbVar7 = (byte *)0x0;
      bVar4 = 0;
      puVar2 = param_3;
      do {
        puVar1 = (uint *)((long)puVar2 + 1);
        uVar6 = *puVar2;
        bVar5 = bVar4 & 0x3f;
        bVar4 = bVar4 + 7;
        pbVar7 = (byte *)((ulong)pbVar7 | (ulong)((byte)uVar6 & 0x7f) << bVar5);
        puVar2 = puVar1;
      } while ((char)(byte)uVar6 < '\0');
      break;
    case 2:
      pbVar7 = (byte *)(ulong)(ushort)*param_3;
      puVar1 = (uint *)((long)param_3 + 2);
      break;
    case 3:
      pbVar7 = (byte *)(ulong)*param_3;
      puVar1 = param_3 + 1;
      break;
    default:
                    /* WARNING: Subroutine does not return */
      abort();
    case 9:
      pbVar7 = (byte *)0x0;
      uVar6 = 0;
      puVar2 = param_3;
      do {
        puVar1 = (uint *)((long)puVar2 + 1);
        bVar4 = (byte)*puVar2;
        bVar5 = (byte)uVar6;
        uVar6 = uVar6 + 7;
        pbVar7 = (byte *)((ulong)pbVar7 | (ulong)(bVar4 & 0x7f) << (bVar5 & 0x3f));
        puVar2 = puVar1;
      } while ((char)bVar4 < '\0');
      if ((uVar6 < 0x40) && ((bVar4 & 0x40) != 0)) {
        pbVar7 = (byte *)((ulong)pbVar7 | -1L << ((byte)uVar6 & 0x3f));
      }
      break;
    case 10:
      pbVar7 = (byte *)(long)(short)(ushort)*param_3;
      puVar1 = (uint *)((long)param_3 + 2);
      break;
    case 0xb:
      pbVar7 = (byte *)(long)(int)*param_3;
      puVar1 = param_3 + 1;
    }
    if (pbVar7 != (byte *)0x0) {
      if ((param_1 & 0x70) != 0x10) {
        param_3 = param_2;
      }
      pbVar7 = pbVar7 + (long)param_3;
      if ((char)param_1 < '\0') {
        pbVar7 = *(byte **)pbVar7;
      }
    }
    *param_4 = pbVar7;
    return puVar1;
  }
  puVar3 = (undefined8 *)((ulong)((long)param_3 + 7U) & 0xfffffffffffffff8);
  *param_4 = *puVar3;
  return (uint *)(puVar3 + 1);
}


// Function: __gcc_personality_v0

undefined8
__gcc_personality_v0(int param_1,uint param_2,undefined8 param_3,undefined8 param_4,long param_5)

{
  char cVar1;
  byte bVar2;
  byte bVar3;
  char *pcVar4;
  undefined8 uVar5;
  long lVar6;
  undefined8 uVar7;
  byte bVar8;
  byte *pbVar9;
  ulong uVar10;
  byte *pbVar11;
  long local_80;
  long local_78;
  long local_70;
  long local_68;
  long local_60;
  byte *local_50;
  byte *local_48;
  char local_40;
  byte local_3f;
  
  if (param_1 != 1) {
    return 3;
  }
  if (((param_2 & 2) != 0) &&
     (pcVar4 = (char *)_Unwind_GetLanguageSpecificData(param_5), pcVar4 != (char *)0x0)) {
    local_68 = 0;
    if (param_5 != 0) {
      local_68 = _Unwind_GetRegionStart(param_5);
    }
    cVar1 = *pcVar4;
    pcVar4 = pcVar4 + 1;
    lVar6 = local_68;
    if (cVar1 != -1) {
      uVar5 = base_of_encoded_value(cVar1,param_5);
      pcVar4 = (char *)read_encoded_value_with_base(cVar1,uVar5,pcVar4);
      lVar6 = local_60;
    }
    local_60 = lVar6;
    local_40 = *pcVar4;
    pbVar9 = (byte *)(pcVar4 + 1);
    if (local_40 == -1) {
      local_50 = (byte *)0x0;
    }
    else {
      uVar10 = 0;
      bVar8 = 0;
      pbVar11 = pbVar9;
      do {
        pbVar9 = pbVar11 + 1;
        bVar2 = *pbVar11;
        bVar3 = bVar8 & 0x3f;
        bVar8 = bVar8 + 7;
        uVar10 = uVar10 | (ulong)(bVar2 & 0x7f) << bVar3;
        pbVar11 = pbVar9;
      } while ((char)bVar2 < '\0');
      local_50 = pbVar9 + uVar10;
    }
    local_3f = *pbVar9;
    uVar10 = 0;
    bVar8 = 0;
    pbVar9 = pbVar9 + 1;
    do {
      pbVar11 = pbVar9 + 1;
      bVar2 = *pbVar9;
      bVar3 = bVar8 & 0x3f;
      bVar8 = bVar8 + 7;
      uVar10 = uVar10 | (ulong)(bVar2 & 0x7f) << bVar3;
      pbVar9 = pbVar11;
    } while ((char)bVar2 < '\0');
    local_48 = pbVar11 + uVar10;
    lVar6 = _Unwind_GetIP(param_5);
    if (pbVar11 < local_48) {
      do {
        bVar8 = local_3f;
        uVar5 = base_of_encoded_value(local_3f,0);
        uVar5 = read_encoded_value_with_base(bVar8,uVar5,pbVar11,&local_80);
        bVar8 = local_3f;
        uVar7 = base_of_encoded_value(local_3f,0);
        uVar5 = read_encoded_value_with_base(bVar8,uVar7,uVar5,&local_78);
        bVar8 = local_3f;
        uVar7 = base_of_encoded_value(local_3f,0);
        pbVar9 = (byte *)read_encoded_value_with_base(bVar8,uVar7,uVar5,&local_70);
        do {
          pbVar11 = pbVar9 + 1;
          bVar8 = *pbVar9;
          pbVar9 = pbVar11;
        } while ((char)bVar8 < '\0');
        if (lVar6 - 1U < (ulong)(local_80 + local_68)) {
          return 8;
        }
        if (lVar6 - 1U < (ulong)(local_80 + local_68 + local_78)) {
          if (local_70 == 0) {
            return 8;
          }
          lVar6 = local_70 + local_60;
          if (lVar6 == 0) {
            return 8;
          }
          _Unwind_SetGR(param_5,0,param_4);
          _Unwind_SetGR(param_5,1,0);
          _Unwind_SetIP(param_5,lVar6);
          return 7;
        }
      } while (pbVar11 < local_48);
    }
  }
  return 8;
}


// Function: emutls_init

void emutls_init(void)

{
  int iVar1;
  
  iVar1 = pthread_key_create(&emutls_key,emutls_destroy);
  if (iVar1 == 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: emutls_destroy

void emutls_destroy(long *param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *param_1;
  lVar2 = 0;
  if (lVar1 != 0) {
    do {
      if (param_1[lVar2 + 1] != 0) {
        free(*(void **)(param_1[lVar2 + 1] + -8));
      }
      lVar2 = lVar2 + 1;
    } while (lVar2 != lVar1);
  }
  free(param_1);
  return;
}


// Function: __emutls_get_address

void __emutls_get_address(long param_1,undefined8 param_2,undefined8 param_3)

{
  ulong uVar1;
  pthread_key_t __key;
  ulong *puVar2;
  ulong uVar3;
  undefined8 uVar4;
  ulong uVar5;
  
  if (PTR___pthread_key_create_003151e0 == (undefined *)0x0) {
    if (*(long *)(param_1 + 0x10) == 0) {
      uVar4 = emutls_alloc(param_3,0x112044);
      *(undefined8 *)(param_1 + 0x10) = uVar4;
    }
  }
  else {
    uVar3 = *(ulong *)(param_1 + 0x10);
    if (uVar3 == 0) {
      pthread_once(&once_6514,emutls_init);
      pthread_mutex_lock((pthread_mutex_t *)emutls_mutex);
      uVar3 = *(ulong *)(param_1 + 0x10);
      if (uVar3 == 0) {
        uVar3 = emutls_size + 1;
        emutls_size = uVar3;
        *(ulong *)(param_1 + 0x10) = uVar3;
      }
      pthread_mutex_unlock((pthread_mutex_t *)emutls_mutex);
    }
    puVar2 = pthread_getspecific(emutls_key);
    if (puVar2 == (ulong *)0x0) {
      puVar2 = calloc(uVar3 + 0x21,8);
      __key = emutls_key;
      if (puVar2 == (ulong *)0x0) {
LAB_00112121:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      *puVar2 = uVar3 + 0x20;
      pthread_setspecific(__key,puVar2);
    }
    else {
      uVar1 = *puVar2;
      if (uVar1 < uVar3) {
        uVar5 = uVar3 + 0x20;
        if (uVar3 <= uVar1 * 2) {
          uVar5 = uVar1 * 2;
        }
        puVar2 = realloc(puVar2,uVar5 * 8 + 8);
        if (puVar2 == (ulong *)0x0) goto LAB_00112121;
        *puVar2 = uVar5;
        memset(puVar2 + uVar1 + 1,0,(uVar5 - uVar1) * 8);
        pthread_setspecific(emutls_key,puVar2);
      }
    }
    puVar2 = puVar2 + (uVar3 - 1);
    if (puVar2[1] == 0) {
      uVar3 = emutls_alloc();
      puVar2[1] = uVar3;
    }
  }
  return;
}


// Function: __emutls_register_common

void __emutls_register_common(ulong *param_1,ulong param_2,ulong param_3,ulong param_4)

{
  if (*param_1 < param_2) {
    *param_1 = param_2;
    param_1[3] = 0;
  }
  if (param_1[1] < param_3) {
    param_1[1] = param_3;
  }
  if ((param_4 != 0) && (*param_1 == param_2)) {
    param_1[3] = param_4;
    return;
  }
  return;
}


// Function: __do_global_ctors_aux

void __do_global_ctors_aux(void)

{
  code *pcVar1;
  undefined **ppuVar2;
  
  ppuVar2 = &PTR___cpu_indicator_init_00315008;
  pcVar1 = (code *)PTR___cpu_indicator_init_00315008;
  while (pcVar1 != (code *)0xffffffffffffffff) {
    ppuVar2 = ppuVar2 + -1;
    (*pcVar1)();
    pcVar1 = (code *)*ppuVar2;
  }
  return;
}


// Function: _fini

void _fini(void)

{
  __do_global_dtors_aux();
  return;
}

