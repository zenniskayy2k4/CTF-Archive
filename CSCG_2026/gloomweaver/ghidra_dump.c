
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00105f90 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00105f90)();
  }
  return;
}


// Function: FUN_00101020

undefined8 FUN_00101020(undefined8 param_1,char *param_2)

{
  undefined8 uVar1;
  undefined *puVar2;
  undefined1 *puVar3;
  ulong uVar4;
  long lVar5;
  undefined8 unaff_RBX;
  undefined1 *puVar6;
  ulong uVar7;
  undefined8 unaff_RBP;
  int iVar8;
  undefined *puVar9;
  undefined8 unaff_R12;
  undefined8 unaff_R13;
  long in_FS_OFFSET;
  undefined1 auVar10 [16];
  
  puVar3 = (undefined1 *)register0x00000020;
  do {
    puVar6 = puVar3;
    uVar1 = *(undefined8 *)param_2;
    iVar8 = 1;
    param_2 = "usage: %s flag";
    *(undefined8 *)(puVar6 + -8) = 0x101037;
    (*(code *)PTR_errx_00105f80)(1,"usage: %s flag",uVar1);
    *(undefined8 *)(puVar6 + -8) = unaff_R13;
    *(undefined8 *)(puVar6 + -0x10) = unaff_R12;
    *(undefined8 *)(puVar6 + -0x18) = unaff_RBP;
    *(undefined8 *)(puVar6 + -0x20) = unaff_RBX;
    *(undefined8 *)(puVar6 + -0x30) = *(undefined8 *)(in_FS_OFFSET + 0x28);
    puVar3 = puVar6 + -0x88;
  } while (iVar8 != 2);
  uVar1 = *(undefined8 *)(param_2 + 8);
  *(undefined8 *)(puVar6 + -0x90) = 0x101077;
  (*(code *)PTR_pthread_attr_init_00105f88)(puVar6 + -0x68);
  *(undefined8 *)(puVar6 + -0x90) = 0x101087;
  (*(code *)PTR_pthread_attr_setdetachstate_00105f98)(puVar6 + -0x68,1);
  *(undefined8 *)(puVar6 + -0x90) = 0x1010a3;
  (*(code *)PTR_pthread_create_00105fa8)(puVar6 + -0x88,puVar6 + -0x68,FUN_00101400,FUN_00101040);
  *(undefined8 *)(puVar6 + -0x90) = 0x1010c1;
  (*(code *)PTR_pthread_create_00105fa8)(puVar6 + -0x80,puVar6 + -0x68,FUN_001014f0,FUN_00101040);
  *(undefined8 *)(puVar6 + -0x90) = 0x1010df;
  (*(code *)PTR_pthread_create_00105fa8)(puVar6 + -0x78,puVar6 + -0x68,FUN_00101660,FUN_00101040);
  *(undefined8 *)(puVar6 + -0x90) = 0x1010fd;
  (*(code *)PTR_pthread_create_00105fa8)(puVar6 + -0x70,puVar6 + -0x68,FUN_00101760,FUN_00101040);
  syscall();
  *(undefined8 *)(puVar6 + -0x90) = 0x101112;
  (*(code *)PTR_usleep_00105fc8)(500000);
  syscall();
  *(undefined8 *)(puVar6 + -0x90) = 0x101129;
  FUN_001013c0(0x40);
  *(undefined8 *)(puVar6 + -0x90) = 0x101133;
  FUN_00101350(0xf);
  *(undefined8 *)(puVar6 + -0x90) = 0x10113e;
  uVar4 = FUN_00101870(0x67,uVar1);
  *(undefined8 *)(puVar6 + -0x90) = 0x10114b;
  FUN_001013c0(0x80);
  *(undefined8 *)(puVar6 + -0x90) = 0x101155;
  FUN_00101350(0xf);
  if ((uVar4 | 0x67) == 0) {
    *(undefined8 *)(puVar6 + -0x90) = 0x10118e;
    lVar5 = FUN_001018d0(0,uVar1);
    if (lVar5 == 0) {
      puVar9 = &DAT_00104007;
      goto LAB_00101161;
    }
  }
  puVar9 = &DAT_00104004;
LAB_00101161:
  *(undefined8 *)(puVar6 + -0x90) = 0x101167;
  (*(code *)PTR_puts_00105f68)(puVar9);
  if (*(long *)(puVar6 + -0x30) == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
  *(undefined8 *)(puVar6 + -0x90) = 0x1011a2;
  auVar10 = (*(code *)PTR___stack_chk_fail_00105f70)();
  uVar1 = *(undefined8 *)(puVar6 + -0x88);
  uVar7 = (ulong)(puVar6 + -0x80) & 0xfffffffffffffff0;
  *(long *)(uVar7 - 8) = auVar10._0_8_;
  *(ulong *)(uVar7 - 0x10) = uVar7 - 8;
  puVar2 = PTR_FUN_00105fa0;
  puVar9 = PTR___libc_start_main_00105f58;
  *(undefined8 *)(uVar7 - 0x18) = 0x1011d5;
  (*(code *)puVar9)(puVar2,uVar1,puVar6 + -0x80,0,0,auVar10._8_8_);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101040

undefined8 FUN_00101040(undefined8 param_1,char *param_2)

{
  undefined8 uVar1;
  undefined *puVar2;
  ulong uVar3;
  long lVar4;
  undefined8 unaff_RBX;
  ulong uVar5;
  undefined8 unaff_RBP;
  undefined *puVar6;
  undefined8 unaff_R12;
  undefined8 unaff_R13;
  long in_FS_OFFSET;
  undefined1 auVar7 [16];
  
  while( true ) {
    *(undefined8 *)((long)register0x00000020 + -8) = unaff_R13;
    *(undefined8 *)((long)register0x00000020 + -0x10) = unaff_R12;
    *(undefined8 *)((long)register0x00000020 + -0x18) = unaff_RBP;
    *(undefined8 *)((long)register0x00000020 + -0x20) = unaff_RBX;
    *(undefined8 *)((long)register0x00000020 + -0x30) = *(undefined8 *)(in_FS_OFFSET + 0x28);
    if ((int)param_1 == 2) break;
    uVar1 = *(undefined8 *)param_2;
    param_1 = 1;
    param_2 = "usage: %s flag";
    *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101037;
    (*(code *)PTR_errx_00105f80)(1,"usage: %s flag",uVar1);
    register0x00000020 = (BADSPACEBASE *)((long)register0x00000020 + -0x88);
  }
  uVar1 = *(undefined8 *)(param_2 + 8);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101077;
  (*(code *)PTR_pthread_attr_init_00105f88)((undefined1 *)((long)register0x00000020 + -0x68));
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101087;
  (*(code *)PTR_pthread_attr_setdetachstate_00105f98)
            ((undefined1 *)((long)register0x00000020 + -0x68),1);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x1010a3;
  (*(code *)PTR_pthread_create_00105fa8)
            ((undefined1 *)((long)register0x00000020 + -0x88),
             (undefined1 *)((long)register0x00000020 + -0x68),FUN_00101400,FUN_00101040);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x1010c1;
  (*(code *)PTR_pthread_create_00105fa8)
            ((undefined1 *)((long)register0x00000020 + -0x80),
             (undefined1 *)((long)register0x00000020 + -0x68),FUN_001014f0,FUN_00101040);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x1010df;
  (*(code *)PTR_pthread_create_00105fa8)
            ((undefined1 *)((long)register0x00000020 + -0x78),
             (undefined1 *)((long)register0x00000020 + -0x68),FUN_00101660,FUN_00101040);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x1010fd;
  (*(code *)PTR_pthread_create_00105fa8)
            ((undefined1 *)((long)register0x00000020 + -0x70),
             (undefined1 *)((long)register0x00000020 + -0x68),FUN_00101760,FUN_00101040);
  syscall();
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101112;
  (*(code *)PTR_usleep_00105fc8)(500000);
  syscall();
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101129;
  FUN_001013c0(0x40);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101133;
  FUN_00101350(0xf);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x10113e;
  uVar3 = FUN_00101870(0x67,uVar1);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x10114b;
  FUN_001013c0(0x80);
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101155;
  FUN_00101350(0xf);
  if ((uVar3 | 0x67) == 0) {
    *(undefined8 *)((long)register0x00000020 + -0x90) = 0x10118e;
    lVar4 = FUN_001018d0(0,uVar1);
    if (lVar4 == 0) {
      puVar6 = &DAT_00104007;
      goto LAB_00101161;
    }
  }
  puVar6 = &DAT_00104004;
LAB_00101161:
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x101167;
  (*(code *)PTR_puts_00105f68)(puVar6);
  if (*(long *)((long)register0x00000020 + -0x30) == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
  *(undefined8 *)((long)register0x00000020 + -0x90) = 0x1011a2;
  auVar7 = (*(code *)PTR___stack_chk_fail_00105f70)();
  uVar1 = *(undefined8 *)((long)register0x00000020 + -0x88);
  uVar5 = (ulong)((long)register0x00000020 + -0x80) & 0xfffffffffffffff0;
  *(long *)(uVar5 - 8) = auVar7._0_8_;
  *(ulong *)(uVar5 - 0x10) = uVar5 - 8;
  puVar2 = PTR_FUN_00105fa0;
  puVar6 = PTR___libc_start_main_00105f58;
  *(undefined8 *)(uVar5 - 0x18) = 0x1011d5;
  (*(code *)puVar6)(puVar2,uVar1,(undefined1 *)((long)register0x00000020 + -0x80),0,0,auVar7._8_8_);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00105f58)
            (PTR_FUN_00105fa0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_001011e0

/* WARNING: Removing unreachable block (ram,0x001011f3) */
/* WARNING: Removing unreachable block (ram,0x001011ff) */

void FUN_001011e0(void)

{
  return;
}


// Function: FUN_00101210

/* WARNING: Removing unreachable block (ram,0x00101234) */
/* WARNING: Removing unreachable block (ram,0x00101240) */

void FUN_00101210(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00107000 == '\0') {
    if (PTR___cxa_finalize_00105fc0 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00105fc0)(PTR_LOOP_00106008);
    }
    FUN_001011e0();
    DAT_00107000 = 1;
    return;
  }
  return;
}


// Function: FUN_001012b0

/* WARNING: Removing unreachable block (ram,0x001012fc) */

undefined8 FUN_001012b0(void)

{
  uint uVar1;
  uint uVar2;
  undefined8 in_RAX;
  bool bVar3;
  uint *unaff_retaddr;
  
  uVar2 = DAT_0010700c;
  do {
    LOCK();
    bVar3 = uVar2 != DAT_0010700c;
    uVar1 = *unaff_retaddr | uVar2;
    if (bVar3) {
      uVar2 = DAT_0010700c;
      uVar1 = DAT_0010700c;
    }
    DAT_0010700c = uVar1;
    UNLOCK();
  } while (bVar3);
  syscall();
  while ((char)unaff_retaddr[1] != (char)DAT_0010700c) {
    syscall();
  }
  LOCK();
  DAT_0010700c = 0;
  UNLOCK();
  return in_RAX;
}


// Function: FUN_00101310

undefined8 FUN_00101310(uint param_1)

{
  undefined8 in_RAX;
  
  if ((param_1 & DAT_0010700c) != 0) {
    return in_RAX;
  }
  do {
    syscall();
  } while ((param_1 & DAT_0010700c) == 0);
  return 0xca;
}


// Function: FUN_00101350

/* WARNING: Removing unreachable block (ram,0x00101385) */
/* WARNING: Removing unreachable block (ram,0x0010138c) */
/* WARNING: Removing unreachable block (ram,0x0010139a) */

uint FUN_00101350(uint param_1)

{
  uint uVar1;
  
  uVar1 = DAT_0010700c;
  while (((~DAT_0010700c & param_1) != 0 || (param_1 == 0))) {
    syscall();
  }
  LOCK();
  DAT_0010700c = 0;
  UNLOCK();
  return uVar1;
}


// Function: FUN_001013c0

undefined1  [16] FUN_001013c0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  
  uVar2 = DAT_0010700c;
  do {
    LOCK();
    bVar3 = uVar2 != DAT_0010700c;
    uVar1 = param_1 | uVar2;
    if (bVar3) {
      uVar2 = DAT_0010700c;
      uVar1 = DAT_0010700c;
    }
    DAT_0010700c = uVar1;
    UNLOCK();
  } while (bVar3);
  syscall();
  auVar4._8_8_ = 0x7fffffff;
  auVar4._0_8_ = 0xca;
  return auVar4;
}


// Function: FUN_00101400

void FUN_00101400(long param_1)

{
  int iVar1;
  int *piVar2;
  
  piVar2 = (int *)(param_1 + 0x83c);
  FUN_00101310(0x40);
  iVar1 = *piVar2;
  *piVar2 = iVar1 + -0x12e2f2df;
  FUN_001013c0(1);
  FUN_00101310(0x80);
  *piVar2 = iVar1;
  *(int *)(param_1 + 0x8c0) = *(int *)(param_1 + 0x8c0) + -0xc39;
  FUN_001013c0(1);
  FUN_00101310(0x50400);
  *(char *)(param_1 + 0x938) = *(char *)(param_1 + 0x938) + '\x01';
  FUN_001013c0(4);
  FUN_00101310(0x8f900);
  *(int *)(param_1 + 0x8eb) = *(int *)(param_1 + 0x8eb) + 0x158d;
  FUN_001013c0(4);
  FUN_00101310(0xaf000);
  *(int *)(param_1 + 0x94f) = *(int *)(param_1 + 0x94f) + 0x10e6;
  *(undefined1 *)(param_1 + 0x954) = 0x80;
  FUN_001013c0(2);
  return;
}


// Function: FUN_001014f0

void FUN_001014f0(long param_1)

{
  int iVar1;
  int *piVar2;
  
  piVar2 = (int *)(param_1 + 0x84a);
  FUN_00101310(0x40);
  iVar1 = *piVar2;
  *piVar2 = iVar1 + -0x3cff3842;
  FUN_001013c0(2);
  FUN_00101310(0x80);
  *piVar2 = iVar1;
  *(undefined1 *)(param_1 + 0x8a5) = 0xec;
  FUN_001013c0(2);
  FUN_00101310(0xa3300);
  *(undefined1 *)(param_1 + 0x92d) = 0xe2;
  *(int *)(param_1 + 0x8c0) = *(int *)(param_1 + 0x8c0) + 0xc39;
  *(undefined2 *)(param_1 + 0x8c4) = 0x40bf;
  FUN_001013c0(4);
  while( true ) {
    FUN_00101310(0xc9a00);
    if (DAT_00107008 != 0) break;
    *(int *)(param_1 + 0x8f7) = *(int *)(param_1 + 0x8f7) + -0x748;
    FUN_001013c0(1);
    FUN_00101310(0x17500);
    *(undefined1 *)(param_1 + 0x907) = 3;
    FUN_001013c0(2);
  }
  *(int *)(param_1 + 0x94f) = *(int *)(param_1 + 0x94f) + -0x10e6;
  *(undefined4 *)(param_1 + 0x8de) = 0xa0eba97c;
  *(undefined2 *)(param_1 + 0x8dc) = 0x7124;
  FUN_001013c0(1);
  return;
}


// Function: FUN_00101660

void FUN_00101660(long param_1)

{
  int *piVar1;
  
  piVar1 = (int *)(param_1 + 0x958);
  FUN_00101310(0x40);
  *(char *)(param_1 + 0x853) = *(char *)(param_1 + 0x853) + -1;
  FUN_001013c0(4);
  FUN_00101310(0x80);
  *(char *)(param_1 + 0x86a) = *(char *)(param_1 + 0x86a) + '\x01';
  FUN_001013c0(4);
  FUN_00101310(0xff900);
  *(int *)(param_1 + 0x8eb) = *(int *)(param_1 + 0x8eb) + -0x158d;
  *(undefined1 *)(param_1 + 0x8a5) = 0x2f;
  *(char *)(param_1 + 0x938) = *(char *)(param_1 + 0x938) + '\x01';
  FUN_001013c0(2);
  FUN_00101310(0xd4200);
  *piVar1 = *piVar1 + -0xff0001;
  FUN_001013c0(4);
  FUN_00101310(0xad000);
  *(undefined1 *)(param_1 + 0x977) = 0xc4;
  *(undefined2 *)piVar1 = 0x67fd;
  FUN_001013c0(1);
  return;
}


// Function: FUN_00101760

void FUN_00101760(long param_1)

{
  char cVar1;
  
  FUN_00101310(0x40);
  cVar1 = *(char *)(param_1 + 0x86a);
  *(char *)(param_1 + 0x86a) = cVar1 + -1;
  FUN_001013c0(8);
  FUN_00101310(0x80);
  *(char *)(param_1 + 0x86a) = cVar1;
  FUN_001013c0(8);
  while( true ) {
    FUN_00101310(0xb8500);
    *(int *)(param_1 + 0x8f7) = *(int *)(param_1 + 0x8f7) + 0x748;
    FUN_001013c0(1);
    FUN_00101310(0xca200);
    if (DAT_00107008 != 0) break;
    if (DAT_00107004 != 0) {
      *(undefined1 *)(param_1 + 0x924) = 3;
    }
    FUN_001013c0(2);
  }
  *(char *)(param_1 + 0x938) = *(char *)(param_1 + 0x938) + -1;
  *(char *)(param_1 + 0x92d) = *(char *)(param_1 + 0x92d) + -2;
  *(undefined1 *)(param_1 + 0x90f) = 0x66;
  FUN_001013c0(2);
  return;
}


// Function: FUN_00101870

bool FUN_00101870(undefined8 param_1,char *param_2)

{
  char cVar1;
  bool bVar2;
  long lVar3;
  char *pcVar4;
  
  lVar3 = 0x7f;
  pcVar4 = param_2;
  do {
    if (lVar3 == 0) break;
    lVar3 = lVar3 + -1;
    cVar1 = *pcVar4;
    pcVar4 = pcVar4 + 1;
  } while (cVar1 != '\0');
  bVar2 = *(int *)(param_2 + 4) != 0x73316874 || param_2[0x3f] != '}';
  lVar3 = 0x3e;
  do {
    bVar2 = (bool)(bVar2 | (*(ushort *)(param_2 + lVar3) >> 7 & 1) != 0);
    lVar3 = lVar3 + -1;
  } while (lVar3 != 0);
  return bVar2;
}


// Function: FUN_001018d0

/* WARNING: Control flow encountered bad instruction data */

void FUN_001018d0(undefined8 param_1,long *param_2,undefined8 param_3)

{
  char *pcVar1;
  long lVar2;
  char *pcVar3;
  undefined8 *puVar4;
  undefined8 uStack_30;
  
  *param_2 = *param_2 + -0x40;
  puVar4 = &uStack_30;
  uStack_30 = param_1;
  for (lVar2 = 8; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar4 = 0;
    puVar4 = puVar4 + 1;
  }
  pcVar3 = &DAT_00000037;
  pcVar1 = (char *)FUN_001012b0(puVar4,&DAT_00102e8c,param_3,0x37,0xca);
  *pcVar3 = *pcVar3 + (char)pcVar1;
  *pcVar1 = *pcVar1 + (char)pcVar1;
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

