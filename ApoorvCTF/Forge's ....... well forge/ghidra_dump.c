
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00113ff0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00113ff0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00113f00)();
  return;
}


// Function: FUN_001011e0

/* WARNING: Removing unreachable block (ram,0x0010179c) */
/* WARNING: Removing unreachable block (ram,0x001017a9) */
/* WARNING: Removing unreachable block (ram,0x001017af) */
/* WARNING: Removing unreachable block (ram,0x001018f6) */
/* WARNING: Removing unreachable block (ram,0x00101914) */
/* WARNING: Removing unreachable block (ram,0x00101a47) */
/* WARNING: Removing unreachable block (ram,0x00101991) */
/* WARNING: Removing unreachable block (ram,0x001019ad) */
/* WARNING: Removing unreachable block (ram,0x001019ba) */
/* WARNING: Removing unreachable block (ram,0x001019d0) */
/* WARNING: Removing unreachable block (ram,0x001019f2) */
/* WARNING: Removing unreachable block (ram,0x001019ff) */

void FUN_001011e0(void)

{
  uint uVar1;
  uint uVar2;
  undefined1 uVar3;
  byte bVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 uVar7;
  undefined1 uVar8;
  undefined1 uVar9;
  undefined1 uVar10;
  ulong uVar11;
  ulong uVar12;
  int iVar13;
  uint uVar14;
  long lVar15;
  void *pvVar16;
  sigset_t *psVar17;
  sigset_t *psVar18;
  time_t tVar19;
  ulong uVar20;
  byte *pbVar21;
  ulong *puVar22;
  uint uVar23;
  byte *pbVar24;
  byte *extraout_RDX;
  ulong *puVar25;
  undefined8 *unaff_RBX;
  undefined1 *puVar26;
  byte *pbVar27;
  ulong *puVar28;
  undefined8 *puVar29;
  undefined8 *in_R8;
  ulong in_R9;
  long in_R10;
  sigset_t *in_R11;
  sigset_t *unaff_R13;
  sigset_t *__set;
  sigset_t *unaff_R14;
  sigset_t *unaff_R15;
  long in_FS_OFFSET;
  byte bVar30;
  sigset_t local_da8 [24];
  sigset_t local_130;
  undefined8 auStack_b0 [5];
  undefined8 local_88 [2];
  uchar local_78 [56];
  undefined8 local_40;
  
  bVar30 = 0;
  local_40 = *(undefined8 *)(in_FS_OFFSET + 0x28);
  lVar15 = ptrace(PTRACE_TRACEME,0,1,0);
  if (lVar15 == -1) goto LAB_00101355;
  __set = local_da8;
  sigemptyset(__set);
  sigaddset(__set,0x11);
  sigprocmask(0,__set,(sigset_t *)0x0);
  in_R9 = 0;
  in_R8 = (undefined8 *)0xffffffff;
  pvVar16 = mmap((void *)0x20000000,0x1000,7,0x32,-1,0);
  unaff_R15 = __set;
  if (pvVar16 == (void *)0xffffffffffffffff) goto LAB_00101355;
  in_R9 = 0;
  in_R8 = (undefined8 *)0xffffffff;
  unaff_RBX = mmap((void *)0x40000000,0x1000,3,0x31,-1,0);
  if (unaff_RBX == (undefined8 *)0xffffffffffffffff) goto LAB_00101355;
  *unaff_RBX = 0;
  *(undefined8 *)((long)unaff_RBX + 0x234) = 0;
  puVar29 = (undefined8 *)((ulong)(unaff_RBX + 1) & 0xfffffffffffffff8);
  for (uVar20 = (ulong)(((int)unaff_RBX -
                        (int)(undefined8 *)((ulong)(unaff_RBX + 1) & 0xfffffffffffffff8)) + 0x23cU
                       >> 3); uVar20 != 0; uVar20 = uVar20 - 1) {
    *puVar29 = 0;
    puVar29 = puVar29 + (ulong)bVar30 * -2 + 1;
  }
  psVar17 = __set;
  puVar25 = (ulong *)&DAT_00102080;
  puVar26 = &DAT_00102040;
  do {
    uVar11 = puVar25[1];
    uVar20 = puVar25[6];
    psVar18 = (sigset_t *)((long)psVar17->__val + 0x39);
    psVar17->__val[0] = *puVar25;
    psVar17->__val[1] = uVar11;
    uVar11 = puVar25[2];
    uVar12 = puVar25[3];
    psVar17->__val[6] = uVar20;
    uVar3 = *puVar26;
    psVar17->__val[2] = uVar11;
    psVar17->__val[3] = uVar12;
    uVar20 = puVar25[4];
    uVar11 = puVar25[5];
    *(undefined1 *)(psVar17->__val + 7) = uVar3;
    psVar17->__val[4] = uVar20;
    psVar17->__val[5] = uVar11;
    psVar17 = psVar18;
    puVar25 = puVar25 + 7;
    puVar26 = puVar26 + 1;
  } while (psVar18 != &local_130);
  in_R10 = 0;
  in_R9 = 0;
  pbVar24 = (byte *)((long)local_da8[0].__val + 0x39);
  in_R8 = (undefined8 *)&DAT_00102cc0;
  in_R11 = __set;
  unaff_R14 = __set;
  do {
    uVar20 = in_R9 & 0xffffffff;
    psVar17 = in_R11;
    do {
      iVar13 = (int)uVar20;
      if ((char)psVar17->__val[0] != '\0') goto LAB_0010135a;
      uVar20 = (ulong)(iVar13 + 1U);
      psVar17 = (sigset_t *)((long)psVar17->__val + 0x39);
      unaff_R13 = __set;
    } while (iVar13 + 1U != 0x38);
LAB_00101355:
    iVar13 = FUN_00101b60();
    pbVar24 = extraout_RDX;
    __set = unaff_R13;
LAB_0010135a:
    if (iVar13 != (int)in_R9) {
      psVar17 = unaff_R14;
      do {
        uVar20 = psVar17->__val[0];
        psVar18 = (sigset_t *)((long)psVar17->__val + 1);
        *(undefined1 *)psVar17->__val =
             *(undefined1 *)((long)psVar17 + (long)iVar13 * 0x39 + in_R9 * -0x39);
        *(char *)((long)psVar17 + (long)iVar13 * 0x39 + in_R9 * -0x39) = (char)uVar20;
        psVar17 = psVar18;
      } while (psVar18 != (sigset_t *)(pbVar24 + in_R9 * 0x39));
    }
    lVar15 = 1;
    do {
      if (*(char *)((long)in_R8 + lVar15 + (ulong)(byte)in_R11->__val[0] * 0x100) == '\x01')
      goto LAB_00101396;
      lVar15 = lVar15 + 1;
    } while (lVar15 != 0x100);
    lVar15 = 0;
LAB_00101396:
    psVar17 = unaff_R14;
    do {
      psVar18 = (sigset_t *)((long)psVar17->__val + 1);
      *(undefined1 *)psVar17->__val =
           *(undefined1 *)((long)in_R8 + (long)(int)lVar15 + (ulong)(byte)psVar17->__val[0] * 0x100)
      ;
      psVar17 = psVar18;
    } while (psVar18 != (sigset_t *)(pbVar24 + in_R10));
    lVar15 = 0;
    iVar13 = 0;
    pbVar27 = pbVar24;
    do {
      while ((iVar13 != (int)in_R9 && (bVar4 = pbVar27[in_R9 - 0x39], bVar4 != 0))) {
        pbVar21 = pbVar27 + -0x39;
        do {
          *pbVar21 = *pbVar21 ^
                     *(byte *)((long)in_R8 + (ulong)pbVar21[in_R10 + lVar15] + (ulong)bVar4 * 0x100)
          ;
          pbVar21 = pbVar21 + 1;
        } while (pbVar21 != pbVar27);
        iVar13 = iVar13 + 1;
        lVar15 = lVar15 + -0x39;
        pbVar27 = pbVar27 + 0x39;
        if (iVar13 == 0x38) goto LAB_0010144b;
      }
      iVar13 = iVar13 + 1;
      lVar15 = lVar15 + -0x39;
      pbVar27 = pbVar27 + 0x39;
    } while (iVar13 != 0x38);
LAB_0010144b:
    in_R9 = in_R9 + 1;
    in_R10 = in_R10 + 0x39;
    unaff_R14 = (sigset_t *)((long)unaff_R14->__val + 0x39);
    in_R11 = (sigset_t *)((long)in_R11->__val + 0x3a);
  } while (in_R9 != 0x38);
  puVar25 = unaff_R15->__val + 7;
  puVar28 = local_130.__val + 0xf;
  do {
    puVar22 = puVar28 + 2;
    uVar3 = *(undefined1 *)((long)puVar25 + 0x31e);
    uVar5 = *(undefined1 *)((long)puVar25 + 0x357);
    uVar6 = *(undefined1 *)((long)puVar25 + 0x2e5);
    uVar7 = *(undefined1 *)((long)puVar25 + 0x2ac);
    uVar8 = *(undefined1 *)((long)puVar25 + 0x273);
    uVar9 = *(undefined1 *)((long)puVar25 + 0x23a);
    uVar10 = *(undefined1 *)((long)puVar25 + 0x201);
    bVar4 = *(byte *)(puVar25 + 0x39);
    in_R9 = (ulong)bVar4;
    *puVar28 = CONCAT71(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(*(undefined1 *)
                                                                               ((long)puVar25 + 399)
                                                                              ,*(undefined1 *)
                                                                                ((long)puVar25 +
                                                                                0x156)),
                                                                     *(undefined1 *)
                                                                      ((long)puVar25 + 0x11d)),
                                                            *(undefined1 *)((long)puVar25 + 0xe4)),
                                                   *(undefined1 *)((long)puVar25 + 0xab)),
                                          *(undefined1 *)((long)puVar25 + 0x72)),
                                 *(undefined1 *)((long)puVar25 + 0x39)),(char)*puVar25);
    puVar28[1] = CONCAT71(CONCAT61(CONCAT51(CONCAT41(CONCAT31(CONCAT21(CONCAT11(uVar5,uVar3),uVar6),
                                                              uVar7),uVar8),uVar9),uVar10),bVar4);
    puVar25 = puVar25 + 0x72;
    puVar28 = puVar22;
  } while (local_88 != puVar22);
  psVar17 = __set;
  puVar25 = local_130.__val + 0xf;
  do {
    psVar18 = psVar17 + 0x15;
    psVar17 = (sigset_t *)((long)psVar17->__val + 0x39);
    *(char *)(puVar25 + 6) = (char)psVar18->__val[0xd];
    puVar25 = (ulong *)((long)puVar25 + 1);
  } while ((sigset_t *)(unaff_R15[3].__val + 9) != psVar17);
  puVar25 = local_130.__val + 7;
  OPENSSL_cleanse(unaff_R15,0xc78);
  RAND_bytes(local_78,0x38);
  FUN_00101b70(local_78,local_130.__val + 3);
  tVar19 = time((time_t *)0x0);
  uVar23 = 0;
  *(int *)unaff_RBX = (int)tVar19;
  local_130.__val[0xb]._0_4_ = (int)tVar19;
  puVar28 = puVar25;
  for (lVar15 = 8; puVar22 = puVar25, lVar15 != 0; lVar15 = lVar15 + -1) {
    *(undefined4 *)puVar28 = 0;
    puVar28 = (ulong *)((long)puVar28 + (ulong)bVar30 * -8 + 4);
  }
  do {
    uVar1 = uVar23 + 3;
    uVar14 = uVar23 & 3;
    uVar2 = uVar23 + 0x1f;
    uVar23 = uVar23 + 1;
    *(byte *)puVar22 =
         ((*(byte *)((long)local_130.__val + (ulong)uVar14 + 0x58) >> 1) +
         *(char *)((long)local_130.__val + (ulong)(uVar1 & 3) + 0x58)) -
         (*(byte *)((long)local_130.__val + (ulong)(uVar2 & 0x1f) + 0x38) >> 2);
    puVar22 = (ulong *)((long)puVar22 + 1);
  } while (uVar23 != 0x20);
  OPENSSL_cleanse(local_130.__val + 0xb,4);
  RAND_bytes((uchar *)((long)unaff_RBX + 4),0xc);
  in_R8 = unaff_RBX + 0x12;
  iVar13 = FUN_00101c00(local_130.__val + 0xf,puVar25,(uchar *)((long)unaff_RBX + 4),unaff_RBX + 2);
  unaff_R13 = __set;
  if (-1 < iVar13) {
    RAND_bytes((uchar *)(unaff_RBX + 0x14),0xc);
    in_R8 = (undefined8 *)((long)unaff_RBX + 300);
    iVar13 = FUN_00101c00(local_78,puVar25,unaff_RBX + 0x14,(long)unaff_RBX + 0xac);
    if (-1 < iVar13) {
      OPENSSL_cleanse(local_130.__val + 0xf,0x38);
      OPENSSL_cleanse(local_78,0x38);
      OPENSSL_cleanse(puVar25,0x20);
      local_130.__val[1] = DAT_00112cc0;
      lVar15 = 8;
      do {
        *(byte *)((long)(local_130.__val + 1) + lVar15) = (&DAT_00102020)[lVar15] ^ 0x5a;
        lVar15 = lVar15 + 1;
      } while (lVar15 != 0xb);
      local_130.__val[2]._3_1_ = 0;
      syscall();
      unaff_R14 = (sigset_t *)0x2;
      OPENSSL_cleanse(local_130.__val + 1,0xc);
      syscall();
      syscall();
    }
  }
  goto LAB_00101355;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00113fe0)
            (FUN_001011e0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101a90

/* WARNING: Removing unreachable block (ram,0x00101aa3) */
/* WARNING: Removing unreachable block (ram,0x00101aaf) */

void FUN_00101a90(void)

{
  return;
}


// Function: FUN_00101ac0

/* WARNING: Removing unreachable block (ram,0x00101ae4) */
/* WARNING: Removing unreachable block (ram,0x00101af0) */

void FUN_00101ac0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00114010 == '\0') {
    if (PTR___cxa_finalize_00113fd8 != (undefined *)0x0) {
      (*(code *)PTR___cxa_finalize_00113fd8)(PTR_LOOP_00114008);
    }
    FUN_00101a90();
    DAT_00114010 = 1;
    return;
  }
  return;
}


// Function: FUN_00101b60

void FUN_00101b60(void)

{
                    /* WARNING: Subroutine does not return */
  _exit(1);
}


// Function: FUN_00101b70

void FUN_00101b70(void *param_1,uchar *param_2)

{
  EVP_MD_CTX *ctx;
  EVP_MD *type;
  long in_FS_OFFSET;
  uint local_24;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  ctx = (EVP_MD_CTX *)EVP_MD_CTX_new();
  if (ctx == (EVP_MD_CTX *)0x0) {
    FUN_00101b60();
  }
  else {
    local_24 = 0x20;
    type = EVP_sha256();
    EVP_DigestInit_ex(ctx,type,(ENGINE *)0x0);
    EVP_DigestUpdate(ctx,param_1,0x38);
    EVP_DigestFinal_ex(ctx,param_2,&local_24);
    EVP_MD_CTX_free(ctx);
    if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: FUN_00101c00

int FUN_00101c00(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,void *param_5)

{
  int iVar1;
  int iVar2;
  int iVar3;
  EVP_CIPHER_CTX *ctx;
  EVP_CIPHER *cipher;
  long in_FS_OFFSET;
  int local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  ctx = EVP_CIPHER_CTX_new();
  if (ctx != (EVP_CIPHER_CTX *)0x0) {
    local_44 = 0;
    cipher = EVP_aes_256_gcm();
    iVar1 = EVP_EncryptInit_ex(ctx,cipher,(ENGINE *)0x0,(uchar *)0x0,(uchar *)0x0);
    if (iVar1 == 1) {
      iVar1 = EVP_CIPHER_CTX_ctrl(ctx,9,0xc,(void *)0x0);
      if (iVar1 == 1) {
        iVar1 = EVP_EncryptInit_ex(ctx,(EVP_CIPHER *)0x0,(ENGINE *)0x0,param_2,param_3);
        if (iVar1 == 1) {
          iVar2 = EVP_EncryptUpdate(ctx,param_4,&local_44,param_1,0x38);
          iVar1 = local_44;
          if (iVar2 == 1) {
            iVar3 = EVP_EncryptFinal_ex(ctx,param_4 + local_44,&local_44);
            iVar2 = local_44;
            if (iVar3 == 1) {
              iVar3 = EVP_CIPHER_CTX_ctrl(ctx,0x10,0x10,param_5);
              if (iVar3 == 1) {
                iVar1 = iVar1 + iVar2;
                EVP_CIPHER_CTX_free(ctx);
                goto LAB_00101d02;
              }
            }
          }
        }
      }
    }
    EVP_CIPHER_CTX_free(ctx);
  }
  iVar1 = -1;
LAB_00101d02:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return iVar1;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

