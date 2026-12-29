
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___0060bff8 != (undefined *)0x0) {
    iVar1 = __gmon_start__();
  }
  return iVar1;
}


// Function: FUN_00402380

void FUN_00402380(void)

{
  (*(code *)PTR_0060c010)();
  return;
}


// Function: _INIT_1

void _INIT_1(void)

{
  std::ios_base::Init::Init((Init *)&DAT_0060c954);
  __cxa_atexit(std::ios_base::Init::~Init,&DAT_0060c954,&DAT_00408838);
  return;
}


// Function: _INIT_2

void _INIT_2(void)

{
  std::ios_base::Init::Init((Init *)&DAT_0060c980);
  __cxa_atexit(std::ios_base::Init::~Init,&DAT_0060c980,&DAT_00408838);
  return;
}


// Function: _INIT_3

void _INIT_3(void)

{
  std::ios_base::Init::Init((Init *)&DAT_0060c984);
  __cxa_atexit(std::ios_base::Init::~Init,&DAT_0060c984,&DAT_00408838);
  return;
}


// Function: _INIT_4

void _INIT_4(void)

{
  std::ios_base::Init::Init((Init *)&DAT_0060c990);
  __cxa_atexit(std::ios_base::Init::~Init,&DAT_0060c990,&DAT_00408838);
  return;
}


// Function: _INIT_5

void _INIT_5(void)

{
  std::ios_base::Init::Init((Init *)&DAT_0060c994);
  __cxa_atexit(std::ios_base::Init::~Init,&DAT_0060c994,&DAT_00408838);
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  __libc_start_main(FUN_00408510,param_2,&stack0x00000008,FUN_004087b0,FUN_00408820,param_1,
                    auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00402a60

/* WARNING: Removing unreachable block (ram,0x00402a77) */
/* WARNING: Removing unreachable block (ram,0x00402a81) */

void FUN_00402a60(void)

{
  return;
}


// Function: FUN_00402a90

/* WARNING: Removing unreachable block (ram,0x00402ab4) */
/* WARNING: Removing unreachable block (ram,0x00402abe) */

void FUN_00402a90(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_0060c950 == '\0') {
    FUN_00402a60();
    DAT_0060c950 = '\x01';
  }
  return;
}


// Function: _INIT_0

/* WARNING: Removing unreachable block (ram,0x00402b04) */

void _INIT_0(void)

{
  FUN_00402a90();
  return;
}


// Function: FUN_00402b20

void FUN_00402b20(long *param_1)

{
  undefined8 *puVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  ulong uVar9;
  pthread_t *ppVar10;
  size_t __n;
  void *__dest;
  ulong uVar11;
  void *pvVar12;
  ulong uVar13;
  ulong uVar14;
  pthread_t local_90;
  void *local_88;
  long lStack_80;
  long local_78;
  long lStack_70;
  long local_68;
  ulong uStack_60;
  long local_58;
  long lStack_50;
  long local_48;
  ulong uStack_40;
  
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  local_48 = 0;
  uStack_40 = 0;
  local_58 = 0;
  lStack_50 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_78 = 0;
  lStack_70 = 0;
  local_88 = (void *)0x0;
  lStack_80 = 0;
                    /* try { // try from 00402b5b to 00402b66 has its CatchHandler @ 00402e40 */
  FUN_00403380(&local_88);
  param_1[0xb] = 0;
  param_1[0xc] = 0;
  param_1[9] = 0;
  param_1[10] = 0;
  param_1[7] = 0;
  param_1[8] = 0;
  param_1[5] = 0;
  param_1[6] = 0;
  param_1[3] = 0;
  param_1[4] = 0;
                    /* try { // try from 00402b87 to 00402b90 has its CatchHandler @ 00402e45 */
  FUN_00403380(param_1 + 3);
  if (local_88 != (void *)0x0) {
    lVar4 = param_1[5];
    lVar5 = param_1[6];
    lVar8 = param_1[7];
    uVar11 = param_1[8];
    param_1[7] = local_68;
    param_1[8] = uStack_60;
    param_1[5] = local_78;
    param_1[6] = lStack_70;
    lVar6 = param_1[9];
    lVar7 = param_1[10];
    lVar2 = param_1[0xb];
    uVar13 = param_1[0xc];
    param_1[0xb] = local_48;
    param_1[0xc] = uStack_40;
    param_1[9] = local_58;
    param_1[10] = lStack_50;
    pvVar12 = (void *)param_1[3];
    param_1[3] = (long)local_88;
    lVar3 = param_1[4];
    param_1[4] = lStack_80;
    local_88 = pvVar12;
    lStack_80 = lVar3;
    local_78 = lVar4;
    lStack_70 = lVar5;
    local_68 = lVar8;
    uStack_60 = uVar11;
    local_58 = lVar6;
    lStack_50 = lVar7;
    local_48 = lVar2;
    uStack_40 = uVar13;
    if (pvVar12 != (void *)0x0) {
      if (uVar11 < uVar13 + 8) {
        uVar11 = uVar11 - 8;
        do {
          puVar1 = (undefined8 *)(uVar11 + 8);
          uVar11 = uVar11 + 8;
          operator_delete((void *)*puVar1);
        } while (uVar11 < uVar13);
      }
      operator_delete(pvVar12);
    }
  }
  *(undefined1 *)(param_1 + 0x18) = 0;
  lVar8 = sysconf(0x54);
  param_1[0x19] = lVar8;
  pthread_mutex_init((pthread_mutex_t *)(param_1 + 0xd),(pthread_mutexattr_t *)0x0);
  pthread_cond_init((pthread_cond_t *)(param_1 + 0x12),(pthread_condattr_t *)0x0);
  if (param_1[0x19] != 0) {
    uVar11 = 0;
    do {
      pthread_create(&local_90,(pthread_attr_t *)0x0,FUN_00402e90,param_1);
      ppVar10 = (pthread_t *)param_1[1];
      if (ppVar10 == (pthread_t *)param_1[2]) {
        pvVar12 = (void *)*param_1;
        uVar9 = (long)ppVar10 - (long)pvVar12 >> 3;
        uVar13 = uVar9;
        if (uVar9 == 0) {
          uVar13 = 1;
        }
        uVar14 = uVar13 + uVar9;
        if (uVar14 >> 0x3d != 0 || CARRY8(uVar13,uVar9)) {
          uVar14 = 0x1fffffffffffffff;
        }
        __dest = (void *)0x0;
        if (uVar14 != 0) {
          if (uVar14 >> 0x3d != 0) {
                    /* try { // try from 00402dc9 to 00402dcd has its CatchHandler @ 00402dd3 */
            std::__throw_bad_alloc();
          }
                    /* try { // try from 00402d2b to 00402d32 has its CatchHandler @ 00402de4 */
          __dest = operator_new(uVar14 * 8);
          pvVar12 = (void *)*param_1;
          ppVar10 = (pthread_t *)param_1[1];
        }
        __n = (long)ppVar10 - (long)pvVar12;
        ppVar10 = (pthread_t *)((__n & 0xfffffffffffffff8) + (long)__dest);
        if (ppVar10 != (pthread_t *)0x0) {
          *ppVar10 = local_90;
        }
        if ((long)__n >> 3 != 0) {
          memmove(__dest,pvVar12,__n);
        }
        if (pvVar12 != (void *)0x0) {
          operator_delete(pvVar12);
        }
        *param_1 = (long)__dest;
        param_1[1] = (long)__dest + ((long)__n >> 3) * 8 + 8;
        param_1[2] = (long)((long)__dest + uVar14 * 8);
      }
      else {
        if (ppVar10 != (pthread_t *)0x0) {
          *ppVar10 = local_90;
        }
        param_1[1] = (long)(ppVar10 + 1);
      }
      uVar11 = uVar11 + 1;
    } while (uVar11 < (ulong)param_1[0x19]);
  }
  return;
}


// Function: FUN_00402e90

undefined8 FUN_00402e90(long param_1)

{
  pthread_mutex_t *__mutex;
  long lVar1;
  code *pcVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  long lVar5;
  
  __mutex = (pthread_mutex_t *)(param_1 + 0x68);
  do {
    pthread_mutex_lock(__mutex);
    while( true ) {
      lVar1 = *(long *)(param_1 + 0x48);
      if (lVar1 != *(long *)(param_1 + 0x28)) break;
      lVar5 = lVar1;
      if (*(char *)(param_1 + 0xc0) != '\0') goto LAB_00402f09;
      pthread_cond_wait((pthread_cond_t *)(param_1 + 0x90),__mutex);
    }
    lVar5 = *(long *)(param_1 + 0x28);
    if (*(char *)(param_1 + 0xc0) != '\0') {
LAB_00402f09:
      if (lVar1 == lVar5) {
        pthread_mutex_unlock(__mutex);
        return 0;
      }
    }
    puVar4 = *(undefined8 **)(param_1 + 0x28);
    pcVar2 = (code *)*puVar4;
    uVar3 = puVar4[1];
    if (puVar4 == (undefined8 *)(*(long *)(param_1 + 0x38) + -0x10)) {
      operator_delete(*(void **)(param_1 + 0x30));
      lVar1 = *(long *)(param_1 + 0x40);
      *(long *)(param_1 + 0x40) = lVar1 + 8;
      puVar4 = *(undefined8 **)(lVar1 + 8);
      *(undefined8 **)(param_1 + 0x30) = puVar4;
      *(undefined8 **)(param_1 + 0x38) = puVar4 + 0x40;
    }
    else {
      puVar4 = puVar4 + 2;
    }
    *(undefined8 **)(param_1 + 0x28) = puVar4;
    pthread_mutex_unlock(__mutex);
    (*pcVar2)(uVar3);
  } while( true );
}


// Function: FUN_00402f80

void FUN_00402f80(long *param_1)

{
  undefined8 *puVar1;
  pthread_mutex_t *__mutex;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  void *pvVar5;
  
  __mutex = (pthread_mutex_t *)(param_1 + 0xd);
  pthread_mutex_lock(__mutex);
  *(undefined1 *)(param_1 + 0x18) = 1;
  pthread_cond_broadcast((pthread_cond_t *)(param_1 + 0x12));
  pthread_mutex_unlock(__mutex);
  lVar2 = *param_1;
  uVar3 = 0;
  if (param_1[1] != lVar2) {
    do {
                    /* try { // try from 00402fd4 to 00402fda has its CatchHandler @ 00403065 */
      pthread_join(*(pthread_t *)(lVar2 + uVar3 * 8),(void **)0x0);
      uVar3 = uVar3 + 1;
      lVar2 = *param_1;
    } while (uVar3 < (ulong)(param_1[1] - lVar2 >> 3));
  }
  pthread_mutex_destroy(__mutex);
  pthread_cond_destroy((pthread_cond_t *)(param_1 + 0x12));
  pvVar5 = (void *)param_1[3];
  if (pvVar5 != (void *)0x0) {
    uVar3 = param_1[0xc];
    if ((ulong)param_1[8] < uVar3 + 8) {
      uVar4 = param_1[8] - 8;
      do {
        puVar1 = (undefined8 *)(uVar4 + 8);
        uVar4 = uVar4 + 8;
        operator_delete((void *)*puVar1);
      } while (uVar4 < uVar3);
      pvVar5 = (void *)param_1[3];
    }
    operator_delete(pvVar5);
  }
  if ((void *)*param_1 == (void *)0x0) {
    return;
  }
  operator_delete((void *)*param_1);
  return;
}


// Function: FUN_004030d0

void FUN_004030d0(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *puVar1;
  long lVar2;
  void *pvVar3;
  
  pthread_mutex_lock((pthread_mutex_t *)(param_1 + 0x68));
  puVar1 = *(undefined8 **)(param_1 + 0x48);
  if (puVar1 == (undefined8 *)(*(long *)(param_1 + 0x58) + -0x10)) {
    if ((ulong)(*(long *)(param_1 + 0x20) -
               (*(long *)(param_1 + 0x60) - *(long *)(param_1 + 0x18) >> 3)) < 2) {
      FUN_00403230(param_1 + 0x18,1,0);
    }
    pvVar3 = operator_new(0x200);
    *(void **)(*(long *)(param_1 + 0x60) + 8) = pvVar3;
    puVar1 = *(undefined8 **)(param_1 + 0x48);
    if (puVar1 != (undefined8 *)0x0) {
      *puVar1 = param_2;
      puVar1[1] = param_3;
    }
    lVar2 = *(long *)(param_1 + 0x60);
    *(long *)(param_1 + 0x60) = lVar2 + 8;
    lVar2 = *(long *)(lVar2 + 8);
    *(long *)(param_1 + 0x50) = lVar2;
    *(long *)(param_1 + 0x58) = lVar2 + 0x200;
  }
  else {
    lVar2 = 0;
    if (puVar1 != (undefined8 *)0x0) {
      *puVar1 = param_2;
      puVar1[1] = param_3;
      lVar2 = *(long *)(param_1 + 0x48);
    }
    lVar2 = lVar2 + 0x10;
  }
  *(long *)(param_1 + 0x48) = lVar2;
  pthread_cond_signal((pthread_cond_t *)(param_1 + 0x90));
  pthread_mutex_unlock((pthread_mutex_t *)(param_1 + 0x68));
  return;
}


// Function: FUN_004031b0

void FUN_004031b0(long param_1)

{
  pthread_mutex_t *__mutex;
  long lVar1;
  long lVar2;
  
  __mutex = (pthread_mutex_t *)(param_1 + 0x68);
  pthread_mutex_lock(__mutex);
  lVar1 = *(long *)(param_1 + 0x28);
  lVar2 = *(long *)(param_1 + 0x48);
  pthread_mutex_unlock(__mutex);
  if (lVar2 != lVar1) {
    do {
      usleep(1000);
      pthread_mutex_lock(__mutex);
      lVar1 = *(long *)(param_1 + 0x28);
      lVar2 = *(long *)(param_1 + 0x48);
      pthread_mutex_unlock(__mutex);
    } while (lVar2 != lVar1);
  }
  return;
}


// Function: FUN_00403220

void FUN_00403220(void)

{
  __cxa_begin_catch();
                    /* WARNING: Subroutine does not return */
  std::terminate();
}


// Function: FUN_00403230

/* WARNING: Removing unreachable block (ram,0x004034ce) */

void FUN_00403230(long *param_1,ulong param_2,char param_3)

{
  undefined8 *puVar1;
  void *pvVar2;
  void *pvVar3;
  long lVar4;
  size_t sVar5;
  long lVar6;
  undefined8 *puVar7;
  long *__src;
  long lVar8;
  ulong uVar9;
  long *__dest;
  ulong uVar10;
  
  uVar10 = param_1[1];
  __src = (long *)param_1[5];
  lVar6 = param_1[9] - (long)__src >> 3;
  lVar4 = lVar6 + 1 + param_2;
  if ((ulong)(lVar4 * 2) < uVar10) {
    uVar9 = 0;
    if (param_3 != '\0') {
      uVar9 = param_2;
    }
    lVar8 = uVar9 + (uVar10 - lVar4 >> 1);
    __dest = (long *)(*param_1 + lVar8 * 8);
    lVar4 = param_1[9] + 8;
    if (__dest < __src) {
      sVar5 = lVar4 - (long)__src;
      if (sVar5 != 0) {
        memmove(__dest,__src,sVar5);
      }
    }
    else {
      sVar5 = lVar4 - (long)__src;
      lVar4 = (long)sVar5 >> 3;
      if (lVar4 != 0) {
        memmove((void *)(*param_1 + (((lVar6 + 1) - lVar4) + lVar8) * 8),__src,sVar5);
      }
    }
  }
  else {
    uVar9 = uVar10;
    if (uVar10 < param_2) {
      uVar9 = param_2;
    }
    uVar9 = uVar10 + 2 + uVar9;
    if (uVar9 >> 0x3d != 0) {
      std::__throw_bad_alloc();
      uVar9 = (ulong)__src >> 5;
      uVar10 = 8;
      if (8 < uVar9 + 3) {
        uVar10 = uVar9 + 3;
      }
      param_1[1] = uVar10;
      pvVar2 = operator_new(uVar10 << 3);
      *param_1 = (long)pvVar2;
      uVar10 = param_1[1] - (uVar9 + 1) >> 1;
      lVar4 = uVar9 + 1 + uVar10;
      puVar1 = (undefined8 *)((long)pvVar2 + uVar10 * 8);
      if ((long)uVar10 < lVar4) {
        puVar7 = puVar1;
        do {
          pvVar3 = operator_new(0x200);
          *puVar7 = pvVar3;
          puVar7 = puVar7 + 1;
        } while (puVar7 < (undefined8 *)((long)pvVar2 + lVar4 * 8));
      }
      param_1[5] = (long)puVar1;
      lVar4 = *(long *)((long)pvVar2 + uVar10 * 8);
      param_1[3] = lVar4;
      param_1[4] = lVar4 + 0x200;
      param_1[9] = (long)((long)pvVar2 + (uVar9 + uVar10) * 8);
      lVar6 = *(long *)((long)pvVar2 + (uVar9 + uVar10) * 8);
      param_1[7] = lVar6;
      param_1[8] = lVar6 + 0x200;
      param_1[2] = lVar4;
      param_1[6] = ((ulong)__src & 0x1f) * 0x10 + lVar6;
      return;
    }
    pvVar2 = operator_new(uVar9 * 8);
    uVar10 = 0;
    if (param_3 != '\0') {
      uVar10 = param_2;
    }
    __dest = (long *)((long)pvVar2 + (uVar10 + (uVar9 - lVar4 >> 1)) * 8);
    sVar5 = (param_1[9] + 8) - param_1[5];
    if (sVar5 != 0) {
      memmove(__dest,(void *)param_1[5],sVar5);
    }
    operator_delete((void *)*param_1);
    *param_1 = (long)pvVar2;
    param_1[1] = uVar9;
  }
  param_1[5] = (long)__dest;
  lVar4 = *__dest;
  param_1[3] = lVar4;
  param_1[4] = lVar4 + 0x200;
  param_1[9] = (long)(__dest + lVar6);
  lVar4 = __dest[lVar6];
  param_1[7] = lVar4;
  param_1[8] = lVar4 + 0x200;
  return;
}


// Function: FUN_00403380

/* WARNING: Removing unreachable block (ram,0x004034ce) */

void FUN_00403380(undefined8 *param_1,ulong param_2)

{
  undefined8 *puVar1;
  long lVar2;
  void *pvVar3;
  void *pvVar4;
  long lVar5;
  undefined8 *puVar6;
  ulong uVar7;
  ulong uVar8;
  
  uVar7 = param_2 >> 5;
  uVar8 = 8;
  if (8 < uVar7 + 3) {
    uVar8 = uVar7 + 3;
  }
  param_1[1] = uVar8;
  pvVar3 = operator_new(uVar8 << 3);
  *param_1 = pvVar3;
  uVar8 = param_1[1] - (uVar7 + 1) >> 1;
  lVar5 = uVar7 + 1 + uVar8;
  puVar1 = (undefined8 *)((long)pvVar3 + uVar8 * 8);
  if ((long)uVar8 < lVar5) {
    puVar6 = puVar1;
    do {
                    /* try { // try from 00403400 to 00403409 has its CatchHandler @ 00403478 */
      pvVar4 = operator_new(0x200);
      *puVar6 = pvVar4;
      puVar6 = puVar6 + 1;
    } while (puVar6 < (undefined8 *)((long)pvVar3 + lVar5 * 8));
  }
  param_1[5] = puVar1;
  lVar5 = *(long *)((long)pvVar3 + uVar8 * 8);
  param_1[3] = lVar5;
  param_1[4] = lVar5 + 0x200;
  param_1[9] = (void *)((long)pvVar3 + (uVar7 + uVar8) * 8);
  lVar2 = *(long *)((long)pvVar3 + (uVar7 + uVar8) * 8);
  param_1[7] = lVar2;
  param_1[8] = lVar2 + 0x200;
  param_1[2] = lVar5;
  param_1[6] = (param_2 & 0x1f) * 0x10 + lVar2;
  return;
}


// Function: FUN_00403500

void FUN_00403500(undefined8 *param_1)

{
  long *plVar1;
  ostream *poVar2;
  
  if ((*(long *)((char *)*param_1 + -0x18) != 0) &&
     (DAT_0060c314 = open((char *)*param_1,0x441,0x1a4), DAT_0060c314 == -1)) {
    std::__ostream_insert<char,std::char_traits<char>>
              ((ostream *)&std::cerr,"Error opening log file: ",0x18);
    poVar2 = std::__ostream_insert<char,std::char_traits<char>>
                       ((ostream *)&std::cerr,(char *)*param_1,*(long *)((char *)*param_1 + -0x18));
    plVar1 = *(long **)(poVar2 + *(long *)(*(long *)poVar2 + -0x18) + 0xf0);
    if (plVar1 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar1[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      (**(code **)(*plVar1 + 0x30))(plVar1,10);
    }
    std::ostream::put((char)poVar2);
    std::ostream::flush();
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  return;
}


// Function: FUN_004035c0

void FUN_004035c0(void)

{
  if (DAT_0060c314 != -1) {
    pthread_mutex_lock((pthread_mutex_t *)&DAT_0060c958);
    close(DAT_0060c314);
    pthread_mutex_unlock((pthread_mutex_t *)&DAT_0060c958);
    DAT_0060c314 = -1;
  }
  pthread_mutex_destroy((pthread_mutex_t *)&DAT_0060c958);
  return;
}


// Function: FUN_00403600

/* WARNING: Removing unreachable block (ram,0x004038fa) */
/* WARNING: Removing unreachable block (ram,0x004038b8) */
/* WARNING: Removing unreachable block (ram,0x004038d9) */
/* WARNING: Removing unreachable block (ram,0x0040391b) */

void FUN_00403600(undefined8 *param_1,int param_2)

{
  int iVar1;
  ostream *poVar2;
  int *piVar3;
  char *local_1a8;
  char *local_1a0;
  long local_198 [8];
  locale local_158 [16];
  long local_148;
  ios_base local_140 [264];
  char *local_38 [4];
  int local_18;
  
  pthread_mutex_lock((pthread_mutex_t *)&DAT_0060c958);
  local_38[0] = &DAT_0060c338;
  if (param_2 == 2) {
    std::string::assign((char *)local_38,0x40886b);
  }
  else if (param_2 == 1) {
                    /* try { // try from 0040362f to 004036a3 has its CatchHandler @ 0040393c */
    std::string::assign((char *)local_38,0x408862);
  }
  else if (param_2 == 0) {
    std::string::assign((char *)local_38,0x408859);
  }
  else {
    std::string::assign((char *)local_38,0x408874);
  }
  std::ostringstream::ostringstream((ostringstream *)local_198,0x10);
                    /* try { // try from 004036b0 to 004036fd has its CatchHandler @ 00403985 */
  poVar2 = std::__ostream_insert<char,std::char_traits<char>>
                     ((ostream *)local_198,local_38[0],*(long *)(local_38[0] + -0x18));
  std::__ostream_insert<char,std::char_traits<char>>(poVar2,"[Thread#",8);
  pthread_self();
  poVar2 = std::ostream::_M_insert<unsigned_long>((ulong)poVar2);
  std::__ostream_insert<char,std::char_traits<char>>(poVar2,"] ",2);
  FUN_00403b00(&local_1a0);
                    /* try { // try from 00403707 to 00403744 has its CatchHandler @ 00403944 */
  poVar2 = std::__ostream_insert<char,std::char_traits<char>>
                     (poVar2,local_1a0,*(long *)(local_1a0 + -0x18));
  std::__ostream_insert<char,std::char_traits<char>>(poVar2," ",1);
  poVar2 = std::__ostream_insert<char,std::char_traits<char>>
                     (poVar2,(char *)*param_1,*(long *)((char *)*param_1 + -0x18));
  std::__ostream_insert<char,std::char_traits<char>>(poVar2,"\n",1);
  if ((allocator *)(local_1a0 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar3 = (int *)(local_1a0 + -8);
    LOCK();
    local_18 = *piVar3;
    *piVar3 = *piVar3 + -1;
    UNLOCK();
    if (local_18 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_1a0 + -0x18));
    }
  }
                    /* try { // try from 00403761 to 00403769 has its CatchHandler @ 00403985 */
  std::stringbuf::str();
                    /* try { // try from 00403772 to 0040377b has its CatchHandler @ 0040398a */
  std::__ostream_insert<char,std::char_traits<char>>
            ((ostream *)std::cout,local_1a8,*(long *)(local_1a8 + -0x18));
  pthread_mutex_unlock((pthread_mutex_t *)&DAT_0060c958);
  if ((allocator *)(local_1a8 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar3 = (int *)(local_1a8 + -8);
    LOCK();
    local_18 = *piVar3;
    *piVar3 = *piVar3 + -1;
    UNLOCK();
    if (local_18 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_1a8 + -0x18));
    }
  }
  local_198[0] = std::ostringstream::VTT;
  *(undefined8 *)((long)local_198 + *(long *)(std::ostringstream::VTT + -0x18)) = DAT_0060c358;
  local_198[1] = 0x60c750;
  if ((allocator *)(local_148 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar3 = (int *)(local_148 + -8);
    LOCK();
    local_18 = *piVar3;
    *piVar3 = *piVar3 + -1;
    UNLOCK();
    if (local_18 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_148 + -0x18));
    }
  }
  local_198[1] = 0x60c370;
  std::locale::~locale(local_158);
  std::ios_base::~ios_base(local_140);
  if ((allocator *)(local_38[0] + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar3 = (int *)(local_38[0] + -8);
    LOCK();
    iVar1 = *piVar3;
    *piVar3 = *piVar3 + -1;
    UNLOCK();
    local_198[0] = CONCAT44(local_198[0]._4_4_,iVar1);
    if (iVar1 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_38[0] + -0x18));
    }
  }
  return;
}


// Function: FUN_00403b00

/* WARNING: Removing unreachable block (ram,0x0040401f) */

undefined8 FUN_00403b00(undefined8 param_1)

{
  long lVar1;
  long *plVar2;
  ostream oVar3;
  tm *ptVar4;
  ostream *poVar5;
  int *piVar6;
  long local_1b0 [2];
  undefined8 local_1a0;
  undefined8 local_198;
  locale local_160 [16];
  long local_150;
  ios_base local_148 [264];
  timeval local_40;
  int local_2c;
  
  gettimeofday(&local_40,(__timezone_ptr_t)0x0);
  ptVar4 = localtime(&local_40.tv_sec);
  std::stringstream::stringstream((stringstream *)local_1b0,0x18);
                    /* try { // try from 00403b4d to 00404076 has its CatchHandler @ 0040407c */
  poVar5 = (ostream *)std::ostream::operator<<((ostream *)&local_1a0,ptVar4->tm_year + 0x76c);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5,"-",1);
  *(undefined8 *)(poVar5 + *(long *)(*(long *)poVar5 + -0x18) + 0x10) = 2;
  lVar1 = *(long *)(*(long *)poVar5 + -0x18);
  if (poVar5[lVar1 + 0xe1] == (ostream)0x0) {
    plVar2 = *(long **)(poVar5 + lVar1 + 0xf0);
    if (plVar2 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      oVar3 = (ostream)(**(code **)(*plVar2 + 0x30))(plVar2,0x20);
    }
    else {
      oVar3 = *(ostream *)((long)plVar2 + 0x59);
    }
    poVar5[lVar1 + 0xe0] = oVar3;
    poVar5[lVar1 + 0xe1] = (ostream)0x1;
  }
  poVar5[lVar1 + 0xe0] = (ostream)0x30;
  poVar5 = (ostream *)std::ostream::operator<<(poVar5,ptVar4->tm_mon + 1);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5,"-",1);
  *(undefined8 *)(poVar5 + *(long *)(*(long *)poVar5 + -0x18) + 0x10) = 2;
  lVar1 = *(long *)(*(long *)poVar5 + -0x18);
  if (poVar5[lVar1 + 0xe1] == (ostream)0x0) {
    plVar2 = *(long **)(poVar5 + lVar1 + 0xf0);
    if (plVar2 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      oVar3 = (ostream)(**(code **)(*plVar2 + 0x30))(plVar2,0x20);
    }
    else {
      oVar3 = *(ostream *)((long)plVar2 + 0x59);
    }
    poVar5[lVar1 + 0xe0] = oVar3;
    poVar5[lVar1 + 0xe1] = (ostream)0x1;
  }
  poVar5[lVar1 + 0xe0] = (ostream)0x30;
  poVar5 = (ostream *)std::ostream::operator<<(poVar5,ptVar4->tm_mday);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5," ",1);
  *(undefined8 *)(poVar5 + *(long *)(*(long *)poVar5 + -0x18) + 0x10) = 2;
  lVar1 = *(long *)(*(long *)poVar5 + -0x18);
  if (poVar5[lVar1 + 0xe1] == (ostream)0x0) {
    plVar2 = *(long **)(poVar5 + lVar1 + 0xf0);
    if (plVar2 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      oVar3 = (ostream)(**(code **)(*plVar2 + 0x30))(plVar2,0x20);
    }
    else {
      oVar3 = *(ostream *)((long)plVar2 + 0x59);
    }
    poVar5[lVar1 + 0xe0] = oVar3;
    poVar5[lVar1 + 0xe1] = (ostream)0x1;
  }
  poVar5[lVar1 + 0xe0] = (ostream)0x30;
  poVar5 = (ostream *)std::ostream::operator<<(poVar5,ptVar4->tm_hour);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5,":",1);
  *(undefined8 *)(poVar5 + *(long *)(*(long *)poVar5 + -0x18) + 0x10) = 2;
  lVar1 = *(long *)(*(long *)poVar5 + -0x18);
  if (poVar5[lVar1 + 0xe1] == (ostream)0x0) {
    plVar2 = *(long **)(poVar5 + lVar1 + 0xf0);
    if (plVar2 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      oVar3 = (ostream)(**(code **)(*plVar2 + 0x30))(plVar2,0x20);
    }
    else {
      oVar3 = *(ostream *)((long)plVar2 + 0x59);
    }
    poVar5[lVar1 + 0xe0] = oVar3;
    poVar5[lVar1 + 0xe1] = (ostream)0x1;
  }
  poVar5[lVar1 + 0xe0] = (ostream)0x30;
  poVar5 = (ostream *)std::ostream::operator<<(poVar5,ptVar4->tm_min);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5,":",1);
  *(undefined8 *)(poVar5 + *(long *)(*(long *)poVar5 + -0x18) + 0x10) = 2;
  lVar1 = *(long *)(*(long *)poVar5 + -0x18);
  if (poVar5[lVar1 + 0xe1] == (ostream)0x0) {
    plVar2 = *(long **)(poVar5 + lVar1 + 0xf0);
    if (plVar2 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      oVar3 = (ostream)(**(code **)(*plVar2 + 0x30))(plVar2,0x20);
    }
    else {
      oVar3 = *(ostream *)((long)plVar2 + 0x59);
    }
    poVar5[lVar1 + 0xe0] = oVar3;
    poVar5[lVar1 + 0xe1] = (ostream)0x1;
  }
  poVar5[lVar1 + 0xe0] = (ostream)0x30;
  poVar5 = (ostream *)std::ostream::operator<<(poVar5,ptVar4->tm_sec);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5," ",1);
  *(undefined8 *)(poVar5 + *(long *)(*(long *)poVar5 + -0x18) + 0x10) = 3;
  lVar1 = *(long *)(*(long *)poVar5 + -0x18);
  if (poVar5[lVar1 + 0xe1] == (ostream)0x0) {
    plVar2 = *(long **)(poVar5 + lVar1 + 0xf0);
    if (plVar2 == (long *)0x0) {
      std::__throw_bad_cast();
    }
    if ((char)plVar2[7] == '\0') {
      std::ctype<char>::_M_widen_init();
      oVar3 = (ostream)(**(code **)(*plVar2 + 0x30))(plVar2,0x20);
    }
    else {
      oVar3 = *(ostream *)((long)plVar2 + 0x59);
    }
    poVar5[lVar1 + 0xe0] = oVar3;
    poVar5[lVar1 + 0xe1] = (ostream)0x1;
  }
  poVar5[lVar1 + 0xe0] = (ostream)0x30;
  poVar5 = std::ostream::_M_insert<long>((long)poVar5);
  std::__ostream_insert<char,std::char_traits<char>>(poVar5," ",1);
  std::stringbuf::str();
  local_1b0[0] = std::stringstream::VTT;
  *(undefined8 *)((long)local_1b0 + *(long *)(std::stringstream::VTT + -0x18)) = DAT_0060c800;
  local_1a0 = DAT_0060c808;
  local_198 = 0x60c750;
  if ((allocator *)(local_150 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar6 = (int *)(local_150 + -8);
    LOCK();
    local_2c = *piVar6;
    *piVar6 = *piVar6 + -1;
    UNLOCK();
    if (local_2c < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_150 + -0x18));
    }
  }
  local_198 = 0x60c370;
  std::locale::~locale(local_160);
  local_1b0[0] = DAT_0060c7d0;
  *(undefined8 *)((long)local_1b0 + *(long *)(DAT_0060c7d0 + -0x18)) = DAT_0060c7d8;
  local_1b0[1] = 0;
  std::ios_base::~ios_base(local_148);
  return param_1;
}


// Function: FUN_00404160

/* WARNING: Removing unreachable block (ram,0x00404439) */
/* WARNING: Removing unreachable block (ram,0x00404959) */
/* WARNING: Removing unreachable block (ram,0x00404464) */
/* WARNING: Removing unreachable block (ram,0x00404382) */
/* WARNING: Removing unreachable block (ram,0x004043f6) */
/* WARNING: Removing unreachable block (ram,0x0040448f) */
/* WARNING: Removing unreachable block (ram,0x004043ad) */
/* WARNING: Removing unreachable block (ram,0x0040425c) */

int * FUN_00404160(int *param_1,int param_2,long param_3)

{
  allocator *paVar1;
  long *plVar2;
  undefined1 uVar3;
  int iVar4;
  int *piVar5;
  ulong *puVar6;
  long lVar7;
  bool bVar8;
  ulong uVar9;
  undefined1 *puVar10;
  ulong *puVar11;
  long lVar12;
  allocator local_1a0 [8];
  ulong *local_198;
  allocator local_190 [8];
  undefined1 *local_188;
  allocator local_180 [8];
  ulong *local_178;
  allocator local_170 [8];
  undefined1 *local_168;
  allocator local_160 [8];
  allocator local_158 [8];
  undefined1 *local_150;
  allocator local_148 [8];
  long local_140;
  allocator local_138 [8];
  long local_130 [6];
  stat local_100;
  
  if (param_2 == 2) {
                    /* try { // try from 00404186 to 0040419a has its CatchHandler @ 004049d2 */
    std::string::string((string *)local_130,*(char **)(param_3 + 8),local_138);
                    /* try { // try from 0040419b to 004041af has its CatchHandler @ 004049dd */
    iVar4 = std::string::compare((char *)local_130);
    if ((allocator *)(local_130[0] + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage
       ) {
      piVar5 = (int *)(local_130[0] + -8);
      LOCK();
      local_100.st_dev._0_4_ = *piVar5;
      *piVar5 = *piVar5 + -1;
      UNLOCK();
      if ((int)local_100.st_dev < 1) {
        std::string::_Rep::_M_destroy((allocator *)(local_130[0] + -0x18));
      }
    }
    if (iVar4 == 0) {
      FUN_00404f60();
                    /* WARNING: Subroutine does not return */
      exit(0);
    }
  }
  *(undefined1 **)(param_1 + 2) = &DAT_0060c338;
  *(undefined1 **)(param_1 + 4) = &DAT_0060c338;
  *param_1 = 0;
  param_1[6] = 0;
  uVar3 = std::string::_Rep::_S_terminal;
  if (1 < param_2) {
    bVar8 = false;
    lVar12 = 1;
    do {
                    /* try { // try from 004044e4 to 004044f3 has its CatchHandler @ 00404a34 */
      std::string::string((string *)&local_140,*(char **)(param_3 + lVar12 * 8),local_148);
                    /* try { // try from 004044f4 to 00404515 has its CatchHandler @ 00404a5f */
      iVar4 = std::string::compare((char *)&local_140);
      if (iVar4 == 0) {
                    /* try { // try from 00404a39 to 00404a68 has its CatchHandler @ 00404c32 */
        FUN_00404f60();
                    /* WARNING: Subroutine does not return */
        exit(0);
      }
      iVar4 = std::string::compare((char *)&local_140);
      if (iVar4 == 0) {
                    /* try { // try from 0040451f to 00404533 has its CatchHandler @ 00404a45 */
        std::string::string((string *)&local_150,*(char **)(param_3 + 8 + lVar12 * 8),local_158);
        puVar10 = local_150;
                    /* try { // try from 00404549 to 00404555 has its CatchHandler @ 00404a4a */
        if ((-1 < *(int *)(local_150 + -8)) &&
           (std::string::_M_leak_hard(), puVar10 = local_150, -1 < *(int *)(local_150 + -8))) {
                    /* try { // try from 0040462c to 00404638 has its CatchHandler @ 00404a80 */
          std::string::_M_leak_hard();
        }
        puVar11 = (ulong *)&DAT_0060c338;
        if (puVar10 != local_150 + *(long *)(local_150 + -0x18)) {
          uVar9 = (long)(local_150 + *(long *)(local_150 + -0x18)) - (long)puVar10;
                    /* try { // try from 00404656 to 00404667 has its CatchHandler @ 00404a88 */
          puVar6 = (ulong *)std::string::_Rep::_S_create(uVar9,0,local_160);
          puVar11 = puVar6 + 3;
          if (uVar9 == 1) {
            *(undefined1 *)puVar11 = *puVar10;
          }
          else {
            memcpy(puVar11,puVar10,uVar9);
          }
          if (puVar6 != &std::string::_Rep::_S_empty_rep_storage) {
            *(undefined4 *)(puVar6 + 2) = 0;
            *puVar6 = uVar9;
            *(undefined1 *)((long)puVar6 + uVar9 + 0x18) = uVar3;
          }
        }
        uVar9 = 0;
        if (puVar11[-3] == 0) {
LAB_0040497a:
                    /* try { // try from 0040497a to 004049cc has its CatchHandler @ 00404bd6 */
          std::__ostream_insert<char,std::char_traits<char>>
                    ((ostream *)&std::cerr,"Error: Invalid value for -f. Expected integer 1-100.",
                     0x34);
          plVar2 = *(long **)(&DAT_0060c930 + *(long *)(std::cerr + -0x18));
          if (plVar2 == (long *)0x0) {
            std::__throw_bad_cast();
          }
          if ((char)plVar2[7] == '\0') {
            std::ctype<char>::_M_widen_init();
            (**(code **)(*plVar2 + 0x30))(plVar2,10);
          }
                    /* try { // try from 00404bb5 to 00404bcb has its CatchHandler @ 00404bd6 */
          std::ostream::put('@');
          std::ostream::flush();
                    /* WARNING: Subroutine does not return */
          exit(1);
        }
        do {
          if (9 < (byte)(*(char *)((long)puVar11 + uVar9) - 0x30U)) goto LAB_0040497a;
          uVar9 = uVar9 + 1;
        } while (uVar9 < puVar11[-3]);
        lVar7 = strtol((char *)puVar11,(char **)0x0,10);
        if (99 < (int)lVar7 - 1U) goto LAB_0040497a;
        *param_1 = (int)lVar7;
        if ((allocator *)(puVar11 + -3) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
          puVar6 = puVar11 + -1;
          LOCK();
          local_100.st_dev._0_4_ = (int)*puVar6;
          *(int *)puVar6 = (int)*puVar6 + -1;
          UNLOCK();
          if ((int)local_100.st_dev < 1) {
            std::string::_Rep::_M_destroy((allocator *)(puVar11 + -3));
          }
        }
        paVar1 = (allocator *)(local_150 + -0x18);
        if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
          piVar5 = (int *)(local_150 + -8);
          LOCK();
          local_100.st_dev._0_4_ = *piVar5;
          *piVar5 = *piVar5 + -1;
          UNLOCK();
          goto joined_r0x0040440b;
        }
      }
      else {
                    /* try { // try from 00404570 to 0040457c has its CatchHandler @ 00404a5f */
        iVar4 = std::string::compare((char *)&local_140);
        if (iVar4 == 0) {
                    /* try { // try from 00404586 to 00404594 has its CatchHandler @ 00404a52 */
          std::string::string((string *)&local_168,*(char **)(param_3 + 8 + lVar12 * 8),local_170);
          puVar10 = local_168;
                    /* try { // try from 004045a7 to 004045b0 has its CatchHandler @ 00404a57 */
          if ((-1 < *(int *)(local_168 + -8)) &&
             (std::string::_M_leak_hard(), puVar10 = local_168, -1 < *(int *)(local_168 + -8))) {
                    /* try { // try from 00404715 to 0040471e has its CatchHandler @ 00404a90 */
            std::string::_M_leak_hard();
          }
          puVar11 = (ulong *)&DAT_0060c338;
          if (puVar10 != local_168 + *(long *)(local_168 + -0x18)) {
            uVar9 = (long)(local_168 + *(long *)(local_168 + -0x18)) - (long)puVar10;
                    /* try { // try from 0040473d to 0040474e has its CatchHandler @ 00404a98 */
            puVar6 = (ulong *)std::string::_Rep::_S_create(uVar9,0,local_180);
            puVar11 = puVar6 + 3;
            if (uVar9 == 1) {
              *(undefined1 *)puVar11 = *puVar10;
            }
            else {
              memcpy(puVar11,puVar10,uVar9);
            }
            if (puVar6 != &std::string::_Rep::_S_empty_rep_storage) {
              *(undefined4 *)(puVar6 + 2) = 0;
              *puVar6 = uVar9;
              *(undefined1 *)((long)puVar6 + uVar9 + 0x18) = uVar3;
            }
          }
                    /* try { // try from 004047d7 to 0040481f has its CatchHandler @ 00404b08 */
          local_178 = puVar11;
          iVar4 = std::string::compare((ulong)&local_178,0,(char *)0x2);
          if ((iVar4 != 0) && (iVar4 = __xstat(1,(char *)local_178,&local_100), iVar4 != 0)) {
                    /* try { // try from 00404ab0 to 00404b02 has its CatchHandler @ 00404d4b */
            std::__ostream_insert<char,std::char_traits<char>>
                      ((ostream *)&std::cerr,"Error: Invalid path for -p. Path does not exist.",0x30
                      );
            plVar2 = *(long **)(&DAT_0060c930 + *(long *)(std::cerr + -0x18));
            if (plVar2 == (long *)0x0) {
              std::__throw_bad_cast();
            }
            if ((char)plVar2[7] == '\0') {
              std::ctype<char>::_M_widen_init();
              (**(code **)(*plVar2 + 0x30))(plVar2,10);
            }
                    /* try { // try from 00404c3d to 00404c53 has its CatchHandler @ 00404d4b */
            std::ostream::put('@');
            std::ostream::flush();
                    /* WARNING: Subroutine does not return */
            exit(1);
          }
          std::string::assign((string *)(param_1 + 2));
          if ((allocator *)(local_178 + -3) != (allocator *)&std::string::_Rep::_S_empty_rep_storage
             ) {
            puVar11 = local_178 + -1;
            LOCK();
            local_100.st_dev._0_4_ = (int)*puVar11;
            *(int *)puVar11 = (int)*puVar11 + -1;
            UNLOCK();
            if ((int)local_100.st_dev < 1) {
              std::string::_Rep::_M_destroy((allocator *)(local_178 + -3));
            }
          }
          paVar1 = (allocator *)(local_168 + -0x18);
          bVar8 = true;
          if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
            piVar5 = (int *)(local_168 + -8);
            LOCK();
            local_100.st_dev._0_4_ = *piVar5;
            *piVar5 = *piVar5 + -1;
            UNLOCK();
joined_r0x0040440b:
            if ((int)local_100.st_dev < 1) {
              std::string::_Rep::_M_destroy(paVar1);
            }
          }
        }
        else {
                    /* try { // try from 004045d0 to 004045dc has its CatchHandler @ 00404a5f */
          iVar4 = std::string::compare((char *)&local_140);
          if (iVar4 != 0) {
            FUN_00404f60();
                    /* WARNING: Subroutine does not return */
            exit(1);
          }
                    /* try { // try from 004045ea to 004045f8 has its CatchHandler @ 00404a73 */
          std::string::string((string *)&local_188,*(char **)(param_3 + 8 + lVar12 * 8),local_190);
          puVar10 = local_188;
                    /* try { // try from 0040460b to 00404614 has its CatchHandler @ 00404a78 */
          if ((-1 < *(int *)(local_188 + -8)) &&
             (std::string::_M_leak_hard(), puVar10 = local_188, -1 < *(int *)(local_188 + -8))) {
                    /* try { // try from 00404762 to 0040476b has its CatchHandler @ 00404aa0 */
            std::string::_M_leak_hard();
          }
          puVar11 = (ulong *)&DAT_0060c338;
          if (puVar10 != local_188 + *(long *)(local_188 + -0x18)) {
            uVar9 = (long)(local_188 + *(long *)(local_188 + -0x18)) - (long)puVar10;
                    /* try { // try from 0040478a to 0040479b has its CatchHandler @ 00404aa8 */
            puVar6 = (ulong *)std::string::_Rep::_S_create(uVar9,0,local_1a0);
            puVar11 = puVar6 + 3;
            if (uVar9 == 1) {
              *(undefined1 *)puVar11 = *puVar10;
            }
            else {
              memcpy(puVar11,puVar10,uVar9);
            }
            if (puVar6 != &std::string::_Rep::_S_empty_rep_storage) {
              *(undefined4 *)(puVar6 + 2) = 0;
              *puVar6 = uVar9;
              *(undefined1 *)((long)puVar6 + uVar9 + 0x18) = uVar3;
            }
          }
          local_198 = puVar11;
                    /* try { // try from 004048a2 to 004048b0 has its CatchHandler @ 00404b0d */
          std::string::assign((string *)(param_1 + 4));
          if ((allocator *)(local_198 + -3) != (allocator *)&std::string::_Rep::_S_empty_rep_storage
             ) {
            puVar11 = local_198 + -1;
            LOCK();
            local_100.st_dev._0_4_ = (int)*puVar11;
            *(int *)puVar11 = (int)*puVar11 + -1;
            UNLOCK();
            if ((int)local_100.st_dev < 1) {
              std::string::_Rep::_M_destroy((allocator *)(local_198 + -3));
            }
          }
          paVar1 = (allocator *)(local_188 + -0x18);
          if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
            piVar5 = (int *)(local_188 + -8);
            LOCK();
            local_100.st_dev._0_4_ = *piVar5;
            *piVar5 = *piVar5 + -1;
            UNLOCK();
            goto joined_r0x0040440b;
          }
        }
      }
      if ((allocator *)(local_140 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage)
      {
        piVar5 = (int *)(local_140 + -8);
        LOCK();
        local_100.st_dev._0_4_ = *piVar5;
        *piVar5 = *piVar5 + -1;
        UNLOCK();
        if ((int)local_100.st_dev < 1) {
          std::string::_Rep::_M_destroy((allocator *)(local_140 + -0x18));
        }
      }
      lVar12 = lVar12 + 2;
    } while ((int)lVar12 < param_2);
    if (bVar8) {
      return param_1;
    }
  }
                    /* try { // try from 00404b55 to 00404bac has its CatchHandler @ 00404da8 */
  std::__ostream_insert<char,std::char_traits<char>>
            ((ostream *)&std::cerr,"Error: Missing required argument -p.",0x24);
  plVar2 = *(long **)(&DAT_0060c930 + *(long *)(std::cerr + -0x18));
  if (plVar2 == (long *)0x0) {
    std::__throw_bad_cast();
  }
  if ((char)plVar2[7] == '\0') {
    std::ctype<char>::_M_widen_init();
    (**(code **)(*plVar2 + 0x30))(plVar2,10);
  }
                    /* try { // try from 00404cc4 to 00404cdf has its CatchHandler @ 00404da8 */
  std::ostream::put('@');
  std::ostream::flush();
  FUN_00404f60();
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: FUN_00404f60

void FUN_00404f60(void)

{
  long *plVar1;
  size_t sVar2;
  int iVar3;
  ulong uVar4;
  pthread_mutex_t *__mutex;
  
  sVar2 = wcslen(L"Usage:");
  iVar3 = 0x408950;
  std::__ostream_insert<wchar_t,std::char_traits<wchar_t>>((wostream *)&std::wcout,L"Usage:",sVar2);
  plVar1 = *(long **)(&DAT_0060c710 + *(long *)(std::wcout + -0x18));
  if (plVar1 != (long *)0x0) {
    (**(code **)(*plVar1 + 0x50))(plVar1,10);
    std::wostream::put(L'\x0060c620');
    std::wostream::flush();
    sVar2 = wcslen(L"  program -f <1-100> -p <path>");
    iVar3 = 0x40896c;
    std::__ostream_insert<wchar_t,std::char_traits<wchar_t>>
              ((wostream *)&std::wcout,L"  program -f <1-100> -p <path>",sVar2);
    plVar1 = *(long **)(&DAT_0060c710 + *(long *)(std::wcout + -0x18));
    if (plVar1 != (long *)0x0) {
      (**(code **)(*plVar1 + 0x50))(plVar1,10);
      std::wostream::put(L'\x0060c620');
      std::wostream::flush();
      sVar2 = wcslen(L"Options:");
      iVar3 = 0x4089e8;
      std::__ostream_insert<wchar_t,std::char_traits<wchar_t>>
                ((wostream *)&std::wcout,L"Options:",sVar2);
      plVar1 = *(long **)(&DAT_0060c710 + *(long *)(std::wcout + -0x18));
      if (plVar1 != (long *)0x0) {
        (**(code **)(*plVar1 + 0x50))(plVar1,10);
        std::wostream::put(L'\x0060c620');
        std::wostream::flush();
        sVar2 = wcslen(L"  -f   Fraction value (integer 1 .. 100).");
        iVar3 = 0x408a0c;
        std::__ostream_insert<wchar_t,std::char_traits<wchar_t>>
                  ((wostream *)&std::wcout,L"  -f   Fraction value (integer 1 .. 100).",sVar2);
        plVar1 = *(long **)(&DAT_0060c710 + *(long *)(std::wcout + -0x18));
        if (plVar1 != (long *)0x0) {
          (**(code **)(*plVar1 + 0x50))(plVar1,10);
          std::wostream::put(L'\x0060c620');
          std::wostream::flush();
          sVar2 = wcslen(L"  -p   Path to file or directory (local or network).");
          iVar3 = 0x408ab4;
          std::__ostream_insert<wchar_t,std::char_traits<wchar_t>>
                    ((wostream *)&std::wcout,L"  -p   Path to file or directory (local or network)."
                     ,sVar2);
          plVar1 = *(long **)(&DAT_0060c710 + *(long *)(std::wcout + -0x18));
          if (plVar1 != (long *)0x0) {
            (**(code **)(*plVar1 + 0x50))(plVar1,10);
            std::wostream::put(L'\x0060c620');
            std::wostream::flush();
            return;
          }
        }
      }
    }
  }
  uVar4 = 0;
  std::__throw_bad_cast();
  __mutex = (pthread_mutex_t *)((long)iVar3 * 0x28 + DAT_0060c988);
  if ((uVar4 & 1) != 0) {
    pthread_mutex_lock(__mutex);
    return;
  }
  pthread_mutex_unlock(__mutex);
  return;
}


// Function: FUN_00405110

void FUN_00405110(uint param_1,int param_2)

{
  pthread_mutex_t *__mutex;
  
  __mutex = (pthread_mutex_t *)((long)param_2 * 0x28 + DAT_0060c988);
  if ((param_1 & 1) != 0) {
    pthread_mutex_lock(__mutex);
    return;
  }
  pthread_mutex_unlock(__mutex);
  return;
}


// Function: FUN_00405150

void FUN_00405150(void)

{
  int iVar1;
  long lVar2;
  
  iVar1 = CRYPTO_num_locks();
  DAT_0060c988 = malloc((long)iVar1 * 0x28);
  lVar2 = 0;
  if (0 < iVar1) {
    while( true ) {
      pthread_mutex_init((pthread_mutex_t *)((long)DAT_0060c988 + lVar2),(pthread_mutexattr_t *)0x0)
      ;
      iVar1 = iVar1 + -1;
      if (iVar1 == 0) break;
      lVar2 = lVar2 + 0x28;
    }
  }
  CRYPTO_set_locking_callback(FUN_00405110);
  CRYPTO_set_id_callback(pthread_self);
  return;
}


// Function: FUN_004051c0

void FUN_004051c0(void)

{
  int iVar1;
  long lVar2;
  
  iVar1 = CRYPTO_num_locks();
  lVar2 = 0;
  if (0 < iVar1) {
    do {
      pthread_mutex_destroy((pthread_mutex_t *)((long)DAT_0060c988 + lVar2));
      lVar2 = lVar2 + 0x28;
      iVar1 = iVar1 + -1;
    } while (iVar1 != 0);
  }
  free(DAT_0060c988);
  CRYPTO_set_locking_callback((func *)0x0);
  CRYPTO_set_id_callback((func *)0x0);
  return;
}


// Function: FUN_00405210

void FUN_00405210(void)

{
  int iVar1;
  long lVar2;
  
  iVar1 = CRYPTO_num_locks();
  lVar2 = 0;
  if (0 < iVar1) {
    do {
      pthread_mutex_destroy((pthread_mutex_t *)((long)DAT_0060c988 + lVar2));
      lVar2 = lVar2 + 0x28;
      iVar1 = iVar1 + -1;
    } while (iVar1 != 0);
  }
  free(DAT_0060c988);
  CRYPTO_set_locking_callback((func *)0x0);
  CRYPTO_set_id_callback((func *)0x0);
  return;
}


// Function: FUN_00405260

void FUN_00405260(void)

{
  int iVar1;
  long lVar2;
  
  iVar1 = CRYPTO_num_locks();
  DAT_0060c988 = malloc((long)iVar1 * 0x28);
  if (0 < iVar1) {
    pthread_mutex_init(DAT_0060c988,(pthread_mutexattr_t *)0x0);
    if (iVar1 != 1) {
      iVar1 = iVar1 + -1;
      lVar2 = 0x28;
      do {
        pthread_mutex_init((pthread_mutex_t *)((long)DAT_0060c988 + lVar2),
                           (pthread_mutexattr_t *)0x0);
        lVar2 = lVar2 + 0x28;
        iVar1 = iVar1 + -1;
      } while (iVar1 != 0);
    }
  }
  CRYPTO_set_locking_callback(FUN_00405110);
  CRYPTO_set_id_callback(pthread_self);
  return;
}


// Function: FUN_004052e0

/* WARNING: Removing unreachable block (ram,0x00405838) */
/* WARNING: Removing unreachable block (ram,0x00405d7c) */
/* WARNING: Removing unreachable block (ram,0x00405e77) */
/* WARNING: Removing unreachable block (ram,0x00405f8b) */
/* WARNING: Removing unreachable block (ram,0x004061d0) */
/* WARNING: Removing unreachable block (ram,0x00406495) */
/* WARNING: Removing unreachable block (ram,0x004064a9) */
/* WARNING: Removing unreachable block (ram,0x00406907) */
/* WARNING: Removing unreachable block (ram,0x00406984) */
/* WARNING: Removing unreachable block (ram,0x00406ffe) */
/* WARNING: Removing unreachable block (ram,0x00406b07) */
/* WARNING: Removing unreachable block (ram,0x00406082) */
/* WARNING: Removing unreachable block (ram,0x004057fe) */
/* WARNING: Removing unreachable block (ram,0x0040581b) */
/* WARNING: Removing unreachable block (ram,0x00406d69) */
/* WARNING: Removing unreachable block (ram,0x00406eff) */
/* WARNING: Removing unreachable block (ram,0x00406a4c) */
/* WARNING: Removing unreachable block (ram,0x00406e80) */
/* WARNING: Removing unreachable block (ram,0x00406b6a) */
/* WARNING: Removing unreachable block (ram,0x00406472) */
/* WARNING: Removing unreachable block (ram,0x0040632a) */
/* WARNING: Removing unreachable block (ram,0x00405fa8) */
/* WARNING: Removing unreachable block (ram,0x00405e94) */
/* WARNING: Removing unreachable block (ram,0x00405d99) */
/* WARNING: Removing unreachable block (ram,0x00405c61) */
/* WARNING: Removing unreachable block (ram,0x00405855) */
/* WARNING: Removing unreachable block (ram,0x00406d43) */
/* WARNING: Removing unreachable block (ram,0x004060c5) */
/* WARNING: Removing unreachable block (ram,0x00405f6e) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_004052e0(string *param_1)

{
  allocator *paVar1;
  string *psVar2;
  double dVar3;
  long lVar4;
  uchar *puVar5;
  char cVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  __off_t _Var10;
  ssize_t sVar11;
  char *pcVar12;
  long *plVar13;
  int *piVar14;
  RSA *rsa;
  size_t __n;
  size_t sVar15;
  ulong uVar16;
  size_t __nbytes;
  undefined1 **ppuVar17;
  long __offset;
  long lVar18;
  bool bVar19;
  undefined8 uStack_b40;
  undefined1 *local_b38;
  int local_b2c;
  size_t local_b28;
  int local_b20;
  int local_b1c;
  void *local_b18;
  string *local_b10;
  allocator local_b08 [8];
  long local_b00;
  char *local_af8;
  allocator local_af0 [8];
  long local_ae8;
  allocator local_ae0 [8];
  long local_ad8;
  allocator local_ad0 [8];
  long local_ac8;
  long local_ac0;
  undefined8 local_ab8;
  undefined4 local_ab0;
  undefined4 local_aac;
  undefined4 local_aa8;
  undefined4 local_aa4;
  undefined4 local_aa0;
  undefined4 local_a9c;
  undefined4 local_a98;
  undefined4 local_a94;
  int local_a90;
  undefined4 local_a8c;
  undefined4 local_a88;
  undefined4 local_a84;
  undefined1 local_a80 [8];
  undefined1 local_a78 [32];
  allocator local_a58 [8];
  long local_a50;
  allocator local_a48 [8];
  long local_a40;
  uchar local_a38 [512];
  uchar local_838 [520];
  allocator local_630 [8];
  long local_628;
  uchar *local_620;
  allocator local_618 [8];
  long local_610;
  allocator local_608 [8];
  long local_600;
  uchar *local_5f8;
  long lStack_5f0;
  undefined8 local_5e8;
  allocator local_5d8 [8];
  long local_5d0;
  allocator local_5c8 [8];
  long local_5c0;
  undefined1 local_5b8 [4];
  int local_5b4;
  long local_5b0;
  uchar local_5a8 [512];
  uchar local_3a8 [512];
  long local_1a8;
  allocator local_1a0 [8];
  long local_198;
  long local_190;
  allocator local_188 [8];
  long local_180;
  long local_178;
  allocator local_170 [8];
  long local_168;
  long local_160;
  long local_158;
  long local_150;
  allocator local_148 [8];
  long local_140;
  char *local_138 [24];
  int local_78 [18];
  
  uStack_b40 = 0x40530d;
  local_b10 = param_1;
  std::string::string((string *)local_138,param_1);
                    /* try { // try from 0040530d to 00405324 has its CatchHandler @ 004064cc */
  uStack_b40 = 0x405325;
  std::string::string((string *)&local_140,"attacker",local_148);
                    /* try { // try from 00405325 to 0040533c has its CatchHandler @ 004066ee */
  uStack_b40 = 0x40533d;
  std::operator+((char *)&local_150,(string *)"decrypt file: ");
                    /* try { // try from 0040533d to 0040534a has its CatchHandler @ 004064d4 */
  uStack_b40 = 0x40534b;
  FUN_00403600(&local_150,0);
  if ((allocator *)(local_150 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar14 = (int *)(local_150 + -8);
    LOCK();
    local_78[0] = *piVar14;
    *piVar14 = *piVar14 + -1;
    UNLOCK();
    if (local_78[0] < 1) {
      uStack_b40 = 0x405816;
      std::string::_Rep::_M_destroy((allocator *)(local_150 + -0x18));
    }
  }
                    /* try { // try from 00405364 to 0040537b has its CatchHandler @ 004066ee */
  uStack_b40 = 0x40537c;
  std::operator+((char *)&local_158,(string *)&DAT_00408d1c);
  psVar2 = *(string **)(local_158 + -0x18);
  if (*(string **)(local_138[0] + -0x18) < psVar2) {
    bVar19 = false;
  }
  else {
                    /* try { // try from 0040539b to 004053ad has its CatchHandler @ 00406519 */
    uStack_b40 = 0x4053ae;
    iVar7 = std::string::compare
                      ((ulong)local_138,(long)*(string **)(local_138[0] + -0x18) - (long)psVar2,
                       psVar2);
    bVar19 = iVar7 == 0;
  }
  if ((allocator *)(local_158 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar14 = (int *)(local_158 + -8);
    LOCK();
    local_78[0] = *piVar14;
    *piVar14 = *piVar14 + -1;
    UNLOCK();
    if (local_78[0] < 1) {
      uStack_b40 = 0x405833;
      std::string::_Rep::_M_destroy((allocator *)(local_158 + -0x18));
    }
  }
  ppuVar17 = &local_b38;
  if (bVar19) {
                    /* try { // try from 004053db to 0040543d has its CatchHandler @ 004066ee */
    uStack_b40 = 0x4053e7;
    iVar7 = open(local_138[0],2);
    if (iVar7 == -1) {
      uStack_b40 = 0x4054b5;
      piVar14 = __errno_location();
      uStack_b40 = 0x4054bc;
      pcVar12 = strerror(*piVar14);
                    /* try { // try from 004054bc to 004054d1 has its CatchHandler @ 004065a8 */
      uStack_b40 = 0x4054d2;
      std::string::string((string *)&local_168,pcVar12,local_170);
                    /* try { // try from 004054d2 to 004054e9 has its CatchHandler @ 004065ad */
      uStack_b40 = 0x4054ea;
      plVar13 = (long *)std::string::insert((ulong)&local_168,(char *)0x0,0x408bb8);
      local_160 = *plVar13;
      *plVar13 = (long)&DAT_0060c338;
                    /* try { // try from 004054fb to 0040550b has its CatchHandler @ 004065b8 */
      uStack_b40 = 0x40550c;
      FUN_00403600(&local_160,1);
      if ((allocator *)(local_160 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage)
      {
        piVar14 = (int *)(local_160 + -8);
        LOCK();
        local_78[0] = *piVar14;
        *piVar14 = *piVar14 + -1;
        UNLOCK();
        if (local_78[0] < 1) {
          uStack_b40 = 0x405db1;
          std::string::_Rep::_M_destroy((allocator *)(local_160 + -0x18));
        }
      }
      ppuVar17 = &local_b38;
      if ((allocator *)(local_168 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage)
      {
        piVar14 = (int *)(local_168 + -8);
        LOCK();
        local_78[0] = *piVar14;
        *piVar14 = *piVar14 + -1;
        UNLOCK();
        ppuVar17 = &local_b38;
        if (local_78[0] < 1) {
          uStack_b40 = 0x405d94;
          std::string::_Rep::_M_destroy((allocator *)(local_168 + -0x18));
          ppuVar17 = &local_b38;
        }
      }
    }
    else {
      uStack_b40 = 0x405403;
      _Var10 = lseek(iVar7,0,2);
      if (_Var10 == -1) {
        uStack_b40 = 0x405569;
        piVar14 = __errno_location();
        uStack_b40 = 0x405570;
        pcVar12 = strerror(*piVar14);
                    /* try { // try from 00405570 to 00405585 has its CatchHandler @ 004065fd */
        uStack_b40 = 0x405586;
        std::string::string((string *)&local_180,pcVar12,local_188);
                    /* try { // try from 00405586 to 0040559d has its CatchHandler @ 00406602 */
        uStack_b40 = 0x40559e;
        plVar13 = (long *)std::string::insert((ulong)&local_180,(char *)0x0,0x408bdb);
        local_178 = *plVar13;
        *plVar13 = (long)&DAT_0060c338;
                    /* try { // try from 004055af to 004055bf has its CatchHandler @ 0040660d */
        uStack_b40 = 0x4055c0;
        FUN_00403600(&local_178,1);
        if ((allocator *)(local_178 + -0x18) !=
            (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
          piVar14 = (int *)(local_178 + -8);
          LOCK();
          local_78[0] = *piVar14;
          *piVar14 = *piVar14 + -1;
          UNLOCK();
          if (local_78[0] < 1) {
            uStack_b40 = 0x405e8f;
            std::string::_Rep::_M_destroy((allocator *)(local_178 + -0x18));
          }
        }
        if ((allocator *)(local_180 + -0x18) !=
            (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
          piVar14 = (int *)(local_180 + -8);
          LOCK();
          local_78[0] = *piVar14;
          *piVar14 = *piVar14 + -1;
          UNLOCK();
          if (local_78[0] < 1) {
            uStack_b40 = 0x405eac;
            std::string::_Rep::_M_destroy((allocator *)(local_180 + -0x18));
          }
        }
                    /* try { // try from 004055f2 to 004055f9 has its CatchHandler @ 004066ee */
        uStack_b40 = 0x4055fa;
        close(iVar7);
        ppuVar17 = &local_b38;
      }
      else {
        uStack_b40 = 0x405420;
        _Var10 = lseek(iVar7,_Var10 + -0x418,0);
        if (_Var10 == -1) {
          uStack_b40 = 0x405604;
          piVar14 = __errno_location();
          uStack_b40 = 0x40560b;
          pcVar12 = strerror(*piVar14);
                    /* try { // try from 0040560b to 00405620 has its CatchHandler @ 00406652 */
          uStack_b40 = 0x405621;
          std::string::string((string *)&local_198,pcVar12,local_1a0);
                    /* try { // try from 00405621 to 00405638 has its CatchHandler @ 00406657 */
          uStack_b40 = 0x405639;
          plVar13 = (long *)std::string::insert((ulong)&local_198,(char *)0x0,0x408bf5);
          local_190 = *plVar13;
          *plVar13 = (long)&DAT_0060c338;
                    /* try { // try from 0040564a to 0040565a has its CatchHandler @ 00406662 */
          uStack_b40 = 0x40565b;
          FUN_00403600(&local_190,1);
          if ((allocator *)(local_190 + -0x18) !=
              (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
            piVar14 = (int *)(local_190 + -8);
            LOCK();
            local_78[0] = *piVar14;
            *piVar14 = *piVar14 + -1;
            UNLOCK();
            if (local_78[0] < 1) {
              uStack_b40 = 0x405f86;
              std::string::_Rep::_M_destroy((allocator *)(local_190 + -0x18));
            }
          }
          if ((allocator *)(local_198 + -0x18) !=
              (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
            piVar14 = (int *)(local_198 + -8);
            LOCK();
            local_78[0] = *piVar14;
            *piVar14 = *piVar14 + -1;
            UNLOCK();
            if (local_78[0] < 1) {
              uStack_b40 = 0x405fa3;
              std::string::_Rep::_M_destroy((allocator *)(local_198 + -0x18));
            }
          }
                    /* try { // try from 0040568d to 00405694 has its CatchHandler @ 004066ee */
          uStack_b40 = 0x405695;
          close(iVar7);
          ppuVar17 = &local_b38;
        }
        else {
          uStack_b40 = 0x40543e;
          sVar11 = read(iVar7,local_5b8,0x418);
          if (sVar11 == 0x418) {
            if (local_1a8 == -0x1041ffffffff5222) {
              local_5f8 = (uchar *)0x0;
              lStack_5f0 = 0;
              local_5e8 = 0;
                    /* try { // try from 00405887 to 0040589e has its CatchHandler @ 004066f9 */
              uStack_b40 = 0x40589f;
              std::string::string((string *)&local_600,&DAT_00408d60,local_608);
                    /* try { // try from 0040589f to 004058b4 has its CatchHandler @ 004066fe */
              uStack_b40 = 0x4058b2;
              cVar6 = FUN_00407f50(&local_600,&local_5f8);
              if ((allocator *)(local_600 + -0x18) !=
                  (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                piVar14 = (int *)(local_600 + -8);
                LOCK();
                local_78[0] = *piVar14;
                *piVar14 = *piVar14 + -1;
                UNLOCK();
                if (local_78[0] < 1) {
                  uStack_b40 = 0x4060dd;
                  std::string::_Rep::_M_destroy((allocator *)(local_600 + -0x18));
                }
              }
              if (cVar6 == '\0') {
                    /* try { // try from 00405c7e to 00405c95 has its CatchHandler @ 004067df */
                uStack_b40 = 0x405c96;
                std::string::string((string *)&local_610,"Invalid hex input",local_618);
                    /* try { // try from 00405c96 to 00405ca6 has its CatchHandler @ 004067e4 */
                uStack_b40 = 0x405ca7;
                FUN_00403600(&local_610,1);
                if ((allocator *)(local_610 + -0x18) !=
                    (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                  piVar14 = (int *)(local_610 + -8);
                  LOCK();
                  local_78[0] = *piVar14;
                  *piVar14 = *piVar14 + -1;
                  UNLOCK();
                  if (local_78[0] < 1) {
                    uStack_b40 = 0x4061e8;
                    std::string::_Rep::_M_destroy((allocator *)(local_610 + -0x18));
                  }
                }
                    /* try { // try from 00405cc0 to 00405cc7 has its CatchHandler @ 00406e7b */
                uStack_b40 = 0x405cc8;
                close(iVar7);
                bVar19 = true;
                ppuVar17 = &local_b38;
                if (param_1 != (string *)0x0) {
                  paVar1 = (allocator *)(*(long *)param_1 + -0x18);
                  if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                    piVar14 = (int *)(*(long *)param_1 + -8);
                    LOCK();
                    local_78[0] = *piVar14;
                    *piVar14 = *piVar14 + -1;
                    UNLOCK();
                    goto joined_r0x00406333;
                  }
                  goto LAB_00405f22;
                }
              }
              else {
                local_620 = local_5f8;
                    /* try { // try from 004058ef to 00405968 has its CatchHandler @ 00406e7b */
                uStack_b40 = 0x4058fd;
                rsa = d2i_RSAPrivateKey((RSA **)0x0,&local_620,lStack_5f0 - (long)local_5f8);
                if (rsa == (RSA *)0x0) {
                    /* try { // try from 00405e02 to 00405e19 has its CatchHandler @ 00406829 */
                  uStack_b40 = 0x405e1a;
                  std::string::string((string *)&local_628,"Invalid load private key",local_630);
                    /* try { // try from 00405e1a to 00405e2a has its CatchHandler @ 0040682e */
                  uStack_b40 = 0x405e2b;
                  FUN_00403600(&local_628,1);
                  if ((allocator *)(local_628 + -0x18) !=
                      (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                    piVar14 = (int *)(local_628 + -8);
                    LOCK();
                    local_78[0] = *piVar14;
                    *piVar14 = *piVar14 + -1;
                    UNLOCK();
                    if (local_78[0] < 1) {
                      uStack_b40 = 0x406490;
                      std::string::_Rep::_M_destroy((allocator *)(local_628 + -0x18));
                    }
                  }
                    /* try { // try from 00405e44 to 00405e4b has its CatchHandler @ 00406e7b */
                  uStack_b40 = 0x405e4c;
                  close(iVar7);
                }
                else {
                  uStack_b40 = 0x40592a;
                  iVar8 = RSA_private_decrypt(0x200,local_5a8,local_838,rsa,1);
                  if (0 < iVar8) {
                    uStack_b40 = 0x405957;
                    iVar9 = RSA_private_decrypt(0x200,local_3a8,local_a38,rsa,1);
                    if (iVar9 < 1) {
                    /* try { // try from 00405fc5 to 00405fdc has its CatchHandler @ 004068bd */
                      uStack_b40 = 0x405fdd;
                      std::string::string((string *)&local_a50,"error decrypt nonce",local_a58);
                    /* try { // try from 00405fdd to 00405fed has its CatchHandler @ 004068c2 */
                      uStack_b40 = 0x405fee;
                      FUN_00403600(&local_a50,1);
                      if ((allocator *)(local_a50 + -0x18) !=
                          (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                        piVar14 = (int *)(local_a50 + -8);
                        LOCK();
                        local_78[0] = *piVar14;
                        *piVar14 = *piVar14 + -1;
                        UNLOCK();
                        if (local_78[0] < 1) {
                          uStack_b40 = 0x406b88;
                          std::string::_Rep::_M_destroy((allocator *)(local_a50 + -0x18));
                        }
                      }
                    /* try { // try from 00406007 to 00406016 has its CatchHandler @ 00406e7b */
                      uStack_b40 = 0x40600f;
                      close(iVar7);
                      uStack_b40 = 0x406017;
                      RSA_free(rsa);
                      bVar19 = true;
                      ppuVar17 = &local_b38;
                      if (param_1 != (string *)0x0) {
                        paVar1 = (allocator *)(*(long *)param_1 + -0x18);
                        if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                          piVar14 = (int *)(*(long *)param_1 + -8);
                          LOCK();
                          local_78[0] = *piVar14;
                          *piVar14 = *piVar14 + -1;
                          UNLOCK();
                          goto joined_r0x00406333;
                        }
                        goto LAB_00405f22;
                      }
                    }
                    else {
                      uStack_b40 = 0x405969;
                      RSA_free(rsa);
                      uStack_b40 = 0x40597f;
                      memcpy(local_a78,local_838,(long)iVar8);
                      uStack_b40 = 0x405995;
                      memcpy(local_a80,local_a38,(long)iVar9);
                      local_ac0 = 0x7224256340747440;
                      local_ab8 = 0x72242563306c3030;
                      local_ab0 = (undefined4)local_a78._0_8_;
                      local_aac = SUB84(local_a78._0_8_,4);
                      local_aa8 = (undefined4)local_a78._8_8_;
                      local_aa4 = SUB84(local_a78._8_8_,4);
                      local_aa0 = (undefined4)local_a78._16_8_;
                      local_a9c = SUB84(local_a78._16_8_,4);
                      local_a98 = (undefined4)local_a78._24_8_;
                      local_a94 = SUB84(local_a78._24_8_,4);
                      local_a90 = 0;
                      local_a8c = 0;
                      local_a88 = local_a80._0_4_;
                      local_a84 = local_a80._4_4_;
                      dVar3 = (double)((long)(((ulong)(local_5b0 >> 0x3f) >> 0x2c) + local_5b0) >>
                                      0x14);
                      __nbytes = 0x1000;
                      if (((DAT_00408b88 < dVar3) && (__nbytes = 0x2000, DAT_00408b90 < dVar3)) &&
                         (__nbytes = 0x4000, _DAT_00408b98 < dVar3)) {
                        __nbytes = 0x10000;
                      }
                      lVar4 = -__nbytes;
                      local_b18 = (void *)((long)&local_b38 + lVar4);
                      lVar18 = local_5b0;
                      local_b38 = (undefined1 *)&local_b38;
                      local_b28 = __nbytes;
                      if (0 < local_5b0) {
                        local_b2c = local_5b4;
                        __offset = 0;
                        iVar9 = 0;
                        iVar8 = 0;
                        local_b38 = (undefined1 *)&local_b38;
                        do {
                          if (99 < iVar9) {
                            iVar9 = 0;
                          }
                          if (iVar9 <= local_5b4) {
                    /* try { // try from 00405af5 to 00405b98 has its CatchHandler @ 004060e2 */
                            *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405b0d;
                            local_b1c = iVar8;
                            __n = pread(iVar7,local_b18,__nbytes,__offset);
                            if ((long)__n < 1) {
                    /* try { // try from 004061ed to 00406204 has its CatchHandler @ 0040693a */
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406205;
                              std::string::string((string *)&local_ac8,"pread error",local_ad0);
                    /* try { // try from 00406205 to 00406215 has its CatchHandler @ 0040693f */
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406216;
                              FUN_00403600(&local_ac8,1);
                              if ((allocator *)(local_ac8 + -0x18) !=
                                  (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                                piVar14 = (int *)(local_ac8 + -8);
                                LOCK();
                                local_78[0] = *piVar14;
                                *piVar14 = *piVar14 + -1;
                                UNLOCK();
                                if (local_78[0] < 1) {
                                  *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4069a1;
                                  std::string::_Rep::_M_destroy((allocator *)(local_ac8 + -0x18));
                                }
                              }
                    /* try { // try from 004069a1 to 004069a8 has its CatchHandler @ 00406e7b */
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4069a9;
                              close(iVar7);
                            }
                            else {
                              local_b20 = iVar9;
                              local_a90 = local_b1c;
                              lVar18 = 0;
                              if (0 < (int)__n) {
                                do {
                                  iVar8 = (int)lVar18 % 0x40;
                                  if (iVar8 == 0) {
                                    *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405b60;
                                    FUN_00408120(&local_ac0,local_78);
                                  }
                                  *(byte *)((long)local_b18 + lVar18) =
                                       *(byte *)((long)local_b18 + lVar18) ^
                                       *(byte *)((long)local_78 + (long)iVar8);
                                  lVar18 = lVar18 + 1;
                                } while ((int)__n != (int)lVar18);
                              }
                              param_1 = local_b10;
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405b99;
                              sVar15 = pwrite(iVar7,local_b18,__n,__offset);
                              __nbytes = local_b28;
                              lVar18 = local_5b0;
                              local_5b4 = local_b2c;
                              iVar8 = local_b1c;
                              iVar9 = local_b20;
                              if (sVar15 == __n) goto LAB_00405bc4;
                    /* try { // try from 004062c2 to 004062d9 has its CatchHandler @ 00406a02 */
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4062da;
                              std::string::string((string *)&local_ad8,"pwrite error",local_ae0);
                    /* try { // try from 004062da to 004062ea has its CatchHandler @ 00406a07 */
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4062eb;
                              FUN_00403600(&local_ad8,1);
                              if ((allocator *)(local_ad8 + -0x18) !=
                                  (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                                piVar14 = (int *)(local_ad8 + -8);
                                LOCK();
                                local_78[0] = *piVar14;
                                *piVar14 = *piVar14 + -1;
                                UNLOCK();
                                if (local_78[0] < 1) {
                                  *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406a66;
                                  std::string::_Rep::_M_destroy((allocator *)(local_ad8 + -0x18));
                                }
                              }
                    /* try { // try from 00406a66 to 00406a6d has its CatchHandler @ 00406e7b */
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406a6e;
                              close(iVar7);
                            }
                            bVar19 = true;
                            ppuVar17 = (undefined1 **)local_b38;
                            if (param_1 == (string *)0x0) goto LAB_00405f2a;
                            paVar1 = (allocator *)(*(long *)param_1 + -0x18);
                            if (paVar1 == (allocator *)&std::string::_Rep::_S_empty_rep_storage)
                            goto LAB_00405c4d;
                            piVar14 = (int *)(*(long *)param_1 + -8);
                            LOCK();
                            local_78[0] = *piVar14;
                            *piVar14 = *piVar14 + -1;
                            UNLOCK();
                            goto joined_r0x00406e89;
                          }
LAB_00405bc4:
                          __offset = __offset + __nbytes;
                          iVar8 = iVar8 + 1;
                          iVar9 = iVar9 + 1;
                        } while (__offset < lVar18);
                      }
                      *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405bdc;
                      iVar8 = ftruncate(iVar7,lVar18);
                      if (iVar8 == 0) {
                    /* try { // try from 00406189 to 004061ca has its CatchHandler @ 00406e7b */
                        *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406191;
                        close(iVar7);
                        *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4061a9;
                        uVar16 = std::string::rfind((char)local_138,0x2e);
                        if (uVar16 == 0xffffffffffffffff) {
                    /* try { // try from 004063b4 to 004063c6 has its CatchHandler @ 00406e7b */
                          *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4063c7;
                          std::string::string((string *)&local_af8,(string *)local_138);
                        }
                        else {
                          *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4061cb;
                          std::string::string((string *)&local_af8,(string *)local_138,0,uVar16);
                        }
                        *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4063da;
                        iVar7 = rename(local_138[0],local_af8);
                        bVar19 = false;
                        if (iVar7 != 0) {
                    /* try { // try from 004063e4 to 004063fb has its CatchHandler @ 00406ab7 */
                          *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x4063fc;
                          std::string::string((string *)&local_b00,"rename error",local_b08);
                    /* try { // try from 004063fc to 0040640c has its CatchHandler @ 00406ac2 */
                          *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x40640d;
                          FUN_00403600(&local_b00,1);
                          if ((allocator *)(local_b00 + -0x18) !=
                              (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                            piVar14 = (int *)(local_b00 + -8);
                            LOCK();
                            local_78[0] = *piVar14;
                            *piVar14 = *piVar14 + -1;
                            UNLOCK();
                            if (local_78[0] < 1) {
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406b21;
                              std::string::_Rep::_M_destroy((allocator *)(local_b00 + -0x18));
                            }
                          }
                          bVar19 = true;
                          if (param_1 != (string *)0x0) {
                            paVar1 = (allocator *)(*(long *)param_1 + -0x18);
                            if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                              piVar14 = (int *)(*(long *)param_1 + -8);
                              LOCK();
                              local_78[0] = *piVar14;
                              *piVar14 = *piVar14 + -1;
                              UNLOCK();
                              if (local_78[0] < 1) {
                                *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406f19;
                                std::string::_Rep::_M_destroy(paVar1);
                              }
                            }
                            *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406f21;
                            operator_delete(param_1);
                          }
                        }
                        ppuVar17 = (undefined1 **)local_b38;
                        if ((allocator *)(local_af8 + -0x18) !=
                            (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                          piVar14 = (int *)(local_af8 + -8);
                          LOCK();
                          local_78[0] = *piVar14;
                          *piVar14 = *piVar14 + -1;
                          UNLOCK();
                          if (local_78[0] < 1) {
                            *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x40701f;
                            std::string::_Rep::_M_destroy((allocator *)(local_af8 + -0x18));
                            ppuVar17 = (undefined1 **)local_b38;
                          }
                        }
                      }
                      else {
                    /* try { // try from 00405be4 to 00405bfb has its CatchHandler @ 00406743 */
                        *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405bfc;
                        std::string::string((string *)&local_ae8,"ftruncate error",local_af0);
                    /* try { // try from 00405bfc to 00405c0c has its CatchHandler @ 00406748 */
                        *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405c0d;
                        FUN_00403600(&local_ae8,1);
                        if ((allocator *)(local_ae8 + -0x18) !=
                            (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                          piVar14 = (int *)(local_ae8 + -8);
                          LOCK();
                          local_78[0] = *piVar14;
                          *piVar14 = *piVar14 + -1;
                          UNLOCK();
                          if (local_78[0] < 1) {
                            *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406d64;
                            std::string::_Rep::_M_destroy((allocator *)(local_ae8 + -0x18));
                          }
                        }
                    /* try { // try from 00405c26 to 00405c2d has its CatchHandler @ 00406e7b */
                        *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405c2e;
                        close(iVar7);
                        bVar19 = true;
                        ppuVar17 = (undefined1 **)local_b38;
                        if (param_1 != (string *)0x0) {
                          paVar1 = (allocator *)(*(long *)param_1 + -0x18);
                          if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                            piVar14 = (int *)(*(long *)param_1 + -8);
                            LOCK();
                            local_78[0] = *piVar14;
                            *piVar14 = *piVar14 + -1;
                            UNLOCK();
joined_r0x00406e89:
                            if (local_78[0] < 1) {
                              *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x406e9e;
                              std::string::_Rep::_M_destroy(paVar1);
                            }
                          }
LAB_00405c4d:
                          bVar19 = true;
                          *(undefined8 *)((long)&uStack_b40 + lVar4) = 0x405c55;
                          operator_delete(param_1);
                          ppuVar17 = (undefined1 **)local_b38;
                        }
                      }
                    }
                    goto LAB_00405f2a;
                  }
                    /* try { // try from 00405eb1 to 00405ec8 has its CatchHandler @ 00406873 */
                  uStack_b40 = 0x405ec9;
                  std::string::string((string *)&local_a40,"error decrypt key",local_a48);
                    /* try { // try from 00405ec9 to 00405ed9 has its CatchHandler @ 00406878 */
                  uStack_b40 = 0x405eda;
                  FUN_00403600(&local_a40,1);
                  if ((allocator *)(local_a40 + -0x18) !=
                      (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                    piVar14 = (int *)(local_a40 + -8);
                    LOCK();
                    local_78[0] = *piVar14;
                    *piVar14 = *piVar14 + -1;
                    UNLOCK();
                    if (local_78[0] < 1) {
                      uStack_b40 = 0x4064c7;
                      std::string::_Rep::_M_destroy((allocator *)(local_a40 + -0x18));
                    }
                  }
                    /* try { // try from 00405ef3 to 00405f02 has its CatchHandler @ 00406e7b */
                  uStack_b40 = 0x405efb;
                  close(iVar7);
                  uStack_b40 = 0x405f03;
                  RSA_free(rsa);
                }
                bVar19 = true;
                ppuVar17 = &local_b38;
                if (param_1 != (string *)0x0) {
                  paVar1 = (allocator *)(*(long *)param_1 + -0x18);
                  if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                    piVar14 = (int *)(*(long *)param_1 + -8);
                    LOCK();
                    local_78[0] = *piVar14;
                    *piVar14 = *piVar14 + -1;
                    UNLOCK();
joined_r0x00406333:
                    if (local_78[0] < 1) {
                      uStack_b40 = 0x406928;
                      std::string::_Rep::_M_destroy(paVar1);
                    }
                  }
LAB_00405f22:
                  bVar19 = true;
                  uStack_b40 = 0x405f2a;
                  operator_delete(param_1);
                  ppuVar17 = &local_b38;
                }
              }
LAB_00405f2a:
              puVar5 = local_5f8;
              if (local_5f8 != (uchar *)0x0) {
                *(undefined8 *)((long)ppuVar17 + -8) = 0x405f3b;
                operator_delete(puVar5);
              }
              if (bVar19) goto LAB_00405703;
            }
            else {
                    /* try { // try from 00405461 to 00405478 has its CatchHandler @ 0040655e */
              uStack_b40 = 0x405479;
              std::string::string((string *)&local_5d0,"signature does not match",local_5d8);
                    /* try { // try from 00405479 to 00405489 has its CatchHandler @ 00406563 */
              uStack_b40 = 0x40548a;
              FUN_00403600(&local_5d0,1);
              if ((allocator *)(local_5d0 + -0x18) !=
                  (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                piVar14 = (int *)(local_5d0 + -8);
                LOCK();
                local_78[0] = *piVar14;
                *piVar14 = *piVar14 + -1;
                UNLOCK();
                if (local_78[0] < 1) {
                  uStack_b40 = 0x40609a;
                  std::string::_Rep::_M_destroy((allocator *)(local_5d0 + -0x18));
                }
              }
                    /* try { // try from 004054a3 to 004054aa has its CatchHandler @ 004066ee */
              uStack_b40 = 0x4054ab;
              close(iVar7);
              ppuVar17 = &local_b38;
            }
          }
          else {
                    /* try { // try from 00405697 to 004056ae has its CatchHandler @ 004066a7 */
            uStack_b40 = 0x4056af;
            std::string::string((string *)&local_5c0,"error reading metadata",local_5c8);
                    /* try { // try from 004056af to 004056bf has its CatchHandler @ 004066a9 */
            uStack_b40 = 0x4056c0;
            FUN_00403600(&local_5c0,1);
            if ((allocator *)(local_5c0 + -0x18) !=
                (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
              piVar14 = (int *)(local_5c0 + -8);
              LOCK();
              local_78[0] = *piVar14;
              *piVar14 = *piVar14 + -1;
              UNLOCK();
              if (local_78[0] < 1) {
                uStack_b40 = 0x405fc0;
                std::string::_Rep::_M_destroy((allocator *)(local_5c0 + -0x18));
              }
            }
                    /* try { // try from 004056d9 to 004056e0 has its CatchHandler @ 004066ee */
            uStack_b40 = 0x4056e1;
            close(iVar7);
            ppuVar17 = &local_b38;
          }
        }
      }
    }
  }
  if (param_1 != (string *)0x0) {
    paVar1 = (allocator *)(*(long *)param_1 + -0x18);
    if (paVar1 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
      piVar14 = (int *)(*(long *)param_1 + -8);
      LOCK();
      local_78[0] = *piVar14;
      *piVar14 = *piVar14 + -1;
      UNLOCK();
      if (local_78[0] < 1) {
        *(undefined8 *)((long)ppuVar17 + -8) = 0x405c79;
        std::string::_Rep::_M_destroy(paVar1);
      }
    }
    *(undefined8 *)((long)ppuVar17 + -8) = 0x405703;
    operator_delete(param_1);
  }
LAB_00405703:
  if ((allocator *)(local_140 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar14 = (int *)(local_140 + -8);
    LOCK();
    local_78[0] = *piVar14;
    *piVar14 = *piVar14 + -1;
    UNLOCK();
    if (local_78[0] < 1) {
      *(undefined8 *)((long)ppuVar17 + -8) = 0x405850;
      std::string::_Rep::_M_destroy((allocator *)(local_140 + -0x18));
    }
  }
  if ((allocator *)(local_138[0] + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage)
  {
    piVar14 = (int *)(local_138[0] + -8);
    LOCK();
    local_78[0] = *piVar14;
    *piVar14 = *piVar14 + -1;
    UNLOCK();
    if (local_78[0] < 1) {
      *(undefined8 *)((long)ppuVar17 + -8) = 0x40586d;
      std::string::_Rep::_M_destroy((allocator *)(local_138[0] + -0x18));
    }
  }
  return;
}


// Function: FUN_00407030

/* WARNING: Removing unreachable block (ram,0x00407330) */
/* WARNING: Removing unreachable block (ram,0x004072f4) */
/* WARNING: Removing unreachable block (ram,0x004072d6) */
/* WARNING: Removing unreachable block (ram,0x00407312) */
/* WARNING: Removing unreachable block (ram,0x0040729f) */

void FUN_00407030(string *param_1)

{
  ulong uVar1;
  allocator *paVar2;
  int iVar3;
  long *plVar4;
  int *piVar5;
  char *__s;
  long lVar6;
  long local_58;
  long local_50;
  long local_48;
  char *local_40 [5];
  int local_14;
  
  std::string::string((string *)local_40,param_1);
  lVar6 = *(long *)(local_40[0] + -0x18);
  if (lVar6 != 0) {
    if (-1 < *(int *)(local_40[0] + -8)) {
                    /* try { // try from 0040705b to 004070ee has its CatchHandler @ 0040734e */
      std::string::_M_leak_hard();
    }
    if (local_40[0][lVar6 + -1] != '/') {
      lVar6 = *(long *)(local_40[0] + -0x18);
      uVar1 = lVar6 + 1;
      if ((*(ulong *)(local_40[0] + -0x10) < uVar1) || (0 < *(int *)(local_40[0] + -8))) {
        std::string::reserve((ulong)local_40);
        lVar6 = *(long *)(local_40[0] + -0x18);
      }
      local_40[0][lVar6] = '/';
      if (local_40[0] != &DAT_0060c338) {
        local_40[0][-8] = '\0';
        local_40[0][-7] = '\0';
        local_40[0][-6] = '\0';
        local_40[0][-5] = '\0';
        *(ulong *)(local_40[0] + -0x18) = uVar1;
        local_40[0][uVar1] = std::string::_Rep::_S_terminal;
      }
    }
  }
  std::string::append((char *)local_40,0x408cc5);
  iVar3 = unlink(local_40[0]);
  if (iVar3 != 0) {
    std::operator+((char *)&local_58,(string *)"failed to delete file: ");
                    /* try { // try from 004070ef to 00407101 has its CatchHandler @ 00407356 */
    plVar4 = (long *)std::string::append((char *)&local_58,0x408ce8);
    local_50 = *plVar4;
    *plVar4 = (long)&DAT_0060c338;
    piVar5 = __errno_location();
    __s = strerror(*piVar5);
    strlen(__s);
                    /* try { // try from 00407128 to 00407137 has its CatchHandler @ 0040735e */
    plVar4 = (long *)std::string::append((char *)&local_50,(ulong)__s);
    local_48 = *plVar4;
    *plVar4 = (long)&DAT_0060c338;
                    /* try { // try from 00407147 to 00407155 has its CatchHandler @ 00407363 */
    FUN_00403600(&local_48,1);
    if ((allocator *)(local_48 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
      piVar5 = (int *)(local_48 + -8);
      LOCK();
      local_14 = *piVar5;
      *piVar5 = *piVar5 + -1;
      UNLOCK();
      if (local_14 < 1) {
        std::string::_Rep::_M_destroy((allocator *)(local_48 + -0x18));
      }
    }
    if ((allocator *)(local_50 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
      piVar5 = (int *)(local_50 + -8);
      LOCK();
      local_14 = *piVar5;
      *piVar5 = *piVar5 + -1;
      UNLOCK();
      if (local_14 < 1) {
        std::string::_Rep::_M_destroy((allocator *)(local_50 + -0x18));
      }
    }
    if ((allocator *)(local_58 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
      piVar5 = (int *)(local_58 + -8);
      LOCK();
      local_14 = *piVar5;
      *piVar5 = *piVar5 + -1;
      UNLOCK();
      if (local_14 < 1) {
        std::string::_Rep::_M_destroy((allocator *)(local_58 + -0x18));
      }
    }
  }
  if (param_1 != (string *)0x0) {
    paVar2 = (allocator *)(*(long *)param_1 + -0x18);
    if (paVar2 != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
      piVar5 = (int *)(*(long *)param_1 + -8);
      LOCK();
      local_14 = *piVar5;
      *piVar5 = *piVar5 + -1;
      UNLOCK();
      if (local_14 < 1) {
        std::string::_Rep::_M_destroy(paVar2);
      }
    }
    operator_delete(param_1);
  }
  if ((allocator *)(local_40[0] + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar5 = (int *)(local_40[0] + -8);
    LOCK();
    local_14 = *piVar5;
    *piVar5 = *piVar5 + -1;
    UNLOCK();
    if (local_14 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_40[0] + -0x18));
    }
  }
  return;
}


// Function: FUN_004074b0

/* WARNING: Removing unreachable block (ram,0x00407712) */
/* WARNING: Removing unreachable block (ram,0x004076e1) */
/* WARNING: Removing unreachable block (ram,0x00407733) */
/* WARNING: Removing unreachable block (ram,0x004079b0) */
/* WARNING: Removing unreachable block (ram,0x0040763a) */
/* WARNING: Removing unreachable block (ram,0x00407996) */

void FUN_004074b0(undefined8 param_1,string *param_2,undefined4 param_3,char param_4,int param_5)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  int *piVar4;
  string *psVar5;
  DIR *__dirp;
  dirent *pdVar6;
  undefined8 *puVar7;
  char *__s;
  allocator local_178 [8];
  long local_170;
  stat local_168;
  long local_d8;
  char *local_d0;
  allocator local_c8 [8];
  long local_c0;
  allocator local_b8 [8];
  long local_b0;
  allocator local_a8 [8];
  long local_a0 [13];
  int local_34;
  
  if (param_5 < 100) {
    if (param_4 == '\0') {
      psVar5 = operator_new(0x10);
                    /* try { // try from 004075ef to 004075f9 has its CatchHandler @ 00407a3d */
      std::string::string(psVar5,param_2);
      *(undefined4 *)(psVar5 + 8) = param_3;
      FUN_004030d0(param_1,FUN_004052e0,psVar5);
    }
    else {
      psVar5 = operator_new(8);
                    /* try { // try from 00407571 to 0040757b has its CatchHandler @ 00407a2a */
      std::string::string(psVar5,param_2);
      FUN_004030d0(param_1,FUN_00407030,psVar5);
      __dirp = opendir(*(char **)param_2);
      if (__dirp == (DIR *)0x0) {
                    /* try { // try from 00407922 to 0040793b has its CatchHandler @ 00407b45 */
        std::string::string((string *)&local_b0,"failed to open directory: ",local_b8);
                    /* try { // try from 0040793c to 00407958 has its CatchHandler @ 00407b4d */
        uVar3 = std::string::append((string *)&local_b0);
        FUN_00403600(uVar3,1);
        if ((allocator *)(local_b0 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage
           ) {
          piVar4 = (int *)(local_b0 + -8);
          LOCK();
          local_34 = *piVar4;
          *piVar4 = *piVar4 + -1;
          UNLOCK();
          if (local_34 < 1) {
            std::string::_Rep::_M_destroy((allocator *)(local_b0 + -0x18));
          }
        }
      }
      else {
        pdVar6 = readdir(__dirp);
        if (pdVar6 != (dirent *)0x0) {
          do {
                    /* try { // try from 00407764 to 00407774 has its CatchHandler @ 00407a50 */
            std::string::string((string *)&local_c0,pdVar6->d_name,local_c8);
                    /* try { // try from 00407775 to 004077ae has its CatchHandler @ 00407a55 */
            iVar1 = std::string::compare((char *)&local_c0);
            if ((iVar1 != 0) && (iVar1 = std::string::compare((char *)&local_c0), iVar1 != 0)) {
              std::string::string((string *)&local_d8,param_2);
                    /* try { // try from 004077af to 004077c0 has its CatchHandler @ 00407a5d */
              std::string::append((char *)&local_d8,0x408d1e);
                    /* try { // try from 004077c1 to 004077ce has its CatchHandler @ 00407aa8 */
              puVar7 = (undefined8 *)std::string::append((string *)&local_d8);
              local_d0 = (char *)*puVar7;
              *puVar7 = &DAT_0060c338;
              if ((allocator *)(local_d8 + -0x18) !=
                  (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                piVar4 = (int *)(local_d8 + -8);
                LOCK();
                local_34 = *piVar4;
                *piVar4 = *piVar4 + -1;
                UNLOCK();
                if (local_34 < 1) {
                  std::string::_Rep::_M_destroy((allocator *)(local_d8 + -0x18));
                }
              }
              iVar1 = __lxstat(1,local_d0,&local_168);
              if (iVar1 == 0) {
                uVar2 = local_168.st_mode & 0xf000;
                if ((uVar2 == 0x4000) || (uVar2 == 0x8000)) {
                    /* try { // try from 0040783c to 0040785f has its CatchHandler @ 00407af3 */
                  FUN_004074b0(param_1,&local_d0,param_3,uVar2 == 0x4000,param_5 + 1);
                }
              }
              else {
                    /* try { // try from 00407862 to 0040787e has its CatchHandler @ 00407af5 */
                std::string::string((string *)&local_170,"lstat failed: ",local_178);
                piVar4 = __errno_location();
                __s = strerror(*piVar4);
                strlen(__s);
                    /* try { // try from 00407896 to 004078b0 has its CatchHandler @ 00407afd */
                uVar3 = std::string::append((char *)&local_170,(ulong)__s);
                FUN_00403600(uVar3,1);
                if ((allocator *)(local_170 + -0x18) !=
                    (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                  piVar4 = (int *)(local_170 + -8);
                  LOCK();
                  local_34 = *piVar4;
                  *piVar4 = *piVar4 + -1;
                  UNLOCK();
                  if (local_34 < 1) {
                    std::string::_Rep::_M_destroy((allocator *)(local_170 + -0x18));
                  }
                }
              }
              if ((allocator *)(local_d0 + -0x18) !=
                  (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
                piVar4 = (int *)(local_d0 + -8);
                LOCK();
                local_34 = *piVar4;
                *piVar4 = *piVar4 + -1;
                UNLOCK();
                if (local_34 < 1) {
                  std::string::_Rep::_M_destroy((allocator *)(local_d0 + -0x18));
                }
              }
            }
            if ((allocator *)(local_c0 + -0x18) !=
                (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
              piVar4 = (int *)(local_c0 + -8);
              LOCK();
              local_34 = *piVar4;
              *piVar4 = *piVar4 + -1;
              UNLOCK();
              if (local_34 < 1) {
                std::string::_Rep::_M_destroy((allocator *)(local_c0 + -0x18));
              }
            }
            pdVar6 = readdir(__dirp);
          } while (pdVar6 != (dirent *)0x0);
        }
        closedir(__dirp);
      }
    }
  }
  else {
                    /* try { // try from 004074d4 to 004074ed has its CatchHandler @ 004079da */
    std::string::string((string *)local_a0,"max depth reached: ",local_a8);
                    /* try { // try from 004074ee to 0040750a has its CatchHandler @ 004079df */
    uVar3 = std::string::append((string *)local_a0);
    FUN_00403600(uVar3,1);
    if ((allocator *)(local_a0[0] + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage)
    {
      piVar4 = (int *)(local_a0[0] + -8);
      LOCK();
      local_34 = *piVar4;
      *piVar4 = *piVar4 + -1;
      UNLOCK();
      if (local_34 < 1) {
        std::string::_Rep::_M_destroy((allocator *)(local_a0[0] + -0x18));
      }
    }
  }
  return;
}


// Function: FUN_00407cf0

/* WARNING: Removing unreachable block (ram,0x00407df1) */

void FUN_00407cf0(undefined4 *param_1)

{
  int iVar1;
  int *piVar2;
  char *__s;
  undefined8 uVar3;
  allocator local_188 [8];
  long local_180;
  stat local_178;
  undefined1 local_e8 [220];
  int local_c;
  
  FUN_00402b20(local_e8);
  iVar1 = __lxstat(1,*(char **)(param_1 + 2),&local_178);
  if (iVar1 == 0) {
                    /* try { // try from 00407dbb to 00407dda has its CatchHandler @ 00407e4a */
    FUN_004074b0(local_e8,param_1 + 2,*param_1,(local_178.st_mode & 0xf000) == 0x4000,0);
    FUN_004031b0(local_e8);
  }
  else {
                    /* try { // try from 00407d23 to 00407d35 has its CatchHandler @ 00407e0b */
    std::string::string((string *)&local_180,"lstat failed: ",local_188);
    piVar2 = __errno_location();
    __s = strerror(*piVar2);
    strlen(__s);
                    /* try { // try from 00407d4d to 00407d69 has its CatchHandler @ 00407e0d */
    uVar3 = std::string::append((char *)&local_180,(ulong)__s);
    FUN_00403600(uVar3,1);
    if ((allocator *)(local_180 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
      piVar2 = (int *)(local_180 + -8);
      LOCK();
      local_c = *piVar2;
      *piVar2 = *piVar2 + -1;
      UNLOCK();
      if (local_c < 1) {
        std::string::_Rep::_M_destroy((allocator *)(local_180 + -0x18));
      }
    }
  }
  FUN_00402f80(local_e8);
  return;
}


// Function: operator+

/* WARNING: Unknown calling convention -- yet parameter storage is locked */
/* std::string std::TEMPNAMEPLACEHOLDERVALUE(char const*, std::string const&) */

char * std::operator+(char *param_1,string *param_2)

{
  strlen((char *)param_2);
  *(undefined1 **)param_1 = &DAT_0060c338;
                    /* try { // try from 00407ebd to 00407edd has its CatchHandler @ 00407eed */
  std::string::reserve((ulong)param_1);
  std::string::append(param_1,(ulong)param_2);
  std::string::append((string *)param_1);
  return param_1;
}


// Function: FUN_00407f50

undefined8 FUN_00407f50(long *param_1,long *param_2)

{
  byte bVar1;
  int iVar2;
  void *pvVar3;
  ulong uVar4;
  byte *pbVar5;
  long lVar6;
  ulong uVar7;
  ulong uVar8;
  uint uVar9;
  ulong uVar10;
  uint uVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  undefined8 uVar15;
  ulong uVar16;
  uint uVar17;
  ulong uVar18;
  uint uVar19;
  undefined *puVar20;
  ulong uVar21;
  uint uVar22;
  char *pcVar23;
  uint uVar24;
  uint uVar25;
  ulong uVar26;
  byte *__src;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  size_t __n;
  int iStack_f4;
  ulong uStack_f0;
  ulong uStack_e8;
  ulong uStack_e0;
  ulong uStack_d8;
  ulong uStack_d0;
  ulong uStack_c8;
  uint auStack_bc [27];
  undefined8 uStack_50;
  long *local_40;
  byte local_34 [4];
  
  lVar6 = *param_1;
  uVar4 = *(ulong *)(lVar6 + -0x18);
  if ((uVar4 & 1) == 0) {
    param_2[1] = *param_2;
    uVar12 = uVar4 >> 1;
    local_40 = param_1;
    if ((ulong)(param_2[2] - *param_2) < uVar12) {
      pvVar3 = (void *)0x0;
      if (uVar12 != 0) {
        uStack_50 = 0x407fa8;
        pvVar3 = operator_new(uVar12);
      }
      if ((void *)*param_2 != (void *)0x0) {
        uStack_50 = 0x407fb9;
        operator_delete((void *)*param_2);
      }
      *param_2 = (long)pvVar3;
      param_2[1] = (long)pvVar3;
      param_2[2] = uVar12 + (long)pvVar3;
      lVar6 = *param_1;
      uVar4 = *(ulong *)(lVar6 + -0x18);
    }
    uVar12 = 0;
    if (uVar4 != 0) {
      do {
        puVar20 = &DAT_00408d2f;
        uStack_50 = 0x408004;
        iVar2 = sscanf((char *)(lVar6 + uVar12),"%2x",local_34);
        bVar1 = local_34[0];
        if (iVar2 != 1) {
          return 0;
        }
        uVar4 = CONCAT71((int7)((ulong)puVar20 >> 8),local_34[0]);
        pbVar5 = (byte *)param_2[1];
        if (pbVar5 == (byte *)param_2[2]) {
          __src = (byte *)*param_2;
          uVar7 = (long)pbVar5 - (long)__src;
          if (uVar7 == 0xffffffffffffffff) {
            pcVar23 = "vector::_M_emplace_back_aux";
            uStack_50 = 0x40811d;
            std::__throw_length_error("vector::_M_emplace_back_aux");
            uVar12 = *(ulong *)pcVar23;
            uVar7 = *(ulong *)((long)pcVar23 + 8);
            uVar13 = *(ulong *)((long)pcVar23 + 0x10);
            uVar14 = *(ulong *)((long)pcVar23 + 0x18);
            uStack_c8 = *(ulong *)((long)pcVar23 + 0x20);
            uStack_e0 = *(ulong *)((long)pcVar23 + 0x28);
            uVar26 = *(ulong *)((long)pcVar23 + 0x30);
            uVar21 = *(ulong *)((long)pcVar23 + 0x38);
            iStack_f4 = 9;
            uVar10 = uVar13 >> 0x20;
            uStack_d0 = uVar12 >> 0x20;
            uVar16 = uVar26 >> 0x20;
            uStack_d8 = uStack_c8 >> 0x20;
            uVar18 = uVar14 >> 0x20;
            uStack_e8 = uVar7 >> 0x20;
            uVar8 = uVar21 >> 0x20;
            uStack_f0 = uStack_e0 >> 0x20;
            do {
              uVar27 = (int)uVar12 + (uint)uVar13;
              uVar24 = (uint)uVar26 ^ uVar27;
              uVar24 = (int)uVar24 >> 0x10 | uVar24 << 0x10;
              auStack_bc[7] = (int)uStack_c8 + uVar24;
              uVar28 = (uint)uVar13 ^ auStack_bc[7];
              uVar28 = (int)uVar28 >> 0x14 | uVar28 << 0xc;
              uVar27 = uVar27 + uVar28;
              uVar24 = uVar24 ^ uVar27;
              uVar25 = (int)uVar24 >> 0x18 | uVar24 << 8;
              auStack_bc[7] = auStack_bc[7] + uVar25;
              uVar28 = uVar28 ^ auStack_bc[7];
              uVar29 = (int)uVar28 >> 0x19 | uVar28 << 7;
              uVar22 = (int)uStack_d0 + (uint)uVar10;
              uVar24 = (uint)uVar16 ^ uVar22;
              uVar28 = (int)uVar24 >> 0x10 | uVar24 << 0x10;
              auStack_bc[8] = (int)uStack_d8 + uVar28;
              uVar24 = (uint)uVar10 ^ auStack_bc[8];
              uVar24 = (int)uVar24 >> 0x14 | uVar24 << 0xc;
              uVar22 = uVar22 + uVar24;
              uVar28 = uVar28 ^ uVar22;
              uVar11 = (int)uVar28 >> 0x18 | uVar28 << 8;
              auStack_bc[8] = auStack_bc[8] + uVar11;
              uVar24 = uVar24 ^ auStack_bc[8];
              uVar9 = (int)uVar24 >> 0x19 | uVar24 << 7;
              auStack_bc[1] = (int)uVar7 + (uint)uVar14;
              uVar24 = (uint)uVar21 ^ auStack_bc[1];
              uVar28 = (int)uVar24 >> 0x10 | uVar24 << 0x10;
              auStack_bc[9] = (int)uStack_e0 + uVar28;
              uVar24 = (uint)uVar14 ^ auStack_bc[9];
              uVar24 = (int)uVar24 >> 0x14 | uVar24 << 0xc;
              auStack_bc[1] = auStack_bc[1] + uVar24;
              uVar28 = uVar28 ^ auStack_bc[1];
              uVar19 = (int)uVar28 >> 0x18 | uVar28 << 8;
              auStack_bc[9] = auStack_bc[9] + uVar19;
              uVar24 = uVar24 ^ auStack_bc[9];
              uVar24 = (int)uVar24 >> 0x19 | uVar24 << 7;
              auStack_bc[2] = (int)uStack_e8 + (uint)uVar18;
              uVar28 = (uint)uVar8 ^ auStack_bc[2];
              uVar28 = (int)uVar28 >> 0x10 | uVar28 << 0x10;
              auStack_bc[10] = (int)uStack_f0 + uVar28;
              uVar17 = (uint)uVar18 ^ auStack_bc[10];
              uVar17 = (int)uVar17 >> 0x14 | uVar17 << 0xc;
              auStack_bc[2] = auStack_bc[2] + uVar17;
              uVar28 = uVar28 ^ auStack_bc[2];
              uVar28 = (int)uVar28 >> 0x18 | uVar28 << 8;
              auStack_bc[10] = auStack_bc[10] + uVar28;
              uVar17 = uVar17 ^ auStack_bc[10];
              uVar17 = (int)uVar17 >> 0x19 | uVar17 << 7;
              uVar27 = uVar27 + uVar9;
              uVar28 = uVar28 ^ uVar27;
              uVar28 = (int)uVar28 >> 0x10 | uVar28 << 0x10;
              auStack_bc[9] = auStack_bc[9] + uVar28;
              uVar9 = uVar9 ^ auStack_bc[9];
              uVar9 = (int)uVar9 >> 0x14 | uVar9 << 0xc;
              uVar27 = uVar27 + uVar9;
              uVar12 = (ulong)uVar27;
              uVar28 = uVar28 ^ uVar27;
              auStack_bc[0xe] = (int)uVar28 >> 0x18 | uVar28 << 8;
              uVar8 = (ulong)auStack_bc[0xe];
              auStack_bc[9] = auStack_bc[9] + auStack_bc[0xe];
              uStack_e0 = (ulong)auStack_bc[9];
              uVar9 = uVar9 ^ auStack_bc[9];
              auStack_bc[4] = (int)uVar9 >> 0x19 | uVar9 << 7;
              uVar10 = (ulong)auStack_bc[4];
              uVar22 = uVar22 + uVar24;
              uVar25 = uVar25 ^ uVar22;
              uVar28 = (int)uVar25 >> 0x10 | uVar25 << 0x10;
              auStack_bc[10] = auStack_bc[10] + uVar28;
              uVar24 = uVar24 ^ auStack_bc[10];
              uVar24 = (int)uVar24 >> 0x14 | uVar24 << 0xc;
              uVar22 = uVar22 + uVar24;
              uStack_d0 = (ulong)uVar22;
              uVar28 = uVar28 ^ uVar22;
              auStack_bc[0xb] = (int)uVar28 >> 0x18 | uVar28 << 8;
              uVar26 = (ulong)auStack_bc[0xb];
              auStack_bc[10] = auStack_bc[10] + auStack_bc[0xb];
              uStack_f0 = (ulong)auStack_bc[10];
              uVar24 = uVar24 ^ auStack_bc[10];
              auStack_bc[5] = (int)uVar24 >> 0x19 | uVar24 << 7;
              uVar14 = (ulong)auStack_bc[5];
              auStack_bc[1] = auStack_bc[1] + uVar17;
              uVar11 = uVar11 ^ auStack_bc[1];
              uVar24 = (int)uVar11 >> 0x10 | uVar11 << 0x10;
              auStack_bc[7] = auStack_bc[7] + uVar24;
              uVar17 = uVar17 ^ auStack_bc[7];
              uVar28 = (int)uVar17 >> 0x14 | uVar17 << 0xc;
              auStack_bc[1] = auStack_bc[1] + uVar28;
              uVar7 = (ulong)auStack_bc[1];
              uVar24 = uVar24 ^ auStack_bc[1];
              auStack_bc[0xc] = (int)uVar24 >> 0x18 | uVar24 << 8;
              uVar16 = (ulong)auStack_bc[0xc];
              auStack_bc[7] = auStack_bc[7] + auStack_bc[0xc];
              uStack_c8 = (ulong)auStack_bc[7];
              uVar28 = uVar28 ^ auStack_bc[7];
              auStack_bc[6] = (int)uVar28 >> 0x19 | uVar28 << 7;
              uVar18 = (ulong)auStack_bc[6];
              auStack_bc[2] = auStack_bc[2] + uVar29;
              uVar19 = uVar19 ^ auStack_bc[2];
              uVar24 = (int)uVar19 >> 0x10 | uVar19 << 0x10;
              auStack_bc[8] = auStack_bc[8] + uVar24;
              uVar29 = uVar29 ^ auStack_bc[8];
              uVar28 = (int)uVar29 >> 0x14 | uVar29 << 0xc;
              auStack_bc[2] = auStack_bc[2] + uVar28;
              uStack_e8 = (ulong)auStack_bc[2];
              uVar24 = uVar24 ^ auStack_bc[2];
              auStack_bc[0xd] = (int)uVar24 >> 0x18 | uVar24 << 8;
              uVar21 = (ulong)auStack_bc[0xd];
              auStack_bc[8] = auStack_bc[8] + auStack_bc[0xd];
              uStack_d8 = (ulong)auStack_bc[8];
              uVar28 = uVar28 ^ auStack_bc[8];
              auStack_bc[3] = (int)uVar28 >> 0x19 | uVar28 << 7;
              uVar13 = (ulong)auStack_bc[3];
              iStack_f4 = iStack_f4 + -1;
            } while (iStack_f4 != 0);
            for (lVar6 = 0;
                *(int *)(uVar4 + lVar6 * 4) = (int)uVar12 + *(int *)((long)pcVar23 + lVar6 * 4),
                lVar6 != 0xf; lVar6 = lVar6 + 1) {
              uVar12 = (ulong)auStack_bc[lVar6];
            }
            *(int *)((long)pcVar23 + 0x30) = (int)*(ulong *)((long)pcVar23 + 0x30) + 1;
            return 0xf;
          }
          uVar13 = uVar7;
          if (pbVar5 == __src) {
            uVar13 = 1;
          }
          uVar14 = uVar13 + uVar7;
          if (CARRY8(uVar13,uVar7)) {
            uVar14 = 0xffffffffffffffff;
          }
          pvVar3 = (void *)0x0;
          if (uVar14 != 0) {
            uStack_50 = 0x408068;
            pvVar3 = operator_new(uVar14);
            uVar4 = (ulong)bVar1;
            __src = (byte *)*param_2;
            pbVar5 = (byte *)param_2[1];
          }
          __n = (long)pbVar5 - (long)__src;
          if ((undefined1 *)((long)pvVar3 + __n) != (undefined1 *)0x0) {
            *(undefined1 *)((long)pvVar3 + __n) = (char)uVar4;
          }
          if (pbVar5 != __src) {
            uStack_50 = 0x40809b;
            memmove(pvVar3,__src,__n);
          }
          if (__src != (byte *)0x0) {
            uStack_50 = 0x4080ad;
            operator_delete(__src);
          }
          *param_2 = (long)pvVar3;
          param_2[1] = __n + 1 + (long)pvVar3;
          param_2[2] = uVar14 + (long)pvVar3;
        }
        else {
          lVar6 = 0;
          if (pbVar5 != (byte *)0x0) {
            *pbVar5 = local_34[0];
            lVar6 = param_2[1];
          }
          param_2[1] = lVar6 + 1;
        }
        uVar12 = uVar12 + 2;
        lVar6 = *local_40;
      } while (uVar12 < *(ulong *)(lVar6 + -0x18));
    }
    uVar15 = 1;
  }
  else {
    uVar15 = 0;
  }
  return uVar15;
}


// Function: FUN_00408120

void FUN_00408120(ulong *param_1,long param_2)

{
  ulong uVar1;
  long lVar2;
  ulong uVar3;
  uint uVar4;
  ulong uVar5;
  uint uVar6;
  ulong uVar7;
  uint uVar8;
  ulong uVar9;
  uint uVar10;
  ulong uVar11;
  uint uVar12;
  ulong uVar13;
  uint uVar14;
  uint uVar15;
  ulong uVar16;
  uint uVar17;
  ulong uVar18;
  uint uVar19;
  uint uVar20;
  ulong uVar21;
  int local_ac;
  ulong local_a8;
  ulong local_a0;
  ulong local_98;
  ulong local_90;
  ulong local_88;
  ulong local_80;
  uint auStack_74 [17];
  
  uVar18 = *param_1;
  uVar13 = param_1[1];
  uVar21 = param_1[2];
  uVar1 = param_1[3];
  local_80 = param_1[4];
  local_98 = param_1[5];
  uVar16 = param_1[6];
  uVar11 = param_1[7];
  local_ac = 9;
  uVar5 = uVar21 >> 0x20;
  local_88 = uVar18 >> 0x20;
  uVar7 = uVar16 >> 0x20;
  local_90 = local_80 >> 0x20;
  uVar9 = uVar1 >> 0x20;
  local_a0 = uVar13 >> 0x20;
  uVar3 = uVar11 >> 0x20;
  local_a8 = local_98 >> 0x20;
  do {
    uVar17 = (int)uVar18 + (uint)uVar21;
    uVar14 = (uint)uVar16 ^ uVar17;
    uVar14 = (int)uVar14 >> 0x10 | uVar14 << 0x10;
    auStack_74[7] = (int)local_80 + uVar14;
    uVar19 = (uint)uVar21 ^ auStack_74[7];
    uVar19 = (int)uVar19 >> 0x14 | uVar19 << 0xc;
    uVar17 = uVar17 + uVar19;
    uVar14 = uVar14 ^ uVar17;
    uVar15 = (int)uVar14 >> 0x18 | uVar14 << 8;
    auStack_74[7] = auStack_74[7] + uVar15;
    uVar19 = uVar19 ^ auStack_74[7];
    uVar20 = (int)uVar19 >> 0x19 | uVar19 << 7;
    uVar12 = (int)local_88 + (uint)uVar5;
    uVar14 = (uint)uVar7 ^ uVar12;
    uVar19 = (int)uVar14 >> 0x10 | uVar14 << 0x10;
    auStack_74[8] = (int)local_90 + uVar19;
    uVar14 = (uint)uVar5 ^ auStack_74[8];
    uVar14 = (int)uVar14 >> 0x14 | uVar14 << 0xc;
    uVar12 = uVar12 + uVar14;
    uVar19 = uVar19 ^ uVar12;
    uVar6 = (int)uVar19 >> 0x18 | uVar19 << 8;
    auStack_74[8] = auStack_74[8] + uVar6;
    uVar14 = uVar14 ^ auStack_74[8];
    uVar4 = (int)uVar14 >> 0x19 | uVar14 << 7;
    auStack_74[1] = (int)uVar13 + (uint)uVar1;
    uVar14 = (uint)uVar11 ^ auStack_74[1];
    uVar19 = (int)uVar14 >> 0x10 | uVar14 << 0x10;
    auStack_74[9] = (int)local_98 + uVar19;
    uVar14 = (uint)uVar1 ^ auStack_74[9];
    uVar14 = (int)uVar14 >> 0x14 | uVar14 << 0xc;
    auStack_74[1] = auStack_74[1] + uVar14;
    uVar19 = uVar19 ^ auStack_74[1];
    uVar10 = (int)uVar19 >> 0x18 | uVar19 << 8;
    auStack_74[9] = auStack_74[9] + uVar10;
    uVar14 = uVar14 ^ auStack_74[9];
    uVar14 = (int)uVar14 >> 0x19 | uVar14 << 7;
    auStack_74[2] = (int)local_a0 + (uint)uVar9;
    uVar19 = (uint)uVar3 ^ auStack_74[2];
    uVar19 = (int)uVar19 >> 0x10 | uVar19 << 0x10;
    auStack_74[10] = (int)local_a8 + uVar19;
    uVar8 = (uint)uVar9 ^ auStack_74[10];
    uVar8 = (int)uVar8 >> 0x14 | uVar8 << 0xc;
    auStack_74[2] = auStack_74[2] + uVar8;
    uVar19 = uVar19 ^ auStack_74[2];
    uVar19 = (int)uVar19 >> 0x18 | uVar19 << 8;
    auStack_74[10] = auStack_74[10] + uVar19;
    uVar8 = uVar8 ^ auStack_74[10];
    uVar8 = (int)uVar8 >> 0x19 | uVar8 << 7;
    uVar17 = uVar17 + uVar4;
    uVar19 = uVar19 ^ uVar17;
    uVar19 = (int)uVar19 >> 0x10 | uVar19 << 0x10;
    auStack_74[9] = auStack_74[9] + uVar19;
    uVar4 = uVar4 ^ auStack_74[9];
    uVar4 = (int)uVar4 >> 0x14 | uVar4 << 0xc;
    uVar17 = uVar17 + uVar4;
    uVar18 = (ulong)uVar17;
    uVar19 = uVar19 ^ uVar17;
    auStack_74[0xe] = (int)uVar19 >> 0x18 | uVar19 << 8;
    uVar3 = (ulong)auStack_74[0xe];
    auStack_74[9] = auStack_74[9] + auStack_74[0xe];
    local_98 = (ulong)auStack_74[9];
    uVar4 = uVar4 ^ auStack_74[9];
    auStack_74[4] = (int)uVar4 >> 0x19 | uVar4 << 7;
    uVar5 = (ulong)auStack_74[4];
    uVar12 = uVar12 + uVar14;
    uVar15 = uVar15 ^ uVar12;
    uVar19 = (int)uVar15 >> 0x10 | uVar15 << 0x10;
    auStack_74[10] = auStack_74[10] + uVar19;
    uVar14 = uVar14 ^ auStack_74[10];
    uVar14 = (int)uVar14 >> 0x14 | uVar14 << 0xc;
    uVar12 = uVar12 + uVar14;
    local_88 = (ulong)uVar12;
    uVar19 = uVar19 ^ uVar12;
    auStack_74[0xb] = (int)uVar19 >> 0x18 | uVar19 << 8;
    uVar16 = (ulong)auStack_74[0xb];
    auStack_74[10] = auStack_74[10] + auStack_74[0xb];
    local_a8 = (ulong)auStack_74[10];
    uVar14 = uVar14 ^ auStack_74[10];
    auStack_74[5] = (int)uVar14 >> 0x19 | uVar14 << 7;
    uVar1 = (ulong)auStack_74[5];
    auStack_74[1] = auStack_74[1] + uVar8;
    uVar6 = uVar6 ^ auStack_74[1];
    uVar14 = (int)uVar6 >> 0x10 | uVar6 << 0x10;
    auStack_74[7] = auStack_74[7] + uVar14;
    uVar8 = uVar8 ^ auStack_74[7];
    uVar19 = (int)uVar8 >> 0x14 | uVar8 << 0xc;
    auStack_74[1] = auStack_74[1] + uVar19;
    uVar13 = (ulong)auStack_74[1];
    uVar14 = uVar14 ^ auStack_74[1];
    auStack_74[0xc] = (int)uVar14 >> 0x18 | uVar14 << 8;
    uVar7 = (ulong)auStack_74[0xc];
    auStack_74[7] = auStack_74[7] + auStack_74[0xc];
    local_80 = (ulong)auStack_74[7];
    uVar19 = uVar19 ^ auStack_74[7];
    auStack_74[6] = (int)uVar19 >> 0x19 | uVar19 << 7;
    uVar9 = (ulong)auStack_74[6];
    auStack_74[2] = auStack_74[2] + uVar20;
    uVar10 = uVar10 ^ auStack_74[2];
    uVar14 = (int)uVar10 >> 0x10 | uVar10 << 0x10;
    auStack_74[8] = auStack_74[8] + uVar14;
    uVar20 = uVar20 ^ auStack_74[8];
    uVar19 = (int)uVar20 >> 0x14 | uVar20 << 0xc;
    auStack_74[2] = auStack_74[2] + uVar19;
    local_a0 = (ulong)auStack_74[2];
    uVar14 = uVar14 ^ auStack_74[2];
    auStack_74[0xd] = (int)uVar14 >> 0x18 | uVar14 << 8;
    uVar11 = (ulong)auStack_74[0xd];
    auStack_74[8] = auStack_74[8] + auStack_74[0xd];
    local_90 = (ulong)auStack_74[8];
    uVar19 = uVar19 ^ auStack_74[8];
    auStack_74[3] = (int)uVar19 >> 0x19 | uVar19 << 7;
    uVar21 = (ulong)auStack_74[3];
    local_ac = local_ac + -1;
  } while (local_ac != 0);
  for (lVar2 = 0; *(int *)(param_2 + lVar2 * 4) = (int)uVar18 + *(int *)((long)param_1 + lVar2 * 4),
      lVar2 != 0xf; lVar2 = lVar2 + 1) {
    uVar18 = (ulong)auStack_74[lVar2];
  }
  *(int *)(param_1 + 6) = (int)param_1[6] + 1;
  return;
}


// Function: FUN_00408510

/* WARNING: Removing unreachable block (ram,0x004085be) */
/* WARNING: Removing unreachable block (ram,0x004085d5) */

undefined8 FUN_00408510(undefined4 param_1,undefined8 param_2)

{
  int *piVar1;
  undefined1 local_48 [8];
  long local_40;
  long local_38 [4];
  int local_14;
  
                    /* try { // try from 0040851c to 00408529 has its CatchHandler @ 004085ec */
  FUN_00404160(local_48,param_1,param_2);
                    /* try { // try from 0040852a to 0040854b has its CatchHandler @ 004085f7 */
  FUN_00405260();
  FUN_00403500(local_38);
  FUN_00407cf0(local_48);
  FUN_004035c0();
  FUN_00405210();
  if ((allocator *)(local_38[0] + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar1 = (int *)(local_38[0] + -8);
    LOCK();
    local_14 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (local_14 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_38[0] + -0x18));
    }
  }
  if ((allocator *)(local_40 + -0x18) != (allocator *)&std::string::_Rep::_S_empty_rep_storage) {
    piVar1 = (int *)(local_40 + -8);
    LOCK();
    local_14 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (local_14 < 1) {
      std::string::_Rep::_M_destroy((allocator *)(local_40 + -0x18));
    }
  }
  return 0;
}


// Function: FUN_004087b0

void FUN_004087b0(EVP_PKEY_CTX *param_1,undefined8 param_2,undefined8 param_3)

{
  long lVar1;
  
  lVar1 = 0;
  _init(param_1);
  do {
    (*(code *)(&__DT_INIT_ARRAY)[lVar1])((ulong)param_1 & 0xffffffff,param_2,param_3);
    lVar1 = lVar1 + 1;
  } while (lVar1 != 6);
  return;
}


// Function: FUN_00408820

void FUN_00408820(void)

{
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}

