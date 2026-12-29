// Function: FUN_140001010

undefined8 FUN_140001010(void)

{
  int *piVar1;
  undefined4 *puVar2;
  
  DAT_14002e00c = 0;
  *(undefined4 *)PTR_DAT_140026cd0 = 1;
  *(undefined4 *)PTR_DAT_140026ce0 = 1;
  *(undefined4 *)PTR_DAT_140026cf0 = 1;
  if ((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
     (piVar1 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                      *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar1 == 0x4550)) {
    if ((short)piVar1[6] == 0x10b) {
      if (0xe < (uint)piVar1[0x1d]) {
        DAT_14002e00c = (uint)(piVar1[0x3a] != 0);
      }
    }
    else if (((short)piVar1[6] == 0x20b) && (0xe < (uint)piVar1[0x21])) {
      DAT_14002e00c = (uint)(piVar1[0x3e] != 0);
    }
  }
  if (*(int *)PTR_DAT_140026cc0 == 0) {
    __set_app_type(1);
  }
  else {
    __set_app_type(2);
  }
  puVar2 = (undefined4 *)FUN_140011c40();
  *puVar2 = *(undefined4 *)PTR_DAT_140026da0;
  puVar2 = (undefined4 *)FUN_140011c50();
  *puVar2 = *(undefined4 *)PTR_DAT_140026d80;
  FUN_14000b140();
  if (*(int *)PTR_DAT_140026b20 != 1) {
    return 0;
  }
  FUN_14000b8b0(PTR_FUN_140026dc0);
  return 0;
}


// Function: FUN_140001140

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140001140(void)

{
  _DAT_14002e004 = *(undefined4 *)PTR_DAT_140026dd0;
  __getmainargs(&DAT_14002e028,&DAT_14002e020,&DAT_14002e018,*(undefined4 *)PTR_DAT_140026d90,
                &DAT_14002e004);
  return;
}


// Function: FUN_140001190

ulonglong FUN_140001190(undefined *param_1,undefined *param_2,char *param_3,undefined8 param_4)

{
  int iVar1;
  longlong lVar2;
  bool bVar3;
  undefined *puVar4;
  undefined *puVar5;
  int iVar6;
  LPTOP_LEVEL_EXCEPTION_FILTER pPVar7;
  undefined8 *puVar8;
  size_t sVar9;
  void *_Dst;
  ulonglong uVar10;
  undefined *puVar11;
  undefined *puVar12;
  undefined *puVar13;
  longlong lVar14;
  size_t _Size;
  undefined8 *puVar15;
  longlong unaff_GS_OFFSET;
  
  puVar4 = PTR_DAT_140026d10;
  lVar2 = *(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x30) + 8);
  while( true ) {
    LOCK();
    lVar14 = *(longlong *)puVar4;
    if (lVar14 == 0) {
      *(longlong *)puVar4 = lVar2;
      lVar14 = 0;
    }
    puVar12 = PTR_DAT_140026d70;
    puVar11 = PTR_DAT_140026d60;
    puVar5 = PTR_DAT_140026d20;
    UNLOCK();
    if (lVar14 == 0) break;
    if (lVar2 == lVar14) {
      bVar3 = true;
      iVar1 = *(int *)PTR_DAT_140026d20;
joined_r0x000140001349:
      if (iVar1 == 1) {
        puVar11 = (undefined *)0x1f;
        _amsg_exit(0x1f);
        iVar1 = *(int *)puVar5;
        puVar12 = PTR_DAT_140026d40;
        puVar13 = PTR_DAT_140026d50;
      }
      else {
        if (*(int *)PTR_DAT_140026d20 == 0) {
          *(undefined4 *)PTR_DAT_140026d20 = 1;
          _initterm();
        }
        else {
          DAT_14002e008 = 1;
          puVar11 = param_1;
          puVar12 = param_2;
        }
        iVar1 = *(int *)puVar5;
        param_2 = puVar12;
        puVar12 = PTR_DAT_140026d40;
        puVar13 = PTR_DAT_140026d50;
      }
      PTR_DAT_140026d40 = puVar12;
      PTR_DAT_140026d50 = puVar13;
      if (iVar1 == 1) {
        _initterm();
        *(undefined4 *)puVar5 = 2;
        puVar11 = puVar12;
        param_2 = puVar13;
      }
      if (!bVar3) {
        LOCK();
        *(undefined8 *)puVar4 = 0;
        UNLOCK();
      }
      if (*(code **)PTR_PTR_140026c60 != (code *)0x0) {
        param_3 = (char *)0x0;
        param_2 = (undefined *)0x2;
        puVar11 = (undefined *)0x0;
        (**(code **)PTR_PTR_140026c60)();
      }
      FUN_14000b510(puVar11,param_2,param_3,param_4);
      pPVar7 = SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)PTR_FUN_140026db0);
      *(LPTOP_LEVEL_EXCEPTION_FILTER *)PTR_DAT_140026d00 = pPVar7;
      FUN_140011d50(FUN_140001000);
      FUN_14000b320();
      iVar6 = DAT_14002e028;
      iVar1 = DAT_14002e028 + 1;
      _Size = (longlong)iVar1 * 8;
      puVar8 = malloc(_Size);
      lVar2 = (longlong)DAT_14002e020;
      puVar15 = puVar8;
      if (0 < iVar6) {
        lVar14 = 0;
        do {
          sVar9 = strlen(*(char **)(lVar2 + lVar14));
          _Dst = malloc(sVar9 + 1);
          *(void **)((longlong)puVar8 + lVar14) = _Dst;
          puVar15 = (undefined8 *)(lVar2 + lVar14);
          lVar14 = lVar14 + 8;
          memcpy(_Dst,(void *)*puVar15,sVar9 + 1);
        } while (_Size - 8 != lVar14);
        puVar15 = puVar8 + (longlong)iVar1 + -1;
      }
      *puVar15 = 0;
      DAT_14002e020 = puVar8;
      FUN_14000b120();
      **(undefined8 **)PTR_PTR___initenv_140026c80 = DAT_14002e018;
      uVar10 = FUN_1400221a0();
      DAT_14002e010 = (uint)uVar10;
      if (DAT_14002e00c != 0) {
        if (DAT_14002e008 != 0) {
          return uVar10;
        }
        _cexit();
        return (ulonglong)DAT_14002e010;
      }
                    /* WARNING: Subroutine does not return */
      exit(DAT_14002e010);
    }
    param_1 = (undefined *)0x3e8;
    Sleep(1000);
  }
  bVar3 = false;
  iVar1 = *(int *)PTR_DAT_140026d20;
  goto joined_r0x000140001349;
}


// Function: entry

void entry(undefined *param_1,undefined *param_2,char *param_3,undefined8 param_4)

{
  *(undefined4 *)PTR_DAT_140026cc0 = 1;
  FUN_140001190(param_1,param_2,param_3,param_4);
  return;
}


// Function: FUN_140001410

void FUN_140001410(undefined *param_1,undefined *param_2,char *param_3,undefined8 param_4)

{
  *(undefined4 *)PTR_DAT_140026cc0 = 0;
  FUN_140001190(param_1,param_2,param_3,param_4);
  return;
}


// Function: FUN_140001440

int FUN_140001440(_onexit_t param_1)

{
  _onexit_t p_Var1;
  
  p_Var1 = _onexit(param_1);
  return -(uint)(p_Var1 == (_onexit_t)0x0);
}


// Function: FUN_140001460

void FUN_140001460(void)

{
  FUN_140001440(FUN_140001470);
  return;
}


// Function: FUN_140001470

void FUN_140001470(void)

{
  return;
}


// Function: FUN_140001490

uint * FUN_140001490(longlong param_1,uint param_2,longlong param_3,longlong param_4)

{
  int iVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint *puVar4;
  
  if (param_2 < 0x32) {
    if (param_2 < 0x29) {
      uVar3 = 1L << ((byte)param_2 & 0x3f);
      if ((uVar3 & 0x17c00fff600) != 0) goto switchD_1400014bb_caseD_30;
      if ((uVar3 & 0x1fe000000) != 0) goto switchD_1400014bb_caseD_29;
      if ((uVar3 & 0x20000081e) == 0) {
        return (uint *)0x0;
      }
      goto switchD_1400014bb_caseD_2b;
    }
    switch(param_2) {
    case 0x29:
    case 0x2e:
    case 0x2f:
      goto switchD_1400014bb_caseD_29;
    case 0x2a:
    case 0x31:
      goto switchD_1400014bb_caseD_2a;
    case 0x2b:
    case 0x2d:
      goto switchD_1400014bb_caseD_2b;
    default:
      return (uint *)0x0;
    case 0x30:
switchD_1400014bb_caseD_30:
      lVar2 = param_3;
    }
  }
  else {
    if (0x4f < param_2) {
      switch(param_2) {
      case 0x52:
      case 0x56:
      case 0x57:
      case 0x59:
      case 0x5a:
      case 0x5b:
        goto switchD_1400014bb_caseD_30;
      case 0x53:
      case 0x54:
        goto switchD_1400014bb_caseD_2a;
      case 0x55:
        goto switchD_1400014bb_caseD_2b;
      default:
        goto switchD_1400014bb_caseD_29;
      }
    }
    if (param_2 < 0x34) {
      return (uint *)0x0;
    }
    uVar3 = 1L << ((byte)param_2 - 0x34 & 0x3f);
    if ((uVar3 & 0x1c71107) != 0) goto switchD_1400014bb_caseD_30;
    if ((uVar3 & 0xa002ef8) == 0) {
      if (param_2 != 0x4e) {
        return (uint *)0x0;
      }
      goto switchD_1400014bb_caseD_29;
    }
switchD_1400014bb_caseD_2b:
    if (param_3 == 0) {
      return (uint *)0x0;
    }
switchD_1400014bb_caseD_2a:
    lVar2 = param_4;
  }
  if (lVar2 == 0) {
    return (uint *)0x0;
  }
switchD_1400014bb_caseD_29:
  iVar1 = *(int *)(param_1 + 0x28);
  if (*(int *)(param_1 + 0x2c) <= iVar1) {
    return (uint *)0x0;
  }
  puVar4 = (uint *)((longlong)iVar1 * 0x20 + *(longlong *)(param_1 + 0x20));
  puVar4[1] = 0;
  puVar4[2] = 0;
  *(int *)(param_1 + 0x28) = iVar1 + 1;
  *puVar4 = param_2;
  *(longlong *)(puVar4 + 4) = param_3;
  *(longlong *)(puVar4 + 6) = param_4;
  return puVar4;
}


// Function: FUN_1400015a0

undefined4 * FUN_1400015a0(longlong param_1,longlong param_2,int param_3)

{
  int iVar1;
  undefined4 *puVar2;
  
  iVar1 = *(int *)(param_1 + 0x28);
  if (iVar1 < *(int *)(param_1 + 0x2c)) {
    puVar2 = (undefined4 *)((longlong)iVar1 * 0x20 + *(longlong *)(param_1 + 0x20));
    *(undefined8 *)(puVar2 + 1) = 0;
    *(int *)(param_1 + 0x28) = iVar1 + 1;
    if ((param_2 != 0) && (0 < param_3)) {
      *(undefined8 *)(puVar2 + 1) = 0;
      *puVar2 = 0;
      *(longlong *)(puVar2 + 4) = param_2;
      puVar2[6] = param_3;
      return puVar2;
    }
  }
  return (undefined4 *)0x0;
}


// Function: FUN_140001600

int FUN_140001600(longlong param_1)

{
  char cVar1;
  char *pcVar2;
  bool bVar3;
  int iVar4;
  char *pcVar5;
  int iVar6;
  
  pcVar2 = *(char **)(param_1 + 0x18);
  cVar1 = *pcVar2;
  if (cVar1 == 'n') {
    pcVar5 = pcVar2 + 1;
    *(char **)(param_1 + 0x18) = pcVar5;
    cVar1 = pcVar2[1];
    if (9 < (byte)(cVar1 - 0x30U)) {
      return 0;
    }
    bVar3 = true;
  }
  else {
    if (9 < (byte)(cVar1 - 0x30U)) {
      return 0;
    }
    bVar3 = false;
    pcVar5 = pcVar2;
  }
  iVar6 = 0;
  iVar4 = (int)(char)(cVar1 + -0x30);
  do {
    pcVar5 = pcVar5 + 1;
    *(char **)(param_1 + 0x18) = pcVar5;
    iVar6 = iVar4 + iVar6 * 10;
    if (9 < (byte)(*pcVar5 - 0x30U)) {
      if (bVar3) {
        iVar6 = -iVar6;
      }
      return iVar6;
    }
    iVar4 = *pcVar5 + -0x30;
  } while (iVar6 <= (int)((0x7fffffffU - iVar4) / 10));
  return -1;
}


// Function: FUN_1400016c0

undefined8 FUN_1400016c0(longlong param_1,int param_2)

{
  char *pcVar1;
  
  if (param_2 == 0) {
    pcVar1 = *(char **)(param_1 + 0x18);
    if (*pcVar1 == '\0') {
      return 0;
    }
    *(char **)(param_1 + 0x18) = pcVar1 + 1;
    param_2 = (int)*pcVar1;
  }
  if (param_2 != 0x68) {
    if (param_2 != 0x76) {
      return 0;
    }
    FUN_140001600(param_1);
    if (**(char **)(param_1 + 0x18) != '_') {
      return 0;
    }
    *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
  }
  FUN_140001600(param_1);
  if (**(char **)(param_1 + 0x18) != '_') {
    return 0;
  }
  *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
  return 1;
}


// Function: FUN_140001740

uint * FUN_140001740(longlong param_1,uint *param_2)

{
  char cVar1;
  uint *puVar2;
  int iVar3;
  uint uVar4;
  
  cVar1 = **(char **)(param_1 + 0x18);
  if ((cVar1 != 'R') && (cVar1 != 'O')) {
    return param_2;
  }
  uVar4 = 0x20;
  iVar3 = *(int *)(param_1 + 0x48) + 3;
  if (cVar1 == 'R') {
    iVar3 = *(int *)(param_1 + 0x48) + 2;
    uVar4 = 0x1f;
  }
  *(int *)(param_1 + 0x48) = iVar3;
  *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
  puVar2 = FUN_140001490(param_1,uVar4,(longlong)param_2,0);
  return puVar2;
}


// Function: FUN_1400017a0

undefined8 FUN_1400017a0(longlong param_1)

{
  char *pcVar1;
  int iVar2;
  
  pcVar1 = *(char **)(param_1 + 0x18);
  if (*pcVar1 == '_') {
    *(char **)(param_1 + 0x18) = pcVar1 + 1;
    if (pcVar1[1] == '_') {
      *(char **)(param_1 + 0x18) = pcVar1 + 2;
      iVar2 = FUN_140001600(param_1);
      if (iVar2 < 0) {
        return 0;
      }
      if (9 < iVar2) {
        if (**(char **)(param_1 + 0x18) != '_') {
          return 0;
        }
        *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      }
    }
    else {
      iVar2 = FUN_140001600(param_1);
      if (iVar2 < 0) {
        return 0;
      }
    }
  }
  return 1;
}


// Function: FUN_140001820

void FUN_140001820(longlong param_1,uint *param_2)

{
  int iVar1;
  uint uVar2;
  uint *puVar3;
  ulonglong uVar4;
  
  do {
    while( true ) {
      if (param_2 == (uint *)0x0) {
        return;
      }
      if (1 < (int)param_2[2]) {
        return;
      }
      iVar1 = *(int *)(param_1 + 0x134);
      if (0x400 < iVar1) {
        return;
      }
      uVar2 = *param_2;
      param_2[2] = param_2[2] + 1;
      if (0x33 < uVar2) break;
      if (8 < uVar2) {
        uVar4 = 1L << ((byte)uVar2 & 0x3f);
        if ((uVar4 & 0x3ef67fefffe00) == 0) {
          if ((uVar4 & 0x1800000000) != 0) {
            puVar3 = *(uint **)(param_2 + 4);
            if (*puVar3 == 5) {
              *(int *)(param_1 + 0x15c) = *(int *)(param_1 + 0x15c) + 1;
            }
            goto LAB_140001880;
          }
          if (uVar2 != 0x33) {
            return;
          }
          goto LAB_1400018e0;
        }
        goto LAB_14000187c;
      }
      if ((uVar2 != 7) && (uVar2 != 8)) {
        if (uVar2 < 4) {
          if (uVar2 == 0) {
            return;
          }
        }
        else {
          if (uVar2 != 4) {
            return;
          }
          *(int *)(param_1 + 0x16c) = *(int *)(param_1 + 0x16c) + 1;
        }
        goto LAB_14000187c;
      }
LAB_1400018e0:
      param_2 = *(uint **)(param_2 + 6);
    }
    if (0x21 < uVar2 - 0x34) {
      return;
    }
    uVar4 = 1L << ((byte)(uVar2 - 0x34) & 0x3f);
    if ((uVar4 & 0x3fc13fff) != 0) {
LAB_14000187c:
      puVar3 = *(uint **)(param_2 + 4);
LAB_140001880:
      *(int *)(param_1 + 0x134) = iVar1 + 1;
      FUN_140001820(param_1,puVar3);
      FUN_140001820(param_1,*(uint **)(param_2 + 6));
      *(int *)(param_1 + 0x134) = *(int *)(param_1 + 0x134) + -1;
      return;
    }
    if (((uVar4 & 0x200060000) == 0) && ((uVar4 & 0x180000) == 0)) {
      return;
    }
    param_2 = *(uint **)(param_2 + 4);
  } while( true );
}


// Function: FUN_140001960

int FUN_140001960(int *param_1)

{
  int iVar1;
  
  iVar1 = 0;
  for (; ((param_1 != (int *)0x0 && (*param_1 == 0x2f)) && (*(longlong *)(param_1 + 4) != 0));
      param_1 = *(int **)(param_1 + 6)) {
    iVar1 = iVar1 + 1;
  }
  return iVar1;
}


// Function: FUN_140001990

undefined8 FUN_140001990(int *param_1,int param_2)

{
  for (; (param_1 != (int *)0x0 && (*param_1 == 0x2f)); param_1 = *(int **)(param_1 + 6)) {
    if (param_2 == 0) {
      return *(undefined8 *)(param_1 + 4);
    }
    param_2 = param_2 + -1;
  }
  return 0;
}


// Function: FUN_1400019d0

void FUN_1400019d0(void *param_1,size_t param_2,longlong *param_3)

{
  ulonglong uVar1;
  void *pvVar2;
  ulonglong _NewSize;
  
  _NewSize = param_3[2];
  uVar1 = param_2 + 1 + param_3[1];
  if (_NewSize < uVar1) {
    if ((int)param_3[3] != 0) {
      return;
    }
    if ((_NewSize != 0) || (_NewSize = 2, 2 < uVar1)) {
      do {
        _NewSize = _NewSize * 2;
      } while (_NewSize < uVar1);
    }
    pvVar2 = realloc((void *)*param_3,_NewSize);
    if (pvVar2 == (void *)0x0) {
      free((void *)*param_3);
      *(undefined4 *)(param_3 + 3) = 1;
      *param_3 = 0;
      *(undefined1 (*) [16])(param_3 + 1) = (undefined1  [16])0x0;
      return;
    }
    *param_3 = (longlong)pvVar2;
    param_3[2] = _NewSize;
  }
  if ((int)param_3[3] == 0) {
    memcpy((void *)(param_3[1] + *param_3),param_1,param_2);
    *(undefined1 *)(*param_3 + param_2 + param_3[1]) = 0;
    param_3[1] = param_3[1] + param_2;
  }
  return;
}


// Function: FUN_140001aa0

void FUN_140001aa0(FILE *param_1,undefined8 param_2,ulonglong param_3,undefined8 param_4)

{
  ulonglong local_res18;
  undefined8 local_res20;
  
  local_res18 = param_3;
  local_res20 = param_4;
  FUN_14000cf20(param_1,&DAT_14002492c,&local_res18);
  return;
}


// Function: FUN_140001ad0

bool FUN_140001ad0(longlong param_1)

{
  uint uVar1;
  
  if ((*(char *)**(undefined8 **)(param_1 + 0x10) == 'd') &&
     (uVar1 = (byte)((char *)**(undefined8 **)(param_1 + 0x10))[1] - 0x58, (byte)uVar1 < 0x21)) {
    return (0x100020001U >> ((ulonglong)uVar1 & 0x3f) & 1) != 0;
  }
  return false;
}


// Function: FUN_140001b10

bool FUN_140001b10(byte *param_1)

{
  uint uVar1;
  
  uVar1 = *param_1 - 0x4b;
  if ((byte)uVar1 < 0x28) {
    return (0xffffff7ffffff7feU >> ((ulonglong)uVar1 & 0x3f) & 1) == 0;
  }
  if ((*param_1 == 0x44) && ((byte)(param_1[1] - 0x4f) < 0x2a)) {
    return (0x30100000001U >> ((ulonglong)(param_1[1] - 0x4f) & 0x3f) & 1) != 0;
  }
  return false;
}


// Function: FUN_140001b70

void FUN_140001b70(longlong param_1,undefined1 param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *(longlong *)(param_1 + 0x100);
  if (lVar1 == 0xff) {
    *(undefined1 *)(param_1 + 0xff) = 0;
    (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
    *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
    lVar2 = 1;
    lVar1 = 0;
  }
  else {
    lVar2 = lVar1 + 1;
  }
  *(longlong *)(param_1 + 0x100) = lVar2;
  *(undefined1 *)(param_1 + lVar1) = param_2;
  *(undefined1 *)(param_1 + 0x108) = param_2;
  return;
}


// Function: FUN_140001be0

int * FUN_140001be0(longlong param_1,longlong param_2)

{
  int *piVar1;
  int iVar2;
  
  if (*(longlong *)(param_1 + 0x120) == 0) {
    *(undefined4 *)(param_1 + 0x130) = 1;
    piVar1 = (int *)0x0;
  }
  else {
    iVar2 = *(int *)(param_2 + 0x10);
    piVar1 = *(int **)(*(longlong *)(*(longlong *)(param_1 + 0x120) + 8) + 0x18);
    if (-1 < iVar2) {
      for (; (piVar1 != (int *)0x0 && (*piVar1 == 0x2f)); piVar1 = *(int **)(piVar1 + 6)) {
        if (iVar2 == 0) {
          return *(int **)(piVar1 + 4);
        }
        iVar2 = iVar2 + -1;
      }
      piVar1 = (int *)0x0;
    }
  }
  return piVar1;
}


// Function: FUN_140001c40

void FUN_140001c40(longlong param_1,char *param_2)

{
  char *pcVar1;
  char cVar2;
  size_t sVar3;
  longlong lVar4;
  longlong lVar5;
  
  sVar3 = strlen(param_2);
  if (sVar3 != 0) {
    pcVar1 = param_2 + sVar3;
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar2 = *param_2;
      if (lVar4 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar5 = 1;
        lVar4 = 0;
      }
      else {
        lVar5 = lVar4 + 1;
      }
      param_2 = param_2 + 1;
      *(longlong *)(param_1 + 0x100) = lVar5;
      *(char *)(param_1 + lVar4) = cVar2;
      *(char *)(param_1 + 0x108) = cVar2;
      lVar4 = lVar5;
    } while (param_2 != pcVar1);
  }
  return;
}


// Function: FUN_140001ce0

int * FUN_140001ce0(longlong param_1,int *param_2)

{
  uint uVar1;
  int *piVar2;
  int iVar3;
  
joined_r0x000140001cef:
  if (param_2 == (int *)0x0) {
    return (int *)0x0;
  }
  do {
    switch(*param_2) {
    case 0:
    case 6:
    case 0x18:
      return (int *)0x0;
    case 1:
    case 2:
    case 3:
    case 4:
    case 9:
    case 10:
    case 0xb:
    case 0xc:
    case 0xd:
    case 0xe:
    case 0xf:
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x15:
    case 0x16:
    case 0x17:
      goto switchD_140001d06_caseD_1;
    case 5:
      if (*(longlong *)(param_1 + 0x120) == 0) {
        *(undefined4 *)(param_1 + 0x130) = 1;
        return (int *)0x0;
      }
      iVar3 = param_2[4];
      piVar2 = *(int **)(*(longlong *)(*(longlong *)(param_1 + 0x120) + 8) + 0x18);
      if (-1 < iVar3) {
        while( true ) {
          if (piVar2 == (int *)0x0) {
            return (int *)0x0;
          }
          if (*piVar2 != 0x2f) {
            return (int *)0x0;
          }
          if (iVar3 == 0) break;
          piVar2 = *(int **)(piVar2 + 6);
          iVar3 = iVar3 + -1;
        }
        piVar2 = *(int **)(piVar2 + 4);
      }
      if ((piVar2 != (int *)0x0) && (*piVar2 == 0x2f)) {
        return piVar2;
      }
      return (int *)0x0;
    default:
      uVar1 = *param_2 - 0x27;
      if (0x35 < uVar1) goto switchD_140001d06_caseD_1;
      if ((0x20006718000801U >> ((ulonglong)uVar1 & 0x3f) & 1) != 0) {
        return (int *)0x0;
      }
      if (uVar1 != 0xc) goto switchD_140001d06_caseD_1;
    case 7:
    case 8:
      param_2 = *(int **)(param_2 + 6);
      if (param_2 == (int *)0x0) {
        return (int *)0x0;
      }
    }
  } while( true );
switchD_140001d06_caseD_1:
  piVar2 = FUN_140001ce0(param_1,*(int **)(param_2 + 4));
  if (piVar2 != (int *)0x0) {
    return piVar2;
  }
  param_2 = *(int **)(param_2 + 6);
  goto joined_r0x000140001cef;
}


// Function: FUN_140001de0

undefined4 * FUN_140001de0(longlong param_1)

{
  int iVar1;
  char *pcVar2;
  int iVar3;
  undefined4 *puVar4;
  char *pcVar5;
  
  pcVar2 = *(char **)(param_1 + 0x18);
  if (*pcVar2 != 'T') {
    return (undefined4 *)0x0;
  }
  pcVar5 = pcVar2 + 1;
  *(char **)(param_1 + 0x18) = pcVar5;
  if (pcVar2[1] == '_') {
    iVar3 = 0;
  }
  else {
    if (pcVar2[1] == 'n') {
      return (undefined4 *)0x0;
    }
    iVar3 = FUN_140001600(param_1);
    iVar3 = iVar3 + 1;
    if (iVar3 < 0) {
      return (undefined4 *)0x0;
    }
    pcVar5 = *(char **)(param_1 + 0x18);
    if (*pcVar5 != '_') {
      return (undefined4 *)0x0;
    }
  }
  *(char **)(param_1 + 0x18) = pcVar5 + 1;
  iVar1 = *(int *)(param_1 + 0x28);
  if (*(int *)(param_1 + 0x2c) <= iVar1) {
    return (undefined4 *)0x0;
  }
  puVar4 = (undefined4 *)((longlong)iVar1 * 0x20 + *(longlong *)(param_1 + 0x20));
  *(undefined8 *)(puVar4 + 1) = 0;
  *(int *)(param_1 + 0x28) = iVar1 + 1;
  *puVar4 = 5;
  puVar4[4] = iVar3;
  return puVar4;
}


// Function: FUN_140001e70

void FUN_140001e70(longlong param_1,uint param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 uVar1;
  char **ppcVar2;
  size_t sVar3;
  longlong lVar4;
  longlong lVar5;
  FILE *_Str;
  undefined1 local_48 [40];
  
  _Str = (FILE *)local_48;
  FUN_140001aa0(_Str,&DAT_14002492c,(ulonglong)param_2,param_4);
  sVar3 = strlen((char *)_Str);
  if (sVar3 != 0) {
    ppcVar2 = &_Str->_ptr;
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      uVar1 = *(undefined1 *)&_Str->_ptr;
      if (lVar4 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar5 = 1;
        lVar4 = 0;
      }
      else {
        lVar5 = lVar4 + 1;
      }
      _Str = (FILE *)((longlong)&_Str->_ptr + 1);
      *(longlong *)(param_1 + 0x100) = lVar5;
      *(undefined1 *)(param_1 + lVar4) = uVar1;
      *(undefined1 *)(param_1 + 0x108) = uVar1;
      lVar4 = lVar5;
    } while (_Str != (FILE *)((longlong)ppcVar2 + sVar3));
  }
  return;
}


// Function: FUN_140001f20

void FUN_140001f20(longlong param_1,int param_2,uint param_3,undefined8 param_4)

{
  undefined1 uVar1;
  char **ppcVar2;
  size_t sVar3;
  longlong lVar4;
  FILE *_Str;
  undefined *puVar5;
  undefined *puVar6;
  longlong lVar7;
  undefined1 local_48 [32];
  
  if (param_2 == 0x59) {
    lVar7 = 2;
    puVar5 = &DAT_14002499b;
  }
  else if (param_2 == 0x5a) {
    lVar7 = 3;
    puVar5 = &DAT_140024994;
  }
  else {
    if (param_2 != 0x58) {
      *(undefined4 *)(param_1 + 0x130) = 1;
      goto LAB_140001f55;
    }
    lVar7 = 2;
    puVar5 = &DAT_140024998;
  }
  puVar6 = puVar5 + lVar7;
  lVar7 = *(longlong *)(param_1 + 0x100);
  do {
    uVar1 = *puVar5;
    if (lVar7 == 0xff) {
      *(undefined1 *)(param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
      *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
      lVar4 = 1;
      lVar7 = 0;
    }
    else {
      lVar4 = lVar7 + 1;
    }
    puVar5 = puVar5 + 1;
    *(longlong *)(param_1 + 0x100) = lVar4;
    *(undefined1 *)(param_1 + lVar7) = uVar1;
    *(undefined1 *)(param_1 + 0x108) = uVar1;
    lVar7 = lVar4;
  } while (puVar5 != puVar6);
LAB_140001f55:
  _Str = (FILE *)local_48;
  FUN_140001aa0(_Str,&DAT_14002492c,(ulonglong)param_3,param_4);
  sVar3 = strlen((char *)_Str);
  if (sVar3 != 0) {
    ppcVar2 = &_Str->_ptr;
    lVar7 = *(longlong *)(param_1 + 0x100);
    do {
      uVar1 = *(undefined1 *)&_Str->_ptr;
      if (lVar7 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar4 = 1;
        lVar7 = 0;
      }
      else {
        lVar4 = lVar7 + 1;
      }
      _Str = (FILE *)((longlong)&_Str->_ptr + 1);
      *(longlong *)(param_1 + 0x100) = lVar4;
      *(undefined1 *)(param_1 + lVar7) = uVar1;
      *(undefined1 *)(param_1 + 0x108) = uVar1;
      lVar7 = lVar4;
    } while ((FILE *)((longlong)ppcVar2 + sVar3) != _Str);
  }
  return;
}


// Function: FUN_1400020b0

undefined4 * FUN_1400020b0(longlong param_1)

{
  int iVar1;
  longlong *plVar2;
  int iVar3;
  char *pcVar4;
  undefined4 *puVar5;
  
  iVar3 = FUN_140001600(param_1);
  if (iVar3 < 1) {
    return (undefined4 *)0x0;
  }
  plVar2 = *(longlong **)(param_1 + 0x18);
  if ((longlong)iVar3 <= *(longlong *)(param_1 + 8) - (longlong)plVar2) {
    pcVar4 = (char *)((longlong)iVar3 + (longlong)plVar2);
    *(char **)(param_1 + 0x18) = pcVar4;
    if (((*(byte *)(param_1 + 0x10) & 4) != 0) && (*pcVar4 == '$')) {
      *(char **)(param_1 + 0x18) = pcVar4 + 1;
    }
    if ((((iVar3 < 10) || (*plVar2 != 0x5f4c41424f4c475f)) ||
        (0x3b < (byte)(*(byte *)(plVar2 + 1) - 0x24))) ||
       (((0x800000000000401U >> ((ulonglong)(*(byte *)(plVar2 + 1) - 0x24) & 0x3f) & 1) == 0 ||
        (*(char *)((longlong)plVar2 + 9) != 'N')))) {
      puVar5 = FUN_1400015a0(param_1,(longlong)plVar2,iVar3);
      goto LAB_140002130;
    }
    iVar1 = *(int *)(param_1 + 0x28);
    *(int *)(param_1 + 0x48) = (*(int *)(param_1 + 0x48) + 0x16) - iVar3;
    if (iVar1 < *(int *)(param_1 + 0x2c)) {
      *(int *)(param_1 + 0x28) = iVar1 + 1;
      puVar5 = (undefined4 *)((longlong)iVar1 * 0x20 + *(longlong *)(param_1 + 0x20));
      *(undefined8 *)(puVar5 + 1) = 0;
      *puVar5 = 0;
      *(char **)(puVar5 + 4) = "(anonymous namespace)";
      puVar5[6] = 0x15;
      goto LAB_140002130;
    }
  }
  puVar5 = (undefined4 *)0x0;
LAB_140002130:
  *(undefined4 **)(param_1 + 0x40) = puVar5;
  return puVar5;
}


// Function: FUN_1400021a0

uint * FUN_1400021a0(longlong param_1,uint param_2)

{
  int iVar1;
  undefined4 uVar2;
  longlong lVar3;
  char cVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined4 *puVar10;
  undefined8 uVar11;
  char *pcVar12;
  uint *puVar13;
  bool bVar14;
  
  pcVar12 = *(char **)(param_1 + 0x18);
  if (*pcVar12 == 'S') {
    *(char **)(param_1 + 0x18) = pcVar12 + 1;
    cVar4 = '\0';
    if (pcVar12[1] != '\0') {
      *(char **)(param_1 + 0x18) = pcVar12 + 2;
      cVar4 = pcVar12[1];
      iVar5 = (int)cVar4;
      if (((byte)(iVar5 - 0x30U) < 0x30) &&
         ((0x87fffffe03ffU >> ((ulonglong)(iVar5 - 0x30U) & 0x3f) & 1) != 0)) {
        uVar7 = 0;
        if (cVar4 == '_') {
          uVar8 = 0;
        }
        else {
          do {
            if ((byte)((char)iVar5 - 0x30U) < 10) {
              uVar6 = iVar5 + -0x30 + uVar7 * 0x24;
            }
            else {
              if (0x19 < (byte)((char)iVar5 + 0xbfU)) {
                return (uint *)0x0;
              }
              uVar6 = iVar5 + -0x37 + uVar7 * 0x24;
            }
            if (uVar6 < uVar7) {
              return (uint *)0x0;
            }
            pcVar12 = *(char **)(param_1 + 0x18);
            if (*pcVar12 == '\0') {
              return (uint *)0x0;
            }
            *(char **)(param_1 + 0x18) = pcVar12 + 1;
            iVar5 = (int)*pcVar12;
            uVar7 = uVar6;
          } while (*pcVar12 != '_');
          uVar8 = (ulonglong)(uVar6 + 1);
        }
        if (*(uint *)(param_1 + 0x38) <= (uint)uVar8) {
          return (uint *)0x0;
        }
        return *(uint **)(*(longlong *)(param_1 + 0x30) + uVar8 * 8);
      }
    }
    uVar7 = *(uint *)(param_1 + 0x10) & 8;
    if ((uVar7 == 0) && ((param_2 & 1) != 0)) {
      bVar14 = (byte)(**(char **)(param_1 + 0x18) + 0xbdU) < 2;
    }
    else {
      bVar14 = uVar7 != 0;
    }
    pcVar12 = "t";
    do {
      if (*pcVar12 == cVar4) {
        lVar3 = *(longlong *)(pcVar12 + 0x28);
        iVar5 = *(int *)(param_1 + 0x28);
        iVar1 = *(int *)(param_1 + 0x2c);
        if (lVar3 != 0) {
          uVar2 = *(undefined4 *)(pcVar12 + 0x30);
          if (iVar5 < iVar1) {
            lVar9 = (longlong)iVar5;
            iVar5 = iVar5 + 1;
            puVar10 = (undefined4 *)(lVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
            *(undefined8 *)(puVar10 + 1) = 0;
            *(int *)(param_1 + 0x28) = iVar5;
            *puVar10 = 0x18;
            *(longlong *)(puVar10 + 4) = lVar3;
            puVar10[6] = uVar2;
          }
          else {
            puVar10 = (undefined4 *)0x0;
          }
          *(undefined4 **)(param_1 + 0x40) = puVar10;
        }
        if (bVar14) {
          uVar11 = *(undefined8 *)(pcVar12 + 0x18);
          uVar7 = *(uint *)(pcVar12 + 0x20);
        }
        else {
          uVar11 = *(undefined8 *)(pcVar12 + 8);
          uVar7 = *(uint *)(pcVar12 + 0x10);
        }
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + uVar7;
        if (iVar5 < iVar1) {
          puVar13 = (uint *)((longlong)iVar5 * 0x20 + *(longlong *)(param_1 + 0x20));
          puVar13[1] = 0;
          puVar13[2] = 0;
          *(int *)(param_1 + 0x28) = iVar5 + 1;
          *puVar13 = 0x18;
          *(undefined8 *)(puVar13 + 4) = uVar11;
          puVar13[6] = uVar7;
        }
        else {
          puVar13 = (uint *)0x0;
        }
        pcVar12 = *(char **)(param_1 + 0x18);
        if (*pcVar12 == 'B') {
          uVar11 = *(undefined8 *)(param_1 + 0x40);
          do {
            *(char **)(param_1 + 0x18) = pcVar12 + 1;
            puVar10 = FUN_1400020b0(param_1);
            puVar13 = FUN_140001490(param_1,0x4d,(longlong)puVar13,(longlong)puVar10);
            pcVar12 = *(char **)(param_1 + 0x18);
          } while (*pcVar12 == 'B');
          *(undefined8 *)(param_1 + 0x40) = uVar11;
          if (puVar13 == (uint *)0x0) {
            return (uint *)0x0;
          }
          iVar5 = *(int *)(param_1 + 0x38);
          if (*(int *)(param_1 + 0x3c) <= iVar5) {
            return (uint *)0x0;
          }
          *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar5 * 8) = puVar13;
          *(int *)(param_1 + 0x38) = iVar5 + 1;
          return puVar13;
        }
        return puVar13;
      }
      pcVar12 = pcVar12 + 0x38;
    } while (pcVar12 != "aN");
  }
  return (uint *)0x0;
}


// Function: FUN_1400023f0

undefined8 FUN_1400023f0(longlong param_1,longlong *param_2)

{
  char cVar1;
  int iVar2;
  char *pcVar3;
  undefined4 *puVar4;
  uint *puVar5;
  uint uVar6;
  
  pcVar3 = *(char **)(param_1 + 0x18);
  cVar1 = *pcVar3;
  while( true ) {
    if (cVar1 != 'W') {
      return 1;
    }
    uVar6 = 0x53;
    *(char **)(param_1 + 0x18) = pcVar3 + 1;
    if (pcVar3[1] == 'P') {
      uVar6 = 0x54;
      *(char **)(param_1 + 0x18) = pcVar3 + 2;
    }
    puVar4 = FUN_1400020b0(param_1);
    puVar5 = FUN_140001490(param_1,uVar6,*param_2,(longlong)puVar4);
    *param_2 = (longlong)puVar5;
    if ((puVar5 == (uint *)0x0) ||
       (iVar2 = *(int *)(param_1 + 0x38), *(int *)(param_1 + 0x3c) <= iVar2)) break;
    *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar2 * 8) = puVar5;
    pcVar3 = *(char **)(param_1 + 0x18);
    *(int *)(param_1 + 0x38) = iVar2 + 1;
    cVar1 = *pcVar3;
  }
  return 0;
}


// Function: FUN_140002490

uint * FUN_140002490(longlong param_1,undefined8 param_2,undefined8 param_3,uint *param_4)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  byte *pbVar4;
  code *pcVar5;
  bool bVar6;
  char cVar7;
  uint uVar8;
  int iVar9;
  undefined7 extraout_var;
  undefined4 *puVar10;
  uint *puVar11;
  uint *puVar12;
  size_t sVar13;
  longlong lVar14;
  byte bVar15;
  uint *puVar16;
  uint **ppuVar17;
  ulonglong uVar18;
  char *pcVar19;
  ulonglong uVar20;
  undefined8 uVar21;
  char *pcVar22;
  char *pcVar23;
  uint *local_50 [4];
  
  puVar12 = *(uint **)(param_1 + 0x18);
  bVar6 = FUN_140001b10((byte *)puVar12);
  if ((int)CONCAT71(extraout_var,bVar6) != 0) {
    ppuVar17 = local_50;
    uVar21 = 0;
    puVar12 = FUN_140004690(param_1,(uint *)ppuVar17,0);
    if (puVar12 == (uint *)0x0) {
      return (uint *)0x0;
    }
    if (**(char **)(param_1 + 0x18) == 'F') {
      puVar11 = FUN_1400030a0(param_1);
    }
    else {
      puVar11 = FUN_140002490(param_1,ppuVar17,uVar21,param_4);
    }
    *(uint **)puVar12 = puVar11;
    if (puVar11 == (uint *)0x0) {
      return (uint *)0x0;
    }
    if (*puVar11 - 0x1f < 2) {
      uVar21 = *(undefined8 *)(puVar11 + 4);
      *(uint **)(puVar11 + 4) = local_50[0];
      local_50[0] = *(uint **)puVar12;
      *(undefined8 *)puVar12 = uVar21;
    }
    if (local_50[0] == (uint *)0x0) {
      return (uint *)0x0;
    }
    iVar9 = *(int *)(param_1 + 0x38);
    if (*(int *)(param_1 + 0x3c) <= iVar9) {
      return (uint *)0x0;
    }
    *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar9 * 8) = local_50[0];
    *(int *)(param_1 + 0x38) = iVar9 + 1;
    return local_50[0];
  }
  cVar7 = (char)*puVar12;
  if ('T' < cVar7) {
    bVar15 = cVar7 + 0xab;
    if (0x25 < bVar15) goto switchD_1400024df_caseD_1;
    param_4 = (uint *)0x3ec7bff000;
    uVar18 = 1L << (bVar15 & 0x3f);
    if ((uVar18 & 0x3ec7bff000) != 0) {
      iVar9 = *(int *)(param_1 + 0x28);
      lVar14 = (longlong)(cVar7 + -0x61);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar11 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar11[1] = 0;
        puVar11[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *(undefined ***)(puVar11 + 4) = &PTR_s_signed_char_140025f40 + lVar14 * 4;
        iVar9 = *(int *)(&DAT_140025f48 + lVar14 * 0x20);
        *puVar11 = 0x27;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + iVar9;
        *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
        return puVar11;
      }
      goto LAB_140022195;
    }
    uVar20 = (ulonglong)((uint)uVar18 & 1);
    if ((uVar18 & 1) == 0) {
      if (bVar15 != 0x20) goto switchD_1400024df_caseD_1;
      *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
      puVar10 = FUN_1400020b0(param_1);
      puVar11 = FUN_140001490(param_1,0x28,(longlong)puVar10,0);
      local_50[0] = puVar11;
    }
    else {
      puVar12 = (uint *)((longlong)puVar12 + 1);
      *(uint **)(param_1 + 0x18) = puVar12;
      puVar11 = FUN_1400020b0(param_1);
      local_50[0] = puVar11;
      if (**(char **)(param_1 + 0x18) == 'I') {
        *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
        param_4 = FUN_140003ca0(param_1,uVar20,puVar12,(longlong)param_4);
        uVar20 = 4;
        puVar12 = puVar11;
        puVar11 = FUN_140001490(param_1,4,(longlong)puVar11,(longlong)param_4);
      }
      puVar12 = FUN_140002490(param_1,uVar20,puVar12,param_4);
      puVar11 = FUN_140001490(param_1,0x21,(longlong)puVar12,(longlong)puVar11);
      local_50[0] = puVar11;
    }
    goto LAB_1400025f0;
  }
  if (cVar7 < 'A') {
switchD_1400024df_caseD_1:
    puVar12 = FUN_140004fa0(param_1,1,puVar12,(longlong)param_4);
    return puVar12;
  }
  puVar16 = &switchD_1400024df::switchdataD_1400249c8;
  switch((int)cVar7 - 0x41U & 0xff) {
  case 0:
    pcVar19 = (char *)((longlong)puVar12 + 1);
    *(char **)(param_1 + 0x18) = pcVar19;
    if (*(char *)((longlong)puVar12 + 1) == '_') {
      puVar11 = (uint *)0x0;
    }
    else {
      pcVar22 = pcVar19;
      if ((byte)(*(char *)((longlong)puVar12 + 1) - 0x30U) < 10) {
        do {
          pcVar23 = pcVar22;
          pcVar22 = pcVar23 + 1;
          *(char **)(param_1 + 0x18) = pcVar22;
        } while ((byte)(*pcVar22 - 0x30U) < 10);
        uVar8 = (int)pcVar23 - (int)puVar12;
        puVar12 = (uint *)(ulonglong)uVar8;
        puVar11 = FUN_1400015a0(param_1,(longlong)pcVar19,uVar8);
        if (puVar11 == (uint *)0x0) {
          return (uint *)0x0;
        }
        cVar7 = pcVar23[1];
        pcVar19 = pcVar22;
      }
      else {
        uVar1 = *(undefined4 *)(param_1 + 0x4c);
        *(undefined4 *)(param_1 + 0x4c) = 1;
        puVar11 = FUN_140003ed0(param_1,pcVar19,puVar12,(longlong)param_4);
        *(undefined4 *)(param_1 + 0x4c) = uVar1;
        if (puVar11 == (uint *)0x0) {
          return (uint *)0x0;
        }
        pcVar19 = *(char **)(param_1 + 0x18);
        cVar7 = *pcVar19;
      }
      if (cVar7 != '_') {
        return (uint *)0x0;
      }
    }
    *(char **)(param_1 + 0x18) = pcVar19 + 1;
    puVar12 = FUN_140002490(param_1,pcVar19 + 1,puVar12,param_4);
    puVar11 = FUN_140001490(param_1,0x2a,(longlong)puVar11,(longlong)puVar12);
    local_50[0] = puVar11;
    break;
  default:
    goto switchD_1400024df_caseD_1;
  case 2:
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
    puVar12 = FUN_140002490(param_1,&switchD_1400024df::switchdataD_1400249c8,(longlong)puVar12 + 1,
                            param_4);
    puVar11 = FUN_140001490(param_1,0x25,(longlong)puVar12,0);
    local_50[0] = puVar11;
    break;
  case 3:
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
    if (*(char *)((longlong)puVar12 + 1) == '\0') {
      return (uint *)0x0;
    }
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 2;
    puVar11 = &switchD_1400026bc::switchdataD_140024a18;
    switch(*(undefined1 *)((longlong)puVar12 + 1)) {
    case 0x46:
      uVar8 = FUN_140001600(param_1);
      pcVar19 = *(char **)(param_1 + 0x18);
      cVar7 = *pcVar19;
      if (cVar7 == 'b') {
        if (uVar8 != 0x10) {
          return (uint *)0x0;
        }
        *(char **)(param_1 + 0x18) = pcVar19 + 1;
        iVar9 = *(int *)(param_1 + 0x28);
        if (*(int *)(param_1 + 0x2c) <= iVar9) break;
        local_50[0] = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        local_50[0][1] = 0;
        local_50[0][2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *local_50[0] = 0x27;
        *(undefined ***)(local_50[0] + 4) = &PTR_s_std_bfloat16_t_1400263a0;
        iVar9 = *(int *)(param_1 + 0x48) + 0xf;
      }
      else {
        if (cVar7 != 'x') {
          if (cVar7 != '_') {
            return (uint *)0x0;
          }
          cVar7 = '\0';
        }
        iVar9 = *(int *)(param_1 + 0x28);
        if (*(int *)(param_1 + 0x2c) <= iVar9) {
          *(char **)(param_1 + 0x18) = pcVar19 + 1;
          FUN_140001aa0((FILE *)((longlong)local_50 + 0xc),&DAT_14002492c,(ulonglong)uVar8,param_4);
          break;
        }
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *(short *)(puVar12 + 6) = (short)uVar8;
        *puVar12 = 0x5c;
        *(undefined ***)(puVar12 + 4) = &PTR_s__Float_140026380;
        *(char *)((longlong)puVar12 + 0x1a) = cVar7;
        *(char **)(param_1 + 0x18) = pcVar19 + 1;
        local_50[0] = puVar12;
        FUN_140001aa0((FILE *)((longlong)local_50 + 0xc),&DAT_14002492c,(ulonglong)uVar8,param_4);
        sVar13 = strlen((char *)((longlong)local_50 + 0xc));
        iVar9 = ((*(int *)(param_1 + 0x48) + *(int *)(*(longlong *)(puVar12 + 4) + 8) + 1) -
                (uint)(cVar7 == '\0')) + (int)sVar13;
      }
      *(int *)(param_1 + 0x48) = iVar9;
      return local_50[0];
    default:
      goto LAB_14000256e;
    case 0x54:
    case 0x74:
      uVar1 = *(undefined4 *)(param_1 + 0x4c);
      *(undefined4 *)(param_1 + 0x4c) = 1;
      puVar12 = FUN_140003ed0(param_1,&switchD_1400026bc::switchdataD_140024a18,puVar12,
                              (longlong)param_4);
      *(undefined4 *)(param_1 + 0x4c) = uVar1;
      puVar11 = FUN_140001490(param_1,0x44,(longlong)puVar12,0);
      if (puVar11 == (uint *)0x0) {
        return (uint *)0x0;
      }
      pcVar19 = *(char **)(param_1 + 0x18);
      if (*pcVar19 == '\0') {
        return (uint *)0x0;
      }
      *(char **)(param_1 + 0x18) = pcVar19 + 1;
      local_50[0] = puVar11;
      if (*pcVar19 != 'E') {
        return (uint *)0x0;
      }
      goto LAB_1400025f9;
    case 0x61:
      iVar9 = *(int *)(param_1 + 0x28);
      if (*(int *)(param_1 + 0x2c) <= iVar9) {
        return (uint *)0x0;
      }
      *(int *)(param_1 + 0x28) = iVar9 + 1;
      puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
      puVar12[1] = 0;
      puVar12[2] = 0;
      *puVar12 = 0;
      *(undefined **)(puVar12 + 4) = &DAT_1400249b4;
      puVar12[6] = 4;
      return puVar12;
    case 99:
      iVar9 = *(int *)(param_1 + 0x28);
      if (*(int *)(param_1 + 0x2c) <= iVar9) {
        return (uint *)0x0;
      }
      *(int *)(param_1 + 0x28) = iVar9 + 1;
      puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
      puVar12[1] = 0;
      puVar12[2] = 0;
      *puVar12 = 0;
      *(char **)(puVar12 + 4) = "decltype(auto)";
      puVar12[6] = 0xe;
      return puVar12;
    case 100:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_decimal64_1400262a0;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 9;
        return puVar12;
      }
      break;
    case 0x65:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_decimal128_1400262c0;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 10;
        return puVar12;
      }
      break;
    case 0x66:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_decimal32_140026280;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 9;
        return puVar12;
      }
      break;
    case 0x68:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_DAT_1400262e0;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 4;
        return puVar12;
      }
      break;
    case 0x69:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_char32_t_140026340;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 8;
        return puVar12;
      }
      break;
    case 0x6e:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_decltype_nullptr__140026360;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 0x11;
        return puVar12;
      }
      break;
    case 0x70:
      puVar12 = FUN_140002490(param_1,&switchD_1400026bc::switchdataD_140024a18,puVar12,param_4);
      puVar11 = FUN_140001490(param_1,0x4c,(longlong)puVar12,0);
      local_50[0] = puVar11;
      goto LAB_1400025f0;
    case 0x73:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_char16_t_140026320;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 8;
        return puVar12;
      }
      break;
    case 0x75:
      iVar9 = *(int *)(param_1 + 0x28);
      if (iVar9 < *(int *)(param_1 + 0x2c)) {
        puVar12 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar12[1] = 0;
        puVar12[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar12 = 0x27;
        *(undefined ***)(puVar12 + 4) = &PTR_s_char8_t_140026300;
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 7;
        return puVar12;
      }
      break;
    case 0x76:
      if (*(char *)((longlong)puVar12 + 2) == '_') {
        puVar12 = (uint *)((longlong)puVar12 + 3);
        uVar1 = *(undefined4 *)(param_1 + 0x4c);
        *(undefined4 *)(param_1 + 0x4c) = 1;
        *(uint **)(param_1 + 0x18) = puVar12;
        puVar16 = FUN_140003ed0(param_1,&switchD_1400026bc::switchdataD_140024a18,puVar12,
                                (longlong)param_4);
        *(undefined4 *)(param_1 + 0x4c) = uVar1;
        if (puVar16 == (uint *)0x0) {
          return (uint *)0x0;
        }
      }
      else {
        iVar9 = *(int *)(param_1 + 0x28);
        if (*(int *)(param_1 + 0x2c) <= iVar9) {
          return (uint *)0x0;
        }
        puVar16 = (uint *)((longlong)iVar9 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar16[1] = 0;
        puVar16[2] = 0;
        *(int *)(param_1 + 0x28) = iVar9 + 1;
        *puVar16 = 0x43;
        uVar8 = FUN_140001600(param_1);
        puVar16[4] = uVar8;
      }
      if (**(char **)(param_1 + 0x18) != '_') {
        return (uint *)0x0;
      }
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      puVar12 = FUN_140002490(param_1,puVar11,puVar12,param_4);
      puVar11 = FUN_140001490(param_1,0x2d,(longlong)puVar16,(longlong)puVar12);
      local_50[0] = puVar11;
      goto LAB_1400025f0;
    }
LAB_140022195:
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  case 5:
    puVar11 = FUN_1400030a0(param_1);
    local_50[0] = puVar11;
    break;
  case 6:
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
    puVar12 = FUN_140002490(param_1,&switchD_1400024df::switchdataD_1400249c8,(longlong)puVar12 + 1,
                            param_4);
    puVar11 = FUN_140001490(param_1,0x26,(longlong)puVar12,0);
    local_50[0] = puVar11;
    break;
  case 0xc:
    lVar14 = (longlong)puVar12 + 1;
    *(longlong *)(param_1 + 0x18) = lVar14;
    puVar12 = FUN_140002490(param_1,&switchD_1400024df::switchdataD_1400249c8,lVar14,param_4);
    if (puVar12 == (uint *)0x0) {
      return (uint *)0x0;
    }
    puVar11 = FUN_140002490(param_1,puVar16,lVar14,param_4);
    if (puVar11 == (uint *)0x0) {
      return (uint *)0x0;
    }
    puVar11 = FUN_140001490(param_1,0x2b,(longlong)puVar12,(longlong)puVar11);
    local_50[0] = puVar11;
    break;
  case 0xe:
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
    puVar12 = FUN_140002490(param_1,&switchD_1400024df::switchdataD_1400249c8,(longlong)puVar12 + 1,
                            param_4);
    puVar11 = FUN_140001490(param_1,0x24,(longlong)puVar12,0);
    local_50[0] = puVar11;
    break;
  case 0xf:
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
    puVar12 = FUN_140002490(param_1,&switchD_1400024df::switchdataD_1400249c8,(longlong)puVar12 + 1,
                            param_4);
    puVar11 = FUN_140001490(param_1,0x22,(longlong)puVar12,0);
    local_50[0] = puVar11;
    break;
  case 0x11:
    *(longlong *)(param_1 + 0x18) = (longlong)puVar12 + 1;
    puVar12 = FUN_140002490(param_1,&switchD_1400024df::switchdataD_1400249c8,(longlong)puVar12 + 1,
                            param_4);
    puVar11 = FUN_140001490(param_1,0x23,(longlong)puVar12,0);
    local_50[0] = puVar11;
    break;
  case 0x13:
    puVar11 = FUN_140001de0(param_1);
    pbVar4 = *(byte **)(param_1 + 0x18);
    local_50[0] = puVar11;
    if (*pbVar4 == 0x49) {
      if (*(uint *)(param_1 + 0x50) == 0) {
        if (puVar11 == (uint *)0x0) {
          return (uint *)0x0;
        }
        iVar9 = *(int *)(param_1 + 0x38);
        if (*(int *)(param_1 + 0x3c) <= iVar9) {
          return (uint *)0x0;
        }
        puVar16 = (uint *)0x0;
        *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar9 * 8) = puVar11;
        *(int *)(param_1 + 0x38) = iVar9 + 1;
        bVar15 = *pbVar4;
        if ((byte)(bVar15 - 0x49) < 2) {
          *(byte **)(param_1 + 0x18) = pbVar4 + 1;
          puVar16 = FUN_140003ca0(param_1,(ulonglong)(bVar15 - 0x49),puVar12,0);
        }
      }
      else {
        uVar1 = *(undefined4 *)(param_1 + 0x28);
        uVar2 = *(undefined4 *)(param_1 + 0x38);
        *(byte **)(param_1 + 0x18) = pbVar4 + 1;
        uVar3 = *(undefined4 *)(param_1 + 0x48);
        puVar16 = FUN_140003ca0(param_1,puVar16,puVar12,(ulonglong)*(uint *)(param_1 + 0x50));
        if (**(char **)(param_1 + 0x18) != 'I') {
          *(byte **)(param_1 + 0x18) = pbVar4;
          *(undefined4 *)(param_1 + 0x28) = uVar1;
          *(undefined4 *)(param_1 + 0x38) = uVar2;
          *(undefined4 *)(param_1 + 0x48) = uVar3;
          break;
        }
        if (puVar11 == (uint *)0x0) {
          return (uint *)0x0;
        }
        iVar9 = *(int *)(param_1 + 0x38);
        if (*(int *)(param_1 + 0x3c) <= iVar9) {
          return (uint *)0x0;
        }
        *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar9 * 8) = puVar11;
        *(int *)(param_1 + 0x38) = iVar9 + 1;
      }
      puVar11 = FUN_140001490(param_1,4,(longlong)puVar11,(longlong)puVar16);
      local_50[0] = puVar11;
    }
  }
LAB_1400025f0:
  if (puVar11 != (uint *)0x0) {
LAB_1400025f9:
    iVar9 = *(int *)(param_1 + 0x38);
    if (iVar9 < *(int *)(param_1 + 0x3c)) {
      *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar9 * 8) = puVar11;
      *(int *)(param_1 + 0x38) = iVar9 + 1;
      return local_50[0];
    }
  }
LAB_14000256e:
  return (uint *)0x0;
}


// Function: FUN_140002f40

longlong FUN_140002f40(longlong param_1)

{
  char cVar1;
  longlong lVar2;
  uint *puVar3;
  uint *puVar4;
  char *pcVar5;
  bool bVar6;
  undefined8 in_RDX;
  undefined8 uVar7;
  uint *puVar8;
  undefined8 in_R8;
  undefined8 uVar9;
  undefined8 in_R9;
  longlong local_20 [2];
  
  local_20[0] = 0;
  pcVar5 = *(char **)(param_1 + 0x18);
  cVar1 = *pcVar5;
  uVar9 = CONCAT71((int7)((ulonglong)in_R8 >> 8),cVar1 == 'E');
  if (cVar1 != '\0' && cVar1 != 'E') {
    puVar8 = (uint *)local_20;
    uVar7 = CONCAT71((int7)((ulonglong)in_RDX >> 8),cVar1 == '.');
    if (cVar1 != '.') {
      while (((cVar1 != 'R' && (cVar1 != 'O')) || (pcVar5[1] != 'E'))) {
        puVar4 = FUN_140002490(param_1,uVar7,uVar9,in_R9);
        if (puVar4 == (uint *)0x0) {
          return 0;
        }
        in_R9 = 0;
        uVar7 = 0;
        puVar3 = FUN_140001490(param_1,0x2e,(longlong)puVar4,0);
        *(uint **)puVar8 = puVar3;
        if (puVar3 == (uint *)0x0) {
          return 0;
        }
        pcVar5 = *(char **)(param_1 + 0x18);
        puVar8 = puVar3 + 6;
        cVar1 = *pcVar5;
        uVar9 = CONCAT71((int7)((ulonglong)puVar4 >> 8),cVar1 == 'E');
        bVar6 = cVar1 == '\0' || cVar1 == 'E';
        uVar7 = CONCAT71((int7)((ulonglong)uVar7 >> 8),bVar6);
        if ((bVar6) || (cVar1 == '.')) break;
      }
      if (local_20[0] != 0) {
        if (*(longlong *)(local_20[0] + 0x18) != 0) {
          return local_20[0];
        }
        if (**(int **)(local_20[0] + 0x10) == 0x27) {
          lVar2 = *(longlong *)(*(int **)(local_20[0] + 0x10) + 4);
          if (*(int *)(lVar2 + 0x1c) == 9) {
            *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) - *(int *)(lVar2 + 8);
            *(undefined8 *)(local_20[0] + 0x10) = 0;
            return local_20[0];
          }
          return local_20[0];
        }
        return local_20[0];
      }
    }
  }
  return 0;
}


// Function: FUN_140003020

uint * FUN_140003020(longlong param_1,int param_2)

{
  uint *puVar1;
  longlong lVar2;
  undefined4 in_register_00000014;
  undefined8 in_R8;
  undefined8 in_R9;
  
  if (**(char **)(param_1 + 0x18) == 'J') {
    *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
  }
  else if (param_2 == 0) {
    puVar1 = (uint *)0x0;
    lVar2 = FUN_140002f40(param_1);
    if (lVar2 == 0) {
      return (uint *)0x0;
    }
    goto LAB_140003056;
  }
  puVar1 = FUN_140002490(param_1,CONCAT44(in_register_00000014,param_2),in_R8,in_R9);
  if ((puVar1 == (uint *)0x0) || (lVar2 = FUN_140002f40(param_1), lVar2 == 0)) {
    return (uint *)0x0;
  }
LAB_140003056:
  puVar1 = FUN_140001490(param_1,0x29,(longlong)puVar1,lVar2);
  return puVar1;
}


// Function: FUN_1400030a0

uint * FUN_1400030a0(longlong param_1)

{
  uint *puVar1;
  uint uVar2;
  char *pcVar3;
  
  if ((*(byte *)(param_1 + 0x12) & 4) == 0) {
    uVar2 = *(uint *)(param_1 + 0x58);
    if (0x800 < uVar2) {
      return (uint *)0x0;
    }
    pcVar3 = *(char **)(param_1 + 0x18);
    *(uint *)(param_1 + 0x58) = uVar2 + 1;
    puVar1 = (uint *)0x0;
    if (*pcVar3 != 'F') goto LAB_1400030ca;
  }
  else {
    pcVar3 = *(char **)(param_1 + 0x18);
    if (*pcVar3 != 'F') {
      return (uint *)0x0;
    }
  }
  *(char **)(param_1 + 0x18) = pcVar3 + 1;
  if (pcVar3[1] == 'Y') {
    *(char **)(param_1 + 0x18) = pcVar3 + 2;
  }
  puVar1 = FUN_140003020(param_1,1);
  puVar1 = FUN_140001740(param_1,puVar1);
  if (**(char **)(param_1 + 0x18) == 'E') {
    *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
  }
  else {
    puVar1 = (uint *)0x0;
  }
  if ((*(byte *)(param_1 + 0x12) & 4) != 0) {
    return puVar1;
  }
  uVar2 = *(int *)(param_1 + 0x58) - 1;
LAB_1400030ca:
  *(uint *)(param_1 + 0x58) = uVar2;
  return puVar1;
}


// Function: FUN_140003150

uint * FUN_140003150(longlong param_1,undefined4 *param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  char *pcVar2;
  uint *puVar3;
  uint uVar4;
  
  pcVar2 = *(char **)(param_1 + 0x18);
  if (*pcVar2 == 'T') {
    cVar1 = pcVar2[1];
    if (cVar1 == 't') {
      *(char **)(param_1 + 0x18) = pcVar2 + 2;
      puVar3 = FUN_140003240(param_1,param_2,param_3,param_4);
      if ((puVar3 != (uint *)0x0) && (**(char **)(param_1 + 0x18) == 'E')) {
        uVar4 = 0x5a;
        *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
        goto LAB_1400031c5;
      }
    }
    else {
      if ('t' < cVar1) {
        if (cVar1 != 'y') {
          return (uint *)0x0;
        }
        uVar4 = 0x58;
        puVar3 = (uint *)0x0;
        *(char **)(param_1 + 0x18) = pcVar2 + 2;
LAB_1400031c5:
        puVar3 = FUN_140001490(param_1,uVar4,(longlong)puVar3,0);
        return puVar3;
      }
      if (cVar1 == 'n') {
        *(char **)(param_1 + 0x18) = pcVar2 + 2;
        puVar3 = FUN_140002490(param_1,0x6e,param_3,param_4);
        if (puVar3 != (uint *)0x0) {
          uVar4 = 0x59;
          goto LAB_1400031c5;
        }
      }
      else {
        if (cVar1 != 'p') {
          return (uint *)0x0;
        }
        *(char **)(param_1 + 0x18) = pcVar2 + 2;
        puVar3 = FUN_140003150(param_1,param_2,param_3,param_4);
        uVar4 = 0x5b;
        if (puVar3 != (uint *)0x0) goto LAB_1400031c5;
      }
    }
    *param_2 = 1;
  }
  return (uint *)0x0;
}


// Function: FUN_140003240

uint * FUN_140003240(longlong param_1,undefined4 *param_2,undefined8 param_3,undefined8 param_4)

{
  uint *puVar1;
  uint *puVar2;
  longlong local_20;
  
  local_20 = 0;
  puVar2 = (uint *)&local_20;
  while( true ) {
    puVar1 = FUN_140003150(param_1,param_2,param_3,param_4);
    if (puVar1 == (uint *)0x0) break;
    *(uint **)puVar2 = puVar1;
    puVar2 = puVar1 + 6;
  }
  if (local_20 != 0) {
    puVar2 = FUN_140001490(param_1,0x57,local_20,0);
    return puVar2;
  }
  return (uint *)0x0;
}


// Function: FUN_1400032b0

uint * FUN_1400032b0(longlong param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  char cVar1;
  undefined4 uVar2;
  char *pcVar3;
  char cVar4;
  int iVar5;
  undefined4 *puVar6;
  uint *puVar7;
  int iVar8;
  char cVar9;
  int iVar10;
  char cVar11;
  bool bVar12;
  
  pcVar3 = *(char **)(param_1 + 0x18);
  if (*pcVar3 == '\0') {
    cVar9 = '\0';
    cVar11 = '\0';
  }
  else {
    *(char **)(param_1 + 0x18) = pcVar3 + 1;
    cVar11 = *pcVar3;
    cVar9 = '\0';
    if (pcVar3[1] != '\0') {
      *(char **)(param_1 + 0x18) = pcVar3 + 2;
      cVar9 = pcVar3[1];
      if (cVar11 == 'v') {
        if ((byte)(cVar9 - 0x30U) < 10) {
          puVar6 = FUN_1400020b0(param_1);
          iVar8 = *(int *)(param_1 + 0x28);
          if (*(int *)(param_1 + 0x2c) <= iVar8) {
            return (uint *)0x0;
          }
          puVar7 = (uint *)((longlong)iVar8 * 0x20 + *(longlong *)(param_1 + 0x20));
          puVar7[1] = 0;
          puVar7[2] = 0;
          *(int *)(param_1 + 0x28) = iVar8 + 1;
          if (puVar6 == (undefined4 *)0x0) {
            return (uint *)0x0;
          }
          puVar7[1] = 0;
          puVar7[2] = 0;
          *puVar7 = 0x33;
          puVar7[4] = (int)cVar9 - 0x30;
          *(undefined4 **)(puVar7 + 6) = puVar6;
          return puVar7;
        }
      }
      else if ((cVar11 == 'c') && (cVar9 == 'v')) {
        uVar2 = *(undefined4 *)(param_1 + 0x50);
        *(uint *)(param_1 + 0x50) = (uint)(*(uint *)(param_1 + 0x4c) == 0);
        puVar7 = FUN_140002490(param_1,(ulonglong)*(uint *)(param_1 + 0x4c),param_3,param_4);
        if (*(int *)(param_1 + 0x50) == 0) {
          puVar7 = FUN_140001490(param_1,0x34,(longlong)puVar7,0);
        }
        else {
          puVar7 = FUN_140001490(param_1,0x35,(longlong)puVar7,0);
        }
        *(undefined4 *)(param_1 + 0x50) = uVar2;
        return puVar7;
      }
    }
  }
  iVar10 = 0x48;
  iVar8 = 0;
  do {
    iVar5 = (iVar10 - iVar8) / 2 + iVar8;
    pcVar3 = (&PTR_DAT_140025720)[(longlong)iVar5 * 3];
    cVar1 = *pcVar3;
    bVar12 = SBORROW1(cVar1,cVar11);
    cVar4 = cVar1 - cVar11;
    if (cVar1 == cVar11) {
      cVar4 = pcVar3[1];
      bVar12 = SBORROW1(cVar4,cVar9);
      cVar4 = cVar4 - cVar9;
      if (cVar4 == '\0') {
        iVar8 = *(int *)(param_1 + 0x28);
        if (*(int *)(param_1 + 0x2c) <= iVar8) {
          return (uint *)0x0;
        }
        puVar7 = (uint *)((longlong)iVar8 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar7[1] = 0;
        puVar7[2] = 0;
        *(int *)(param_1 + 0x28) = iVar8 + 1;
        *puVar7 = 0x32;
        *(undefined ***)(puVar7 + 4) = &PTR_DAT_140025720 + (longlong)iVar5 * 3;
        return puVar7;
      }
    }
    if (bVar12 != cVar4 < '\0') {
      iVar8 = iVar5 + 1;
      iVar5 = iVar10;
    }
    iVar10 = iVar5;
  } while (iVar8 != iVar10);
  return (uint *)0x0;
}


// Function: FUN_140003450

uint * FUN_140003450(longlong param_1,longlong param_2,ulonglong param_3,undefined8 param_4)

{
  undefined4 uVar1;
  char cVar2;
  int iVar3;
  uint uVar4;
  undefined8 uVar5;
  uint *puVar6;
  undefined4 *puVar7;
  uint *puVar8;
  char *pcVar9;
  char *pcVar10;
  uint *unaff_RSI;
  uint *puVar11;
  ulonglong local_res18 [2];
  int local_2c;
  
  local_res18[0] = param_3;
  uVar5 = FUN_1400023f0(param_1,(longlong *)local_res18);
  if ((int)uVar5 == 0) {
    return (uint *)0x0;
  }
  pcVar10 = *(char **)(param_1 + 0x18);
  cVar2 = *pcVar10;
  if ((byte)(cVar2 - 0x30U) < 10) {
    puVar6 = FUN_1400020b0(param_1);
LAB_14000360b:
    if (local_res18[0] != 0) goto LAB_140003615;
  }
  else {
    if ((byte)(cVar2 + 0x9fU) < 0x1a) {
      uVar1 = *(undefined4 *)(param_1 + 0x4c);
      if ((cVar2 == 'o') && (pcVar10[1] == 'n')) {
        pcVar10 = pcVar10 + 2;
        *(undefined4 *)(param_1 + 0x4c) = 0;
        *(char **)(param_1 + 0x18) = pcVar10;
      }
      puVar6 = FUN_1400032b0(param_1,pcVar10,param_3,param_4);
      *(undefined4 *)(param_1 + 0x4c) = uVar1;
      if (puVar6 == (uint *)0x0) goto switchD_1400036c3_caseD_33;
      if (*puVar6 == 0x32) {
        pcVar10 = (char *)**(undefined8 **)(puVar6 + 4);
        *(int *)(param_1 + 0x48) =
             *(int *)(param_1 + 0x48) + 7 + *(int *)(*(undefined8 **)(puVar6 + 4) + 2);
        if (((*pcVar10 == 'l') && (pcVar10[1] == 'i')) && (pcVar10[2] == '\0')) {
          puVar7 = FUN_1400020b0(param_1);
          puVar6 = FUN_140001490(param_1,0x37,(longlong)puVar6,(longlong)puVar7);
        }
      }
      goto LAB_14000360b;
    }
    if (cVar2 == 'D') {
      cVar2 = pcVar10[1];
      if (cVar2 != 'C') {
        puVar8 = *(uint **)(param_1 + 0x40);
        if (puVar8 != (uint *)0x0) {
          uVar4 = *puVar8;
          param_3 = (ulonglong)uVar4;
          if ((uVar4 == 0) || (uVar4 == 0x18)) goto LAB_140003830;
        }
LAB_1400036ab:
        switch(cVar2) {
        case '0':
          uVar4 = 1;
          break;
        case '1':
          uVar4 = 2;
          break;
        case '2':
          uVar4 = 3;
          break;
        default:
          goto switchD_1400036c3_caseD_33;
        case '4':
          uVar4 = 4;
          break;
        case '5':
          uVar4 = 5;
        }
        iVar3 = *(int *)(param_1 + 0x28);
        *(char **)(param_1 + 0x18) = pcVar10 + 2;
        if (iVar3 < *(int *)(param_1 + 0x2c)) {
          puVar6 = (uint *)((longlong)iVar3 * 0x20 + *(longlong *)(param_1 + 0x20));
          puVar6[1] = 0;
          puVar6[2] = 0;
          *(int *)(param_1 + 0x28) = iVar3 + 1;
          if (puVar8 != (uint *)0x0) {
            puVar6[1] = 0;
            puVar6[2] = 0;
            *puVar6 = 8;
            puVar6[4] = uVar4;
            *(uint **)(puVar6 + 6) = puVar8;
            goto LAB_14000360b;
          }
        }
        goto switchD_1400036c3_caseD_33;
      }
      puVar8 = (uint *)0x0;
      *(char **)(param_1 + 0x18) = pcVar10 + 2;
      do {
        puVar7 = FUN_1400020b0(param_1);
        puVar11 = puVar8;
        puVar8 = FUN_140001490(param_1,0x52,(longlong)puVar7,0);
        puVar6 = puVar8;
        if (puVar11 != (uint *)0x0) {
          *(uint **)(puVar11 + 6) = puVar8;
          puVar6 = unaff_RSI;
        }
        if (puVar8 == (uint *)0x0) goto switchD_1400036c3_caseD_33;
        unaff_RSI = puVar6;
      } while (**(char **)(param_1 + 0x18) != 'E');
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      goto LAB_14000360b;
    }
    if ((byte)(cVar2 + 0xbdU) < 2) {
      puVar8 = *(uint **)(param_1 + 0x40);
      if ((puVar8 != (uint *)0x0) && ((*puVar8 == 0 || (*puVar8 == 0x18)))) {
LAB_140003830:
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + puVar8[6];
        if (*pcVar10 != 'C') {
          if (*pcVar10 != 'D') goto switchD_1400036c3_caseD_33;
          cVar2 = pcVar10[1];
          goto LAB_1400036ab;
        }
      }
      cVar2 = pcVar10[1];
      if (cVar2 == 'I') {
        *(char **)(param_1 + 0x18) = pcVar10 + 1;
        cVar2 = pcVar10[2];
        if ((byte)(cVar2 - 0x31U) < 5) {
          *(char **)(param_1 + 0x18) = pcVar10 + 3;
          FUN_140002490(param_1,pcVar10 + 3,param_3,param_4);
          puVar8 = *(uint **)(param_1 + 0x40);
          goto LAB_140003866;
        }
      }
      else if ((byte)(cVar2 - 0x31U) < 5) {
        *(char **)(param_1 + 0x18) = pcVar10 + 2;
LAB_140003866:
        iVar3 = *(int *)(param_1 + 0x28);
        if (iVar3 < *(int *)(param_1 + 0x2c)) {
          puVar6 = (uint *)((longlong)iVar3 * 0x20 + *(longlong *)(param_1 + 0x20));
          puVar6[1] = 0;
          puVar6[2] = 0;
          *(int *)(param_1 + 0x28) = iVar3 + 1;
          if (puVar8 != (uint *)0x0) {
            puVar6[1] = 0;
            puVar6[2] = 0;
            *puVar6 = 7;
            puVar6[4] = (int)cVar2 - 0x30;
            *(uint **)(puVar6 + 6) = puVar8;
            goto LAB_14000360b;
          }
        }
      }
      goto switchD_1400036c3_caseD_33;
    }
    if (cVar2 == 'L') {
      *(char **)(param_1 + 0x18) = pcVar10 + 1;
      puVar6 = FUN_1400020b0(param_1);
      if (puVar6 == (uint *)0x0) {
        return (uint *)0x0;
      }
      uVar5 = FUN_1400017a0(param_1);
      if ((int)uVar5 == 0) {
        return (uint *)0x0;
      }
      goto LAB_14000360b;
    }
    if (cVar2 != 'U') {
      return (uint *)0x0;
    }
    if (pcVar10[1] == 'l') {
      *(char **)(param_1 + 0x18) = pcVar10 + 1;
      if (pcVar10[1] == 'l') {
        local_2c = 0;
        *(char **)(param_1 + 0x18) = pcVar10 + 2;
        puVar6 = FUN_140003240(param_1,&local_2c,param_3,param_4);
        if ((local_2c == 0) && (puVar8 = (uint *)FUN_140002f40(param_1), puVar8 != (uint *)0x0)) {
          if (puVar6 != (uint *)0x0) {
            *(uint **)(puVar6 + 6) = puVar8;
            puVar8 = puVar6;
          }
          pcVar10 = *(char **)(param_1 + 0x18);
          if (*pcVar10 == 'E') {
            pcVar9 = pcVar10 + 1;
            *(char **)(param_1 + 0x18) = pcVar9;
            uVar4 = 0;
            if (pcVar10[1] == '_') {
LAB_140003956:
              *(char **)(param_1 + 0x18) = pcVar9 + 1;
              iVar3 = *(int *)(param_1 + 0x28);
              if (iVar3 < *(int *)(param_1 + 0x2c)) {
                puVar6 = (uint *)((longlong)iVar3 * 0x20 + *(longlong *)(param_1 + 0x20));
                puVar6[1] = 0;
                puVar6[2] = 0;
                *(int *)(param_1 + 0x28) = iVar3 + 1;
                *puVar6 = 0x47;
                *(uint **)(puVar6 + 4) = puVar8;
                puVar6[6] = uVar4;
                goto LAB_14000360b;
              }
            }
            else if (pcVar10[1] != 'n') {
              iVar3 = FUN_140001600(param_1);
              uVar4 = iVar3 + 1;
              if ((-1 < (int)uVar4) && (pcVar9 = *(char **)(param_1 + 0x18), *pcVar9 == '_'))
              goto LAB_140003956;
            }
          }
        }
      }
switchD_1400036c3_caseD_33:
      puVar6 = (uint *)0x0;
      goto LAB_14000360b;
    }
    if (pcVar10[1] != 't') {
      return (uint *)0x0;
    }
    *(char **)(param_1 + 0x18) = pcVar10 + 1;
    if (pcVar10[1] != 't') goto switchD_1400036c3_caseD_33;
    pcVar9 = pcVar10 + 2;
    *(char **)(param_1 + 0x18) = pcVar9;
    if (pcVar10[2] == '_') {
      uVar4 = 0;
LAB_1400035a1:
      iVar3 = *(int *)(param_1 + 0x28);
      *(char **)(param_1 + 0x18) = pcVar9 + 1;
      if (iVar3 < *(int *)(param_1 + 0x2c)) {
        puVar6 = (uint *)((longlong)iVar3 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar6[1] = 0;
        puVar6[2] = 0;
        *(int *)(param_1 + 0x28) = iVar3 + 1;
        puVar6[4] = uVar4;
        iVar3 = *(int *)(param_1 + 0x38);
        *puVar6 = 0x49;
        if (iVar3 < *(int *)(param_1 + 0x3c)) {
          *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar3 * 8) = puVar6;
          *(int *)(param_1 + 0x38) = iVar3 + 1;
          goto LAB_14000360b;
        }
      }
      goto switchD_1400036c3_caseD_33;
    }
    if (pcVar10[2] != 'n') {
      iVar3 = FUN_140001600(param_1);
      uVar4 = iVar3 + 1;
      if (((int)uVar4 < 0) || (pcVar9 = *(char **)(param_1 + 0x18), *pcVar9 != '_'))
      goto switchD_1400036c3_caseD_33;
      goto LAB_1400035a1;
    }
    puVar6 = (uint *)0x0;
    if (local_res18[0] == 0) goto LAB_140003635;
    puVar6 = (uint *)0x0;
LAB_140003615:
    puVar6 = FUN_140001490(param_1,0x55,(longlong)puVar6,local_res18[0]);
  }
  pcVar10 = *(char **)(param_1 + 0x18);
  if (*pcVar10 == 'B') {
    uVar5 = *(undefined8 *)(param_1 + 0x40);
    do {
      *(char **)(param_1 + 0x18) = pcVar10 + 1;
      puVar7 = FUN_1400020b0(param_1);
      puVar6 = FUN_140001490(param_1,0x4d,(longlong)puVar6,(longlong)puVar7);
      pcVar10 = *(char **)(param_1 + 0x18);
    } while (*pcVar10 == 'B');
    *(undefined8 *)(param_1 + 0x40) = uVar5;
  }
LAB_140003635:
  if (param_2 != 0) {
    puVar6 = FUN_140001490(param_1,1,param_2,(longlong)puVar6);
  }
  return puVar6;
}


// Function: FUN_140003a20

uint * FUN_140003a20(longlong param_1,undefined8 param_2,undefined8 param_3,longlong param_4)

{
  undefined8 *puVar1;
  uint *puVar2;
  undefined4 *puVar3;
  char cVar4;
  longlong lVar5;
  char *pcVar6;
  char *pcVar7;
  int iVar8;
  uint uVar9;
  
  pcVar7 = *(char **)(param_1 + 0x18);
  if (*pcVar7 != 'L') {
    return (uint *)0x0;
  }
  pcVar6 = pcVar7 + 1;
  *(char **)(param_1 + 0x18) = pcVar6;
  if (pcVar7[1] == '_') {
    pcVar6 = pcVar7 + 2;
    puVar2 = (uint *)0x0;
    *(char **)(param_1 + 0x18) = pcVar6;
    cVar4 = pcVar7[2];
    if (cVar4 != 'Z') goto LAB_140003af9;
  }
  else if (pcVar7[1] != 'Z') {
    puVar2 = FUN_140002490(param_1,pcVar7,param_3,param_4);
    if (puVar2 == (uint *)0x0) {
      return (uint *)0x0;
    }
    pcVar6 = *(char **)(param_1 + 0x18);
    pcVar7 = pcVar6;
    if (*puVar2 == 0x27) {
      puVar1 = *(undefined8 **)(puVar2 + 4);
      if (*(int *)((longlong)puVar1 + 0x1c) != 0) {
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) - *(int *)(puVar1 + 1);
      }
      iVar8 = strcmp((char *)*puVar1,"decltype(nullptr)");
      cVar4 = *pcVar6;
      if (iVar8 != 0) goto LAB_140003a6d;
      if (cVar4 == 'E') {
        *(char **)(param_1 + 0x18) = pcVar6 + 1;
        return puVar2;
      }
      uVar9 = 0x3d;
      if (cVar4 == 'n') goto LAB_140003b60;
LAB_140003aa7:
      do {
        pcVar6 = pcVar6 + 1;
        if (cVar4 == '\0') {
          return (uint *)0x0;
        }
        *(char **)(param_1 + 0x18) = pcVar6;
        cVar4 = *pcVar6;
      } while (cVar4 != 'E');
      iVar8 = (int)pcVar6 - (int)pcVar7;
    }
    else {
      cVar4 = *pcVar6;
LAB_140003a6d:
      uVar9 = 0x3d;
      if (cVar4 == 'n') {
LAB_140003b60:
        pcVar7 = pcVar6 + 1;
        uVar9 = 0x3e;
        *(char **)(param_1 + 0x18) = pcVar7;
        cVar4 = pcVar6[1];
      }
      pcVar6 = pcVar7;
      if (cVar4 != 'E') goto LAB_140003aa7;
      iVar8 = 0;
    }
    lVar5 = param_1;
    puVar3 = FUN_1400015a0(param_1,(longlong)pcVar7,iVar8);
    puVar2 = FUN_140001490(lVar5,uVar9,(longlong)puVar2,(longlong)puVar3);
    pcVar6 = *(char **)(param_1 + 0x18);
    cVar4 = *pcVar6;
    goto LAB_140003af9;
  }
  *(char **)(param_1 + 0x18) = pcVar6 + 1;
  if ((pcVar6[1] == 'G') || (pcVar6[1] == 'T')) {
    puVar2 = FUN_140004970(param_1,pcVar6 + 1,param_3,param_4);
    pcVar6 = *(char **)(param_1 + 0x18);
    cVar4 = *pcVar6;
  }
  else {
    puVar2 = FUN_140005400(param_1,0,param_3,param_4);
    pcVar6 = *(char **)(param_1 + 0x18);
    cVar4 = *pcVar6;
  }
LAB_140003af9:
  if (cVar4 != 'E') {
    return (uint *)0x0;
  }
  *(char **)(param_1 + 0x18) = pcVar6 + 1;
  return puVar2;
}


// Function: FUN_140003c00

uint * FUN_140003c00(longlong param_1,undefined8 param_2,uint *param_3,longlong param_4)

{
  byte bVar1;
  undefined4 uVar2;
  byte *pbVar3;
  uint *puVar4;
  ulonglong uVar5;
  
  pbVar3 = *(byte **)(param_1 + 0x18);
  bVar1 = *pbVar3;
  uVar5 = (ulonglong)bVar1;
  if (bVar1 == 0x4c) {
    puVar4 = FUN_140003a20(param_1,0x4c,param_3,param_4);
    return puVar4;
  }
  if ((char)bVar1 < 'M') {
    uVar5 = (ulonglong)(bVar1 - 0x49);
    if ((byte)(bVar1 - 0x49) < 2) {
      *(byte **)(param_1 + 0x18) = pbVar3 + 1;
      puVar4 = FUN_140003ca0(param_1,uVar5,param_3,param_4);
      return puVar4;
    }
  }
  else if (bVar1 == 0x58) {
    uVar2 = *(undefined4 *)(param_1 + 0x4c);
    *(undefined4 *)(param_1 + 0x4c) = 1;
    *(byte **)(param_1 + 0x18) = pbVar3 + 1;
    puVar4 = FUN_140003ed0(param_1,0x58,param_3,param_4);
    *(undefined4 *)(param_1 + 0x4c) = uVar2;
    if (**(char **)(param_1 + 0x18) == 'E') {
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
    }
    else {
      puVar4 = (uint *)0x0;
    }
    return puVar4;
  }
  puVar4 = FUN_140002490(param_1,uVar5,param_3,param_4);
  return puVar4;
}


// Function: FUN_140003ca0

uint * FUN_140003ca0(longlong param_1,undefined8 param_2,uint *param_3,longlong param_4)

{
  undefined8 uVar1;
  uint *puVar2;
  uint **ppuVar3;
  uint *local_20;
  
  uVar1 = *(undefined8 *)(param_1 + 0x40);
  if (**(char **)(param_1 + 0x18) == 'E') {
    *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
    puVar2 = FUN_140001490(param_1,0x2f,0,0);
    return puVar2;
  }
  local_20 = (uint *)0x0;
  ppuVar3 = &local_20;
  while( true ) {
    param_3 = FUN_140003c00(param_1,param_2,param_3,param_4);
    if (param_3 == (uint *)0x0) {
      return (uint *)0x0;
    }
    param_4 = 0;
    param_2 = 0x2f;
    puVar2 = FUN_140001490(param_1,0x2f,(longlong)param_3,0);
    *ppuVar3 = puVar2;
    if (puVar2 == (uint *)0x0) break;
    ppuVar3 = (uint **)(puVar2 + 6);
    if (**(char **)(param_1 + 0x18) == 'E') {
      *(undefined8 *)(param_1 + 0x40) = uVar1;
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      return local_20;
    }
  }
  return (uint *)0x0;
}


// Function: FUN_140003d50

uint * FUN_140003d50(longlong param_1,int param_2,uint *param_3,longlong param_4)

{
  byte bVar1;
  int iVar2;
  uint *puVar3;
  byte *pbVar4;
  char cVar5;
  ulonglong uVar6;
  uint *puVar7;
  
  puVar7 = (uint *)0x0;
  do {
    pbVar4 = *(byte **)(param_1 + 0x18);
    bVar1 = *pbVar4;
    uVar6 = (ulonglong)bVar1;
    if (bVar1 == 0x44) goto LAB_140003e40;
    if (bVar1 == 0x49) {
      uVar6 = 0x49;
      if (puVar7 != (uint *)0x0) goto LAB_140003dbf;
      return (uint *)0x0;
    }
LAB_140003d77:
    cVar5 = (char)uVar6;
    if (cVar5 == 'T') {
      if (puVar7 != (uint *)0x0) {
        return (uint *)0x0;
      }
      puVar3 = FUN_140001de0(param_1);
      goto LAB_140003d90;
    }
    if (cVar5 != 'M') {
      if (cVar5 != 'S') goto LAB_140003ea0;
      param_3 = FUN_1400021a0(param_1,1);
      if (param_3 == (uint *)0x0) {
        return (uint *)0x0;
      }
      if (*param_3 - 0x53 < 2) goto LAB_140003ea3;
      if (puVar7 != (uint *)0x0) {
        return (uint *)0x0;
      }
      pbVar4 = *(byte **)(param_1 + 0x18);
      bVar1 = *pbVar4;
      puVar7 = param_3;
      do {
        uVar6 = (ulonglong)bVar1;
        if (bVar1 == 0x44) {
LAB_140003e40:
          if ((pbVar4[1] & 0xdf) == 0x54) {
            if (puVar7 != (uint *)0x0) {
              return (uint *)0x0;
            }
            puVar3 = FUN_140002490(param_1,uVar6,param_3,param_4);
          }
          else {
LAB_140003ea0:
            param_3 = (uint *)0x0;
LAB_140003ea3:
            puVar3 = FUN_140003450(param_1,(longlong)puVar7,(ulonglong)param_3,param_4);
          }
        }
        else {
          if (bVar1 != 0x49) goto LAB_140003d77;
LAB_140003dbf:
          *(byte **)(param_1 + 0x18) = pbVar4 + 1;
          param_4 = (longlong)FUN_140003ca0(param_1,uVar6,param_3,param_4);
          if ((uint *)param_4 == (uint *)0x0) {
            return (uint *)0x0;
          }
          puVar3 = FUN_140001490(param_1,4,(longlong)puVar7,param_4);
          param_3 = puVar7;
        }
LAB_140003d90:
        if (puVar3 == (uint *)0x0) {
          return (uint *)0x0;
        }
        pbVar4 = *(byte **)(param_1 + 0x18);
        if (*pbVar4 == 0x45) {
          return puVar3;
        }
        if (param_2 != 0) {
          iVar2 = *(int *)(param_1 + 0x38);
          if (*(int *)(param_1 + 0x3c) <= iVar2) {
            return (uint *)0x0;
          }
          param_3 = (uint *)(longlong)iVar2;
          *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)param_3 * 8) = puVar3;
          *(int *)(param_1 + 0x38) = iVar2 + 1;
        }
        bVar1 = *pbVar4;
        puVar7 = puVar3;
      } while( true );
    }
    *(byte **)(param_1 + 0x18) = pbVar4 + 1;
  } while( true );
}


// Function: FUN_140003ed0

uint * FUN_140003ed0(longlong param_1,undefined8 param_2,uint *param_3,longlong param_4)

{
  char cVar1;
  byte bVar2;
  byte *pbVar3;
  bool bVar4;
  byte bVar5;
  int iVar6;
  uint *puVar7;
  uint *puVar8;
  uint *puVar9;
  uint *puVar10;
  uint uVar11;
  ulonglong uVar12;
  char *pcVar13;
  undefined8 uVar14;
  undefined8 *puVar15;
  
  pcVar13 = *(char **)(param_1 + 0x18);
  cVar1 = *pcVar13;
  if (cVar1 == 'L') {
    puVar8 = FUN_140003a20(param_1,pcVar13,param_3,param_4);
    return puVar8;
  }
  if (cVar1 == 'T') {
    puVar8 = FUN_140001de0(param_1);
    return puVar8;
  }
  if (cVar1 == 's') {
    if (pcVar13[1] == 'r') {
      *(char **)(param_1 + 0x18) = pcVar13 + 2;
      bVar5 = pcVar13[2];
      uVar12 = (ulonglong)*(uint *)(param_1 + 0x54);
      if (*(uint *)(param_1 + 0x54) == 0) {
LAB_140004405:
        puVar8 = FUN_140002490(param_1,uVar12,param_3,param_4);
      }
      else {
        if ((char)bVar5 < ':') {
          if ((char)bVar5 < '0') goto LAB_140004405;
        }
        else if ((0x37 < (byte)(bVar5 - 0x43)) ||
                (uVar12 = 0xffffffc0040201,
                (0xffffffc0040201U >> ((ulonglong)(bVar5 - 0x43) & 0x3f) & 1) == 0))
        goto LAB_140004405;
        *(undefined4 *)(param_1 + 0x54) = 0xffffffff;
        puVar8 = FUN_140003d50(param_1,0,param_3,param_4);
        if (**(char **)(param_1 + 0x18) == 'E') {
          *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
        }
      }
      puVar9 = (uint *)0x0;
      puVar7 = FUN_140003450(param_1,(longlong)puVar8,0,param_4);
      pcVar13 = *(char **)(param_1 + 0x18);
      cVar1 = *pcVar13;
joined_r0x00014000411d:
      if (cVar1 != 'I') {
        return puVar7;
      }
      *(char **)(param_1 + 0x18) = pcVar13 + 1;
      puVar8 = FUN_140003ca0(param_1,puVar8,puVar9,param_4);
      uVar11 = 4;
      goto LAB_140004143;
    }
    if (pcVar13[1] == 'p') {
      *(char **)(param_1 + 0x18) = pcVar13 + 2;
      puVar7 = FUN_140003ed0(param_1,pcVar13 + 2,param_3,param_4);
      puVar8 = (uint *)0x0;
      uVar11 = 0x4c;
      goto LAB_140004143;
    }
  }
  else if (cVar1 == 'f') {
    if (pcVar13[1] == 'p') {
      *(char **)(param_1 + 0x18) = pcVar13 + 2;
      cVar1 = pcVar13[2];
      if (cVar1 == 'T') {
        *(char **)(param_1 + 0x18) = pcVar13 + 3;
        uVar11 = 0;
      }
      else if (cVar1 == '_') {
        *(char **)(param_1 + 0x18) = pcVar13 + 3;
        uVar11 = 1;
      }
      else {
        if (cVar1 == 'n') {
          return (uint *)0x0;
        }
        iVar6 = FUN_140001600(param_1);
        if (iVar6 + 1 < 0) {
          return (uint *)0x0;
        }
        if (**(char **)(param_1 + 0x18) != '_') {
          return (uint *)0x0;
        }
        *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
        if (iVar6 + 1 == 0x7fffffff) {
          return (uint *)0x0;
        }
        uVar11 = iVar6 + 2;
      }
      iVar6 = *(int *)(param_1 + 0x28);
      if (*(int *)(param_1 + 0x2c) <= iVar6) {
        return (uint *)0x0;
      }
      puVar8 = (uint *)((longlong)iVar6 * 0x20 + *(longlong *)(param_1 + 0x20));
      puVar8[1] = 0;
      puVar8[2] = 0;
      *(int *)(param_1 + 0x28) = iVar6 + 1;
      *puVar8 = 6;
      puVar8[4] = uVar11;
      return puVar8;
    }
  }
  else {
    if ((byte)(cVar1 - 0x30U) < 10) {
LAB_140003f1c:
      puVar9 = (uint *)0x0;
      puVar8 = (uint *)0x0;
      puVar7 = FUN_140003450(param_1,0,0,param_4);
      if (puVar7 == (uint *)0x0) {
        return (uint *)0x0;
      }
      pcVar13 = *(char **)(param_1 + 0x18);
      cVar1 = *pcVar13;
      goto joined_r0x00014000411d;
    }
    if (cVar1 == 'o') {
      if (pcVar13[1] == 'n') {
        *(char **)(param_1 + 0x18) = pcVar13 + 2;
        goto LAB_140003f1c;
      }
    }
    else if ((cVar1 == 'i') || (cVar1 == 't')) {
      if (pcVar13[1] == 'l') {
        pcVar13 = pcVar13 + 2;
        puVar7 = (uint *)0x0;
        *(char **)(param_1 + 0x18) = pcVar13;
        if (cVar1 == 't') {
          puVar7 = FUN_140002490(param_1,pcVar13,param_3,param_4);
          pcVar13 = *(char **)(param_1 + 0x18);
        }
        if (*pcVar13 == '\0') {
          return (uint *)0x0;
        }
        if (pcVar13[1] == '\0') {
          return (uint *)0x0;
        }
        puVar8 = FUN_1400048c0(param_1,'E');
        uVar11 = 0x31;
        goto LAB_140004143;
      }
    }
    else if (cVar1 == 'u') {
      pcVar13 = pcVar13 + 1;
      *(char **)(param_1 + 0x18) = pcVar13;
      puVar7 = FUN_1400020b0(param_1);
      puVar8 = FUN_140003ca0(param_1,pcVar13,param_3,param_4);
      uVar11 = 0x3f;
      goto LAB_140004143;
    }
  }
  puVar7 = FUN_1400032b0(param_1,pcVar13,param_3,param_4);
  if (puVar7 == (uint *)0x0) {
    return (uint *)0x0;
  }
  uVar11 = *puVar7;
  if (uVar11 == 0x32) {
    puVar15 = *(undefined8 **)(puVar7 + 4);
    pbVar3 = (byte *)*puVar15;
    *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + *(int *)(puVar15 + 2) + -2;
    bVar5 = *pbVar3;
    if (((bVar5 == 0x73) && (pbVar3[1] == 0x74)) && (pbVar3[2] == 0)) {
      puVar8 = FUN_140002490(param_1,puVar15,param_3,param_4);
      uVar11 = 0x37;
      goto LAB_140004143;
    }
    iVar6 = *(int *)((longlong)puVar15 + 0x14);
    if (iVar6 == 2) {
      bVar2 = *pbVar3;
      uVar12 = (ulonglong)bVar2;
      if ((pbVar3[1] == 99) && (((byte)(bVar2 + 0x9d) < 2 || ((byte)(bVar2 + 0x8e) < 2)))) {
        puVar8 = FUN_140002490(param_1,uVar12,param_3,param_4);
      }
      else if (bVar2 == 0x66) {
        puVar8 = FUN_1400032b0(param_1,0x66,param_3,param_4);
      }
      else if (((bVar5 == 100) && (pbVar3[1] == 0x69)) && (pbVar3[2] == 0)) {
        param_3 = (uint *)0x0;
        uVar12 = 0;
        puVar8 = FUN_140003450(param_1,0,0,param_4);
      }
      else {
        puVar8 = FUN_140003ed0(param_1,uVar12,param_3,param_4);
      }
      bVar5 = *pbVar3;
      if (((bVar5 == 99) && (pbVar3[1] == 0x6c)) && (pbVar3[2] == 0)) {
        puVar9 = FUN_1400048c0(param_1,'E');
      }
      else {
        if ((((bVar5 == 100) && (pbVar3[1] == 0x74)) && (pbVar3[2] == 0)) ||
           (((bVar5 == 0x70 && (pbVar3[1] == 0x74)) && (pbVar3[2] == 0)))) {
          pbVar3 = *(byte **)(param_1 + 0x18);
          bVar5 = *pbVar3;
          uVar12 = (ulonglong)bVar5;
          if (bVar5 == 0x67) {
            if (pbVar3[1] != 0x73) goto LAB_14000458c;
          }
          else if ((bVar5 != 0x73) || (pbVar3[1] != 0x72)) {
LAB_14000458c:
            puVar10 = (uint *)0x0;
            uVar14 = 0;
            puVar9 = FUN_140003450(param_1,0,0,param_4);
            if (**(char **)(param_1 + 0x18) == 'I') {
              *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
              puVar10 = FUN_140003ca0(param_1,uVar14,puVar10,param_4);
              puVar9 = FUN_140001490(param_1,4,(longlong)puVar9,(longlong)puVar10);
            }
            goto LAB_140004333;
          }
        }
        puVar9 = FUN_140003ed0(param_1,uVar12,param_3,param_4);
      }
LAB_140004333:
      puVar8 = FUN_140001490(param_1,0x39,(longlong)puVar8,(longlong)puVar9);
      uVar11 = 0x38;
      goto LAB_140004143;
    }
    if (iVar6 < 3) {
      if (iVar6 == 0) goto LAB_1400042ad;
      if (iVar6 != 1) {
        return (uint *)0x0;
      }
      bVar2 = *pbVar3;
      pcVar13 = (char *)(ulonglong)bVar2;
      if (((bVar2 == 0x70) || (bVar2 == 0x6d)) && (pbVar3[1] == bVar2)) {
        pcVar13 = *(char **)(param_1 + 0x18);
        bVar4 = true;
        if (*pcVar13 == '_') {
          pcVar13 = pcVar13 + 1;
          *(char **)(param_1 + 0x18) = pcVar13;
          bVar5 = *pbVar3;
          goto LAB_140004190;
        }
      }
      else {
LAB_140004190:
        bVar4 = false;
      }
      if (((bVar5 == 0x73) && (pbVar3[1] == 0x50)) && (pbVar3[2] == 0)) {
        puVar8 = FUN_140003ca0(param_1,pcVar13,param_3,param_4);
      }
      else {
        puVar8 = FUN_140003ed0(param_1,pcVar13,param_3,param_4);
      }
      if (bVar4) {
        puVar8 = FUN_140001490(param_1,0x39,(longlong)puVar8,(longlong)puVar8);
      }
      goto LAB_140003fad;
    }
    if (iVar6 != 3) {
      return (uint *)0x0;
    }
    if ((((bVar5 == 0x71) && (pbVar3[1] == 0x75)) && (pbVar3[2] == 0)) ||
       (((bVar5 == 100 && (pbVar3[1] == 0x58)) && (pbVar3[2] == 0)))) {
      puVar8 = FUN_140003ed0(param_1,puVar15,param_3,param_4);
LAB_140004442:
      puVar9 = FUN_140003ed0(param_1,puVar15,param_3,param_4);
      puVar10 = FUN_140003ed0(param_1,puVar15,param_3,param_4);
      if (puVar10 == (uint *)0x0) {
        return (uint *)0x0;
      }
    }
    else {
      if (*pbVar3 == 0x66) {
        puVar8 = FUN_1400032b0(param_1,puVar15,param_3,param_4);
        goto LAB_140004442;
      }
      if (*pbVar3 != 0x6e) {
        return (uint *)0x0;
      }
      if ((pbVar3[1] != 0x77) && (pbVar3[1] != 0x61)) {
        return (uint *)0x0;
      }
      uVar14 = 0x5f;
      puVar8 = FUN_1400048c0(param_1,'_');
      puVar9 = FUN_140002490(param_1,uVar14,param_3,param_4);
      pcVar13 = *(char **)(param_1 + 0x18);
      cVar1 = *pcVar13;
      if (cVar1 == 'E') {
        puVar10 = (uint *)0x0;
        *(char **)(param_1 + 0x18) = pcVar13 + 1;
      }
      else if (cVar1 == 'p') {
        if (pcVar13[1] != 'i') {
          return (uint *)0x0;
        }
        *(char **)(param_1 + 0x18) = pcVar13 + 2;
        puVar10 = FUN_1400048c0(param_1,'E');
      }
      else {
        if (cVar1 != 'i') {
          return (uint *)0x0;
        }
        if (pcVar13[1] != 'l') {
          return (uint *)0x0;
        }
        puVar10 = FUN_140003ed0(param_1,0x69,param_3,param_4);
      }
    }
    puVar9 = FUN_140001490(param_1,0x3c,(longlong)puVar9,(longlong)puVar10);
    puVar8 = FUN_140001490(param_1,0x3b,(longlong)puVar8,(longlong)puVar9);
    uVar11 = 0x3a;
    goto LAB_140004143;
  }
  if (uVar11 == 0x33) {
    uVar11 = puVar7[4];
    if (uVar11 != 1) {
      if (uVar11 == 3) {
        return (uint *)0x0;
      }
      if (uVar11 != 0) {
        return (uint *)0x0;
      }
LAB_1400042ad:
      puVar8 = (uint *)0x0;
      uVar11 = 0x36;
      goto LAB_140004143;
    }
LAB_140003fa2:
    puVar8 = FUN_140003ed0(param_1,pcVar13,param_3,param_4);
  }
  else {
    if (uVar11 != 0x34) {
      return (uint *)0x0;
    }
    if (**(char **)(param_1 + 0x18) != '_') goto LAB_140003fa2;
    *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
    puVar8 = FUN_1400048c0(param_1,'E');
  }
LAB_140003fad:
  uVar11 = 0x37;
LAB_140004143:
  puVar8 = FUN_140001490(param_1,uVar11,(longlong)puVar7,(longlong)puVar8);
  return puVar8;
}


// Function: FUN_140004690

uint * FUN_140004690(longlong param_1,uint *param_2,uint param_3)

{
  byte bVar1;
  undefined4 uVar2;
  int iVar3;
  int *piVar4;
  bool bVar5;
  uint *puVar6;
  undefined7 extraout_var;
  uint *puVar7;
  byte *pbVar8;
  uint uVar9;
  uint *puVar10;
  char cVar11;
  
  pbVar8 = *(byte **)(param_1 + 0x18);
  bVar1 = *pbVar8;
  puVar10 = param_2;
  do {
    puVar6 = (uint *)(ulonglong)bVar1;
    bVar5 = FUN_140001b10(pbVar8);
    cVar11 = (char)puVar6;
    if ((int)CONCAT71(extraout_var,bVar5) == 0) {
      if (((param_3 & 1) == 0) && (cVar11 == 'F')) {
        while (puVar10 != param_2) {
          piVar4 = *(int **)param_2;
          iVar3 = *piVar4;
          if (iVar3 == 0x1a) {
            *piVar4 = 0x1d;
          }
          else if (iVar3 == 0x1b) {
            *piVar4 = 0x1e;
          }
          else if (iVar3 == 0x19) {
            *piVar4 = 0x1c;
          }
          param_2 = (uint *)(piVar4 + 4);
        }
      }
      return puVar10;
    }
    *(byte **)(param_1 + 0x18) = pbVar8 + 1;
    if (cVar11 == 'r') {
      *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 9;
      puVar7 = (uint *)0x0;
      uVar9 = (-(uint)((param_3 & 1) == 0) & 0xfffffffd) + 0x1c;
    }
    else if (cVar11 == 'V') {
      *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 9;
      puVar7 = (uint *)0x0;
      uVar9 = (-(uint)((param_3 & 1) == 0) & 0xfffffffd) + 0x1d;
    }
    else if (cVar11 == 'K') {
      *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 6;
      puVar7 = (uint *)0x0;
      uVar9 = (-(uint)((param_3 & 1) == 0) & 0xfffffffd) + 0x1e;
    }
    else {
      if (pbVar8[1] == 0) {
        return (uint *)0x0;
      }
      *(byte **)(param_1 + 0x18) = pbVar8 + 2;
      bVar1 = pbVar8[1];
      if (bVar1 == 0x78) {
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 0x11;
        puVar7 = (uint *)0x0;
        uVar9 = 0x4e;
      }
      else if ((bVar1 & 0xdf) == 0x4f) {
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 9;
        puVar7 = (uint *)0x0;
        uVar9 = 0x50;
        if (bVar1 == 0x4f) {
          uVar2 = *(undefined4 *)(param_1 + 0x4c);
          *(undefined4 *)(param_1 + 0x4c) = 1;
          puVar7 = FUN_140003ed0(param_1,0x50,puVar6,0);
          *(undefined4 *)(param_1 + 0x4c) = uVar2;
          if (puVar7 == (uint *)0x0) {
            return (uint *)0x0;
          }
          if (**(char **)(param_1 + 0x18) != 'E') {
            return (uint *)0x0;
          }
          *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
          uVar9 = 0x50;
        }
      }
      else {
        if (bVar1 != 0x77) {
          return (uint *)0x0;
        }
        *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 6;
        puVar7 = (uint *)FUN_140002f40(param_1);
        if (puVar7 == (uint *)0x0) {
          return (uint *)0x0;
        }
        if (**(char **)(param_1 + 0x18) != 'E') {
          return (uint *)0x0;
        }
        *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
        uVar9 = 0x51;
      }
    }
    puVar6 = FUN_140001490(param_1,uVar9,0,(longlong)puVar7);
    *(uint **)puVar10 = puVar6;
    if (puVar6 == (uint *)0x0) {
      return (uint *)0x0;
    }
    pbVar8 = *(byte **)(param_1 + 0x18);
    puVar10 = puVar6 + 4;
    bVar1 = *pbVar8;
  } while( true );
}


// Function: FUN_1400048c0

uint * FUN_1400048c0(longlong param_1,char param_2)

{
  undefined4 uVar1;
  uint *puVar2;
  undefined7 in_register_00000011;
  undefined8 uVar3;
  uint **ppuVar4;
  uint *in_R8;
  longlong in_R9;
  uint *local_30 [2];
  
  uVar3 = CONCAT71(in_register_00000011,param_2);
  local_30[0] = (uint *)0x0;
  ppuVar4 = local_30;
  if (**(char **)(param_1 + 0x18) == param_2) {
    *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
    puVar2 = FUN_140001490(param_1,0x2e,0,0);
    return puVar2;
  }
  while( true ) {
    uVar1 = *(undefined4 *)(param_1 + 0x4c);
    *(undefined4 *)(param_1 + 0x4c) = 1;
    in_R8 = FUN_140003ed0(param_1,uVar3,in_R8,in_R9);
    *(undefined4 *)(param_1 + 0x4c) = uVar1;
    if (in_R8 == (uint *)0x0) {
      return (uint *)0x0;
    }
    in_R9 = 0;
    uVar3 = 0x2e;
    puVar2 = FUN_140001490(param_1,0x2e,(longlong)in_R8,0);
    *ppuVar4 = puVar2;
    if (puVar2 == (uint *)0x0) break;
    ppuVar4 = (uint **)(puVar2 + 6);
    if (**(char **)(param_1 + 0x18) == param_2) {
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      return local_30[0];
    }
  }
  return (uint *)0x0;
}


// Function: FUN_140004970

uint * FUN_140004970(longlong param_1,undefined8 param_2,uint *param_3,longlong param_4)

{
  char cVar1;
  char *pcVar2;
  uint uVar3;
  int iVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  uint *puVar7;
  int iVar8;
  uint *puVar9;
  longlong lVar10;
  char *pcVar11;
  uint *local_20;
  
  iVar4 = *(int *)(param_1 + 0x48);
  *(int *)(param_1 + 0x48) = iVar4 + 0x14;
  pcVar2 = *(char **)(param_1 + 0x18);
  if (*pcVar2 == 'T') {
    *(char **)(param_1 + 0x18) = pcVar2 + 1;
    if (pcVar2[1] == '\0') {
      return (uint *)0x0;
    }
    *(char **)(param_1 + 0x18) = pcVar2 + 2;
    puVar9 = &switchD_140004a21::switchdataD_140024b60;
    switch(pcVar2[1]) {
    case 'A':
      puVar9 = FUN_140003c00(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0x30;
      break;
    default:
switchD_1400049d5_caseD_42:
      return (uint *)0x0;
    case 'C':
      puVar7 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      iVar4 = FUN_140001600(param_1);
      if (iVar4 < 0) {
        return (uint *)0x0;
      }
      if (**(char **)(param_1 + 0x18) != '_') {
        return (uint *)0x0;
      }
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      puVar9 = FUN_140002490(param_1,puVar9,param_3,param_4);
      *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 5;
      uVar3 = 0xb;
      break;
    case 'F':
      puVar9 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0xe;
      break;
    case 'H':
      puVar9 = FUN_140004fa0(param_1,0,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0x14;
      break;
    case 'I':
      puVar9 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0xc;
      break;
    case 'J':
      puVar9 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0x12;
      break;
    case 'S':
      puVar9 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0xd;
      break;
    case 'T':
      *(int *)(param_1 + 0x48) = iVar4 + 10;
      puVar9 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 10;
      break;
    case 'V':
      *(int *)(param_1 + 0x48) = iVar4 + 0xf;
      puVar9 = FUN_140002490(param_1,&switchD_140004a21::switchdataD_140024b60,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 9;
      break;
    case 'W':
      puVar9 = FUN_140004fa0(param_1,0,param_3,param_4);
      puVar7 = (uint *)0x0;
      uVar3 = 0x15;
      break;
    case 'c':
      uVar5 = FUN_1400016c0(param_1,0);
      if ((int)uVar5 == 0) {
        return (uint *)0x0;
      }
      uVar6 = 0;
      uVar5 = FUN_1400016c0(param_1,0);
      if ((int)uVar5 == 0) {
        return (uint *)0x0;
      }
      if ((**(char **)(param_1 + 0x18) == 'G') || (**(char **)(param_1 + 0x18) == 'T')) {
        puVar9 = FUN_140004970(param_1,uVar6,param_3,param_4);
      }
      else {
        puVar9 = FUN_140005400(param_1,0,param_3,param_4);
      }
      puVar7 = (uint *)0x0;
      uVar3 = 0x11;
      break;
    case 'h':
      uVar6 = 0x68;
      uVar5 = FUN_1400016c0(param_1,0x68);
      if ((int)uVar5 == 0) {
        return (uint *)0x0;
      }
      if ((**(char **)(param_1 + 0x18) == 'G') || (**(char **)(param_1 + 0x18) == 'T')) {
        puVar9 = FUN_140004970(param_1,uVar6,param_3,param_4);
      }
      else {
        puVar9 = FUN_140005400(param_1,0,param_3,param_4);
      }
      puVar7 = (uint *)0x0;
      uVar3 = 0xf;
      break;
    case 'v':
      uVar6 = 0x76;
      uVar5 = FUN_1400016c0(param_1,0x76);
      if ((int)uVar5 == 0) {
        return (uint *)0x0;
      }
      if ((**(char **)(param_1 + 0x18) == 'G') || (**(char **)(param_1 + 0x18) == 'T')) {
        puVar9 = FUN_140004970(param_1,uVar6,param_3,param_4);
      }
      else {
        puVar9 = FUN_140005400(param_1,0,param_3,param_4);
      }
      puVar7 = (uint *)0x0;
      uVar3 = 0x10;
    }
    goto LAB_140004a3d;
  }
  if (*pcVar2 != 'G') {
    return (uint *)0x0;
  }
  *(char **)(param_1 + 0x18) = pcVar2 + 1;
  if (pcVar2[1] == '\0') {
    return (uint *)0x0;
  }
  *(char **)(param_1 + 0x18) = pcVar2 + 2;
  cVar1 = pcVar2[1];
  if ('V' < cVar1) {
    if (cVar1 != 'r') {
      return (uint *)0x0;
    }
    iVar4 = FUN_140001600(param_1);
    if (iVar4 < 2) {
      return (uint *)0x0;
    }
    pcVar2 = *(char **)(param_1 + 0x18);
    if (*pcVar2 == '\0') {
      return (uint *)0x0;
    }
    pcVar11 = pcVar2 + 1;
    *(char **)(param_1 + 0x18) = pcVar11;
    if (*pcVar2 != '_') {
      return (uint *)0x0;
    }
    iVar4 = iVar4 + -1;
    puVar7 = (uint *)0x0;
    do {
      if (*pcVar11 == '\0') {
        return (uint *)0x0;
      }
      lVar10 = 0;
      if (*pcVar11 == '$') {
        cVar1 = pcVar11[1];
        if (cVar1 == 'S') {
          uVar3 = 0x2f;
        }
        else if (cVar1 == '_') {
          uVar3 = 0x2e;
        }
        else {
          if (cVar1 != '$') {
            return (uint *)0x0;
          }
          uVar3 = 0x24;
        }
        iVar8 = *(int *)(param_1 + 0x28);
        pcVar11 = (char *)(*(longlong *)(param_1 + 0x18) + 2);
        if (*(int *)(param_1 + 0x2c) <= iVar8) {
          *(char **)(param_1 + 0x18) = pcVar11;
          return (uint *)0x0;
        }
        iVar4 = iVar4 + -2;
        puVar9 = (uint *)((longlong)iVar8 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar9[1] = 0;
        puVar9[2] = 0;
        *(int *)(param_1 + 0x28) = iVar8 + 1;
        *puVar9 = 0x42;
        puVar9[4] = uVar3;
        *(char **)(param_1 + 0x18) = pcVar11;
      }
      else {
        do {
          iVar8 = (int)lVar10;
          if ((pcVar11[lVar10] == '\0') || (pcVar11[lVar10] == '$')) goto LAB_140004c78;
          lVar10 = lVar10 + 1;
        } while (lVar10 != iVar4);
        iVar8 = iVar8 + 1;
        lVar10 = (longlong)iVar8;
LAB_140004c78:
        iVar4 = iVar4 - iVar8;
        puVar9 = FUN_1400015a0(param_1,(longlong)pcVar11,iVar8);
        pcVar11 = (char *)(*(longlong *)(param_1 + 0x18) + lVar10);
        *(char **)(param_1 + 0x18) = pcVar11;
        if (puVar9 == (uint *)0x0) {
          return (uint *)0x0;
        }
      }
      if ((puVar7 != (uint *)0x0) &&
         (puVar9 = FUN_140001490(param_1,0x41,(longlong)puVar7,(longlong)puVar9),
         puVar9 == (uint *)0x0)) {
        return (uint *)0x0;
      }
      puVar7 = puVar9;
    } while (0 < iVar4);
    puVar7 = (uint *)0x0;
    uVar3 = 0x40;
    goto LAB_140004a3d;
  }
  if (cVar1 < 'A') {
    return (uint *)0x0;
  }
  if (0x15 < (byte)(cVar1 + 0xbfU)) {
    return (uint *)0x0;
  }
  switch(cVar1) {
  case 'A':
    if ((pcVar2[2] == 'G') || (pcVar2[2] == 'T')) {
      puVar9 = FUN_140004970(param_1,(longlong)&switchD_1400049d5::switchdataD_140024b08 +
                                     (longlong)
                                     (int)(&switchD_1400049d5::switchdataD_140024b08)
                                          [(byte)(cVar1 + 0xbfU)],param_3,param_4);
    }
    else {
      puVar9 = FUN_140005400(param_1,0,param_3,param_4);
    }
    puVar7 = (uint *)0x0;
    uVar3 = 0x17;
    break;
  default:
    goto switchD_1400049d5_caseD_42;
  case 'I':
    local_20 = (uint *)0x0;
    uVar5 = FUN_1400023f0(param_1,(longlong *)&local_20);
    if ((int)uVar5 == 0) {
      return (uint *)0x0;
    }
    if (local_20 == (uint *)0x0) {
      return (uint *)0x0;
    }
    puVar7 = (uint *)0x0;
    uVar3 = 0x56;
    puVar9 = local_20;
    break;
  case 'R':
    puVar9 = FUN_140004fa0(param_1,0,param_3,param_4);
    iVar4 = *(int *)(param_1 + 0x28);
    if (iVar4 < *(int *)(param_1 + 0x2c)) {
      puVar7 = (uint *)((longlong)iVar4 * 0x20 + *(longlong *)(param_1 + 0x20));
      puVar7[1] = 0;
      puVar7[2] = 0;
      *(int *)(param_1 + 0x28) = iVar4 + 1;
      *puVar7 = 0x43;
      uVar3 = FUN_140001600(param_1);
      puVar7[4] = uVar3;
    }
    else {
      puVar7 = (uint *)0x0;
    }
    uVar3 = 0x16;
    break;
  case 'T':
    if (pcVar2[2] == '\0') {
LAB_140004cc0:
      puVar9 = FUN_140005400(param_1,0,param_3,param_4);
    }
    else {
      pcVar11 = pcVar2 + 3;
      *(char **)(param_1 + 0x18) = pcVar11;
      cVar1 = pcVar2[3];
      if (pcVar2[2] == 'n') {
        if ((cVar1 == 'G') || (cVar1 == 'T')) {
          puVar9 = FUN_140004970(param_1,pcVar11,param_3,param_4);
        }
        else {
          puVar9 = FUN_140005400(param_1,0,param_3,param_4);
        }
        puVar7 = (uint *)0x0;
        uVar3 = 0x4b;
        break;
      }
      if ((cVar1 != 'G') && (cVar1 != 'T')) goto LAB_140004cc0;
      puVar9 = FUN_140004970(param_1,pcVar11,param_3,param_4);
    }
    puVar7 = (uint *)0x0;
    uVar3 = 0x4a;
    break;
  case 'V':
    puVar9 = FUN_140004fa0(param_1,0,param_3,param_4);
    puVar7 = (uint *)0x0;
    uVar3 = 0x13;
  }
LAB_140004a3d:
  puVar9 = FUN_140001490(param_1,uVar3,(longlong)puVar9,(longlong)puVar7);
  return puVar9;
}


// Function: FUN_140004fa0

uint * FUN_140004fa0(longlong param_1,int param_2,undefined8 param_3,longlong param_4)

{
  char cVar1;
  char *pcVar2;
  int *piVar3;
  int iVar4;
  uint uVar5;
  uint *puVar6;
  byte *pbVar7;
  uint *puVar8;
  uint *puVar9;
  undefined8 uVar10;
  ulonglong uVar11;
  char *pcVar12;
  undefined4 *puVar13;
  uint *local_30;
  
  pcVar2 = *(char **)(param_1 + 0x18);
  cVar1 = *pcVar2;
  if (cVar1 == 'U') {
    local_30 = FUN_140003450(param_1,0,0,param_4);
    goto LAB_140005048;
  }
  if (cVar1 < 'V') {
    if (cVar1 == 'N') {
      puVar8 = (uint *)0x1;
      *(char **)(param_1 + 0x18) = pcVar2 + 1;
      puVar6 = FUN_140004690(param_1,(uint *)&local_30,1);
      if (puVar6 == (uint *)0x0) {
        return (uint *)0x0;
      }
      puVar9 = FUN_140001740(param_1,(uint *)0x0);
      puVar8 = FUN_140003d50(param_1,1,puVar8,param_4);
      *(uint **)puVar6 = puVar8;
      if (puVar8 == (uint *)0x0) {
        return (uint *)0x0;
      }
      if (puVar9 != (uint *)0x0) {
        *(uint **)(puVar9 + 4) = local_30;
        local_30 = puVar9;
      }
      if (**(char **)(param_1 + 0x18) != 'E') {
        return (uint *)0x0;
      }
      *(char **)(param_1 + 0x18) = *(char **)(param_1 + 0x18) + 1;
      goto LAB_140005048;
    }
    if (cVar1 != 'S') goto LAB_140005130;
    puVar13 = (undefined4 *)0x0;
    if (pcVar2[1] == 't') {
      *(char **)(param_1 + 0x18) = pcVar2 + 2;
      iVar4 = *(int *)(param_1 + 0x28);
      if (iVar4 < *(int *)(param_1 + 0x2c)) {
        *(int *)(param_1 + 0x28) = iVar4 + 1;
        puVar13 = (undefined4 *)((longlong)iVar4 * 0x20 + *(longlong *)(param_1 + 0x20));
        *(undefined8 *)(puVar13 + 1) = 0;
        *puVar13 = 0;
        *(undefined **)(puVar13 + 4) = &DAT_140024c47;
        puVar13[6] = 3;
      }
      *(int *)(param_1 + 0x48) = *(int *)(param_1 + 0x48) + 3;
      if (pcVar2[2] != 'S') {
        puVar6 = (uint *)0x0;
        goto LAB_140005135;
      }
    }
    uVar11 = 0;
    puVar6 = FUN_1400021a0(param_1,0);
    if (puVar6 == (uint *)0x0) {
      return (uint *)0x0;
    }
    if (*puVar6 - 0x53 < 2) goto LAB_140005135;
    if (puVar13 != (undefined4 *)0x0) {
      return (uint *)0x0;
    }
    pbVar7 = *(byte **)(param_1 + 0x18);
    if (*pbVar7 != 0x49) {
      return puVar6;
    }
LAB_140005016:
    *(byte **)(param_1 + 0x18) = pbVar7 + 1;
    puVar8 = FUN_140003ca0(param_1,uVar11,puVar6,param_4);
    local_30 = puVar6;
  }
  else {
    if (cVar1 == 'Z') {
      *(char **)(param_1 + 0x18) = pcVar2 + 1;
      if ((pcVar2[1] == 'G') || (pcVar2[1] == 'T')) {
        puVar6 = FUN_140004970(param_1,pcVar2,param_3,param_4);
      }
      else {
        puVar6 = FUN_140005400(param_1,0,param_3,param_4);
      }
      if (puVar6 == (uint *)0x0) {
        return (uint *)0x0;
      }
      pcVar2 = *(char **)(param_1 + 0x18);
      if (*pcVar2 != 'E') {
        return (uint *)0x0;
      }
      *(char **)(param_1 + 0x18) = pcVar2 + 1;
      if (pcVar2[1] == 's') {
        *(char **)(param_1 + 0x18) = pcVar2 + 2;
        uVar10 = FUN_1400017a0(param_1);
        if ((int)uVar10 == 0) {
          return (uint *)0x0;
        }
        iVar4 = *(int *)(param_1 + 0x28);
        if (*(int *)(param_1 + 0x2c) <= iVar4) goto LAB_140005370;
        *(int *)(param_1 + 0x28) = iVar4 + 1;
        puVar8 = (uint *)((longlong)iVar4 * 0x20 + *(longlong *)(param_1 + 0x20));
        puVar8[1] = 0;
        puVar8[2] = 0;
        *puVar8 = 0;
        *(char **)(puVar8 + 4) = "string literal";
        puVar8[6] = 0xe;
      }
      else if (pcVar2[1] == 'd') {
        pcVar12 = pcVar2 + 2;
        *(char **)(param_1 + 0x18) = pcVar12;
        if (pcVar2[2] == '_') {
          uVar5 = 0;
        }
        else {
          if (pcVar2[2] == 'n') {
            return (uint *)0x0;
          }
          iVar4 = FUN_140001600(param_1);
          uVar5 = iVar4 + 1;
          if ((int)uVar5 < 0) {
            return (uint *)0x0;
          }
          pcVar12 = *(char **)(param_1 + 0x18);
          if (*pcVar12 != '_') {
            return (uint *)0x0;
          }
        }
        *(char **)(param_1 + 0x18) = pcVar12 + 1;
        puVar9 = FUN_140004fa0(param_1,0,param_3,param_4);
        if (((puVar9 != (uint *)0x0) && ((*puVar9 - 0x47 & 0xfffffffd) != 0)) &&
           (uVar10 = FUN_1400017a0(param_1), (int)uVar10 == 0)) {
          return (uint *)0x0;
        }
        iVar4 = *(int *)(param_1 + 0x28);
        if (iVar4 < *(int *)(param_1 + 0x2c)) {
          puVar8 = (uint *)((longlong)iVar4 * 0x20 + *(longlong *)(param_1 + 0x20));
          puVar8[1] = 0;
          puVar8[2] = 0;
          *(int *)(param_1 + 0x28) = iVar4 + 1;
          *puVar8 = 0x48;
          puVar8[6] = uVar5;
          *(uint **)(puVar8 + 4) = puVar9;
        }
        else {
LAB_140005370:
          puVar8 = (uint *)0x0;
        }
      }
      else {
        puVar8 = FUN_140004fa0(param_1,0,param_3,param_4);
        if (puVar8 == (uint *)0x0) goto LAB_140005370;
        if (((*puVar8 - 0x47 & 0xfffffffd) != 0) &&
           (uVar10 = FUN_1400017a0(param_1), (int)uVar10 == 0)) {
          return (uint *)0x0;
        }
      }
      if ((*puVar6 == 3) && (piVar3 = *(int **)(puVar6 + 6), *piVar3 == 0x29)) {
        piVar3[4] = 0;
        piVar3[5] = 0;
      }
      local_30 = FUN_140001490(param_1,2,(longlong)puVar6,(longlong)puVar8);
      goto LAB_140005048;
    }
LAB_140005130:
    puVar6 = (uint *)0x0;
    puVar13 = (undefined4 *)0x0;
LAB_140005135:
    local_30 = FUN_140003450(param_1,(longlong)puVar13,(ulonglong)puVar6,param_4);
    pbVar7 = *(byte **)(param_1 + 0x18);
    if (*pbVar7 != 0x49) goto LAB_140005048;
    if (local_30 == (uint *)0x0) {
      return (uint *)0x0;
    }
    iVar4 = *(int *)(param_1 + 0x38);
    if (*(int *)(param_1 + 0x3c) <= iVar4) {
      return (uint *)0x0;
    }
    param_4 = (longlong)iVar4;
    *(uint **)(*(longlong *)(param_1 + 0x30) + param_4 * 8) = local_30;
    *(int *)(param_1 + 0x38) = iVar4 + 1;
    uVar11 = (ulonglong)(*pbVar7 - 0x49);
    puVar6 = local_30;
    if ((byte)(*pbVar7 - 0x49) < 2) goto LAB_140005016;
    puVar8 = (uint *)0x0;
  }
  local_30 = FUN_140001490(param_1,4,(longlong)local_30,(longlong)puVar8);
LAB_140005048:
  if (param_2 == 0) {
    return local_30;
  }
  if ((local_30 != (uint *)0x0) &&
     (iVar4 = *(int *)(param_1 + 0x38), iVar4 < *(int *)(param_1 + 0x3c))) {
    *(uint **)(*(longlong *)(param_1 + 0x30) + (longlong)iVar4 * 8) = local_30;
    *(int *)(param_1 + 0x38) = iVar4 + 1;
    return local_30;
  }
  return (uint *)0x0;
}


// Function: FUN_140005400

uint * FUN_140005400(longlong param_1,int param_2,undefined8 param_3,longlong param_4)

{
  int *piVar1;
  uint *puVar2;
  uint *puVar3;
  uint uVar4;
  
  puVar2 = FUN_140004fa0(param_1,0,param_3,param_4);
  if (puVar2 == (uint *)0x0) {
    return (uint *)0x0;
  }
  if ((param_2 != 0) && ((*(byte *)(param_1 + 0x10) & 1) == 0)) {
    uVar4 = *puVar2;
    while (uVar4 - 0x1c < 0x36) {
      if ((0x3400000000001fU >> ((ulonglong)(uVar4 - 0x1c) & 0x3f) & 1) == 0) {
        return puVar2;
      }
      puVar2 = *(uint **)(puVar2 + 4);
      uVar4 = *puVar2;
    }
    if (uVar4 == 2) {
      piVar1 = *(int **)(puVar2 + 6);
      while( true ) {
        if (piVar1 == (int *)0x0) {
          return (uint *)0x0;
        }
        if (0x35 < *piVar1 - 0x1cU) break;
        if ((0x3400000000001fU >> ((ulonglong)(*piVar1 - 0x1cU) & 0x3f) & 1) == 0) {
          return puVar2;
        }
        piVar1 = *(int **)(piVar1 + 4);
        *(int **)(puVar2 + 6) = piVar1;
      }
      return puVar2;
    }
    return puVar2;
  }
  if (**(char **)(param_1 + 0x18) == '\0') {
    return puVar2;
  }
  puVar3 = puVar2;
  if (**(char **)(param_1 + 0x18) == 'E') {
    return puVar2;
  }
  do {
    uVar4 = *puVar3;
    if (uVar4 == 4) {
      puVar3 = *(uint **)(puVar3 + 4);
      goto joined_r0x000140005527;
    }
    if (uVar4 < 5) {
      if (uVar4 != 2) break;
      puVar3 = *(uint **)(puVar3 + 6);
    }
    else {
      if ((0x35 < uVar4 - 0x1c) ||
         ((0x3400000000001fU >> ((ulonglong)(uVar4 - 0x1c) & 0x3f) & 1) == 0)) break;
      puVar3 = *(uint **)(puVar3 + 4);
    }
  } while (puVar3 != (uint *)0x0);
LAB_1400054d8:
  uVar4 = 0;
LAB_1400054da:
  puVar3 = FUN_140003020(param_1,uVar4);
  if (puVar3 == (uint *)0x0) {
    return (uint *)0x0;
  }
  if (((param_2 == 0) && (*puVar2 == 2)) && (*puVar3 == 0x29)) {
    puVar3[4] = 0;
    puVar3[5] = 0;
  }
  puVar2 = FUN_140001490(param_1,3,(longlong)puVar2,(longlong)puVar3);
  return puVar2;
joined_r0x000140005527:
  if (puVar3 == (uint *)0x0) goto LAB_140005550;
  uVar4 = *puVar3;
  if (8 < uVar4) {
    uVar4 = (uint)(uVar4 != 0x35);
    goto LAB_1400054da;
  }
  if (6 < uVar4) goto LAB_1400054d8;
  if (1 < uVar4 - 1) goto LAB_140005550;
  puVar3 = *(uint **)(puVar3 + 6);
  goto joined_r0x000140005527;
LAB_140005550:
  uVar4 = 1;
  goto LAB_1400054da;
}


// Function: FUN_140005590

void FUN_140005590(undefined2 *param_1,undefined8 param_2,uint *param_3,longlong *param_4)

{
  byte bVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  uint *puVar4;
  undefined4 *puVar5;
  byte *pbVar6;
  char **ppcVar7;
  longlong *plVar8;
  longlong lVar9;
  undefined8 uVar10;
  longlong lVar11;
  longlong *plVar12;
  int *piVar13;
  size_t sVar14;
  uint *puVar15;
  longlong *plVar16;
  uint *puVar17;
  undefined8 *puVar18;
  uint uVar19;
  undefined2 *puVar20;
  undefined1 uVar21;
  uint uVar22;
  ulonglong uVar23;
  longlong lVar24;
  char *pcVar25;
  undefined8 *puVar26;
  char cVar27;
  FILE *pFVar28;
  undefined8 unaff_RDI;
  char *pcVar29;
  undefined1 *puVar30;
  int iVar31;
  longlong lVar32;
  undefined1 *puVar33;
  uint uVar34;
  int iVar35;
  longlong local_c8;
  uint *puStack_c0;
  undefined1 local_b8 [8];
  uint *puStack_b0;
  longlong local_a8 [14];
  
  if (param_3 == (uint *)0x0) goto switchD_1400055d0_caseD_2c;
  if (*(int *)(param_1 + 0x98) != 0) {
    return;
  }
  uVar22 = *param_3;
  iVar31 = 0;
  plVar16 = param_4;
  switch(uVar22) {
  case 0:
    puVar30 = *(undefined1 **)(param_3 + 4);
    if ((longlong)(int)param_3[6] == 0) {
      return;
    }
    puVar33 = puVar30 + (int)param_3[6];
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != puVar33);
    return;
  case 1:
  case 2:
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    FUN_140001c40((longlong)param_1,"::");
    puVar15 = *(uint **)(param_3 + 6);
    if (*puVar15 == 0x48) {
      pFVar28 = (FILE *)local_b8;
      FUN_140001c40((longlong)param_1,"{default arg#");
      FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)(puVar15[6] + 1),param_4);
      sVar14 = strlen((char *)pFVar28);
      if (sVar14 != 0) {
        ppcVar7 = &pFVar28->_ptr;
        lVar32 = *(longlong *)(param_1 + 0x80);
        do {
          uVar21 = *(undefined1 *)&pFVar28->_ptr;
          if (lVar32 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar32 = 0;
          }
          else {
            lVar11 = lVar32 + 1;
          }
          pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
          *(longlong *)(param_1 + 0x80) = lVar11;
          *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
          *(undefined1 *)(param_1 + 0x84) = uVar21;
          lVar32 = lVar11;
        } while ((FILE *)((longlong)ppcVar7 + sVar14) != pFVar28);
      }
      FUN_140001c40((longlong)param_1,"}::");
      puVar15 = *(uint **)(puVar15 + 4);
    }
    goto LAB_14000564c;
  case 3:
    puVar15 = *(uint **)(param_3 + 4);
    uVar10 = *(undefined8 *)(param_1 + 0x94);
    *(undefined8 *)(param_1 + 0x94) = 0;
    if (puVar15 != (uint *)0x0) {
      lVar32 = *(longlong *)(param_1 + 0x90);
      plVar16 = (longlong *)local_b8;
      plVar12 = (longlong *)0;
      uVar22 = 0;
      do {
        plVar8 = plVar16;
        *plVar8 = (longlong)plVar12;
        uVar34 = uVar22 + 1;
        *(undefined4 *)(plVar8 + 2) = 0;
        uVar19 = *puVar15;
        plVar8[1] = (longlong)puVar15;
        uVar23 = (ulonglong)(uVar19 - 0x1c);
        plVar8[3] = lVar32;
        if ((0x35 < uVar19 - 0x1c) || ((0x3400000000001fU >> (uVar23 & 0x3f) & 1) == 0)) {
          *(longlong **)(param_1 + 0x94) = plVar8;
          if (uVar19 != 2) goto LAB_140007cf2;
          puVar15 = *(uint **)(puVar15 + 6);
          if ((*puVar15 == 0x48) && (puVar15 = *(uint **)(puVar15 + 4), puVar15 == (uint *)0x0))
          goto switchD_1400055d0_caseD_2c;
          plVar16 = (longlong *)((longlong)local_b8 + (ulonglong)uVar22 * 4 * 8);
          plVar12 = (longlong *)((longlong)local_b8 + (ulonglong)uVar34 * 4 * 8);
          goto LAB_140008430;
        }
        puVar15 = *(uint **)(puVar15 + 4);
        if (puVar15 == (uint *)0x0) {
          *(longlong **)(param_1 + 0x94) = plVar8;
          goto switchD_1400055d0_caseD_2c;
        }
        plVar16 = plVar8 + 4;
        plVar12 = plVar8;
        uVar22 = uVar34;
      } while (uVar34 != 4);
      *(longlong **)(param_1 + 0x94) = plVar8;
    }
    goto switchD_1400055d0_caseD_2c;
  case 4:
    uVar10 = *(undefined8 *)(param_1 + 0xb8);
    uVar3 = *(undefined8 *)(param_1 + 0x94);
    *(uint **)(param_1 + 0xb8) = param_3;
    *(undefined8 *)(param_1 + 0x94) = 0;
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    if (*(char *)(param_1 + 0x84) == '<') {
      FUN_140001b70((longlong)param_1,0x20);
    }
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x3c;
    *(undefined1 *)(param_1 + 0x84) = 0x3c;
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),param_4);
    if (*(char *)(param_1 + 0x84) == '>') {
      FUN_140001b70((longlong)param_1,0x20);
    }
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x3e;
    *(undefined1 *)(param_1 + 0x84) = 0x3e;
    *(undefined8 *)(param_1 + 0x94) = uVar3;
    *(undefined8 *)(param_1 + 0xb8) = uVar10;
    return;
  case 5:
    uVar22 = param_3[4];
    if ((int)(uVar22 + 1) < *(int *)(param_1 + 0x9c)) {
      uVar19 = uVar22;
      for (piVar13 = *(int **)(*(longlong *)(*(longlong *)(param_1 + 0x90) + 8) + 0x10);
          piVar13 != (int *)0x0; piVar13 = *(int **)(piVar13 + 6)) {
        if (uVar19 == 0) {
          if (piVar13 == (int *)0x0) break;
          iVar31 = *piVar13;
          if (iVar31 == 0x5b) {
            if (*(int **)(piVar13 + 4) == (int *)0x0) break;
            iVar31 = **(int **)(piVar13 + 4);
          }
          FUN_140001f20((longlong)param_1,iVar31,uVar22,param_4);
          return;
        }
        uVar19 = uVar19 - 1;
      }
    }
    else {
      if (*(int *)(param_1 + 0x9c) != 0) {
        puVar30 = &DAT_140024c69;
        lVar32 = *(longlong *)(param_1 + 0x80);
        do {
          uVar21 = *puVar30;
          if (lVar32 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar32 = 0;
          }
          else {
            lVar11 = lVar32 + 1;
          }
          puVar30 = puVar30 + 1;
          *(longlong *)(param_1 + 0x80) = lVar11;
          *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
          *(undefined1 *)(param_1 + 0x84) = uVar21;
          lVar32 = lVar11;
        } while (puVar30 != &DAT_140024c6e);
        pFVar28 = (FILE *)local_b8;
        FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)(param_3[4] + 1),param_4);
        sVar14 = strlen((char *)pFVar28);
        if (sVar14 == 0) {
          return;
        }
        ppcVar7 = &pFVar28->_ptr;
        lVar32 = *(longlong *)(param_1 + 0x80);
        do {
          uVar21 = *(undefined1 *)&pFVar28->_ptr;
          if (lVar32 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar32 = 0;
          }
          else {
            lVar11 = lVar32 + 1;
          }
          pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
          *(longlong *)(param_1 + 0x80) = lVar11;
          *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
          *(undefined1 *)(param_1 + 0x84) = uVar21;
          lVar32 = lVar11;
        } while ((FILE *)((longlong)ppcVar7 + sVar14) != pFVar28);
        return;
      }
      puVar20 = param_1;
      puVar15 = (uint *)FUN_140001be0((longlong)param_1,(longlong)param_3);
      if ((puVar15 != (uint *)0x0) &&
         (((*puVar15 != 0x2f || (*(int *)(puVar20 + 0x9e) < 0)) ||
          (puVar15 = (uint *)FUN_140001990((int *)puVar15,*(int *)(puVar20 + 0x9e)),
          puVar15 != (uint *)0x0)))) {
        puVar18 = *(undefined8 **)(param_1 + 0x90);
        *(undefined8 *)(param_1 + 0x90) = *puVar18;
        FUN_140008d10(param_1,0x11,puVar15,param_4);
        *(undefined8 **)(param_1 + 0x90) = puVar18;
        return;
      }
    }
    goto switchD_1400055d0_caseD_2c;
  case 6:
    uVar22 = param_3[4];
    if (uVar22 != 0) {
      pFVar28 = (FILE *)local_b8;
      FUN_140001c40((longlong)param_1,"{parm#");
      FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)uVar22,param_4);
      sVar14 = strlen((char *)pFVar28);
      if (sVar14 != 0) {
        ppcVar7 = &pFVar28->_ptr;
        lVar32 = *(longlong *)(param_1 + 0x80);
        do {
          uVar21 = *(undefined1 *)&pFVar28->_ptr;
          if (lVar32 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar32 = 0;
          }
          else {
            lVar11 = lVar32 + 1;
          }
          pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
          *(longlong *)(param_1 + 0x80) = lVar11;
          *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
          *(undefined1 *)(param_1 + 0x84) = uVar21;
          lVar32 = lVar11;
        } while ((FILE *)((longlong)ppcVar7 + sVar14) != pFVar28);
      }
      uVar21 = 0x7d;
      goto LAB_140005846;
    }
    pcVar29 = "this";
    goto LAB_140006be8;
  case 7:
    goto switchD_1400055d0_caseD_7;
  case 8:
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x7e;
    *(undefined1 *)(param_1 + 0x84) = 0x7e;
    goto switchD_1400055d0_caseD_7;
  case 9:
    pcVar29 = "vtable for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 10:
    pcVar29 = "VTT for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0xb:
    pcVar29 = "construction vtable for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    puVar30 = &DAT_140024cd5;
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != &DAT_140024cd9);
    goto switchD_1400055d0_caseD_7;
  case 0xc:
    pcVar29 = "typeinfo for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0xd:
    pcVar29 = "typeinfo name for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0xe:
    pcVar29 = "typeinfo fn for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0xf:
    pcVar29 = "non-virtual thunk to ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x10:
    pcVar29 = "virtual thunk to ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x11:
    pcVar29 = "covariant return thunk to ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x12:
    pcVar29 = "java Class for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x13:
    pcVar29 = "guard variable for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x14:
    pcVar29 = "TLS init function for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x15:
    pcVar29 = "TLS wrapper function for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x16:
    pcVar29 = "reference temporary #";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    puVar30 = &DAT_140024dba;
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),plVar16);
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != &DAT_140024dbf);
    break;
  case 0x17:
    pcVar29 = "hidden alias for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x18:
    puVar30 = *(undefined1 **)(param_3 + 4);
    if ((longlong)(int)param_3[6] == 0) {
      return;
    }
    puVar33 = puVar30 + (int)param_3[6];
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar33 != puVar30);
    return;
  case 0x19:
  case 0x1a:
  case 0x1b:
    plVar16 = *(longlong **)(param_1 + 0x94);
    plVar12 = plVar16;
    if (plVar16 == (longlong *)0x0) {
      puVar15 = *(uint **)(param_3 + 4);
      goto LAB_1400059cb;
    }
    do {
      param_4 = plVar16;
      if ((int)plVar12[2] == 0) {
        if (2 < *(uint *)plVar12[1] - 0x19) break;
        if (uVar22 == *(uint *)plVar12[1]) goto switchD_1400055d0_caseD_28;
      }
      plVar12 = (longlong *)*plVar12;
    } while (plVar12 != (longlong *)0x0);
    goto LAB_1400056a7;
  case 0x1c:
  case 0x1d:
  case 0x1e:
  case 0x1f:
  case 0x20:
  case 0x21:
  case 0x22:
  case 0x25:
  case 0x26:
  case 0x4e:
  case 0x50:
  case 0x51:
    plVar16 = *(longlong **)(param_1 + 0x94);
LAB_1400056a7:
    *(undefined1 **)(param_1 + 0x94) = local_b8;
    local_a8[1] = *(longlong *)(param_1 + 0x90);
    local_b8 = (undefined1  [8])plVar16;
LAB_1400056cf:
    plVar16 = param_4;
    puVar15 = *(uint **)(param_3 + 4);
    puStack_b0 = param_3;
LAB_1400056d8:
    puVar17 = puStack_b0;
    local_a8[0]._0_4_ = 0;
    FUN_140008d10(param_1,0x11,puVar15,plVar16);
    if ((int)local_a8[0] == 0) {
      FUN_140008db0((undefined1 *)param_1,0x11,puVar17);
    }
    *(undefined1 (*) [8])(param_1 + 0x94) = local_b8;
    if (iVar31 == 0) {
      return;
    }
    *(undefined8 *)(param_1 + 0x90) = unaff_RDI;
    return;
  case 0x23:
  case 0x24:
    puVar17 = *(uint **)(param_3 + 4);
    iVar35 = *(int *)(param_1 + 0x9c);
    uVar19 = *puVar17;
    puVar15 = puVar17;
    if ((iVar35 == 0) && (iVar31 = 0, uVar19 == 5)) {
      iVar31 = *(int *)(param_1 + 0xac);
      if (0 < iVar31) {
        puVar18 = *(undefined8 **)(param_1 + 0xa8);
        puVar26 = puVar18 + (longlong)iVar31 * 2;
        do {
          if (puVar17 == (uint *)*puVar18) {
            puVar26 = *(undefined8 **)(param_1 + 0xa4);
            goto joined_r0x000140008757;
          }
          puVar18 = puVar18 + 2;
        } while (puVar18 != puVar26);
      }
      if (*(int *)(param_1 + 0xae) <= iVar31) goto switchD_1400055d0_caseD_2c;
      plVar16 = *(longlong **)(param_1 + 0x90);
      puVar18 = (undefined8 *)((longlong)iVar31 * 0x10 + *(longlong *)(param_1 + 0xa8));
      *(int *)(param_1 + 0xac) = iVar31 + 1;
      puVar26 = puVar18 + 1;
      *puVar18 = puVar17;
      if (plVar16 != (longlong *)0x0) {
        uVar23 = (ulonglong)*(int *)(param_1 + 0xb4);
        iVar31 = *(int *)(param_1 + 0xb6);
        lVar32 = uVar23 << 4;
        puVar18 = puVar26;
        do {
          if (iVar31 <= (int)uVar23) goto switchD_1400055d0_caseD_2c;
          lVar11 = plVar16[1];
          uVar19 = (int)uVar23 + 1;
          uVar23 = (ulonglong)uVar19;
          *(uint *)(param_1 + 0xb4) = uVar19;
          puVar26 = (undefined8 *)(*(longlong *)(param_1 + 0xb0) + lVar32);
          lVar32 = lVar32 + 0x10;
          puVar26[1] = lVar11;
          *puVar18 = puVar26;
          plVar16 = (longlong *)*plVar16;
          puVar18 = puVar26;
        } while (plVar16 != (longlong *)0x0);
      }
      *puVar26 = 0;
LAB_14000877f:
      iVar31 = iVar35;
      puVar17 = (uint *)FUN_140001be0((longlong)param_1,(longlong)puVar17);
      if (puVar17 == (uint *)0x0) goto switchD_1400055d0_caseD_2c;
      goto LAB_140008796;
    }
    goto LAB_1400059a9;
  case 0x27:
    lVar32 = (longlong)*(int *)(*(undefined8 **)(param_3 + 4) + 1);
    puVar30 = (undefined1 *)**(undefined8 **)(param_3 + 4);
    if (lVar32 == 0) {
      return;
    }
    puVar33 = puVar30 + lVar32;
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar33 != puVar30);
    return;
  case 0x28:
  case 0x59:
    break;
  case 0x29:
    puVar15 = *(uint **)(param_3 + 4);
    pcVar29 = *(char **)(param_1 + 0x94);
    if (puVar15 != (uint *)0x0) {
      *(undefined1 **)(param_1 + 0x94) = local_b8;
      local_a8[1] = *(longlong *)(param_1 + 0x90);
      local_a8[0]._0_4_ = 0;
      local_b8 = (undefined1  [8])pcVar29;
      puStack_b0 = param_3;
      FUN_140008d10(param_1,0x11,puVar15,pcVar29);
      *(undefined1 (*) [8])(param_1 + 0x94) = local_b8;
      if ((int)local_a8[0] != 0) {
        return;
      }
      FUN_140001b70((longlong)param_1,0x20);
      pcVar29 = *(char **)(param_1 + 0x94);
    }
    FUN_1400096a0(param_1,0x11,(longlong)param_3,(undefined8 *)pcVar29);
    return;
  case 0x2a:
    plVar16 = *(longlong **)(param_1 + 0x94);
    local_a8[1] = *(longlong *)(param_1 + 0x90);
    *(undefined1 **)(param_1 + 0x94) = local_b8;
    uVar22 = 1;
    local_a8[0]._0_4_ = 0;
    plVar12 = plVar16;
    puVar30 = local_b8;
    local_b8 = (undefined1  [8])plVar16;
    if (plVar16 == (longlong *)0x0) {
      puStack_b0 = param_3;
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),local_b8);
      *(undefined8 *)(param_1 + 0x94) = 0;
      if ((int)local_a8[0] != 0) {
        return;
      }
    }
    else {
      do {
        if (2 < *(int *)plVar12[1] - 0x19U) break;
        if ((int)plVar12[2] == 0) {
          if (3 < uVar22) goto switchD_1400055d0_caseD_2c;
          lVar32 = plVar12[1];
          uVar23 = (ulonglong)uVar22;
          uVar22 = uVar22 + 1;
          *(longlong *)(local_b8 + uVar23 * 0x20) = *plVar12;
          local_a8[uVar23 * 4 + -1] = lVar32;
          lVar32 = plVar12[2];
          lVar11 = plVar12[3];
          *(undefined1 **)(local_b8 + uVar23 * 0x20) = puVar30;
          puVar30 = local_b8 + uVar23 * 0x20;
          *(undefined1 **)(param_1 + 0x94) = puVar30;
          local_a8[uVar23 * 4] = lVar32;
          local_a8[uVar23 * 4 + 1] = lVar11;
          *(undefined4 *)(plVar12 + 2) = 1;
        }
        plVar12 = (longlong *)*plVar12;
      } while (plVar12 != (longlong *)0x0);
      puStack_b0 = param_3;
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),puVar30);
      *(longlong **)(param_1 + 0x94) = plVar16;
      if ((int)local_a8[0] != 0) {
        return;
      }
      if (1 < uVar22) {
        uVar23 = (ulonglong)(uVar22 - 1);
        puVar30 = local_b8 + uVar23 * 0x20;
        while( true ) {
          puVar18 = (undefined8 *)(puVar30 + 8);
          puVar30 = puVar30 + -0x20;
          FUN_140008db0((undefined1 *)param_1,0x11,(undefined4 *)*puVar18);
          if ((int)uVar23 == 1) break;
          uVar23 = (ulonglong)((int)uVar23 - 1);
        }
      }
    }
    FUN_140009d70(param_1,0x11,(longlong)param_3,*(longlong **)(param_1 + 0x94));
    return;
  case 0x2b:
  case 0x2d:
    local_b8 = *(undefined1 (*) [8])(param_1 + 0x94);
    puVar15 = *(uint **)(param_3 + 6);
    *(undefined1 **)(param_1 + 0x94) = local_b8;
    local_a8[1] = *(longlong *)(param_1 + 0x90);
    local_a8[0]._0_4_ = 0;
    puStack_b0 = param_3;
    FUN_140008d10(param_1,0x11,puVar15,param_4);
    if ((int)local_a8[0] == 0) {
      FUN_140008db0((undefined1 *)param_1,0x11,param_3);
    }
    *(undefined1 (*) [8])(param_1 + 0x94) = local_b8;
    return;
  default:
    goto switchD_1400055d0_caseD_2c;
  case 0x2e:
  case 0x2f:
    if (*(uint **)(param_3 + 4) != (uint *)0x0) {
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    }
    if (*(longlong *)(param_3 + 6) == 0) {
      return;
    }
    uVar23 = *(ulonglong *)(param_1 + 0x80);
    if (0xfd < uVar23) {
      *(undefined1 *)((longlong)param_1 + uVar23) = 0;
      (**(code **)(param_1 + 0x88))(param_1,uVar23,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      *(undefined8 *)(param_1 + 0x80) = 0;
    }
    FUN_140001c40((longlong)param_1,", ");
    iVar31 = *(int *)(param_1 + 0xa0);
    lVar32 = *(longlong *)(param_1 + 0x80);
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),param_4);
    if (*(int *)(param_1 + 0xa0) != iVar31) {
      return;
    }
    if (*(longlong *)(param_1 + 0x80) != lVar32) {
      return;
    }
    *(longlong *)(param_1 + 0x80) = *(longlong *)(param_1 + 0x80) + -2;
    return;
  case 0x30:
    pcVar29 = "template parameter object for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x31:
    puVar15 = *(uint **)(param_3 + 6);
    if (*(uint **)(param_3 + 4) != (uint *)0x0) {
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    }
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x7b;
    *(undefined1 *)(param_1 + 0x84) = 0x7b;
    FUN_140008d10(param_1,0x11,puVar15,param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x7d;
    *(undefined1 *)(param_1 + 0x84) = 0x7d;
    return;
  case 0x32:
    lVar32 = *(longlong *)(param_3 + 4);
    pcVar29 = "operator";
    lVar24 = (longlong)*(int *)(lVar32 + 0x10);
    lVar11 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar11 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar9 = 1;
        lVar11 = 0;
      }
      else {
        lVar9 = lVar11 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar9;
      *(char *)((longlong)param_1 + lVar11) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar11 = lVar9;
    } while (pcVar29 != "");
    pcVar29 = *(char **)(lVar32 + 8);
    if ((byte)(*pcVar29 + 0x9fU) < 0x1a) {
      FUN_140001b70((longlong)param_1,0x20);
      pcVar29 = *(char **)(lVar32 + 8);
    }
    if (pcVar29[lVar24 + -1] == ' ') {
      lVar24 = lVar24 + -1;
    }
    if (lVar24 == 0) {
      return;
    }
    pcVar25 = pcVar29 + lVar24;
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar25 != pcVar29);
    return;
  case 0x33:
    pcVar29 = "operator ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    goto switchD_1400055d0_caseD_7;
  case 0x35:
    pcVar29 = "operator ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    if (*(uint **)(param_1 + 0xb8) != (uint *)0x0) {
      local_b8 = *(undefined1 (*) [8])(param_1 + 0x90);
      *(undefined1 **)(param_1 + 0x90) = local_b8;
      puStack_b0 = *(uint **)(param_1 + 0xb8);
    }
    puVar15 = *(uint **)(param_3 + 4);
    if (*puVar15 != 4) {
      FUN_140008d10(param_1,0x11,puVar15,param_4);
      if (*(longlong *)(param_1 + 0xb8) == 0) {
        return;
      }
      *(undefined1 (*) [8])(param_1 + 0x90) = local_b8;
      return;
    }
    FUN_140008d10(param_1,0x11,*(uint **)(puVar15 + 4),param_4);
    if (*(longlong *)(param_1 + 0xb8) != 0) {
      *(undefined1 (*) [8])(param_1 + 0x90) = local_b8;
    }
    if (*(char *)(param_1 + 0x84) == '<') {
      FUN_140001b70((longlong)param_1,0x20);
    }
    FUN_140001b70((longlong)param_1,0x3c);
    FUN_140008d10(param_1,0x11,*(uint **)(*(longlong *)(param_3 + 4) + 0x18),param_4);
    if (*(char *)(param_1 + 0x84) == '>') {
      FUN_140001b70((longlong)param_1,0x20);
    }
    FUN_140001b70((longlong)param_1,0x3e);
    return;
  case 0x36:
    piVar13 = *(int **)(param_3 + 4);
LAB_140005f73:
    FUN_14000a040((longlong)param_1,0x11,piVar13);
    return;
  case 0x37:
    piVar13 = *(int **)(param_3 + 4);
    puVar15 = *(uint **)(param_3 + 6);
    if (*piVar13 == 0x32) {
      pbVar6 = (byte *)**(undefined8 **)(piVar13 + 4);
      bVar1 = *pbVar6;
      uVar22 = bVar1 - 0x61;
      if ((uVar22 == 0) && (uVar22 = pbVar6[1] - 100, uVar22 == 0)) {
        uVar22 = (uint)pbVar6[2];
      }
      if ((uVar22 == 0) && (*puVar15 == 3)) {
        if ((**(uint **)(puVar15 + 4) == 1) && (**(int **)(puVar15 + 6) == 0x29)) {
          puVar15 = *(uint **)(puVar15 + 4);
        }
      }
      else if (*puVar15 == 0x39) {
        FUN_14000a6c0((longlong)param_1,0x11,*(uint **)(puVar15 + 4));
        goto LAB_140005f73;
      }
      if (bVar1 == 0x73) {
        if ((pbVar6[1] == 0x5a) && (pbVar6[2] == 0)) {
          piVar13 = FUN_140001ce0((longlong)param_1,(int *)puVar15);
          uVar22 = FUN_140001960(piVar13);
LAB_14000800b:
          FUN_140001e70((longlong)param_1,uVar22,param_3,param_4);
          return;
        }
        if (((bVar1 == 0x73) && (pbVar6[1] == 0x50)) && (param_3 = (uint *)0x0, pbVar6[2] == 0)) {
          do {
            if ((*puVar15 != 0x2f) || (piVar13 = *(int **)(puVar15 + 4), piVar13 == (int *)0x0))
            break;
            if (*piVar13 == 0x4c) {
              piVar13 = FUN_140001ce0((longlong)param_1,*(int **)(piVar13 + 4));
              iVar31 = 0;
              for (; ((piVar13 != (int *)0x0 && (*piVar13 == 0x2f)) &&
                     (*(longlong *)(piVar13 + 4) != 0)); piVar13 = *(int **)(piVar13 + 6)) {
                iVar31 = iVar31 + 1;
              }
              uVar22 = (int)param_3 + iVar31;
            }
            else {
              uVar22 = (int)param_3 + 1;
            }
            param_3 = (uint *)(ulonglong)uVar22;
            puVar15 = *(uint **)(puVar15 + 6);
          } while (puVar15 != (uint *)0x0);
          uVar22 = (uint)param_3;
          goto LAB_14000800b;
        }
      }
      FUN_14000a040((longlong)param_1,0x11,piVar13);
      if (((*pbVar6 == 0x67) && (pbVar6[1] == 0x73)) && (pbVar6[2] == 0)) goto LAB_14000564c;
      if (((*pbVar6 == 0x73) && (pbVar6[1] == 0x74)) && (pbVar6[2] == 0)) {
        FUN_140001b70((longlong)param_1,0x28);
        FUN_140008d10(param_1,0x11,puVar15,param_4);
        uVar21 = 0x29;
        goto LAB_140005846;
      }
    }
    else if (*piVar13 == 0x34) {
      FUN_140001b70((longlong)param_1,0x28);
      FUN_140008d10(param_1,0x11,*(uint **)(piVar13 + 4),param_4);
      FUN_140001b70((longlong)param_1,0x29);
    }
    else {
      FUN_14000a040((longlong)param_1,0x11,piVar13);
    }
LAB_140005f4e:
    FUN_14000a6c0((longlong)param_1,0x11,puVar15);
    return;
  case 0x38:
    if (**(int **)(param_3 + 6) == 0x39) {
      pcVar29 = (char *)**(undefined8 **)(*(int **)(param_3 + 4) + 4);
      if ((pcVar29[1] == 'c') &&
         ((cVar27 = *pcVar29, (byte)(cVar27 + 0x8eU) < 2 || ((byte)(cVar27 + 0x9dU) < 2)))) {
        FUN_14000a040((longlong)param_1,0x11,*(int **)(param_3 + 4));
        FUN_140001b70((longlong)param_1,0x3c);
        FUN_140008d10(param_1,0x11,*(uint **)(*(longlong *)(param_3 + 6) + 0x10),param_4);
        FUN_140001c40((longlong)param_1,">(");
        FUN_140008d10(param_1,0x11,*(uint **)(*(longlong *)(param_3 + 6) + 0x18),param_4);
        uVar21 = 0x29;
      }
      else {
        uVar10 = FUN_14000a860((longlong)param_1,0x11,(longlong)param_3);
        if ((int)uVar10 != 0) {
          return;
        }
        uVar10 = FUN_14000abf0((longlong)param_1,0x11,param_3);
        if ((int)uVar10 != 0) {
          return;
        }
        piVar13 = *(int **)(param_3 + 4);
        if (((*piVar13 == 0x32) && (*(int *)(*(longlong *)(piVar13 + 4) + 0x10) == 1)) &&
           (**(char **)(*(longlong *)(piVar13 + 4) + 8) == '>')) {
          FUN_140001b70((longlong)param_1,0x28);
          piVar13 = *(int **)(param_3 + 4);
        }
        iVar31 = strcmp((char *)**(undefined8 **)(piVar13 + 4),"cl");
        puVar15 = *(uint **)(*(longlong *)(param_3 + 6) + 0x10);
        if ((iVar31 == 0) && (*puVar15 == 3)) {
          if (**(int **)(puVar15 + 6) != 0x29) {
            *(undefined4 *)(param_1 + 0x98) = 1;
          }
          FUN_14000a6c0((longlong)param_1,0x11,*(uint **)(puVar15 + 4));
        }
        else {
          FUN_14000a6c0((longlong)param_1,0x11,puVar15);
        }
        piVar13 = *(int **)(param_3 + 4);
        pcVar29 = (char *)**(undefined8 **)(piVar13 + 4);
        iVar31 = strcmp(pcVar29,"ix");
        if (iVar31 == 0) {
          FUN_140001b70((longlong)param_1,0x5b);
          FUN_140008d10(param_1,0x11,*(uint **)(*(longlong *)(param_3 + 6) + 0x18),param_4);
          FUN_140001b70((longlong)param_1,0x5d);
        }
        else {
          iVar31 = strcmp(pcVar29,"cl");
          if (iVar31 != 0) {
            FUN_14000a040((longlong)param_1,0x11,piVar13);
          }
          FUN_14000a6c0((longlong)param_1,0x11,*(uint **)(*(longlong *)(param_3 + 6) + 0x18));
        }
        if (**(int **)(param_3 + 4) != 0x32) {
          return;
        }
        lVar32 = *(longlong *)(*(int **)(param_3 + 4) + 4);
        if (*(int *)(lVar32 + 0x10) != 1) {
          return;
        }
        uVar21 = 0x29;
        if (**(char **)(lVar32 + 8) != '>') {
          return;
        }
      }
      goto LAB_140005846;
    }
    goto switchD_1400055d0_caseD_2c;
  case 0x3a:
    if ((**(int **)(param_3 + 6) == 0x3b) && (**(int **)(*(int **)(param_3 + 6) + 6) == 0x3c)) {
      uVar10 = FUN_14000a860((longlong)param_1,0x11,(longlong)param_3);
      if ((int)uVar10 != 0) {
        return;
      }
      uVar10 = FUN_14000abf0((longlong)param_1,0x11,param_3);
      if ((int)uVar10 != 0) {
        return;
      }
      piVar13 = *(int **)(param_3 + 4);
      puVar17 = *(uint **)(*(longlong *)(param_3 + 6) + 0x10);
      lVar32 = *(longlong *)(*(longlong *)(param_3 + 6) + 0x18);
      puVar4 = *(uint **)(lVar32 + 0x10);
      puVar15 = *(uint **)(lVar32 + 0x18);
      iVar31 = strcmp((char *)**(undefined8 **)(piVar13 + 4),"qu");
      if (iVar31 == 0) {
        FUN_14000a6c0((longlong)param_1,0x11,puVar17);
        FUN_14000a040((longlong)param_1,0x11,piVar13);
        FUN_14000a6c0((longlong)param_1,0x11,puVar4);
        FUN_140001c40((longlong)param_1," : ");
      }
      else {
        FUN_140001c40((longlong)param_1,"new ");
        if (*(longlong *)(puVar17 + 4) != 0) {
          FUN_14000a6c0((longlong)param_1,0x11,puVar17);
          FUN_140001b70((longlong)param_1,0x20);
        }
        FUN_140008d10(param_1,0x11,puVar4,param_4);
        if (puVar15 == (uint *)0x0) {
          return;
        }
      }
      goto LAB_140005f4e;
    }
switchD_1400055d0_caseD_2c:
    *(undefined4 *)(param_1 + 0x98) = 1;
    return;
  case 0x3d:
  case 0x3e:
    puVar15 = *(uint **)(param_3 + 4);
    if (*puVar15 != 0x27) {
      uVar19 = 0;
LAB_1400057b2:
      lVar32 = *(longlong *)(param_1 + 0x80);
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        puVar15 = *(uint **)(param_3 + 4);
        lVar32 = 0;
        lVar11 = 1;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = 0x28;
      *(undefined1 *)(param_1 + 0x84) = 0x28;
      FUN_140008d10(param_1,0x11,puVar15,param_4);
      lVar32 = *(longlong *)(param_1 + 0x80);
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = 0x29;
      *(undefined1 *)(param_1 + 0x84) = 0x29;
      if (*param_3 == 0x3e) {
        FUN_140001b70((longlong)param_1,0x2d);
      }
      if (uVar19 == 8) {
        FUN_140001b70((longlong)param_1,0x5b);
        FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),param_4);
        uVar21 = 0x5d;
        goto LAB_140005846;
      }
      goto switchD_1400055d0_caseD_7;
    }
    uVar19 = *(uint *)(*(longlong *)(puVar15 + 4) + 0x1c);
    if (6 < uVar19) {
      if ((((uVar19 == 7) && (piVar13 = *(int **)(param_3 + 6), *piVar13 == 0)) && (piVar13[6] == 1)
          ) && (uVar22 == 0x3d)) {
        if (**(char **)(piVar13 + 4) == '0') {
          pcVar29 = "false";
          goto LAB_140006be8;
        }
        if (**(char **)(piVar13 + 4) == '1') {
          pcVar29 = "true";
          goto LAB_140006be8;
        }
      }
      goto LAB_1400057b2;
    }
    if (uVar19 == 0) goto LAB_1400057b2;
    puVar17 = *(uint **)(param_3 + 6);
    param_4 = (longlong *)(ulonglong)*puVar17;
    if (*puVar17 != 0) goto LAB_1400057b2;
    if (uVar22 == 0x3e) {
      FUN_140001b70((longlong)param_1,0x2d);
      puVar17 = *(uint **)(param_3 + 6);
    }
    FUN_140008d10(param_1,0x11,puVar17,param_4);
    switch(uVar19) {
    case 2:
      uVar21 = 0x75;
      goto LAB_140005846;
    case 3:
      uVar21 = 0x6c;
LAB_140005846:
      FUN_140001b70((longlong)param_1,uVar21);
      return;
    case 4:
      pcVar29 = "ul";
      break;
    case 5:
      pcVar29 = "ll";
      break;
    case 6:
      pcVar29 = "ull";
      break;
    default:
      goto switchD_140008ae9_default;
    }
    goto LAB_140006be8;
  case 0x3f:
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x28;
    *(undefined1 *)(param_1 + 0x84) = 0x28;
    puVar15 = *(uint **)(param_3 + 6);
    goto LAB_140006ed6;
  case 0x40:
    pcVar29 = "java resource ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x41:
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    goto switchD_1400055d0_caseD_7;
  case 0x42:
    cVar27 = (char)param_3[4];
    goto LAB_140007302;
  case 0x43:
    pFVar28 = (FILE *)local_b8;
    FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)param_3[4],param_4);
    sVar14 = strlen((char *)pFVar28);
    if (sVar14 == 0) {
      return;
    }
    ppcVar7 = &pFVar28->_ptr;
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *(undefined1 *)&pFVar28->_ptr;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while ((FILE *)((longlong)ppcVar7 + sVar14) != pFVar28);
    return;
  case 0x44:
    pcVar29 = "decltype (";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    puVar15 = *(uint **)(param_3 + 4);
LAB_140006ed6:
    FUN_140008d10(param_1,0x11,puVar15,param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x29;
    *(undefined1 *)(param_1 + 0x84) = 0x29;
    return;
  case 0x45:
    pcVar29 = "global constructors keyed to ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x46:
    pcVar29 = "global destructors keyed to ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x47:
    puVar30 = &DAT_140024ea6;
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != &DAT_140024ead);
    local_c8 = *(longlong *)(param_1 + 0x90);
    puVar15 = *(uint **)(param_3 + 4);
    puStack_c0 = (uint *)0x0;
    uVar2 = *(undefined4 *)(param_1 + 0x9c);
    *(undefined4 *)(param_1 + 0x9c) = 0;
    *(longlong **)(param_1 + 0x90) = &local_c8;
    iVar31 = 1;
    if ((puVar15 != (uint *)0x0) && (*puVar15 == 0x57)) {
      puStack_c0 = puVar15;
      FUN_140001b70((longlong)param_1,0x3c);
      for (puVar17 = *(uint **)(puVar15 + 4); puVar17 != (uint *)0x0;
          puVar17 = *(uint **)(puVar17 + 6)) {
        iVar31 = *(int *)(param_1 + 0x9c);
        *(int *)(param_1 + 0x9c) = iVar31 + 1;
        if (iVar31 != 0) {
          FUN_140001c40((longlong)param_1,", ");
        }
        FUN_140008d10(param_1,0x11,puVar17,param_4);
        lVar32 = *(longlong *)(param_1 + 0x80);
        if (lVar32 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar11 = 1;
          lVar32 = 0;
        }
        else {
          lVar11 = lVar32 + 1;
        }
        *(longlong *)(param_1 + 0x80) = lVar11;
        *(undefined1 *)((longlong)param_1 + lVar32) = 0x20;
        *(undefined1 *)(param_1 + 0x84) = 0x20;
        uVar22 = *puVar17;
        if (uVar22 == 0x5b) {
          puVar17 = *(uint **)(puVar17 + 4);
          uVar22 = *puVar17;
        }
        FUN_140001f20((longlong)param_1,uVar22,*(int *)(param_1 + 0x9c) - 1,param_4);
      }
      FUN_140001b70((longlong)param_1,0x3e);
      puVar15 = *(uint **)(puVar15 + 6);
      iVar31 = *(int *)(param_1 + 0x9c) + 1;
      lVar11 = *(longlong *)(param_1 + 0x80);
    }
    *(int *)(param_1 + 0x9c) = iVar31;
    if (lVar11 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar32 = 1;
      lVar11 = 0;
    }
    else {
      lVar32 = lVar11 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar32;
    *(undefined1 *)((longlong)param_1 + lVar11) = 0x28;
    puVar30 = &DAT_140024eae;
    *(undefined1 *)(param_1 + 0x84) = 0x28;
    FUN_140008d10(param_1,0x11,puVar15,param_4);
    *(undefined4 *)(param_1 + 0x9c) = uVar2;
    *(longlong *)(param_1 + 0x90) = local_c8;
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != &DAT_140024eb0);
    pFVar28 = (FILE *)local_b8;
    FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)(param_3[6] + 1),param_4);
    sVar14 = strlen((char *)pFVar28);
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (sVar14 != 0) {
      ppcVar7 = &pFVar28->_ptr;
      lVar11 = lVar32;
      do {
        uVar21 = *(undefined1 *)&pFVar28->_ptr;
        if (lVar11 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar32 = 1;
          lVar11 = 0;
        }
        else {
          lVar32 = lVar11 + 1;
        }
        pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
        *(longlong *)(param_1 + 0x80) = lVar32;
        *(undefined1 *)((longlong)param_1 + lVar11) = uVar21;
        *(undefined1 *)(param_1 + 0x84) = uVar21;
        lVar11 = lVar32;
      } while ((FILE *)((longlong)ppcVar7 + sVar14) != pFVar28);
    }
    goto LAB_140007778;
  case 0x49:
    pcVar29 = "{unnamed type#";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    pFVar28 = (FILE *)local_b8;
    FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)(param_3[4] + 1),param_4);
    sVar14 = strlen((char *)pFVar28);
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (sVar14 != 0) {
      ppcVar7 = &pFVar28->_ptr;
      lVar11 = lVar32;
      do {
        uVar21 = *(undefined1 *)&pFVar28->_ptr;
        if (lVar11 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar32 = 1;
          lVar11 = 0;
        }
        else {
          lVar32 = lVar11 + 1;
        }
        pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
        *(longlong *)(param_1 + 0x80) = lVar32;
        *(undefined1 *)((longlong)param_1 + lVar11) = uVar21;
        *(undefined1 *)(param_1 + 0x84) = uVar21;
        lVar11 = lVar32;
      } while (pFVar28 != (FILE *)((longlong)ppcVar7 + sVar14));
    }
LAB_140007778:
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x7d;
    *(undefined1 *)(param_1 + 0x84) = 0x7d;
    return;
  case 0x4a:
    pcVar29 = "transaction clone for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x4b:
    pcVar29 = "non-transaction clone for ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x4c:
    puVar15 = *(uint **)(param_3 + 4);
    if (*(int *)(param_1 + 0x9c) == 0) {
      iVar31 = 0;
      piVar13 = FUN_140001ce0((longlong)param_1,(int *)puVar15);
      if (piVar13 != (int *)0x0) {
        while ((*piVar13 == 0x2f && (*(longlong *)(piVar13 + 4) != 0))) {
          piVar13 = *(int **)(piVar13 + 6);
          iVar31 = iVar31 + 1;
          if (piVar13 == (int *)0x0) {
LAB_140007152:
            iVar35 = 0;
            while( true ) {
              *(int *)(param_1 + 0x9e) = iVar35;
              iVar35 = iVar35 + 1;
              FUN_140008d10(param_1,0x11,puVar15,param_4);
              if (iVar35 == iVar31) break;
              puVar30 = &DAT_140024c51;
              lVar32 = *(longlong *)(param_1 + 0x80);
              do {
                uVar21 = *puVar30;
                if (lVar32 == 0xff) {
                  *(undefined1 *)((longlong)param_1 + 0xff) = 0;
                  (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
                  *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
                  lVar11 = 1;
                  lVar32 = 0;
                }
                else {
                  lVar11 = lVar32 + 1;
                }
                puVar30 = puVar30 + 1;
                *(longlong *)(param_1 + 0x80) = lVar11;
                *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
                *(undefined1 *)(param_1 + 0x84) = uVar21;
                lVar32 = lVar11;
              } while (puVar30 != &DAT_140024c53);
            }
            return;
          }
        }
        if (iVar31 == 0) {
          return;
        }
        goto LAB_140007152;
      }
    }
    FUN_14000a6c0((longlong)param_1,0x11,puVar15);
    pcVar29 = "...";
LAB_140006be8:
    FUN_140001c40((longlong)param_1,pcVar29);
    return;
  case 0x4d:
    puVar30 = &DAT_140024c4b;
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != &DAT_140024c50);
    goto LAB_1400075f8;
  case 0x4f:
    pcVar29 = " [clone ";
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
LAB_1400075f8:
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
LAB_140007610:
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x5d;
    *(undefined1 *)(param_1 + 0x84) = 0x5d;
    return;
  case 0x52:
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x5b;
    *(undefined1 *)(param_1 + 0x84) = 0x5b;
    while( true ) {
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
      param_3 = *(uint **)(param_3 + 6);
      lVar32 = *(longlong *)(param_1 + 0x80);
      if (param_3 == (uint *)0x0) break;
      puVar30 = &DAT_140024c51;
      do {
        uVar21 = *puVar30;
        if (lVar32 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar11 = 1;
          lVar32 = 0;
        }
        else {
          lVar11 = lVar32 + 1;
        }
        puVar30 = puVar30 + 1;
        *(longlong *)(param_1 + 0x80) = lVar11;
        *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
        *(undefined1 *)(param_1 + 0x84) = uVar21;
        lVar32 = lVar11;
      } while (puVar30 != &DAT_140024c53);
    }
    goto LAB_140007610;
  case 0x53:
  case 0x54:
    if (*(uint **)(param_3 + 4) == (uint *)0x0) {
      if (uVar22 == 0x54) goto LAB_140007f3e;
    }
    else {
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
      if (*param_3 == 0x54) {
LAB_140007f3e:
        uVar21 = 0x3a;
      }
      else {
        if (*(longlong *)(param_3 + 4) == 0) goto switchD_1400055d0_caseD_7;
        uVar21 = 0x2e;
      }
      lVar32 = *(longlong *)(param_1 + 0x80);
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
    }
switchD_1400055d0_caseD_7:
    puVar15 = *(uint **)(param_3 + 6);
    goto LAB_14000564c;
  case 0x55:
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x40;
    *(undefined1 *)(param_1 + 0x84) = 0x40;
    puVar15 = *(uint **)(param_3 + 6);
    goto LAB_14000564c;
  case 0x56:
    pcVar29 = "initializer for module ";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    break;
  case 0x57:
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    iVar31 = 0;
    *(undefined1 *)((longlong)param_1 + lVar32) = 0x3c;
    *(undefined1 *)(param_1 + 0x84) = 0x3c;
    for (puVar15 = *(uint **)(param_3 + 4); puVar15 != (uint *)0x0;
        puVar15 = *(uint **)(puVar15 + 6)) {
      if (iVar31 != 0) {
        puVar30 = &DAT_140024c51;
        lVar32 = *(longlong *)(param_1 + 0x80);
        do {
          uVar21 = *puVar30;
          if (lVar32 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar32 = 0;
          }
          else {
            lVar11 = lVar32 + 1;
          }
          puVar30 = puVar30 + 1;
          *(longlong *)(param_1 + 0x80) = lVar11;
          *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
          *(undefined1 *)(param_1 + 0x84) = uVar21;
          lVar32 = lVar11;
        } while (puVar30 != &DAT_140024c53);
      }
      iVar31 = iVar31 + 1;
      FUN_140008d10(param_1,0x11,puVar15,param_4);
    }
    lVar11 = *(longlong *)(param_1 + 0x80);
    lVar32 = lVar11 + 1;
    if (lVar11 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar32 = 1;
      lVar11 = 0;
    }
    *(longlong *)(param_1 + 0x80) = lVar32;
    *(undefined1 *)((longlong)param_1 + lVar11) = 0x3e;
    *(undefined1 *)(param_1 + 0x84) = 0x3e;
    return;
  case 0x58:
    pcVar29 = "typename";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    return;
  case 0x5a:
    pcVar29 = "template";
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    pcVar29 = " class";
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      cVar27 = *pcVar29;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      pcVar29 = pcVar29 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(char *)((longlong)param_1 + lVar32) = cVar27;
      *(char *)(param_1 + 0x84) = cVar27;
      lVar32 = lVar11;
    } while (pcVar29 != "");
    return;
  case 0x5b:
    puVar30 = &DAT_140024e5b;
    FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 4),param_4);
    lVar32 = *(longlong *)(param_1 + 0x80);
    do {
      uVar21 = *puVar30;
      if (lVar32 == 0xff) {
        *(undefined1 *)((longlong)param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
        *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
        lVar11 = 1;
        lVar32 = 0;
      }
      else {
        lVar11 = lVar32 + 1;
      }
      puVar30 = puVar30 + 1;
      *(longlong *)(param_1 + 0x80) = lVar11;
      *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
      *(undefined1 *)(param_1 + 0x84) = uVar21;
      lVar32 = lVar11;
    } while (puVar30 != &DAT_140024e5e);
    return;
  case 0x5c:
    lVar32 = (longlong)*(int *)(*(undefined8 **)(param_3 + 4) + 1);
    puVar30 = (undefined1 *)**(undefined8 **)(param_3 + 4);
    if (lVar32 != 0) {
      puVar33 = puVar30 + lVar32;
      lVar32 = *(longlong *)(param_1 + 0x80);
      do {
        uVar21 = *puVar30;
        if (lVar32 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar11 = 1;
          lVar32 = 0;
        }
        else {
          lVar11 = lVar32 + 1;
        }
        puVar30 = puVar30 + 1;
        *(longlong *)(param_1 + 0x80) = lVar11;
        *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
        *(undefined1 *)(param_1 + 0x84) = uVar21;
        lVar32 = lVar11;
      } while (puVar30 != puVar33);
    }
    pFVar28 = (FILE *)local_b8;
    FUN_140001aa0(pFVar28,&DAT_14002492c,(ulonglong)(uint)(int)(short)param_3[6],param_4);
    sVar14 = strlen((char *)pFVar28);
    if (sVar14 != 0) {
      ppcVar7 = &pFVar28->_ptr;
      lVar32 = *(longlong *)(param_1 + 0x80);
      do {
        uVar21 = *(undefined1 *)&pFVar28->_ptr;
        if (lVar32 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar11 = 1;
          lVar32 = 0;
        }
        else {
          lVar11 = lVar32 + 1;
        }
        pFVar28 = (FILE *)((longlong)&pFVar28->_ptr + 1);
        *(longlong *)(param_1 + 0x80) = lVar11;
        *(undefined1 *)((longlong)param_1 + lVar32) = uVar21;
        *(undefined1 *)(param_1 + 0x84) = uVar21;
        lVar32 = lVar11;
      } while ((FILE *)((longlong)ppcVar7 + sVar14) != pFVar28);
    }
    cVar27 = *(char *)((longlong)param_3 + 0x1a);
    if (cVar27 == '\0') {
      return;
    }
LAB_140007302:
    lVar32 = *(longlong *)(param_1 + 0x80);
    if (lVar32 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar11 = 1;
      lVar32 = 0;
    }
    else {
      lVar11 = lVar32 + 1;
    }
    *(longlong *)(param_1 + 0x80) = lVar11;
    *(char *)((longlong)param_1 + lVar32) = cVar27;
    *(char *)(param_1 + 0x84) = cVar27;
switchD_140008ae9_default:
    return;
  }
switchD_1400055d0_caseD_28:
  puVar15 = *(uint **)(param_3 + 4);
  param_4 = plVar16;
LAB_14000564c:
  FUN_140008d10(param_1,0x11,puVar15,param_4);
  return;
joined_r0x000140008757:
  if (puVar26 == (undefined8 *)0x0) goto LAB_140008a38;
  if (((uint *)*puVar26 == puVar17) ||
     (((uint *)*puVar26 == param_3 && (*(undefined8 **)(param_1 + 0xa4) != puVar26))))
  goto LAB_14000877f;
  puVar26 = (undefined8 *)puVar26[1];
  goto joined_r0x000140008757;
LAB_140008a38:
  unaff_RDI = *(undefined8 *)(param_1 + 0x90);
  *(undefined8 *)(param_1 + 0x90) = puVar18[1];
  puVar17 = (uint *)FUN_140001be0((longlong)param_1,(longlong)puVar17);
  if (puVar17 == (uint *)0x0) {
LAB_140008cf0:
    *(undefined8 *)(param_1 + 0x90) = unaff_RDI;
    goto switchD_1400055d0_caseD_2c;
  }
  iVar31 = 1;
LAB_140008796:
  uVar19 = *puVar17;
  if (uVar19 == 0x2f) {
    if (-1 < *(int *)(param_1 + 0x9e)) {
      iVar35 = iVar31;
      puVar17 = (uint *)FUN_140001990((int *)puVar17,*(int *)(param_1 + 0x9e));
      if (puVar17 == (uint *)0x0) {
        if (iVar35 == 0) goto switchD_1400055d0_caseD_2c;
        goto LAB_140008cf0;
      }
      uVar19 = *puVar17;
      goto LAB_1400059a9;
    }
    plVar16 = *(longlong **)(param_1 + 0x94);
    if (uVar22 != 0x2f) goto LAB_1400059cb;
LAB_140007df4:
    puVar15 = *(uint **)(puVar17 + 4);
    param_3 = puVar17;
LAB_1400059cb:
    *(undefined1 **)(param_1 + 0x94) = local_b8;
    local_a8[1] = *(longlong *)(param_1 + 0x90);
    local_b8 = (undefined1  [8])plVar16;
    puStack_b0 = param_3;
    goto LAB_1400056d8;
  }
LAB_1400059a9:
  plVar16 = *(longlong **)(param_1 + 0x94);
  if ((uVar22 == uVar19) || (uVar19 == 0x23)) goto LAB_140007df4;
  if (uVar19 != 0x24) goto LAB_1400059cb;
  puVar15 = *(uint **)(puVar17 + 4);
  *(undefined1 **)(param_1 + 0x94) = local_b8;
  local_a8[1] = *(longlong *)(param_1 + 0x90);
  param_4 = plVar16;
  local_b8 = (undefined1  [8])plVar16;
  puStack_b0 = param_3;
  if (puVar15 != (uint *)0x0) goto LAB_1400056d8;
  goto LAB_1400056cf;
  while( true ) {
    lVar11 = *plVar16;
    lVar24 = plVar16[1];
    *(longlong **)(param_1 + 0x94) = plVar12;
    uVar34 = uVar34 + 1;
    *plVar12 = lVar11;
    plVar12[1] = lVar24;
    lVar11 = plVar16[3];
    plVar12[2] = plVar16[2];
    plVar12[3] = lVar11;
    plVar16[1] = (longlong)puVar15;
    *(undefined4 *)(plVar16 + 2) = 0;
    plVar16[3] = lVar32;
    plVar16[4] = (longlong)plVar16;
    puVar15 = *(uint **)(puVar15 + 4);
    plVar16 = plVar16 + 4;
    plVar12 = plVar12 + 4;
    if (puVar15 == (uint *)0x0) break;
LAB_140008430:
    uVar19 = *puVar15;
    uVar23 = (ulonglong)(uVar19 - 0x1c);
    if ((0x35 < uVar19 - 0x1c) || ((0x3400000000001fU >> (uVar23 & 0x3f) & 1) == 0)) {
LAB_140007cf2:
      if (uVar19 == 4) {
        *(longlong **)(param_1 + 0x90) = &local_c8;
        local_c8 = lVar32;
        puStack_c0 = puVar15;
      }
      FUN_140008d10(param_1,0x11,*(uint **)(param_3 + 6),uVar23);
      if (*puVar15 == 4) {
        *(longlong *)(param_1 + 0x90) = local_c8;
      }
      iVar31 = (int)local_a8[(ulonglong)(uVar34 - 1) * 4];
      plVar16 = (longlong *)((longlong)local_b8 + (ulonglong)(uVar34 - 1) * 4 * 8);
      while( true ) {
        if (iVar31 == 0) {
          lVar32 = *(longlong *)(param_1 + 0x80);
          if (lVar32 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar32 = 0;
          }
          else {
            lVar11 = lVar32 + 1;
          }
          *(longlong *)(param_1 + 0x80) = lVar11;
          puVar5 = (undefined4 *)plVar16[1];
          *(undefined1 *)((longlong)param_1 + lVar32) = 0x20;
          *(undefined1 *)(param_1 + 0x84) = 0x20;
          FUN_140008db0((undefined1 *)param_1,0x11,puVar5);
        }
        if (plVar16 == (longlong *)local_b8) break;
        iVar31 = (int)plVar16[-2];
        plVar16 = plVar16 + -4;
      }
      *(undefined8 *)(param_1 + 0x94) = uVar10;
      return;
    }
    if (uVar34 == 4) break;
  }
  goto switchD_1400055d0_caseD_2c;
}


// Function: FUN_140008d10

void FUN_140008d10(undefined2 *param_1,undefined8 param_2,uint *param_3,undefined8 param_4)

{
  int iVar1;
  uint *local_28;
  undefined8 uStack_20;
  
  if (((param_3 != (uint *)0x0) && ((int)param_3[1] < 2)) &&
     (iVar1 = *(int *)(param_1 + 0x9a), iVar1 < 0x401)) {
    param_3[1] = param_3[1] + 1;
    uStack_20 = *(undefined8 *)(param_1 + 0xa4);
    *(int *)(param_1 + 0x9a) = iVar1 + 1;
    *(uint ***)(param_1 + 0xa4) = &local_28;
    local_28 = param_3;
    FUN_140005590(param_1,0x11,param_3,param_4);
    *(undefined8 *)(param_1 + 0xa4) = uStack_20;
    param_3[1] = param_3[1] - 1;
    *(int *)(param_1 + 0x9a) = *(int *)(param_1 + 0x9a) + -1;
    return;
  }
  *(undefined4 *)(param_1 + 0x98) = 1;
  return;
}


// Function: FUN_140008db0

void FUN_140008db0(undefined1 *param_1,undefined8 param_2,undefined4 *param_3)

{
  char cVar1;
  undefined1 uVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 *puVar5;
  char *pcVar6;
  uint *puVar7;
  undefined8 in_R9;
  
  switch(*param_3) {
  case 3:
    param_3 = *(undefined4 **)(param_3 + 4);
    goto LAB_140008de3;
  default:
    goto LAB_140008de3;
  case 0x19:
  case 0x1c:
    pcVar6 = " restrict";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    break;
  case 0x1a:
  case 0x1d:
    pcVar6 = " volatile";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    break;
  case 0x1b:
  case 0x1e:
    pcVar6 = " const";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    break;
  case 0x1f:
    lVar3 = *(longlong *)(param_1 + 0x100);
    if (lVar3 != 0xff) {
      lVar4 = lVar3 + 1;
      *(longlong *)(param_1 + 0x100) = lVar4;
      param_1[lVar3] = 0x20;
      param_1[0x108] = 0x20;
      goto LAB_14000908f;
    }
    param_1[0xff] = 0;
    (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
    *param_1 = 0x20;
    lVar4 = 1;
    *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
LAB_14000909b:
    lVar3 = lVar4 + 1;
    goto LAB_14000909f;
  case 0x20:
    lVar3 = *(longlong *)(param_1 + 0x100);
    if (lVar3 == 0xff) {
      param_1[0xff] = 0;
      (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
      *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
      lVar4 = 1;
      lVar3 = 0;
    }
    else {
      lVar4 = lVar3 + 1;
    }
    *(longlong *)(param_1 + 0x100) = lVar4;
    param_1[lVar3] = 0x20;
    param_1[0x108] = 0x20;
    goto LAB_1400090c7;
  case 0x21:
    lVar4 = *(longlong *)(param_1 + 0x100);
    if (lVar4 == 0xff) {
      param_1[0xff] = 0;
      (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
      *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
      lVar3 = 1;
      lVar4 = 0;
    }
    else {
      lVar3 = lVar4 + 1;
    }
    *(longlong *)(param_1 + 0x100) = lVar3;
    param_1[lVar4] = 0x20;
    param_1[0x108] = 0x20;
    param_3 = *(undefined4 **)(param_3 + 6);
LAB_140008de3:
    FUN_140008d10((undefined2 *)param_1,0x11,param_3,in_R9);
    return;
  case 0x22:
    lVar4 = *(longlong *)(param_1 + 0x100);
    if (lVar4 == 0xff) {
      param_1[0xff] = 0;
      (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
      *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
      lVar3 = 1;
      lVar4 = 0;
    }
    else {
      lVar3 = lVar4 + 1;
    }
    *(longlong *)(param_1 + 0x100) = lVar3;
    param_1[lVar4] = 0x2a;
    param_1[0x108] = 0x2a;
    break;
  case 0x23:
    lVar4 = *(longlong *)(param_1 + 0x100);
LAB_14000908f:
    if (lVar4 != 0xff) goto LAB_14000909b;
    param_1[0xff] = 0;
    (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
    *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
    lVar3 = 1;
    lVar4 = 0;
LAB_14000909f:
    *(longlong *)(param_1 + 0x100) = lVar3;
    param_1[lVar4] = 0x26;
    param_1[0x108] = 0x26;
    break;
  case 0x24:
    lVar4 = *(longlong *)(param_1 + 0x100);
LAB_1400090c7:
    puVar5 = &DAT_1400250aa;
    do {
      uVar2 = *puVar5;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      puVar5 = puVar5 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = uVar2;
      param_1[0x108] = uVar2;
      lVar4 = lVar3;
    } while (puVar5 != &DAT_1400250ac);
    break;
  case 0x25:
    pcVar6 = " _Complex";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    break;
  case 0x26:
    pcVar6 = " _Imaginary";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    break;
  case 0x2b:
    if (param_1[0x108] != '(') {
      lVar4 = *(longlong *)(param_1 + 0x100);
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = 0x20;
      param_1[0x108] = 0x20;
    }
    puVar5 = &DAT_1400250c3;
    FUN_140008d10((undefined2 *)param_1,0x11,*(uint **)(param_3 + 4),in_R9);
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      uVar2 = *puVar5;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      puVar5 = puVar5 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = uVar2;
      param_1[0x108] = uVar2;
      lVar4 = lVar3;
    } while (puVar5 != &DAT_1400250c6);
    break;
  case 0x2d:
    pcVar6 = " __vector(";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    puVar7 = *(uint **)(param_3 + 4);
    goto LAB_140009464;
  case 0x4e:
    pcVar6 = " transaction_safe";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    break;
  case 0x50:
    pcVar6 = " noexcept";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
    goto LAB_140009428;
  case 0x51:
    pcVar6 = " throw";
    lVar4 = *(longlong *)(param_1 + 0x100);
    do {
      cVar1 = *pcVar6;
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      pcVar6 = pcVar6 + 1;
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = cVar1;
      param_1[0x108] = cVar1;
      lVar4 = lVar3;
    } while (pcVar6 != "");
LAB_140009428:
    puVar7 = *(uint **)(param_3 + 6);
    if (puVar7 != (uint *)0x0) {
      if (lVar3 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        puVar7 = *(uint **)(param_3 + 6);
        lVar3 = 0;
        lVar4 = 1;
      }
      else {
        lVar4 = lVar3 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar4;
      param_1[lVar3] = 0x28;
      param_1[0x108] = 0x28;
LAB_140009464:
      FUN_140008d10((undefined2 *)param_1,0x11,puVar7,in_R9);
      lVar4 = *(longlong *)(param_1 + 0x100);
      if (lVar4 == 0xff) {
        param_1[0xff] = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar4 = 0;
      }
      else {
        lVar3 = lVar4 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar3;
      param_1[lVar4] = 0x29;
      param_1[0x108] = 0x29;
      return;
    }
  }
  return;
}


// Function: FUN_1400096a0

void FUN_1400096a0(undefined2 *param_1,undefined8 param_2,longlong param_3,undefined8 *param_4)

{
  undefined8 *puVar1;
  longlong lVar2;
  byte bVar3;
  ulonglong uVar4;
  longlong lVar5;
  undefined8 uVar6;
  uint *puVar7;
  undefined8 uVar8;
  
  for (puVar1 = param_4; (puVar1 != (undefined8 *)0x0 && (*(int *)(puVar1 + 2) == 0));
      puVar1 = (undefined8 *)*puVar1) {
    if (*(uint *)puVar1[1] < 0x2c) {
      uVar4 = 1L << ((byte)*(uint *)puVar1[1] & 0x3f);
      if ((uVar4 & 0x8620e000000) != 0) {
        bVar3 = *(byte *)(param_1 + 0x84);
LAB_1400098c7:
        lVar2 = *(longlong *)(param_1 + 0x80);
        if (bVar3 == 0x20) {
joined_r0x000140009902:
          if (lVar2 != 0xff) goto LAB_140009730;
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar5 = 1;
          lVar2 = 0;
        }
        else {
          if (lVar2 != 0xff) {
            *(longlong *)(param_1 + 0x80) = lVar2 + 1;
            *(undefined1 *)((longlong)param_1 + lVar2) = 0x20;
            *(undefined1 *)(param_1 + 0x84) = 0x20;
            lVar2 = lVar2 + 1;
            goto joined_r0x000140009902;
          }
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(undefined1 *)param_1 = 0x20;
          lVar2 = 1;
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
LAB_140009730:
          lVar5 = lVar2 + 1;
        }
        *(longlong *)(param_1 + 0x80) = lVar5;
        uVar8 = 0;
        *(undefined1 *)((longlong)param_1 + lVar2) = 0x28;
        uVar6 = *(undefined8 *)(param_1 + 0x94);
        *(undefined1 *)(param_1 + 0x84) = 0x28;
        *(undefined8 *)(param_1 + 0x94) = 0;
        FUN_1400099d0(param_1,0x11,param_4,0);
        lVar2 = *(longlong *)(param_1 + 0x80);
        if (lVar2 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(undefined1 *)param_1 = 0x29;
          lVar5 = 1;
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          goto LAB_1400097a1;
        }
        lVar5 = lVar2 + 1;
        *(longlong *)(param_1 + 0x80) = lVar5;
        *(undefined1 *)((longlong)param_1 + lVar2) = 0x29;
        *(undefined1 *)(param_1 + 0x84) = 0x29;
        goto joined_r0x000140009863;
      }
      if ((uVar4 & 0x1c00000000) != 0) {
        bVar3 = *(byte *)(param_1 + 0x84);
        if ((bVar3 & 0xfd) != 0x28) goto LAB_1400098c7;
        lVar2 = *(longlong *)(param_1 + 0x80);
        goto joined_r0x000140009902;
      }
    }
  }
  uVar6 = *(undefined8 *)(param_1 + 0x94);
  uVar8 = 0;
  *(undefined8 *)(param_1 + 0x94) = 0;
  FUN_1400099d0(param_1,0x11,param_4,0);
  lVar5 = *(longlong *)(param_1 + 0x80);
joined_r0x000140009863:
  if (lVar5 == 0xff) {
    *(undefined1 *)((longlong)param_1 + 0xff) = 0;
    (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
    *(undefined1 *)param_1 = 0x28;
    *(undefined1 *)(param_1 + 0x84) = 0x28;
    puVar7 = *(uint **)(param_3 + 0x18);
    *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
    *(undefined8 *)(param_1 + 0x80) = 1;
    if (puVar7 != (uint *)0x0) {
LAB_1400097c0:
      FUN_140008d10(param_1,0x11,puVar7,uVar8);
      lVar2 = *(longlong *)(param_1 + 0x80);
      goto LAB_1400097d4;
    }
    lVar2 = 1;
  }
  else {
LAB_1400097a1:
    lVar2 = lVar5 + 1;
    *(longlong *)(param_1 + 0x80) = lVar2;
    *(undefined1 *)((longlong)param_1 + lVar5) = 0x28;
    *(undefined1 *)(param_1 + 0x84) = 0x28;
    puVar7 = *(uint **)(param_3 + 0x18);
    if (puVar7 != (uint *)0x0) goto LAB_1400097c0;
LAB_1400097d4:
    if (lVar2 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar5 = 1;
      lVar2 = 0;
      goto LAB_1400097e4;
    }
  }
  lVar5 = lVar2 + 1;
LAB_1400097e4:
  *(longlong *)(param_1 + 0x80) = lVar5;
  *(undefined1 *)((longlong)param_1 + lVar2) = 0x29;
  *(undefined1 *)(param_1 + 0x84) = 0x29;
  FUN_1400099d0(param_1,0x11,param_4,1);
  *(undefined8 *)(param_1 + 0x94) = uVar6;
  return;
}


// Function: FUN_1400099d0

void FUN_1400099d0(undefined2 *param_1,undefined8 param_2,undefined8 *param_3,undefined8 param_4)

{
  undefined1 uVar1;
  char cVar2;
  int iVar3;
  uint uVar4;
  int *piVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  uint *puVar8;
  char **ppcVar9;
  longlong lVar10;
  longlong lVar11;
  size_t sVar12;
  char *pcVar13;
  FILE *_Str;
  undefined1 *puVar14;
  undefined8 uVar15;
  undefined1 local_58 [40];
  
  uVar15 = param_4;
  do {
    while( true ) {
      if ((param_3 == (undefined8 *)0x0) || (*(int *)(param_1 + 0x98) != 0)) {
        return;
      }
      if (*(int *)(param_3 + 2) == 0) break;
LAB_140009a18:
      param_3 = (undefined8 *)*param_3;
    }
    piVar5 = (int *)param_3[1];
    iVar3 = *piVar5;
    if ((int)param_4 == 0) {
      if (iVar3 - 0x1cU < 0x36) {
        if ((0x3400000000001fU >> ((ulonglong)(iVar3 - 0x1cU) & 0x3f) & 1) != 0) goto LAB_140009a18;
        goto LAB_140009a3c;
      }
      *(undefined4 *)(param_3 + 2) = 1;
      uVar6 = *(undefined8 *)(param_1 + 0x90);
      *(undefined8 *)(param_1 + 0x90) = param_3[3];
    }
    else {
LAB_140009a3c:
      *(undefined4 *)(param_3 + 2) = 1;
      uVar6 = *(undefined8 *)(param_1 + 0x90);
      *(undefined8 *)(param_1 + 0x90) = param_3[3];
      if (iVar3 == 0x29) {
        FUN_1400096a0(param_1,0x11,(longlong)piVar5,(undefined8 *)*param_3);
        *(undefined8 *)(param_1 + 0x90) = uVar6;
        return;
      }
      if (iVar3 == 0x2a) {
        FUN_140009d70(param_1,0x11,(longlong)piVar5,(longlong *)*param_3);
        *(undefined8 *)(param_1 + 0x90) = uVar6;
        return;
      }
    }
    if (iVar3 == 2) {
      uVar7 = *(undefined8 *)(param_1 + 0x94);
      puVar8 = *(uint **)(piVar5 + 4);
      *(undefined8 *)(param_1 + 0x94) = 0;
      FUN_140008d10(param_1,0x11,puVar8,uVar15);
      *(undefined8 *)(param_1 + 0x94) = uVar7;
      puVar14 = &DAT_140024c54;
      lVar11 = *(longlong *)(param_1 + 0x80);
      do {
        uVar1 = *puVar14;
        if (lVar11 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar10 = 1;
          lVar11 = 0;
        }
        else {
          lVar10 = lVar11 + 1;
        }
        puVar14 = puVar14 + 1;
        *(longlong *)(param_1 + 0x80) = lVar10;
        *(undefined1 *)((longlong)param_1 + lVar11) = uVar1;
        *(undefined1 *)(param_1 + 0x84) = uVar1;
        lVar11 = lVar10;
      } while (puVar14 != &DAT_140024c56);
      puVar8 = *(uint **)(param_3[1] + 0x18);
      uVar4 = *puVar8;
      if (uVar4 == 0x48) {
        pcVar13 = "{default arg#";
        do {
          cVar2 = *pcVar13;
          if (lVar10 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar11 = 1;
            lVar10 = 0;
          }
          else {
            lVar11 = lVar10 + 1;
          }
          pcVar13 = pcVar13 + 1;
          *(longlong *)(param_1 + 0x80) = lVar11;
          *(char *)((longlong)param_1 + lVar10) = cVar2;
          *(char *)(param_1 + 0x84) = cVar2;
          lVar10 = lVar11;
        } while (pcVar13 != "");
        _Str = (FILE *)local_58;
        FUN_140001aa0(_Str,&DAT_14002492c,(ulonglong)(puVar8[6] + 1),uVar15);
        sVar12 = strlen((char *)_Str);
        lVar11 = *(longlong *)(param_1 + 0x80);
        if (sVar12 != 0) {
          ppcVar9 = &_Str->_ptr;
          lVar10 = lVar11;
          do {
            uVar1 = *(undefined1 *)&_Str->_ptr;
            if (lVar10 == 0xff) {
              *(undefined1 *)((longlong)param_1 + 0xff) = 0;
              (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
              *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
              lVar11 = 1;
              lVar10 = 0;
            }
            else {
              lVar11 = lVar10 + 1;
            }
            _Str = (FILE *)((longlong)&_Str->_ptr + 1);
            *(longlong *)(param_1 + 0x80) = lVar11;
            *(undefined1 *)((longlong)param_1 + lVar10) = uVar1;
            *(undefined1 *)(param_1 + 0x84) = uVar1;
            lVar10 = lVar11;
          } while (_Str != (FILE *)((longlong)ppcVar9 + sVar12));
        }
        puVar14 = &DAT_140024c65;
        do {
          uVar1 = *puVar14;
          if (lVar11 == 0xff) {
            *(undefined1 *)((longlong)param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
            *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
            lVar10 = 1;
            lVar11 = 0;
          }
          else {
            lVar10 = lVar11 + 1;
          }
          puVar14 = puVar14 + 1;
          *(longlong *)(param_1 + 0x80) = lVar10;
          *(undefined1 *)((longlong)param_1 + lVar11) = uVar1;
          *(undefined1 *)(param_1 + 0x84) = uVar1;
          lVar11 = lVar10;
        } while (puVar14 != &DAT_140024c68);
        puVar8 = *(uint **)(puVar8 + 4);
        uVar4 = *puVar8;
      }
      while ((uVar4 - 0x1c < 0x36 &&
             ((0x3400000000001fU >> ((ulonglong)(uVar4 - 0x1c) & 0x3f) & 1) != 0))) {
        puVar8 = *(uint **)(puVar8 + 4);
        uVar4 = *puVar8;
      }
      FUN_140008d10(param_1,0x11,puVar8,uVar15);
      *(undefined8 *)(param_1 + 0x90) = uVar6;
      return;
    }
    FUN_140008db0((undefined1 *)param_1,0x11,piVar5);
    param_3 = (undefined8 *)*param_3;
    *(undefined8 *)(param_1 + 0x90) = uVar6;
  } while( true );
}


// Function: FUN_140009d70

void FUN_140009d70(undefined2 *param_1,undefined8 param_2,longlong param_3,longlong *param_4)

{
  undefined1 uVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 *puVar5;
  uint *puVar6;
  undefined8 uVar7;
  
  plVar2 = param_4;
  if (param_4 != (longlong *)0x0) {
LAB_140009da4:
    if ((int)plVar2[2] != 0) goto LAB_140009d98;
    if (*(int *)plVar2[1] != 0x2a) {
      puVar5 = &DAT_140025210;
      lVar4 = *(longlong *)(param_1 + 0x80);
      do {
        uVar1 = *puVar5;
        if (lVar4 == 0xff) {
          *(undefined1 *)((longlong)param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
          *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
          lVar3 = 1;
          lVar4 = 0;
        }
        else {
          lVar3 = lVar4 + 1;
        }
        puVar5 = puVar5 + 1;
        *(longlong *)(param_1 + 0x80) = lVar3;
        *(undefined1 *)((longlong)param_1 + lVar4) = uVar1;
        *(undefined1 *)(param_1 + 0x84) = uVar1;
        lVar4 = lVar3;
      } while (puVar5 != &DAT_140025212);
      uVar7 = 0;
      FUN_1400099d0(param_1,0x11,param_4,0);
      lVar4 = *(longlong *)(param_1 + 0x80);
      if (lVar4 != 0xff) {
        lVar3 = lVar4 + 1;
        *(longlong *)(param_1 + 0x80) = lVar3;
        *(undefined1 *)((longlong)param_1 + lVar4) = 0x29;
        *(undefined1 *)(param_1 + 0x84) = 0x29;
        goto joined_r0x000140009fc7;
      }
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      lVar4 = 2;
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      *param_1 = 0x2029;
      goto LAB_140009ddf;
    }
    uVar7 = 0;
    FUN_1400099d0(param_1,0x11,param_4,0);
    lVar4 = *(longlong *)(param_1 + 0x80);
    goto joined_r0x000140009dd9;
  }
  uVar7 = 0;
LAB_140009e5b:
  lVar3 = *(longlong *)(param_1 + 0x80);
joined_r0x000140009fc7:
  if (lVar3 == 0xff) {
    *(undefined1 *)((longlong)param_1 + 0xff) = 0;
    (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
    *(undefined1 *)param_1 = 0x20;
    lVar4 = 1;
    *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
LAB_140009ddf:
    lVar3 = lVar4 + 1;
    *(longlong *)(param_1 + 0x80) = lVar3;
    *(undefined1 *)((longlong)param_1 + lVar4) = 0x5b;
    *(undefined1 *)(param_1 + 0x84) = 0x5b;
    puVar6 = *(uint **)(param_3 + 0x10);
    if (puVar6 != (uint *)0x0) {
LAB_140009dfe:
      FUN_140008d10(param_1,0x11,puVar6,uVar7);
      lVar3 = *(longlong *)(param_1 + 0x80);
    }
    if (lVar3 == 0xff) {
      *(undefined1 *)((longlong)param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
      *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
      lVar4 = 1;
      lVar3 = 0;
      goto LAB_140009e22;
    }
  }
  else {
    lVar4 = lVar3 + 1;
    *(longlong *)(param_1 + 0x80) = lVar4;
    *(undefined1 *)((longlong)param_1 + lVar3) = 0x20;
    *(undefined1 *)(param_1 + 0x84) = 0x20;
joined_r0x000140009dd9:
    if (lVar4 != 0xff) goto LAB_140009ddf;
    *(undefined1 *)((longlong)param_1 + 0xff) = 0;
    (**(code **)(param_1 + 0x88))(param_1,0xff,*(undefined8 *)(param_1 + 0x8c));
    *(undefined1 *)param_1 = 0x5b;
    *(undefined1 *)(param_1 + 0x84) = 0x5b;
    puVar6 = *(uint **)(param_3 + 0x10);
    *(int *)(param_1 + 0xa0) = *(int *)(param_1 + 0xa0) + 1;
    *(undefined8 *)(param_1 + 0x80) = 1;
    if (puVar6 != (uint *)0x0) goto LAB_140009dfe;
    lVar3 = 1;
  }
  lVar4 = lVar3 + 1;
LAB_140009e22:
  *(longlong *)(param_1 + 0x80) = lVar4;
  *(undefined1 *)((longlong)param_1 + lVar3) = 0x5d;
  *(undefined1 *)(param_1 + 0x84) = 0x5d;
  return;
LAB_140009d98:
  plVar2 = (longlong *)*plVar2;
  if (plVar2 == (longlong *)0x0) goto LAB_140009e48;
  goto LAB_140009da4;
LAB_140009e48:
  uVar7 = 0;
  FUN_1400099d0(param_1,0x11,param_4,0);
  goto LAB_140009e5b;
}


// Function: FUN_14000a040

void FUN_14000a040(longlong param_1,undefined8 param_2,int *param_3)

{
  undefined1 uVar1;
  longlong lVar2;
  longlong lVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  undefined8 in_R9;
  
  if (*param_3 != 0x32) {
    FUN_140008d10((undefined2 *)param_1,0x11,(uint *)param_3,in_R9);
    return;
  }
  lVar3 = (longlong)*(int *)(*(longlong *)(param_3 + 4) + 0x10);
  puVar5 = *(undefined1 **)(*(longlong *)(param_3 + 4) + 8);
  if (lVar3 != 0) {
    puVar4 = puVar5 + lVar3;
    lVar3 = *(longlong *)(param_1 + 0x100);
    do {
      uVar1 = *puVar5;
      if (lVar3 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar2 = 1;
        lVar3 = 0;
      }
      else {
        lVar2 = lVar3 + 1;
      }
      puVar5 = puVar5 + 1;
      *(longlong *)(param_1 + 0x100) = lVar2;
      *(undefined1 *)(param_1 + lVar3) = uVar1;
      *(undefined1 *)(param_1 + 0x108) = uVar1;
      lVar3 = lVar2;
    } while (puVar5 != puVar4);
  }
  return;
}


// Function: FUN_14000a100

bool FUN_14000a100(undefined *param_1,undefined *param_2,undefined8 param_3,undefined4 *param_4)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  bool bVar4;
  uint uVar5;
  code *pcVar6;
  undefined8 uVar7;
  char cVar8;
  int iVar9;
  size_t sVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  undefined **ppuVar13;
  longlong lVar14;
  char *pcVar15;
  uint *puVar16;
  char *pcVar17;
  char *pcVar18;
  bool bVar19;
  undefined8 auStack_270 [5];
  undefined8 local_248;
  uint local_23c;
  uint *local_238;
  undefined **local_230;
  undefined *local_228;
  undefined *local_220;
  uint local_218;
  char *local_210;
  uint *local_208;
  undefined4 local_200;
  uint local_1fc;
  longlong local_1f8;
  undefined4 local_1f0;
  int local_1ec;
  undefined8 local_1e8;
  undefined8 local_1e0;
  undefined4 local_1d8;
  int local_1d4;
  undefined4 local_1d0;
  undefined2 local_1c8 [128];
  longlong local_c8;
  undefined1 local_c0;
  code *local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined1 local_98 [16];
  undefined4 local_88;
  undefined8 local_80;
  longlong local_78;
  undefined8 local_70;
  longlong local_68;
  undefined8 local_60;
  undefined8 local_58;
  
  if ((*param_1 == '_') && (param_1[1] == 'Z')) {
    bVar4 = false;
    iVar9 = 1;
    pcVar15 = param_2;
  }
  else {
    pcVar15 = "_GLOBAL_";
    auStack_270[0] = 0x14000a146;
    iVar9 = strncmp(param_1,"_GLOBAL_",8);
    if ((iVar9 == 0) && ((byte)((byte)param_1[8] - 0x24) < 0x3c)) {
      pcVar15 = (char *)0x800000000000401;
      iVar9 = 0;
      bVar4 = false;
      if ((0x800000000000401U >> ((ulonglong)((byte)param_1[8] - 0x24) & 0x3f) & 1) != 0) {
        cVar8 = param_1[9];
        bVar19 = cVar8 == 'I';
        pcVar15 = (char *)CONCAT71(0x8000000000004,bVar19);
        bVar4 = cVar8 == 'D' || bVar19;
        if (cVar8 == 'D' || bVar19) {
          if (param_1[10] == '_') {
            iVar9 = (cVar8 != 'I') + 2;
            bVar4 = cVar8 == 'I' && bVar4;
          }
          else {
            bVar4 = false;
          }
        }
      }
    }
    else {
      bVar4 = false;
      iVar9 = 0;
    }
  }
  local_248 = param_1 + 1;
  local_1d4 = 1;
  local_230 = &local_228;
  local_23c = ((int)((uint)bVar4 << 0x1f) >> 0x1f) + 0x46;
  do {
    auStack_270[0] = 0x14000a253;
    sVar10 = strlen(param_1);
    local_220 = param_1 + sVar10;
    local_218 = 0x11;
    local_1ec = (int)sVar10;
    uVar5 = local_1ec * 2;
    local_200 = 0;
    local_1f0 = 0;
    local_1e8 = 0;
    local_1e0 = 0;
    local_1d8 = 0;
    local_1d0 = 0;
    if (0x800 < uVar5) {
      return false;
    }
    auStack_270[0] = 0x14000a2c0;
    local_228 = param_1;
    local_210 = param_1;
    local_1fc = uVar5;
    uVar11 = FUN_14000c120();
    lVar1 = -uVar11;
    uVar11 = (longlong)&local_248 + lVar1 + 7;
    puVar16 = (uint *)(uVar11 & 0xfffffffffffffff8);
    uVar11 = uVar11 >> 3;
    *(undefined8 *)((longlong)auStack_270 + lVar1) = 0x14000a2e7;
    uVar12 = FUN_14000c120();
    ppuVar13 = local_230;
    lVar2 = -uVar12;
    local_1f8 = (longlong)&local_248 + lVar2 + lVar1;
    local_208 = puVar16;
    if (iVar9 == 1) {
      if ((*param_1 == '_') && (local_210 = local_248, param_1[1] == 'Z')) {
        local_210 = param_1 + 2;
        if ((param_1[2] == 'G') || (param_1[2] == 'T')) {
          *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a4ff;
          puVar16 = FUN_140004970((longlong)&local_228,pcVar15,puVar16,param_4);
        }
        else {
          *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a349;
          puVar16 = FUN_140005400((longlong)&local_228,1,puVar16,(longlong)param_4);
        }
        cVar8 = *local_210;
        pcVar15 = local_210;
        pcVar18 = local_210;
        if ((local_218 & 1) != 0) {
          while (cVar8 == '.') {
            cVar8 = pcVar18[1];
            if (((0x19 < (byte)(cVar8 + 0x9fU)) && (cVar8 != '_')) && (9 < (byte)(cVar8 - 0x30U))) {
              cVar8 = *local_210;
              pcVar15 = pcVar18;
              break;
            }
            cVar8 = pcVar18[2];
            pcVar17 = pcVar18 + 2;
            if (9 < (byte)(cVar8 - 0x30U) && 0x19 < (byte)(cVar8 + 0x9fU)) goto LAB_14000a3cb;
            do {
              do {
                cVar8 = pcVar17[1];
                pcVar17 = pcVar17 + 1;
              } while ((byte)(cVar8 + 0x9fU) < 0x1a || (byte)(cVar8 - 0x30U) < 10);
LAB_14000a3cb:
            } while (cVar8 == '_');
            while (cVar8 == '.') {
              while( true ) {
                if (9 < (byte)(pcVar17[1] - 0x30U)) goto LAB_14000a40d;
                cVar8 = pcVar17[2];
                pcVar17 = pcVar17 + 2;
                if (9 < (byte)(cVar8 - 0x30U)) break;
                do {
                  pcVar15 = pcVar17 + 1;
                  pcVar17 = pcVar17 + 1;
                } while ((byte)(*pcVar15 - 0x30U) < 10);
                if (*pcVar15 != '.') goto LAB_14000a40d;
              }
            }
LAB_14000a40d:
            local_210 = pcVar17;
            *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a41f;
            ppuVar13 = &local_228;
            param_4 = FUN_1400015a0((longlong)&local_228,(longlong)pcVar18,
                                    (int)pcVar17 - (int)pcVar18);
            pcVar15 = (char *)0x4f;
            *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a42f;
            puVar16 = FUN_140001490((longlong)ppuVar13,0x4f,(longlong)puVar16,(longlong)param_4);
            pcVar18 = pcVar17;
            cVar8 = *pcVar17;
          }
        }
        goto LAB_14000a22a;
      }
    }
    else {
      if (iVar9 - 2U < 2) {
        pcVar18 = param_1 + 0xb;
        if ((param_1[0xb] == '_') && (param_1[0xc] == 'Z')) {
          local_210 = param_1 + 0xd;
          ppuVar13 = &local_228;
          if ((param_1[0xd] == 'G') || (param_1[0xd] == 'T')) {
            *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a4eb;
            puVar16 = FUN_140004970((longlong)ppuVar13,pcVar15,puVar16,param_4);
            pcVar18 = local_210;
          }
          else {
            *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a480;
            puVar16 = FUN_140005400((longlong)ppuVar13,0,puVar16,(longlong)param_4);
            pcVar18 = local_210;
          }
        }
        else {
          local_238 = puVar16;
          local_210 = pcVar18;
          *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a1bd;
          sVar10 = strlen(pcVar18);
          if (uVar5 != 0) {
            local_200 = 1;
            *(undefined8 *)(uVar11 * 8 + 4) = 0;
            if (0 < (int)sVar10) {
              *(undefined4 *)(uVar11 * 8) = 0;
              *(char **)(uVar11 * 8 + 0x10) = pcVar18;
              *(int *)(uVar11 * 8 + 0x18) = (int)sVar10;
              puVar16 = local_238;
              ppuVar13 = local_230;
              goto LAB_14000a205;
            }
          }
          puVar16 = (uint *)0x0;
          ppuVar13 = &local_228;
        }
LAB_14000a205:
        uVar5 = local_23c;
        pcVar15 = (char *)(ulonglong)local_23c;
        param_4 = (undefined4 *)0x0;
        *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a213;
        puVar16 = FUN_140001490((longlong)ppuVar13,uVar5,(longlong)puVar16,0);
        *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a21e;
        sVar10 = strlen(pcVar18);
        local_210 = pcVar18 + sVar10;
        cVar8 = *local_210;
      }
      else {
        *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a44f;
        puVar16 = FUN_140002490((longlong)ppuVar13,pcVar15,puVar16,param_4);
        cVar8 = *local_210;
      }
LAB_14000a22a:
      if ((cVar8 == '\0') && (puVar16 != (uint *)0x0)) {
        local_c8 = 0;
        local_c0 = 0;
        local_a8 = 0;
        local_a0 = 0;
        local_88 = 0;
        local_80 = 0;
        local_70 = 0;
        local_60 = 0;
        local_98 = (undefined1  [16])0x0;
        local_b8 = (code *)param_2;
        local_b0 = param_3;
        *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a5d4;
        FUN_140001820((longlong)local_1c8,puVar16);
        if ((int)local_98._4_4_ < 0x800) {
          local_98._4_4_ = 0;
        }
        local_58 = 0;
        local_60 = CONCAT44(local_60._4_4_ * local_70._4_4_,(undefined4)local_60);
        *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a622;
        uVar11 = FUN_14000c120();
        lVar3 = -uVar11;
        lVar14 = (longlong)&local_248 + lVar3 + lVar2 + lVar1;
        *(undefined8 *)((longlong)auStack_270 + lVar3 + lVar2 + lVar1) = 0x14000a63f;
        uVar11 = FUN_14000c120();
        local_68 = (longlong)&local_248 + -uVar11 + lVar3 + lVar2 + lVar1;
        local_78 = lVar14;
        *(undefined8 *)((longlong)auStack_270 + -uVar11 + lVar3 + lVar2 + lVar1) = 0x14000a665;
        FUN_140008d10(local_1c8,0x11,puVar16,param_4);
        uVar7 = local_b0;
        lVar14 = local_c8;
        *(undefined1 *)((longlong)local_1c8 + local_c8) = 0;
        pcVar6 = local_b8;
        *(undefined8 *)((longlong)auStack_270 + lVar2 + lVar1) = 0x14000a684;
        (*pcVar6)(local_1c8,lVar14,uVar7);
        return local_98._0_4_ == 0;
      }
    }
    if (local_1d4 != -1) {
      return false;
    }
    local_1d4 = 0;
  } while( true );
}


// Function: FUN_14000a6c0

void FUN_14000a6c0(longlong param_1,undefined8 param_2,uint *param_3)

{
  bool bVar1;
  uint uVar2;
  longlong lVar3;
  int iVar4;
  longlong lVar5;
  undefined8 in_R9;
  uint *local_28;
  undefined8 uStack_20;
  
  if ((*param_3 < 0x32) && ((0x2000000000043U >> ((ulonglong)*param_3 & 0x3f) & 1) != 0)) {
    uVar2 = param_3[1];
    if ((int)uVar2 < 2) {
      iVar4 = *(int *)(param_1 + 0x134);
      bVar1 = true;
      if (iVar4 < 0x401) goto LAB_14000a760;
    }
    *(undefined4 *)(param_1 + 0x130) = 1;
  }
  else {
    lVar3 = *(longlong *)(param_1 + 0x100);
    if (lVar3 == 0xff) {
      *(undefined1 *)(param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
      *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
      lVar5 = 1;
      lVar3 = 0;
    }
    else {
      lVar5 = lVar3 + 1;
    }
    *(longlong *)(param_1 + 0x100) = lVar5;
    *(undefined1 *)(param_1 + lVar3) = 0x28;
    *(undefined1 *)(param_1 + 0x108) = 0x28;
    uVar2 = param_3[1];
    if ((1 < (int)uVar2) || (iVar4 = *(int *)(param_1 + 0x134), 0x400 < iVar4)) {
      *(undefined4 *)(param_1 + 0x130) = 1;
      goto LAB_14000a7d2;
    }
    bVar1 = false;
LAB_14000a760:
    param_3[1] = uVar2 + 1;
    uStack_20 = *(undefined8 *)(param_1 + 0x148);
    *(int *)(param_1 + 0x134) = iVar4 + 1;
    *(uint ***)(param_1 + 0x148) = &local_28;
    local_28 = param_3;
    FUN_140005590((undefined2 *)param_1,0x11,param_3,in_R9);
    *(undefined8 *)(param_1 + 0x148) = uStack_20;
    param_3[1] = param_3[1] - 1;
    *(int *)(param_1 + 0x134) = *(int *)(param_1 + 0x134) + -1;
    if (!bVar1) {
      lVar5 = *(longlong *)(param_1 + 0x100);
LAB_14000a7d2:
      if (lVar5 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar3 = 1;
        lVar5 = 0;
      }
      else {
        lVar3 = lVar5 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar3;
      *(undefined1 *)(param_1 + lVar5) = 0x29;
      *(undefined1 *)(param_1 + 0x108) = 0x29;
      return;
    }
  }
  return;
}


// Function: FUN_14000a860

undefined8 FUN_14000a860(longlong param_1,undefined8 param_2,longlong param_3)

{
  char cVar1;
  undefined1 uVar2;
  undefined4 uVar3;
  char *pcVar4;
  int *piVar5;
  longlong lVar6;
  longlong lVar7;
  undefined1 *puVar8;
  uint *puVar9;
  uint *puVar10;
  
  pcVar4 = (char *)**(undefined8 **)(*(longlong *)(param_3 + 0x10) + 0x10);
  if (*pcVar4 != 'f') {
    return 0;
  }
  puVar10 = (uint *)0x0;
  puVar9 = *(uint **)(*(longlong *)(param_3 + 0x18) + 0x18);
  piVar5 = *(int **)(*(longlong *)(param_3 + 0x18) + 0x10);
  if (*puVar9 == 0x3c) {
    puVar10 = *(uint **)(puVar9 + 6);
    puVar9 = *(uint **)(puVar9 + 4);
  }
  uVar3 = *(undefined4 *)(param_1 + 0x13c);
  *(undefined4 *)(param_1 + 0x13c) = 0xffffffff;
  cVar1 = pcVar4[1];
  if (cVar1 == 'l') {
    puVar8 = &DAT_14002521c;
    lVar7 = *(longlong *)(param_1 + 0x100);
    do {
      uVar2 = *puVar8;
      if (lVar7 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar6 = 1;
        lVar7 = 0;
      }
      else {
        lVar6 = lVar7 + 1;
      }
      puVar8 = puVar8 + 1;
      *(longlong *)(param_1 + 0x100) = lVar6;
      *(undefined1 *)(param_1 + lVar7) = uVar2;
      *(undefined1 *)(param_1 + 0x108) = uVar2;
      lVar7 = lVar6;
    } while (puVar8 != &DAT_140025220);
    FUN_14000a040(param_1,0x11,piVar5);
  }
  else {
    if ('l' < cVar1) {
      if (cVar1 == 'r') {
        lVar7 = *(longlong *)(param_1 + 0x100);
        if (lVar7 == 0xff) {
          *(undefined1 *)(param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
          *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
          lVar6 = 1;
          lVar7 = 0;
        }
        else {
          lVar6 = lVar7 + 1;
        }
        *(longlong *)(param_1 + 0x100) = lVar6;
        *(undefined1 *)(param_1 + lVar7) = 0x28;
        puVar8 = &DAT_140025221;
        *(undefined1 *)(param_1 + 0x108) = 0x28;
        FUN_14000a6c0(param_1,0x11,puVar9);
        FUN_14000a040(param_1,0x11,piVar5);
        lVar7 = *(longlong *)(param_1 + 0x100);
        do {
          uVar2 = *puVar8;
          if (lVar7 == 0xff) {
            *(undefined1 *)(param_1 + 0xff) = 0;
            (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
            *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
            lVar6 = 1;
            lVar7 = 0;
          }
          else {
            lVar6 = lVar7 + 1;
          }
          puVar8 = puVar8 + 1;
          *(longlong *)(param_1 + 0x100) = lVar6;
          *(undefined1 *)(param_1 + lVar7) = uVar2;
          *(undefined1 *)(param_1 + 0x108) = uVar2;
          lVar7 = lVar6;
        } while (puVar8 != &DAT_140025225);
      }
      goto LAB_14000a9d9;
    }
    if ((cVar1 != 'L') && (cVar1 != 'R')) goto LAB_14000a9d9;
    lVar7 = *(longlong *)(param_1 + 0x100);
    if (lVar7 == 0xff) {
      *(undefined1 *)(param_1 + 0xff) = 0;
      (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
      *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
      lVar6 = 1;
      lVar7 = 0;
    }
    else {
      lVar6 = lVar7 + 1;
    }
    *(longlong *)(param_1 + 0x100) = lVar6;
    *(undefined1 *)(param_1 + lVar7) = 0x28;
    puVar8 = &DAT_140024e5b;
    *(undefined1 *)(param_1 + 0x108) = 0x28;
    FUN_14000a6c0(param_1,0x11,puVar9);
    FUN_14000a040(param_1,0x11,piVar5);
    lVar7 = *(longlong *)(param_1 + 0x100);
    do {
      uVar2 = *puVar8;
      if (lVar7 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar6 = 1;
        lVar7 = 0;
      }
      else {
        lVar6 = lVar7 + 1;
      }
      puVar8 = puVar8 + 1;
      *(longlong *)(param_1 + 0x100) = lVar6;
      *(undefined1 *)(param_1 + lVar7) = uVar2;
      *(undefined1 *)(param_1 + 0x108) = uVar2;
      lVar7 = lVar6;
    } while (puVar8 != &DAT_140024e5e);
    FUN_14000a040(param_1,0x11,piVar5);
    puVar9 = puVar10;
  }
  FUN_14000a6c0(param_1,0x11,puVar9);
  lVar7 = *(longlong *)(param_1 + 0x100);
  if (lVar7 == 0xff) {
    *(undefined1 *)(param_1 + 0xff) = 0;
    (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
    *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
    lVar6 = 1;
    lVar7 = 0;
  }
  else {
    lVar6 = lVar7 + 1;
  }
  *(longlong *)(param_1 + 0x100) = lVar6;
  *(undefined1 *)(param_1 + lVar7) = 0x29;
  *(undefined1 *)(param_1 + 0x108) = 0x29;
LAB_14000a9d9:
  *(undefined4 *)(param_1 + 0x13c) = uVar3;
  return 1;
}


// Function: FUN_14000abf0

undefined8 FUN_14000abf0(longlong param_1,undefined8 param_2,uint *param_3)

{
  uint *puVar1;
  bool bVar2;
  undefined1 uVar3;
  char cVar4;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  uint *puVar8;
  undefined1 *puVar9;
  undefined8 in_R9;
  
  if ((*param_3 & 0xfffffffd) != 0x38) {
    return 0;
  }
  lVar6 = *(longlong *)(param_3 + 4);
  bVar2 = FUN_140001ad0(lVar6);
  if ((int)CONCAT71(extraout_var,bVar2) != 0) {
    lVar6 = **(longlong **)(lVar6 + 0x10);
    puVar1 = *(uint **)(*(longlong *)(param_3 + 6) + 0x10);
    puVar8 = *(uint **)(*(longlong *)(param_3 + 6) + 0x18);
    lVar7 = *(longlong *)(param_1 + 0x100);
    if (*(char *)(lVar6 + 1) == 'i') {
      if (lVar7 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar5 = 1;
        lVar7 = 0;
      }
      else {
        lVar5 = lVar7 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar5;
      *(undefined1 *)(param_1 + lVar7) = 0x2e;
      uVar3 = 0x2e;
    }
    else {
      if (lVar7 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar5 = 1;
        lVar7 = 0;
      }
      else {
        lVar5 = lVar7 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar5;
      *(undefined1 *)(param_1 + lVar7) = 0x5b;
      uVar3 = 0x5b;
    }
    *(undefined1 *)(param_1 + 0x108) = uVar3;
    FUN_140008d10((undefined2 *)param_1,0x11,puVar1,in_R9);
    cVar4 = *(char *)(lVar6 + 1);
    if (cVar4 == 'X') {
      puVar9 = &DAT_140025226;
      lVar7 = *(longlong *)(param_1 + 0x100);
      do {
        uVar3 = *puVar9;
        if (lVar7 == 0xff) {
          *(undefined1 *)(param_1 + 0xff) = 0;
          (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
          *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
          lVar5 = 1;
          lVar7 = 0;
        }
        else {
          lVar5 = lVar7 + 1;
        }
        puVar9 = puVar9 + 1;
        *(longlong *)(param_1 + 0x100) = lVar5;
        *(undefined1 *)(param_1 + lVar7) = uVar3;
        *(undefined1 *)(param_1 + 0x108) = uVar3;
        lVar7 = lVar5;
      } while (puVar9 != &DAT_14002522b);
      FUN_140008d10((undefined2 *)param_1,0x11,*(uint **)(puVar8 + 4),in_R9);
      puVar8 = *(uint **)(puVar8 + 6);
      cVar4 = *(char *)(lVar6 + 1);
    }
    if (cVar4 != 'i') {
      lVar6 = *(longlong *)(param_1 + 0x100);
      if (lVar6 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar7 = 1;
        lVar6 = 0;
      }
      else {
        lVar7 = lVar6 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar7;
      *(undefined1 *)(param_1 + lVar6) = 0x5d;
      *(undefined1 *)(param_1 + 0x108) = 0x5d;
    }
    if (((*puVar8 & 0xfffffffd) == 0x38) &&
       (bVar2 = FUN_140001ad0(*(longlong *)(puVar8 + 4)), (int)CONCAT71(extraout_var_00,bVar2) != 0)
       ) {
      FUN_140008d10((undefined2 *)param_1,0x11,puVar8,in_R9);
    }
    else {
      lVar6 = *(longlong *)(param_1 + 0x100);
      if (lVar6 == 0xff) {
        *(undefined1 *)(param_1 + 0xff) = 0;
        (**(code **)(param_1 + 0x110))(param_1,0xff,*(undefined8 *)(param_1 + 0x118));
        *(int *)(param_1 + 0x140) = *(int *)(param_1 + 0x140) + 1;
        lVar7 = 1;
        lVar6 = 0;
      }
      else {
        lVar7 = lVar6 + 1;
      }
      *(longlong *)(param_1 + 0x100) = lVar7;
      *(undefined1 *)(param_1 + lVar6) = 0x3d;
      *(undefined1 *)(param_1 + 0x108) = 0x3d;
      FUN_14000a6c0(param_1,0x11,puVar8);
    }
    return 1;
  }
  return CONCAT71(extraout_var,bVar2);
}


// Function: FUN_14000aec0

char * FUN_14000aec0(undefined *param_1,char *param_2,ulonglong *param_3,undefined4 *param_4)

{
  bool bVar1;
  undefined7 extraout_var;
  size_t sVar2;
  char *_Src;
  ulonglong uVar3;
  char *local_48;
  undefined1 local_40 [16];
  int local_30;
  
  if ((param_1 == (undefined *)0x0) || ((param_2 != (char *)0x0 && (param_3 == (ulonglong *)0x0))))
  {
    if (param_4 == (undefined4 *)0x0) {
      return (char *)0x0;
    }
    *param_4 = 0xfffffffd;
    return (char *)0x0;
  }
  local_48 = (char *)0x0;
  local_30 = 0;
  local_40 = (undefined1  [16])0x0;
  bVar1 = FUN_14000a100(param_1,FUN_1400019d0,&local_48,param_4);
  _Src = local_48;
  if ((int)CONCAT71(extraout_var,bVar1) == 0) {
    free(local_48);
    if (param_4 == (undefined4 *)0x0) {
      return (char *)0x0;
    }
LAB_14000afff:
    *param_4 = 0xfffffffe;
    return (char *)0x0;
  }
  if (local_30 == 0) {
    uVar3 = local_40._8_8_;
    if (local_48 == (char *)0x0) {
      if (param_4 == (undefined4 *)0x0) {
        return (char *)0x0;
      }
      if (local_40._8_8_ != 1) goto LAB_14000afff;
      goto LAB_14000afa5;
    }
  }
  else {
    uVar3 = 1;
    if (local_48 == (char *)0x0) {
      if (param_4 == (undefined4 *)0x0) {
        return (char *)0x0;
      }
LAB_14000afa5:
      *param_4 = 0xffffffff;
      return (char *)0x0;
    }
  }
  if (param_2 == (char *)0x0) {
    if (param_3 == (ulonglong *)0x0) goto LAB_14000af6e;
  }
  else {
    sVar2 = strlen(local_48);
    if (sVar2 < *param_3) {
      memcpy(param_2,_Src,sVar2 + 1);
      free(_Src);
      _Src = param_2;
      goto LAB_14000af6e;
    }
    free(param_2);
  }
  *param_3 = uVar3;
LAB_14000af6e:
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0;
  }
  return _Src;
}


// Function: FUN_14000b020

uint FUN_14000b020(undefined *param_1,undefined *param_2,undefined8 param_3,undefined4 *param_4)

{
  bool bVar1;
  uint uVar2;
  undefined7 extraout_var;
  
  if ((param_1 == (undefined *)0x0) || (param_2 == (undefined *)0x0)) {
    uVar2 = 0xfffffffd;
  }
  else {
    bVar1 = FUN_14000a100(param_1,param_2,param_3,param_4);
    uVar2 = -(uint)((int)CONCAT71(extraout_var,bVar1) == 0) & 0xfffffffe;
  }
  return uVar2;
}


// Function: FUN_14000b050

void FUN_14000b050(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_140023000;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_140023000 + 8);
    PTR_DAT_140023000 = PTR_DAT_140023000 + 8;
  }
  return;
}


// Function: FUN_14000b0a0

void FUN_14000b0a0(void)

{
  undefined8 *puVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  
  uVar2 = (uint)*(undefined8 *)PTR_DAT_140026c30;
  if (uVar2 == 0xffffffff) {
    uVar3 = 0;
    do {
      uVar2 = (uint)uVar3;
      uVar3 = (ulonglong)(uVar2 + 1);
    } while (*(longlong *)(PTR_DAT_140026c30 + uVar3 * 8) != 0);
  }
  if (uVar2 != 0) {
    puVar4 = (undefined8 *)(PTR_DAT_140026c30 + (ulonglong)uVar2 * 8);
    puVar1 = (undefined8 *)
             (PTR_DAT_140026c30 + ((ulonglong)uVar2 - (ulonglong)(uVar2 - 1)) * 8 + -8);
    do {
      (*(code *)*puVar4)();
      puVar4 = puVar4 + -1;
    } while (puVar4 != puVar1);
  }
  FUN_140001440(FUN_14000b050);
  return;
}


// Function: FUN_14000b120

void FUN_14000b120(void)

{
  if (DAT_14002e030 != 0) {
    return;
  }
  DAT_14002e030 = 1;
  FUN_14000b0a0();
  return;
}


// Function: FUN_14000b140

undefined8 FUN_14000b140(void)

{
  return 0;
}


// Function: tls_callback_1

undefined8 tls_callback_1(undefined8 param_1,uint param_2)

{
  if ((param_2 != 3) && (param_2 != 0)) {
    return 1;
  }
  FUN_14000bc20(param_1,param_2);
  return 1;
}


// Function: tls_callback_0

/* WARNING: Removing unreachable block (ram,0x00014000b1cb) */
/* WARNING: Removing unreachable block (ram,0x00014000b1d0) */
/* WARNING: Removing unreachable block (ram,0x00014000b1d8) */
/* WARNING: Removing unreachable block (ram,0x00014000b1da) */
/* WARNING: Removing unreachable block (ram,0x00014000b1e3) */

undefined8 tls_callback_0(undefined8 param_1,int param_2)

{
  if (*(int *)PTR_DAT_140026b10 != 2) {
    *(undefined4 *)PTR_DAT_140026b10 = 2;
  }
  if ((param_2 != 2) && (param_2 == 1)) {
    FUN_14000bc20(param_1,1);
    return 1;
  }
  return 1;
}


// Function: FUN_14000b210

undefined8 FUN_14000b210(void)

{
  return 0;
}


// Function: FUN_14000b220

undefined8 FUN_14000b220(undefined4 *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  FILE *_File;
  char *pcVar5;
  
  switch(*param_1) {
  default:
    pcVar5 = "Unknown error";
    break;
  case 1:
    pcVar5 = "Argument domain error (DOMAIN)";
    break;
  case 2:
    pcVar5 = "Argument singularity (SIGN)";
    break;
  case 3:
    pcVar5 = "Overflow range error (OVERFLOW)";
    break;
  case 4:
    pcVar5 = "The result is too small to be represented (UNDERFLOW)";
    break;
  case 5:
    pcVar5 = "Total loss of significance (TLOSS)";
    break;
  case 6:
    pcVar5 = "Partial loss of significance (PLOSS)";
  }
  uVar1 = *(undefined8 *)(param_1 + 8);
  uVar2 = *(undefined8 *)(param_1 + 6);
  uVar3 = *(undefined8 *)(param_1 + 4);
  uVar4 = *(undefined8 *)(param_1 + 2);
  _File = FUN_140011d60(2);
  fprintf(_File,"_matherr(): %s in %s(%g, %g)  (retval=%g)\n",pcVar5,uVar4,uVar3,uVar2,uVar1);
  return 0;
}


// Function: FUN_14000b320

void FUN_14000b320(void)

{
  return;
}


// Function: FUN_14000b330

void FUN_14000b330(char *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  FILE *pFVar1;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  pFVar1 = FUN_140011d60(2);
  fwrite("Mingw-w64 runtime failure:\n",1,0x1b,pFVar1);
  pFVar1 = FUN_140011d60(2);
  vfprintf(pFVar1,param_1,(va_list)&local_res10);
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_14000b3a0

/* WARNING: Enum "SectionFlags": Some values do not have unique names */

void FUN_14000b3a0(uint *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 uVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  LPVOID lpAddress;
  undefined *puVar5;
  undefined *puVar6;
  BOOL BVar7;
  DWORD DVar8;
  ulonglong *puVar9;
  IMAGE_SECTION_HEADER *pIVar10;
  undefined4 *puVar11;
  IMAGE_DOS_HEADER *pIVar12;
  SIZE_T SVar13;
  ulonglong uVar14;
  longlong *plVar15;
  DWORD *pDVar16;
  uint uVar17;
  undefined4 uVar18;
  uint *puVar19;
  longlong lVar20;
  longlong lVar21;
  uint *puVar22;
  uint *in_R8;
  uint uVar23;
  PDWORD in_R9;
  int iVar24;
  undefined8 auStack_160 [5];
  undefined4 auStack_138 [2];
  ulonglong auStack_130 [10];
  longlong alStack_e0 [2];
  undefined1 auStack_d0 [12];
  DWORD DStack_c4;
  undefined1 auStack_c0 [8];
  uint *puStack_b8;
  longlong lStack_b0;
  IMAGE_SECTION_HEADER *pIStack_a8;
  _MEMORY_BASIC_INFORMATION local_58;
  
  lVar20 = (longlong)(int)DAT_14002e0a4;
  if ((int)DAT_14002e0a4 < 1) goto LAB_14000b4d0;
  in_R9 = (PDWORD)0x0;
  puVar9 = (ulonglong *)(DAT_14002e0a8 + 0x18);
  do {
    in_R8 = (uint *)*puVar9;
    if ((in_R8 <= param_1) &&
       (in_R8 = (uint *)((longlong)in_R8 + (ulonglong)*(uint *)(puVar9[1] + 8)), param_1 < in_R8)) {
      return;
    }
    uVar23 = (int)in_R9 + 1;
    in_R9 = (PDWORD)(ulonglong)uVar23;
    puVar9 = puVar9 + 5;
  } while (uVar23 != DAT_14002e0a4);
  while (pIVar10 = FUN_14000be50((longlong)param_1), pIVar10 != (IMAGE_SECTION_HEADER *)0x0) {
    param_1 = (uint *)(lVar20 * 0x28);
    puVar11 = (undefined4 *)(DAT_14002e0a8 + (longlong)param_1);
    *(IMAGE_SECTION_HEADER **)(puVar11 + 8) = pIVar10;
    *puVar11 = 0;
    pIVar12 = FUN_14000bf90();
    uVar23 = pIVar10->VirtualAddress;
    *(char **)(DAT_14002e0a8 + 0x18 + (longlong)param_1) = pIVar12->e_magic + uVar23;
    SVar13 = VirtualQuery(pIVar12->e_magic + uVar23,&local_58,0x30);
    if (SVar13 == 0) {
      in_R8 = *(uint **)(DAT_14002e0a8 + 0x18 + (longlong)param_1);
      FUN_14000b330("  VirtualQuery failed for %d bytes at address %p",
                    (ulonglong)(pIVar10->Misc).PhysicalAddress,in_R8,in_R9);
      break;
    }
    if (((local_58.Protect - 4 & 0xfffffffb) == 0) || ((local_58.Protect - 0x40 & 0xffffffbf) == 0))
    {
LAB_14000b46c:
      DAT_14002e0a4 = DAT_14002e0a4 + 1;
      return;
    }
    in_R8 = (uint *)0x40;
    if (local_58.Protect == 2) {
      in_R8 = (uint *)0x4;
    }
    param_1 = (uint *)((longlong)param_1 + (longlong)DAT_14002e0a8);
    *(PVOID *)(param_1 + 2) = local_58.BaseAddress;
    *(SIZE_T *)(param_1 + 4) = local_58.RegionSize;
    in_R9 = param_1;
    BVar7 = VirtualProtect(local_58.BaseAddress,local_58.RegionSize,(DWORD)in_R8,param_1);
    if (BVar7 != 0) goto LAB_14000b46c;
    DVar8 = GetLastError();
    FUN_14000b330("  VirtualProtect failed with code 0x%x",(ulonglong)DVar8,in_R8,in_R9);
LAB_14000b4d0:
    lVar20 = 0;
  }
  FUN_14000b330("Address %p has no image-section",param_1,in_R8,in_R9);
  if (DAT_14002e0a0 == 0) {
    DAT_14002e0a0 = 1;
    auStack_130[5] = 0x14000b557;
    puStack_b8 = param_1;
    lStack_b0 = lVar20;
    pIStack_a8 = pIVar10;
    FUN_14000bed0();
    auStack_130[5] = 0x14000b56e;
    uVar14 = FUN_14000c120();
    puVar5 = PTR_DAT_140026c40;
    DAT_14002e0a4 = 0;
    lVar20 = -uVar14;
    DAT_14002e0a8 = auStack_d0 + lVar20;
    if (7 < (longlong)PTR_DAT_140026c40 - (longlong)PTR_DAT_140026c50) {
      uVar14 = (ulonglong)*(uint *)PTR_DAT_140026c50;
      puVar19 = (uint *)PTR_DAT_140026c50;
      if (0xb < (longlong)PTR_DAT_140026c40 - (longlong)PTR_DAT_140026c50) goto LAB_14000b6b0;
LAB_14000b5ad:
      if (*puVar19 == 0) {
        uVar23 = puVar19[1];
        puVar22 = in_R8;
LAB_14000b5ba:
        puVar6 = PTR_IMAGE_DOS_HEADER_140026c70;
        if (uVar23 == 0) {
          uVar14 = (ulonglong)puVar19[2];
          if (puVar19[2] != 1) {
LAB_14000b860:
            uVar18 = 0x40026620;
            *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b86c;
            FUN_14000b330("  Unknown pseudo relocation protocol version %d.\n",uVar14,puVar22,in_R9)
            ;
            *(undefined1 **)((longlong)auStack_130 + lVar20 + 0x28) = auStack_c0;
            if (DAT_14002e0b0 != (code *)0x0) {
              uVar1 = *(undefined8 *)((longlong)alStack_e0 + lVar20 + 8);
              *(undefined4 *)((longlong)auStack_138 + lVar20) = uVar18;
              *(ulonglong *)((longlong)auStack_130 + lVar20) = uVar14;
              *(undefined8 *)((longlong)auStack_130 + lVar20 + 8) = param_3;
              *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x10) = param_4;
              *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x18) = uVar1;
              *(undefined8 *)((longlong)auStack_160 + lVar20) = 0x14000b8a3;
              (*DAT_14002e0b0)((longlong)auStack_138 + lVar20);
            }
            return;
          }
          puVar19 = puVar19 + 3;
          if (puVar5 <= puVar19) {
            return;
          }
          do {
            uVar23 = puVar19[2];
            plVar15 = (longlong *)(puVar6 + *puVar19);
            uVar14 = (ulonglong)uVar23 & 0xff;
            uVar17 = (uint)uVar14;
            in_R9 = (PDWORD)*plVar15;
            in_R8 = (uint *)(puVar6 + puVar19[1]);
            if (uVar17 == 0x20) {
              uVar4 = *in_R8;
              if ((int)uVar4 < 0) {
                lVar21 = ((ulonglong)uVar4 | 0xffffffff00000000) - (longlong)plVar15;
              }
              else {
                lVar21 = (ulonglong)uVar4 - (longlong)plVar15;
              }
              lVar21 = lVar21 + (longlong)in_R9;
              if (((uVar23 & 0xc0) == 0) && ((0xffffffff < lVar21 || (lVar21 < -0x80000000))))
              goto LAB_14000b693;
              *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b7bf;
              FUN_14000b3a0(in_R8,(ulonglong)(uVar23 & 0xc0),param_3,param_4);
              *in_R8 = (uint)lVar21;
            }
            else if (uVar17 < 0x21) {
              if (uVar17 == 8) {
                bVar2 = (byte)*in_R8;
                if ((char)bVar2 < '\0') {
                  lVar21 = ((ulonglong)bVar2 | 0xffffffffffffff00) - (longlong)plVar15;
                }
                else {
                  lVar21 = (ulonglong)bVar2 - (longlong)plVar15;
                }
                lVar21 = lVar21 + (longlong)in_R9;
                if (((uVar23 & 0xc0) == 0) && ((0xff < lVar21 || (lVar21 < -0x80))))
                goto LAB_14000b693;
                *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b70e;
                FUN_14000b3a0(in_R8,(ulonglong)(uVar23 & 0xc0),param_3,param_4);
                *(char *)in_R8 = (char)lVar21;
              }
              else {
                if (uVar17 != 0x10) goto LAB_14000b852;
                uVar3 = (ushort)*in_R8;
                if ((short)uVar3 < 0) {
                  lVar21 = ((ulonglong)uVar3 | 0xffffffffffff0000) - (longlong)plVar15;
                }
                else {
                  lVar21 = (ulonglong)uVar3 - (longlong)plVar15;
                }
                lVar21 = lVar21 + (longlong)in_R9;
                if (((uVar23 & 0xc0) == 0) && ((lVar21 < -0x8000 || (0xffff < lVar21))))
                goto LAB_14000b693;
                *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b63f;
                FUN_14000b3a0(in_R8,(ulonglong)(uVar23 & 0xc0),param_3,param_4);
                *(short *)in_R8 = (short)lVar21;
              }
            }
            else {
              if (uVar17 != 0x40) {
LAB_14000b852:
                *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b860;
                FUN_14000b330("  Unknown pseudo relocation bit size %d.\n",uVar14,puVar22,in_R9);
                goto LAB_14000b860;
              }
              lVar21 = (*(longlong *)in_R8 - (longlong)plVar15) + (longlong)in_R9;
              if ((uVar23 & 0xc0) == 0) {
                uVar17 = 0;
                if (-1 < lVar21) goto LAB_14000b693;
              }
              else {
                *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b7d8;
                FUN_14000b3a0(in_R8,(ulonglong)uVar23,param_3,param_4);
                *(longlong *)in_R8 = lVar21;
              }
            }
            puVar19 = puVar19 + 3;
            if (puVar5 <= puVar19) goto LAB_14000b720;
          } while( true );
        }
      }
LAB_14000b820:
      puVar6 = PTR_IMAGE_DOS_HEADER_140026c70;
      if (puVar19 < puVar5) {
        do {
          puVar22 = puVar19 + 1;
          uVar23 = *puVar19;
          puVar19 = puVar19 + 2;
          puVar22 = (uint *)(puVar6 + *puVar22);
          uVar17 = *puVar22;
          *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b846;
          FUN_14000b3a0(puVar22,uVar14,param_3,param_4);
          *puVar22 = uVar23 + uVar17;
        } while (puVar19 < puVar5);
LAB_14000b720:
        if (0 < (int)DAT_14002e0a4) {
          lVar21 = 0;
          iVar24 = 0;
          do {
            pDVar16 = (DWORD *)(DAT_14002e0a8 + lVar21);
            DVar8 = *pDVar16;
            if (DVar8 != 0) {
              SVar13 = *(SIZE_T *)(pDVar16 + 4);
              lpAddress = *(LPVOID *)(pDVar16 + 2);
              *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b75f;
              VirtualProtect(lpAddress,SVar13,DVar8,&DStack_c4);
            }
            iVar24 = iVar24 + 1;
            lVar21 = lVar21 + 0x28;
          } while (iVar24 < (int)DAT_14002e0a4);
        }
      }
    }
  }
  return;
LAB_14000b693:
  *(longlong *)((longlong)alStack_e0 + lVar20) = lVar21;
  uVar14 = (ulonglong)uVar17;
  *(undefined8 *)((longlong)auStack_130 + lVar20 + 0x28) = 0x14000b6a9;
  FUN_14000b330("%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p.\n"
                ,uVar14,in_R8,in_R9);
LAB_14000b6b0:
  if ((int)uVar14 != 0) goto LAB_14000b820;
  uVar23 = puVar19[1];
  uVar14 = (ulonglong)(uVar23 | puVar19[2]);
  puVar22 = in_R8;
  if ((uVar23 | puVar19[2]) == 0) goto code_r0x00014000b6c6;
  goto LAB_14000b5ba;
code_r0x00014000b6c6:
  puVar19 = puVar19 + 3;
  goto LAB_14000b5ad;
}


// Function: FUN_14000b510

void FUN_14000b510(undefined8 param_1,undefined8 param_2,char *param_3,undefined8 param_4)

{
  undefined8 uVar1;
  byte bVar2;
  ushort uVar3;
  DWORD flNewProtect;
  uint uVar4;
  SIZE_T dwSize;
  LPVOID lpAddress;
  longlong lVar5;
  undefined *puVar6;
  undefined *puVar7;
  uint uVar8;
  ulonglong uVar9;
  longlong *plVar10;
  DWORD *pDVar11;
  uint uVar12;
  undefined4 uVar13;
  uint *puVar14;
  longlong lVar15;
  uint *puVar16;
  longlong in_R9;
  int iVar17;
  undefined8 in_XMM2_Qa;
  undefined8 auStack_e8 [5];
  undefined4 auStack_c0 [2];
  ulonglong auStack_b8 [10];
  longlong alStack_68 [2];
  undefined1 auStack_58 [12];
  DWORD local_4c;
  undefined1 local_48 [8];
  
  if (DAT_14002e0a0 == 0) {
    DAT_14002e0a0 = 1;
    auStack_b8[5] = 0x14000b557;
    FUN_14000bed0();
    auStack_b8[5] = 0x14000b56e;
    uVar9 = FUN_14000c120();
    puVar6 = PTR_DAT_140026c40;
    DAT_14002e0a4 = 0;
    lVar5 = -uVar9;
    DAT_14002e0a8 = auStack_58 + lVar5;
    if (7 < (longlong)PTR_DAT_140026c40 - (longlong)PTR_DAT_140026c50) {
      uVar9 = (ulonglong)*(uint *)PTR_DAT_140026c50;
      puVar14 = (uint *)PTR_DAT_140026c50;
      if (0xb < (longlong)PTR_DAT_140026c40 - (longlong)PTR_DAT_140026c50) goto LAB_14000b6b0;
LAB_14000b5ad:
      if (*puVar14 == 0) {
        uVar8 = puVar14[1];
        puVar16 = (uint *)param_3;
LAB_14000b5ba:
        puVar7 = PTR_IMAGE_DOS_HEADER_140026c70;
        if (uVar8 == 0) {
          uVar9 = (ulonglong)puVar14[2];
          if (puVar14[2] != 1) {
LAB_14000b860:
            uVar13 = 0x40026620;
            *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b86c;
            FUN_14000b330("  Unknown pseudo relocation protocol version %d.\n",uVar9,puVar16,in_R9);
            *(undefined1 **)((longlong)auStack_b8 + lVar5 + 0x28) = local_48;
            if (DAT_14002e0b0 != (code *)0x0) {
              uVar1 = *(undefined8 *)((longlong)alStack_68 + lVar5 + 8);
              *(undefined4 *)((longlong)auStack_c0 + lVar5) = uVar13;
              *(ulonglong *)((longlong)auStack_b8 + lVar5) = uVar9;
              *(undefined8 *)((longlong)auStack_b8 + lVar5 + 8) = in_XMM2_Qa;
              *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x10) = param_4;
              *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x18) = uVar1;
              *(undefined8 *)((longlong)auStack_e8 + lVar5) = 0x14000b8a3;
              (*DAT_14002e0b0)((longlong)auStack_c0 + lVar5);
            }
            return;
          }
          puVar14 = puVar14 + 3;
          if (puVar6 <= puVar14) {
            return;
          }
          do {
            uVar8 = puVar14[2];
            plVar10 = (longlong *)(puVar7 + *puVar14);
            uVar9 = (ulonglong)uVar8 & 0xff;
            uVar12 = (uint)uVar9;
            in_R9 = *plVar10;
            param_3 = puVar7 + puVar14[1];
            if (uVar12 == 0x20) {
              uVar4 = *(uint *)param_3;
              if ((int)uVar4 < 0) {
                lVar15 = ((ulonglong)uVar4 | 0xffffffff00000000) - (longlong)plVar10;
              }
              else {
                lVar15 = (ulonglong)uVar4 - (longlong)plVar10;
              }
              lVar15 = lVar15 + in_R9;
              if (((uVar8 & 0xc0) == 0) && ((0xffffffff < lVar15 || (lVar15 < -0x80000000))))
              goto LAB_14000b693;
              *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b7bf;
              FUN_14000b3a0((uint *)param_3,(ulonglong)(uVar8 & 0xc0),in_XMM2_Qa,param_4);
              *(uint *)param_3 = (uint)lVar15;
            }
            else if (uVar12 < 0x21) {
              if (uVar12 == 8) {
                bVar2 = (byte)*(uint *)param_3;
                if ((char)bVar2 < '\0') {
                  lVar15 = ((ulonglong)bVar2 | 0xffffffffffffff00) - (longlong)plVar10;
                }
                else {
                  lVar15 = (ulonglong)bVar2 - (longlong)plVar10;
                }
                lVar15 = lVar15 + in_R9;
                if (((uVar8 & 0xc0) == 0) && ((0xff < lVar15 || (lVar15 < -0x80))))
                goto LAB_14000b693;
                *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b70e;
                FUN_14000b3a0((uint *)param_3,(ulonglong)(uVar8 & 0xc0),in_XMM2_Qa,param_4);
                *param_3 = (char)lVar15;
              }
              else {
                if (uVar12 != 0x10) goto LAB_14000b852;
                uVar3 = (ushort)*(uint *)param_3;
                if ((short)uVar3 < 0) {
                  lVar15 = ((ulonglong)uVar3 | 0xffffffffffff0000) - (longlong)plVar10;
                }
                else {
                  lVar15 = (ulonglong)uVar3 - (longlong)plVar10;
                }
                lVar15 = lVar15 + in_R9;
                if (((uVar8 & 0xc0) == 0) && ((lVar15 < -0x8000 || (0xffff < lVar15))))
                goto LAB_14000b693;
                *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b63f;
                FUN_14000b3a0((uint *)param_3,(ulonglong)(uVar8 & 0xc0),in_XMM2_Qa,param_4);
                *(short *)param_3 = (short)lVar15;
              }
            }
            else {
              if (uVar12 != 0x40) {
LAB_14000b852:
                *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b860;
                FUN_14000b330("  Unknown pseudo relocation bit size %d.\n",uVar9,puVar16,in_R9);
                goto LAB_14000b860;
              }
              lVar15 = (*(longlong *)param_3 - (longlong)plVar10) + in_R9;
              if ((uVar8 & 0xc0) == 0) {
                uVar12 = 0;
                if (-1 < lVar15) goto LAB_14000b693;
              }
              else {
                *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b7d8;
                FUN_14000b3a0((uint *)param_3,(ulonglong)uVar8,in_XMM2_Qa,param_4);
                *(longlong *)param_3 = lVar15;
              }
            }
            puVar14 = puVar14 + 3;
            if (puVar6 <= puVar14) goto LAB_14000b720;
          } while( true );
        }
      }
LAB_14000b820:
      puVar7 = PTR_IMAGE_DOS_HEADER_140026c70;
      if (puVar14 < puVar6) {
        do {
          puVar16 = puVar14 + 1;
          uVar8 = *puVar14;
          puVar14 = puVar14 + 2;
          puVar16 = (uint *)(puVar7 + *puVar16);
          uVar12 = *puVar16;
          *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b846;
          FUN_14000b3a0(puVar16,uVar9,in_XMM2_Qa,param_4);
          *puVar16 = uVar8 + uVar12;
        } while (puVar14 < puVar6);
LAB_14000b720:
        if (0 < DAT_14002e0a4) {
          lVar15 = 0;
          iVar17 = 0;
          do {
            pDVar11 = (DWORD *)(DAT_14002e0a8 + lVar15);
            flNewProtect = *pDVar11;
            if (flNewProtect != 0) {
              dwSize = *(SIZE_T *)(pDVar11 + 4);
              lpAddress = *(LPVOID *)(pDVar11 + 2);
              *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b75f;
              VirtualProtect(lpAddress,dwSize,flNewProtect,&local_4c);
            }
            iVar17 = iVar17 + 1;
            lVar15 = lVar15 + 0x28;
          } while (iVar17 < DAT_14002e0a4);
        }
      }
    }
  }
  return;
LAB_14000b693:
  *(longlong *)((longlong)alStack_68 + lVar5) = lVar15;
  uVar9 = (ulonglong)uVar12;
  *(undefined8 *)((longlong)auStack_b8 + lVar5 + 0x28) = 0x14000b6a9;
  FUN_14000b330("%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p.\n"
                ,uVar9,param_3,in_R9);
LAB_14000b6b0:
  if ((int)uVar9 != 0) goto LAB_14000b820;
  uVar8 = puVar14[1];
  uVar9 = (ulonglong)(uVar8 | puVar14[2]);
  puVar16 = (uint *)param_3;
  if ((uVar8 | puVar14[2]) == 0) goto code_r0x00014000b6c6;
  goto LAB_14000b5ba;
code_r0x00014000b6c6:
  puVar14 = puVar14 + 3;
  goto LAB_14000b5ad;
}


// Function: FUN_14000b870

void FUN_14000b870(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined8 param_5)

{
  undefined4 local_38 [2];
  undefined8 local_30;
  undefined8 local_28;
  undefined8 uStack_20;
  undefined8 local_18;
  
  if (DAT_14002e0b0 != (code *)0x0) {
    local_18 = param_5;
    local_38[0] = param_1;
    local_30 = param_2;
    local_28 = param_3;
    uStack_20 = param_4;
    (*DAT_14002e0b0)(local_38);
  }
  return;
}


// Function: FUN_14000b8b0

void FUN_14000b8b0(undefined8 param_1)

{
  DAT_14002e0b0 = param_1;
  __setusermatherr();
  return;
}


// Function: FUN_14000b8c0

undefined8 FUN_14000b8c0(undefined8 *param_1)

{
  uint uVar1;
  code *extraout_RAX;
  code *pcVar2;
  undefined8 uVar3;
  code *extraout_RAX_00;
  code *extraout_RAX_01;
  code *extraout_RAX_02;
  
  uVar1 = *(uint *)*param_1;
  if (((uVar1 & 0x20ffffff) == 0x20474343) && ((((uint *)*param_1)[1] & 1) == 0)) {
    return 0xffffffff;
  }
  if (0xc0000096 < uVar1) goto LAB_14000b937;
  if (uVar1 < 0xc000008c) {
    if (uVar1 == 0xc0000005) {
      signal(0xb);
      if (extraout_RAX_02 == (code *)0x1) {
        signal(0xb);
        return 0xffffffff;
      }
      if (extraout_RAX_02 != (code *)0x0) {
        (*extraout_RAX_02)(0xb);
        return 0xffffffff;
      }
      goto LAB_14000b937;
    }
    if (uVar1 < 0xc0000006) {
      if (uVar1 == 0x80000002) {
        return 0xffffffff;
      }
      goto LAB_14000b937;
    }
    if (uVar1 == 0xc0000008) {
      return 0xffffffff;
    }
    if (uVar1 != 0xc000001d) goto LAB_14000b937;
switchD_14000b911_caseD_c0000096:
    signal(4);
    if (extraout_RAX_00 == (code *)0x1) {
      signal(4);
    }
    else {
      if (extraout_RAX_00 == (code *)0x0) goto LAB_14000b937;
      (*extraout_RAX_00)(4);
    }
  }
  else {
    switch(uVar1) {
    case 0xc000008d:
    case 0xc000008e:
    case 0xc000008f:
    case 0xc0000090:
    case 0xc0000091:
    case 0xc0000093:
      signal(8);
      pcVar2 = extraout_RAX;
      if (extraout_RAX == (code *)0x1) {
        signal(8);
        FUN_14000b320();
        return 0xffffffff;
      }
      break;
    default:
      goto switchD_14000b911_caseD_c0000092;
    case 0xc0000094:
      signal(8);
      pcVar2 = extraout_RAX_01;
      if (extraout_RAX_01 == (code *)0x1) {
        signal(8);
        return 0xffffffff;
      }
      break;
    case 0xc0000096:
      goto switchD_14000b911_caseD_c0000096;
    }
    if (pcVar2 == (code *)0x0) {
LAB_14000b937:
      if (DAT_14002e0d0 != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00014000b94c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        uVar3 = (*DAT_14002e0d0)(param_1);
        return uVar3;
      }
      return 0;
    }
    (*pcVar2)(8);
  }
switchD_14000b911_caseD_c0000092:
  return 0xffffffff;
}


// Function: FUN_14000ba80

void FUN_14000ba80(void)

{
  DWORD *pDVar1;
  DWORD DVar2;
  LPVOID pvVar3;
  
  EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
  for (pDVar1 = DAT_14002e0e0; pDVar1 != (DWORD *)0x0; pDVar1 = *(DWORD **)(pDVar1 + 4)) {
    pvVar3 = TlsGetValue(*pDVar1);
    DVar2 = GetLastError();
    if ((pvVar3 != (LPVOID)0x0) && (DVar2 == 0)) {
      (**(code **)(pDVar1 + 2))(pvVar3);
    }
  }
                    /* WARNING: Could not recover jumptable at 0x00014000baf4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
  return;
}


// Function: FUN_14000bb00

undefined8 FUN_14000bb00(undefined4 param_1,undefined8 param_2)

{
  undefined4 *puVar1;
  
  if (DAT_14002e0e8 != 0) {
    puVar1 = calloc(1,0x18);
    if (puVar1 == (undefined4 *)0x0) {
      return 0xffffffff;
    }
    *(undefined8 *)(puVar1 + 2) = param_2;
    *puVar1 = param_1;
    EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
    *(undefined4 **)(puVar1 + 4) = DAT_14002e0e0;
    DAT_14002e0e0 = puVar1;
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
  }
  return 0;
}


// Function: FUN_14000bb80

undefined8 FUN_14000bb80(int param_1)

{
  int *piVar1;
  int *_Memory;
  int *piVar2;
  
  if (DAT_14002e0e8 == 0) {
    return 0;
  }
  EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
  if (DAT_14002e0e0 != (int *)0x0) {
    piVar1 = DAT_14002e0e0;
    piVar2 = (int *)0x0;
    do {
      _Memory = piVar1;
      piVar1 = *(int **)(_Memory + 4);
      if (*_Memory == param_1) {
        if (piVar2 != (int *)0x0) {
          *(int **)(piVar2 + 4) = piVar1;
          piVar1 = DAT_14002e0e0;
        }
        DAT_14002e0e0 = piVar1;
        free(_Memory);
        break;
      }
      piVar2 = _Memory;
    } while (piVar1 != (int *)0x0);
  }
  LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
  return 0;
}


// Function: FUN_14000bc20

undefined8 FUN_14000bc20(undefined8 param_1,uint param_2)

{
  void *pvVar1;
  void *_Memory;
  
  if (param_2 == 2) {
    FUN_14000b320();
    return 1;
  }
  if (param_2 < 3) {
    if (param_2 == 0) {
      if (DAT_14002e0e8 != 0) {
        FUN_14000ba80();
      }
      if (DAT_14002e0e8 == 1) {
        DAT_14002e0e8 = 1;
        _Memory = DAT_14002e0e0;
        while (_Memory != (void *)0x0) {
          pvVar1 = *(void **)((longlong)_Memory + 0x10);
          free(_Memory);
          _Memory = pvVar1;
        }
        DAT_14002e0e0 = (void *)0x0;
        DAT_14002e0e8 = 0;
        DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
      }
    }
    else {
      if (DAT_14002e0e8 == 0) {
        InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_14002e100);
      }
      DAT_14002e0e8 = 1;
    }
  }
  else if ((param_2 == 3) && (DAT_14002e0e8 != 0)) {
    FUN_14000ba80();
  }
  return 1;
}


// Function: FUN_14000bd20

bool FUN_14000bd20(short *param_1)

{
  if ((*param_1 == 0x5a4d) &&
     (*(int *)((longlong)param_1 + (longlong)*(int *)(param_1 + 0x1e)) == 0x4550)) {
    return (short)((int *)((longlong)param_1 + (longlong)*(int *)(param_1 + 0x1e)))[6] == 0x20b;
  }
  return false;
}


// Function: FUN_14000bd50

longlong FUN_14000bd50(longlong param_1,ulonglong param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar3 = param_1 + *(int *)(param_1 + 0x3c);
  lVar2 = lVar3 + 0x18 + (ulonglong)*(ushort *)(lVar3 + 0x14);
  if (*(ushort *)(lVar3 + 6) != 0) {
    lVar1 = lVar2 + 0x28;
    do {
      if ((*(uint *)(lVar2 + 0xc) <= param_2) &&
         (param_2 < *(uint *)(lVar2 + 0xc) + *(int *)(lVar2 + 8))) {
        return lVar2;
      }
      lVar2 = lVar2 + 0x28;
    } while (lVar2 != lVar1 + (ulonglong)(*(ushort *)(lVar3 + 6) - 1) * 0x28);
  }
  return 0;
}


// Function: FUN_14000bda0

/* WARNING: Enum "SectionFlags": Some values do not have unique names */

IMAGE_SECTION_HEADER * FUN_14000bda0(char *param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  int iVar2;
  size_t sVar3;
  int *piVar4;
  IMAGE_SECTION_HEADER *_Str1;
  
  sVar3 = strlen(param_1);
  if (sVar3 < 9) {
    if (((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 != 0x5a4d) ||
        (piVar4 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                         *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar4 != 0x4550)) ||
       ((short)piVar4[6] != 0x20b)) {
      return (IMAGE_SECTION_HEADER *)0x0;
    }
    _Str1 = (IMAGE_SECTION_HEADER *)((longlong)piVar4 + (ulonglong)*(ushort *)(piVar4 + 5) + 0x18);
    if (*(ushort *)((longlong)piVar4 + 6) != 0) {
      pIVar1 = _Str1 + (ulonglong)(*(ushort *)((longlong)piVar4 + 6) - 1) + 1;
      do {
        iVar2 = strncmp(_Str1->Name,param_1,8);
        if (iVar2 == 0) {
          return _Str1;
        }
        _Str1 = _Str1 + 1;
      } while (_Str1 != pIVar1);
    }
  }
  return (IMAGE_SECTION_HEADER *)0x0;
}


// Function: FUN_14000be50

/* WARNING: Enum "SectionFlags": Some values do not have unique names */

IMAGE_SECTION_HEADER * FUN_14000be50(longlong param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  IMAGE_SECTION_HEADER *pIVar2;
  int *piVar3;
  
  if (((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
      (piVar3 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                       *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar3 == 0x4550)) &&
     ((short)piVar3[6] == 0x20b)) {
    pIVar2 = (IMAGE_SECTION_HEADER *)((longlong)piVar3 + (ulonglong)*(ushort *)(piVar3 + 5) + 0x18);
    if (*(ushort *)((longlong)piVar3 + 6) != 0) {
      pIVar1 = pIVar2 + (ulonglong)(*(ushort *)((longlong)piVar3 + 6) - 1) + 1;
      do {
        if (((ulonglong)(uint)pIVar2->VirtualAddress <=
             (ulonglong)(param_1 - (longlong)PTR_IMAGE_DOS_HEADER_140026c70)) &&
           ((ulonglong)(param_1 - (longlong)PTR_IMAGE_DOS_HEADER_140026c70) <
            (ulonglong)(pIVar2->VirtualAddress + (pIVar2->Misc).PhysicalAddress))) {
          return pIVar2;
        }
        pIVar2 = pIVar2 + 1;
      } while (pIVar2 != pIVar1);
    }
    return (IMAGE_SECTION_HEADER *)0x0;
  }
  return (IMAGE_SECTION_HEADER *)0x0;
}


// Function: FUN_14000bed0

undefined2 FUN_14000bed0(void)

{
  int *piVar1;
  
  if (((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
      (piVar1 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                       *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar1 == 0x4550)) &&
     ((short)piVar1[6] == 0x20b)) {
    return *(undefined2 *)((longlong)piVar1 + 6);
  }
  return 0;
}


// Function: FUN_14000bf10

/* WARNING: Enum "SectionFlags": Some values do not have unique names */

IMAGE_SECTION_HEADER * FUN_14000bf10(longlong param_1)

{
  IMAGE_SECTION_HEADER *pIVar1;
  IMAGE_SECTION_HEADER *pIVar2;
  int *piVar3;
  
  if (((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
      (piVar3 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                       *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar3 == 0x4550)) &&
     ((short)piVar3[6] == 0x20b)) {
    pIVar2 = (IMAGE_SECTION_HEADER *)((longlong)piVar3 + (ulonglong)*(ushort *)(piVar3 + 5) + 0x18);
    if (*(ushort *)((longlong)piVar3 + 6) != 0) {
      pIVar1 = pIVar2 + (ulonglong)(*(ushort *)((longlong)piVar3 + 6) - 1) + 1;
      do {
        if ((pIVar2->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
          if (param_1 == 0) {
            return pIVar2;
          }
          param_1 = param_1 + -1;
        }
        pIVar2 = pIVar2 + 1;
      } while (pIVar1 != pIVar2);
    }
    return (IMAGE_SECTION_HEADER *)0x0;
  }
  return (IMAGE_SECTION_HEADER *)0x0;
}


// Function: FUN_14000bf90

IMAGE_DOS_HEADER * FUN_14000bf90(void)

{
  IMAGE_DOS_HEADER *pIVar1;
  
  if ((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
     (*(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)) ==
      0x4550)) {
    pIVar1 = (IMAGE_DOS_HEADER *)0x0;
    if ((short)*(int *)((longlong)
                        (PTR_IMAGE_DOS_HEADER_140026c70 +
                        *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)) + 0x18) == 0x20b) {
      pIVar1 = (IMAGE_DOS_HEADER *)PTR_IMAGE_DOS_HEADER_140026c70;
    }
    return pIVar1;
  }
  return (IMAGE_DOS_HEADER *)0x0;
}


// Function: FUN_14000bfd0

uint FUN_14000bfd0(longlong param_1)

{
  longlong lVar1;
  longlong lVar2;
  int *piVar3;
  
  if (((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
      (piVar3 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                       *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar3 == 0x4550)) &&
     ((short)piVar3[6] == 0x20b)) {
    lVar2 = (longlong)piVar3 + (ulonglong)*(ushort *)(piVar3 + 5) + 0x18;
    if (*(ushort *)((longlong)piVar3 + 6) != 0) {
      lVar1 = lVar2 + 0x28;
      while (((ulonglong)(param_1 - (longlong)PTR_IMAGE_DOS_HEADER_140026c70) <
              (ulonglong)*(uint *)(lVar2 + 0xc) ||
             ((ulonglong)(*(uint *)(lVar2 + 0xc) + *(int *)(lVar2 + 8)) <=
              (ulonglong)(param_1 - (longlong)PTR_IMAGE_DOS_HEADER_140026c70)))) {
        lVar2 = lVar2 + 0x28;
        if (lVar2 == lVar1 + (ulonglong)(*(ushort *)((longlong)piVar3 + 6) - 1) * 0x28) {
          return 0;
        }
      }
      return ~*(uint *)(lVar2 + 0x24) >> 0x1f;
    }
  }
  return 0;
}


// Function: FUN_14000c060

char * FUN_14000c060(int param_1)

{
  longlong lVar1;
  ulonglong uVar2;
  undefined *puVar3;
  int *piVar4;
  longlong lVar5;
  
  if ((((*(short *)PTR_IMAGE_DOS_HEADER_140026c70 == 0x5a4d) &&
       (piVar4 = (int *)(PTR_IMAGE_DOS_HEADER_140026c70 +
                        *(int *)(PTR_IMAGE_DOS_HEADER_140026c70 + 0x3c)), *piVar4 == 0x4550)) &&
      ((short)piVar4[6] == 0x20b)) && (uVar2 = (ulonglong)(uint)piVar4[0x24], piVar4[0x24] != 0)) {
    lVar5 = (longlong)piVar4 + (ulonglong)*(ushort *)(piVar4 + 5) + 0x18;
    if (*(ushort *)((longlong)piVar4 + 6) != 0) {
      lVar1 = lVar5 + 0x28;
      while ((uVar2 < *(uint *)(lVar5 + 0xc) ||
             (*(uint *)(lVar5 + 0xc) + *(int *)(lVar5 + 8) <= uVar2))) {
        lVar5 = lVar5 + 0x28;
        if (lVar1 + (ulonglong)(*(ushort *)((longlong)piVar4 + 6) - 1) * 0x28 == lVar5) {
          return (char *)0x0;
        }
      }
      for (puVar3 = PTR_IMAGE_DOS_HEADER_140026c70 + uVar2;
          (*(int *)(puVar3 + 4) != 0 || (*(int *)(puVar3 + 0xc) != 0)); puVar3 = puVar3 + 0x14) {
        if (param_1 < 1) {
          return PTR_IMAGE_DOS_HEADER_140026c70 + *(uint *)(puVar3 + 0xc);
        }
        param_1 = param_1 + -1;
      }
      return (char *)0x0;
    }
  }
  return (char *)0x0;
}


// Function: FUN_14000c120

ulonglong FUN_14000c120(void)

{
  ulonglong in_RAX;
  ulonglong uVar1;
  undefined8 *puVar2;
  undefined8 local_res8 [4];
  
  puVar2 = local_res8;
  uVar1 = in_RAX;
  if (0xfff < in_RAX) {
    do {
      puVar2 = puVar2 + -0x200;
      *puVar2 = *puVar2;
      uVar1 = uVar1 - 0x1000;
    } while (0x1000 < uVar1);
  }
  *(undefined8 *)((longlong)puVar2 - uVar1) = *(undefined8 *)((longlong)puVar2 - uVar1);
  return in_RAX;
}


// Function: FUN_14000c170

undefined8 FUN_14000c170(PCONDITION_VARIABLE param_1)

{
  WakeAllConditionVariable(param_1);
  return 0;
}


// Function: FUN_14000c190

undefined8 FUN_14000c190(PCONDITION_VARIABLE param_1)

{
  WakeConditionVariable(param_1);
  return 0;
}


// Function: FUN_14000c1b0

DWORD FUN_14000c1b0(PCONDITION_VARIABLE param_1,PCRITICAL_SECTION param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = SleepConditionVariableCS(param_1,param_2,0xffffffff);
  if (BVar1 != 0) {
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000c1d4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  DVar2 = GetLastError();
  return DVar2;
}


// Function: FUN_14000c1e0

DWORD FUN_14000c1e0(PCONDITION_VARIABLE param_1,PCRITICAL_SECTION param_2,longlong *param_3)

{
  BOOL BVar1;
  DWORD DVar2;
  ulonglong uVar3;
  _FILETIME local_20;
  
  GetSystemTimeAsFileTime(&local_20);
  DVar2 = 0;
  uVar3 = (longlong)(((int)param_3[1] + 99) / 100) + *param_3 * 10000000;
  if ((longlong)local_20 + 0xfe624e212ac18000U <= uVar3) {
    DVar2 = (DWORD)(((uVar3 - ((longlong)local_20 + 0xfe624e212ac18000U)) + 9999999) / 10000000);
  }
  BVar1 = SleepConditionVariableCS(param_1,param_2,DVar2);
  if (BVar1 != 0) {
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000c277. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  DVar2 = GetLastError();
  return DVar2;
}


// Function: FUN_14000c280

ulonglong FUN_14000c280(longlong *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  _FILETIME local_10;
  
  GetSystemTimeAsFileTime(&local_10);
  uVar2 = (longlong)(((int)param_1[1] + 99) / 100) + *param_1 * 10000000;
  uVar1 = 0;
  if ((longlong)local_10 + 0xfe624e212ac18000U <= uVar2) {
    uVar1 = ((uVar2 - ((longlong)local_10 + 0xfe624e212ac18000U)) + 9999999) / 10000000;
  }
  return uVar1;
}


// Function: FUN_14000c300

undefined8 FUN_14000c300(HANDLE param_1)

{
  CloseHandle(param_1);
  return 0;
}


// Function: FUN_14000c320

bool FUN_14000c320(HANDLE param_1,HANDLE param_2)

{
  DWORD DVar1;
  DWORD DVar2;
  
  DVar1 = GetThreadId(param_1);
  DVar2 = GetThreadId(param_2);
  return DVar1 == DVar2;
}


// Function: FUN_14000c350

undefined8 FUN_14000c350(void)

{
  Sleep(0);
  return 0;
}


// Function: FUN_14000c370

undefined8 FUN_14000c370(int *param_1,undefined *param_2)

{
  int *piVar1;
  int iVar2;
  
  if (*param_1 == 0) {
    LOCK();
    piVar1 = param_1 + 1;
    *piVar1 = *piVar1 + 1;
    UNLOCK();
    if (*piVar1 == 0) {
      (*(code *)param_2)();
      *param_1 = 1;
    }
    else {
      iVar2 = *param_1;
      while ((iVar2 == 0 && (Sleep(0), *param_1 == 0))) {
        Sleep(0);
        iVar2 = *param_1;
      }
    }
  }
  return 0;
}


// Function: FUN_14000c3d0

void FUN_14000c3d0(DWORD *param_1,longlong param_2)

{
  DWORD DVar1;
  
  DVar1 = TlsAlloc();
  if (DVar1 != 0xffffffff) {
    *param_1 = DVar1;
    FUN_140012420(DVar1,param_2);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000c406. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  GetLastError();
  return;
}


// Function: FUN_14000c410

DWORD FUN_14000c410(DWORD param_1)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = TlsFree(param_1);
  if (BVar1 != 0) {
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000c42c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  DVar2 = GetLastError();
  return DVar2;
}


// Function: FUN_14000c440

LPVOID FUN_14000c440(DWORD param_1)

{
  DWORD dwErrCode;
  LPVOID pvVar1;
  
  dwErrCode = GetLastError();
  pvVar1 = TlsGetValue(param_1);
  SetLastError(dwErrCode);
  return pvVar1;
}


// Function: FUN_14000c470

DWORD FUN_14000c470(DWORD param_1,LPVOID param_2)

{
  BOOL BVar1;
  DWORD DVar2;
  
  BVar1 = TlsSetValue(param_1,param_2);
  if (BVar1 != 0) {
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000c48c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  DVar2 = GetLastError();
  return DVar2;
}


// Function: FUN_14000c4c0

undefined8 FUN_14000c4c0(LPCRITICAL_SECTION param_1)

{
  EnterCriticalSection(param_1);
  return 0;
}


// Function: FUN_14000c4e0

undefined8 FUN_14000c4e0(LPCRITICAL_SECTION param_1)

{
  BOOL BVar1;
  
  BVar1 = TryEnterCriticalSection(param_1);
  if (BVar1 != 0) {
    if (param_1->RecursionCount < 2) {
      return 0;
    }
    LeaveCriticalSection(param_1);
  }
  return 1;
}


// Function: FUN_14000c520

undefined8 FUN_14000c520(LPCRITICAL_SECTION param_1)

{
  LeaveCriticalSection(param_1);
  return 0;
}


// Function: FUN_14000c540

bool FUN_14000c540(LPCRITICAL_SECTION param_1)

{
  BOOL BVar1;
  
  BVar1 = TryEnterCriticalSection(param_1);
  return BVar1 == 0;
}


// Function: FUN_14000c560

undefined8 FUN_14000c560(undefined8 *param_1)

{
  undefined8 *local_res8 [4];
  
  local_res8[0] = param_1;
  RaiseException(0x22474343,0,1,(ULONG_PTR *)local_res8);
  (*(code *)local_res8[0][2])(1,0x1a,*local_res8[0],local_res8[0],0,local_res8[0][6]);
  return 0x10;
}


// Function: FUN_14000c5c0

undefined8 FUN_14000c5c0(longlong param_1,uint param_2)

{
  if (param_2 < 2) {
    return *(undefined8 *)(param_1 + 0x10 + (longlong)(int)param_2 * 8);
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_14000c5e0

void FUN_14000c5e0(longlong param_1,uint param_2,undefined8 param_3)

{
  if (param_2 < 2) {
    *(undefined8 *)(param_1 + 0x10 + (longlong)(int)param_2 * 8) = param_3;
    return;
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_14000c610

undefined8 FUN_14000c610(longlong param_1)

{
  return *(undefined8 *)(param_1 + 8);
}


// Function: FUN_14000c620

undefined8 FUN_14000c620(longlong param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 8);
  *param_2 = 0;
  return uVar1;
}


// Function: FUN_14000c630

void FUN_14000c630(longlong param_1,undefined8 param_2)

{
  *(undefined8 *)(param_1 + 8) = param_2;
  return;
}


// Function: FUN_14000c640

undefined8 FUN_14000c640(longlong param_1)

{
  return *(undefined8 *)(*(longlong *)(param_1 + 0x20) + 0x38);
}


// Function: FUN_14000c650

longlong FUN_14000c650(longlong param_1)

{
  return (ulonglong)**(uint **)(*(longlong *)(param_1 + 0x20) + 0x10) +
         *(longlong *)(*(longlong *)(param_1 + 0x20) + 8);
}


// Function: FUN_14000c660

longlong FUN_14000c660(DWORD64 param_1)

{
  PRUNTIME_FUNCTION p_Var1;
  longlong lVar2;
  ulonglong local_10 [2];
  
  p_Var1 = RtlLookupFunctionEntry(param_1,local_10,(PUNWIND_HISTORY_TABLE)0x0);
  lVar2 = 0;
  if (p_Var1 != (PRUNTIME_FUNCTION)0x0) {
    lVar2 = p_Var1->BeginAddress + local_10[0];
  }
  return lVar2;
}


// Function: FUN_14000c690

undefined8 FUN_14000c690(void)

{
  return 0;
}


// Function: FUN_14000c6a0

undefined8 FUN_14000c6a0(longlong param_1)

{
  return *(undefined8 *)(*(longlong *)(param_1 + 0x20) + 8);
}


// Function: FUN_14000c6b0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8
FUN_14000c6b0(PEXCEPTION_RECORD param_1,PVOID param_2,PCONTEXT param_3,ULONG_PTR *param_4,
             undefined *param_5)

{
  DWORD DVar1;
  undefined8 *ReturnValue;
  PUNWIND_HISTORY_TABLE HistoryTable;
  int iVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 local_68;
  PVOID pvStack_60;
  PVOID local_58;
  ULONG_PTR UStack_50;
  ULONG_PTR *local_48;
  
  DVar1 = param_1->ExceptionCode;
  ReturnValue = (undefined8 *)param_1->ExceptionInformation[0];
  if ((param_1->ExceptionFlags & 0x20) == 0) {
    if (DVar1 == 0x21474343) {
      if (param_2 != (PVOID)param_1->ExceptionInformation[1]) {
        return 1;
      }
      RtlUnwindEx(param_2,(PVOID)param_1->ExceptionInformation[2],param_1,ReturnValue,param_3,
                  (PUNWIND_HISTORY_TABLE)param_4[8]);
                    /* WARNING: Subroutine does not return */
      abort();
    }
    local_68 = *(undefined8 *)(param_4[5] + 0x98);
    pvStack_60 = (PVOID)*param_4;
    local_58 = _DAT_140026710;
    UStack_50 = _UNK_140026718;
    local_48 = param_4;
    if (DVar1 == 0x22474343) {
      (*(code *)ReturnValue[2])(1,10,*ReturnValue,ReturnValue,&local_68,ReturnValue[6]);
      uVar4 = *ReturnValue;
      uVar3 = 10;
    }
    else {
      if (DVar1 != 0x20474343) {
        return 1;
      }
      uVar4 = *ReturnValue;
      if ((param_1->ExceptionFlags & 6) == 0) {
        iVar2 = (*(code *)param_5)(1,1,uVar4,ReturnValue,&local_68);
        if (iVar2 == 8) {
          return 1;
        }
        if ((iVar2 == 6) &&
           (iVar2 = (*(code *)param_5)(1,6,*ReturnValue,ReturnValue,&local_68), iVar2 == 7)) {
          ReturnValue[3] = param_2;
          ReturnValue[4] = pvStack_60;
          ReturnValue[5] = UStack_50;
          param_1->ExceptionInformation[3] = UStack_50;
          HistoryTable = (PUNWIND_HISTORY_TABLE)param_4[8];
          param_1->NumberParameters = 4;
          param_1->ExceptionInformation[1] = (ULONG_PTR)param_2;
          param_1->ExceptionInformation[2] = (ULONG_PTR)pvStack_60;
          RtlUnwindEx(param_2,pvStack_60,param_1,local_58,param_3,HistoryTable);
        }
        goto LAB_14000c784;
      }
      uVar3 = 2;
    }
    iVar2 = (*(code *)param_5)(1,uVar3,uVar4,ReturnValue,&local_68);
    if (iVar2 != 8) {
      if (iVar2 == 7) {
        param_1->ExceptionInformation[3] = UStack_50;
        param_1->ExceptionInformation[1] = (ULONG_PTR)param_2;
        param_1->ExceptionInformation[2] = (ULONG_PTR)pvStack_60;
        RaiseException(0x21474343,1,4,param_1->ExceptionInformation);
      }
LAB_14000c784:
                    /* WARNING: Subroutine does not return */
      abort();
    }
  }
  else {
    *(ULONG_PTR *)(param_4[5] + 0x88) = param_1->ExceptionInformation[3];
  }
  return 1;
}


// Function: FUN_14000c8d0

undefined8 FUN_14000c8d0(ULONG_PTR param_1)

{
  ULONG_PTR local_res8 [4];
  
  *(undefined1 (*) [16])(param_1 + 0x10) = (undefined1  [16])0x0;
  *(undefined1 (*) [16])(param_1 + 0x20) = (undefined1  [16])0x0;
  *(undefined1 (*) [16])(param_1 + 0x30) = (undefined1  [16])0x0;
  local_res8[0] = param_1;
  RaiseException(0x20474343,0,1,local_res8);
  return 5;
}


// Function: FUN_14000c910

void FUN_14000c910(PVOID param_1)

{
  ULONG_PTR UVar1;
  longlong lVar2;
  _EXCEPTION_RECORD **pp_Var3;
  PUNWIND_HISTORY_TABLE p_Var4;
  EXCEPTION_RECORD local_678;
  _UNWIND_HISTORY_TABLE local_5d8;
  _CONTEXT local_4f8;
  
  local_4f8.ContextFlags = 0x10001f;
  UVar1 = *(ULONG_PTR *)((longlong)param_1 + 0x20);
  pp_Var3 = &local_678.ExceptionRecord;
  for (lVar2 = 0x12; lVar2 != 0; lVar2 = lVar2 + -1) {
    *pp_Var3 = (_EXCEPTION_RECORD *)0x0;
    pp_Var3 = pp_Var3 + 1;
  }
  local_678.ExceptionInformation[1] = *(ULONG_PTR *)((longlong)param_1 + 0x18);
  p_Var4 = &local_5d8;
  for (lVar2 = 0x1b; lVar2 != 0; lVar2 = lVar2 + -1) {
    p_Var4->Count = 0;
    p_Var4->LocalHint = '\0';
    p_Var4->GlobalHint = '\0';
    p_Var4->Search = '\0';
    p_Var4->Once = '\0';
    p_Var4 = (PUNWIND_HISTORY_TABLE)&p_Var4->LowAddress;
  }
  local_678.ExceptionInformation[3] = *(ULONG_PTR *)((longlong)param_1 + 0x28);
  local_678._0_8_ = DAT_140026720;
  local_678.NumberParameters = 4;
  local_678.ExceptionInformation[0] = (ULONG_PTR)param_1;
  local_678.ExceptionInformation[2] = UVar1;
  RtlCaptureContext(&local_4f8);
  RtlUnwindEx(*(PVOID *)((longlong)param_1 + 0x18),*(PVOID *)((longlong)param_1 + 0x20),&local_678,
              param_1,&local_4f8,&local_5d8);
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_14000c9c0

void FUN_14000c9c0(undefined8 *param_1)

{
  if (param_1[2] == 0) {
    FUN_14000c8d0((ULONG_PTR)param_1);
  }
  else {
    FUN_14000c560(param_1);
  }
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_14000c9e0

void FUN_14000c9e0(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  *(undefined1 (*) [16])(param_1 + 5) = (undefined1  [16])0x0;
  param_1[7] = 0;
  param_1[2] = param_2;
  param_1[6] = param_3;
  *(undefined1 (*) [16])(param_1 + 3) = (undefined1  [16])0x0;
  FUN_14000c560(param_1);
  return;
}


// Function: FUN_14000ca10

void FUN_14000ca10(longlong param_1)

{
  if (*(code **)(param_1 + 8) != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00014000ca21. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(param_1 + 8))(1,param_1);
    return;
  }
  return;
}


// Function: FUN_14000ca30

undefined8 FUN_14000ca30(undefined *param_1,undefined8 param_2)

{
  DWORD64 *pDVar1;
  DWORD64 *pDVar2;
  DWORD64 ControlPc;
  int iVar3;
  PEXCEPTION_ROUTINE puVar4;
  PRUNTIME_FUNCTION p_Var5;
  longlong lVar6;
  PUNWIND_HISTORY_TABLE p_Var7;
  undefined1 local_678 [16];
  undefined1 local_668 [16];
  DWORD64 *local_658;
  undefined1 local_648 [16];
  undefined1 local_638 [16];
  undefined1 local_628 [16];
  undefined1 local_618 [16];
  undefined1 local_608 [16];
  _UNWIND_HISTORY_TABLE local_5f8;
  _CONTEXT local_518;
  
  local_678 = (undefined1  [16])0x0;
  local_668 = (undefined1  [16])0x0;
  p_Var7 = &local_5f8;
  for (lVar6 = 0x1b; lVar6 != 0; lVar6 = lVar6 + -1) {
    p_Var7->Count = 0;
    p_Var7->LocalHint = '\0';
    p_Var7->GlobalHint = '\0';
    p_Var7->Search = '\0';
    p_Var7->Once = '\0';
    p_Var7 = (PUNWIND_HISTORY_TABLE)&p_Var7->LowAddress;
  }
  local_658 = (DWORD64 *)0x0;
  local_648 = (undefined1  [16])0x0;
  local_518.ContextFlags = 0x10001f;
  local_638 = (undefined1  [16])0x0;
  local_628 = (undefined1  [16])0x0;
  local_618 = (undefined1  [16])0x0;
  local_608 = (undefined1  [16])0x0;
  RtlCaptureContext(&local_518);
  local_628._8_8_ = &local_518;
  local_608._0_8_ = &local_5f8;
  local_658 = (DWORD64 *)local_648;
  while( true ) {
    ControlPc = local_518.Rip;
    pDVar1 = local_658;
    *local_658 = local_518.Rip;
    p_Var5 = RtlLookupFunctionEntry(ControlPc,local_658 + 1,&local_5f8);
    pDVar2 = local_658;
    pDVar1[2] = (DWORD64)p_Var5;
    if ((PRUNTIME_FUNCTION)local_658[2] == (PRUNTIME_FUNCTION)0x0) {
      return 5;
    }
    puVar4 = RtlVirtualUnwind(0,local_658[1],local_518.Rip,(PRUNTIME_FUNCTION)local_658[2],
                              &local_518,(PVOID *)(local_658 + 7),local_658 + 3,
                              (PKNONVOLATILE_CONTEXT_POINTERS)0x0);
    local_678._0_8_ = local_518.Rsp;
    pDVar2[6] = (DWORD64)puVar4;
    local_678._8_8_ = local_518.Rip;
    iVar3 = (*(code *)param_1)(local_678,param_2);
    if (iVar3 != 0) break;
    if (local_518.Rip == 0) {
      return 5;
    }
  }
  return 3;
}


// Function: FUN_14000cbb0

void FUN_14000cbb0(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  if (lVar1 != 0) {
    lVar2 = 0;
    do {
      if (param_1[lVar2 + 1] != 0) {
        free(*(void **)(param_1[lVar2 + 1] + -8));
      }
      lVar2 = lVar2 + 1;
    } while (lVar1 != lVar2);
  }
  free(param_1);
  return;
}


// Function: FUN_14000cc00

void * FUN_14000cc00(size_t *param_1)

{
  ulonglong uVar1;
  size_t _Size;
  void *pvVar2;
  void *pvVar3;
  
  uVar1 = param_1[1];
  _Size = *param_1;
  if (uVar1 < 9) {
    pvVar2 = malloc(_Size + 8);
    if (pvVar2 == (void *)0x0) {
LAB_14000cc92:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    pvVar3 = (void *)param_1[3];
    *(void **)pvVar2 = pvVar2;
    pvVar2 = (void *)((longlong)pvVar2 + 8);
  }
  else {
    pvVar3 = malloc(uVar1 + 7 + _Size);
    if (pvVar3 == (void *)0x0) goto LAB_14000cc92;
    pvVar2 = (void *)((longlong)pvVar3 + uVar1 + 7 & -uVar1);
    *(void **)((longlong)pvVar2 + -8) = pvVar3;
    pvVar3 = (void *)param_1[3];
  }
  if (pvVar3 != (void *)0x0) {
    pvVar3 = memcpy(pvVar2,pvVar3,_Size);
    return pvVar3;
  }
  pvVar3 = memset(pvVar2,0,_Size);
  return pvVar3;
}


// Function: FUN_14000cca0

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_14000cca0(size_t *param_1)

{
  ulonglong uVar1;
  undefined *puVar2;
  DWORD dwErrCode;
  BOOL BVar3;
  DWORD DVar4;
  ulonglong *_Memory;
  void *pvVar5;
  undefined8 uVar6;
  ulonglong uVar7;
  size_t sVar8;
  
  puVar2 = PTR_DAT_140026b10;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (param_1[2] != 0) {
      return;
    }
    pvVar5 = FUN_14000cc00(param_1);
    param_1[2] = (size_t)pvVar5;
    return;
  }
  sVar8 = param_1[2];
  if (sVar8 == 0) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
LAB_14000ce81:
      sVar8 = param_1[2];
      if (sVar8 == 0) goto LAB_14000ce8e;
    }
    else {
      if (DAT_140023020 == 0) {
        LOCK();
        _DAT_140023024 = _DAT_140023024 + 1;
        UNLOCK();
        if (_DAT_140023024 == 0) {
          InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_14002e160);
          DVar4 = TlsAlloc();
          if (DVar4 == 0xffffffff) {
            DVar4 = GetLastError();
          }
          else {
            DAT_14002e148 = DVar4;
            uVar6 = FUN_140012420(DVar4,0x14000cbb0);
            DVar4 = (DWORD)uVar6;
          }
          if (DVar4 != 0) goto LAB_14000cee4;
          DAT_140023020 = 1;
        }
        else {
          do {
            Sleep(0);
          } while (DAT_140023020 == 0);
        }
        if (*(int *)puVar2 == 0) goto LAB_14000ce81;
      }
      EnterCriticalSection((LPCRITICAL_SECTION)&DAT_14002e160);
      sVar8 = param_1[2];
      if (sVar8 == 0) {
LAB_14000ce8e:
        sVar8 = DAT_14002e140 + 1;
        DAT_14002e140 = sVar8;
        param_1[2] = sVar8;
      }
      if (*(int *)puVar2 != 0) {
        LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002e160);
      }
    }
  }
  DVar4 = DAT_14002e148;
  dwErrCode = GetLastError();
  _Memory = TlsGetValue(DVar4);
  SetLastError(dwErrCode);
  if (_Memory == (ulonglong *)0x0) {
    _Memory = calloc(sVar8 + 0x21,8);
    if (_Memory == (ulonglong *)0x0) {
LAB_14000cee4:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    *_Memory = sVar8 + 0x20;
  }
  else {
    uVar1 = *_Memory;
    if (sVar8 <= uVar1) goto LAB_14000cd1b;
    uVar7 = uVar1 * 2;
    if (uVar1 * 2 < sVar8) {
      uVar7 = sVar8 + 0x20;
    }
    _Memory = realloc(_Memory,uVar7 * 8 + 8);
    if (_Memory == (ulonglong *)0x0) goto LAB_14000cee4;
    *_Memory = uVar7;
    memset(_Memory + uVar1 + 1,0,(uVar7 - uVar1) * 8);
  }
  BVar3 = TlsSetValue(DAT_14002e148,_Memory);
  if (BVar3 == 0) {
    GetLastError();
  }
LAB_14000cd1b:
  if (_Memory[sVar8] == 0) {
    pvVar5 = FUN_14000cc00(param_1);
    _Memory[sVar8] = (ulonglong)pvVar5;
  }
  return;
}


// Function: FUN_14000cf20

void FUN_14000cf20(FILE *param_1,byte *param_2,ulonglong *param_3)

{
  int iVar1;
  
  iVar1 = FUN_14000eb10(0x4000,param_1,0,param_2,param_3);
  *(undefined1 *)((longlong)&param_1->_ptr + (longlong)iVar1) = 0;
  return;
}


// Function: FUN_14000cf60

void FUN_14000cf60(uint param_1,ulonglong *param_2,uint param_3,uint *param_4,uint *param_5)

{
  uint uVar1;
  int iVar2;
  ushort uVar3;
  uint local_24;
  undefined8 local_20;
  ulonglong local_18;
  uint local_10;
  
  local_18 = *param_2;
  local_10 = (uint)param_2[1];
  uVar3 = (ushort)local_10 & 0x7fff;
  if ((local_10 & 0x7fff) == 0) {
    if ((int)local_18 == 0 && (int)(local_18 >> 0x20) == 0) {
      local_24 = 0;
      iVar2 = 0;
    }
    else {
      if ((longlong)local_18 < 0) goto LAB_14000cf9d;
      local_24 = 2;
      iVar2 = -0x403d;
    }
  }
  else if (uVar3 == 0x7fff) {
    if ((local_18 & 0x7fffffff00000000) != 0 || (int)local_18 != 0) {
      local_24 = 4;
      iVar2 = 0;
      uVar1 = 0;
      goto LAB_14000cfb5;
    }
    local_24 = 3;
    iVar2 = 0;
  }
  else {
LAB_14000cf9d:
    local_24 = 1;
    iVar2 = (int)(short)(uVar3 + 0xbfc2);
  }
  uVar1 = local_10 & 0x8000;
LAB_14000cfb5:
  *param_5 = uVar1;
  FUN_14000f790((int *)&DAT_140023040,iVar2,(uint *)&local_18,&local_24,param_1,param_3,param_4,
                &local_20);
  return;
}


// Function: FUN_14000d050

void FUN_14000d050(int param_1,undefined8 *param_2)

{
  int iVar1;
  
  if (((*(uint *)(param_2 + 1) & 0x4000) != 0) ||
     (iVar1 = *(int *)((longlong)param_2 + 0x24), iVar1 < *(int *)(param_2 + 5))) {
    if ((*(uint *)(param_2 + 1) & 0x2000) != 0) {
      fputc(param_1,(FILE *)*param_2);
      *(int *)((longlong)param_2 + 0x24) = *(int *)((longlong)param_2 + 0x24) + 1;
      return;
    }
    *(char *)((longlong)&((FILE *)*param_2)->_ptr + (longlong)*(int *)((longlong)param_2 + 0x24)) =
         (char)param_1;
    iVar1 = *(int *)((longlong)param_2 + 0x24);
  }
  *(int *)((longlong)param_2 + 0x24) = iVar1 + 1;
  return;
}


// Function: FUN_14000d0b0

void FUN_14000d0b0(longlong param_1,int param_2,undefined8 *param_3)

{
  int iVar1;
  longlong lVar2;
  int iVar3;
  longlong lVar4;
  LPSTR pCVar5;
  LPSTR pCVar6;
  CHAR local_58 [24];
  
  FUN_140011e20(local_58,L'\0');
  iVar1 = *(int *)(param_3 + 2);
  iVar3 = iVar1;
  if (param_2 <= iVar1) {
    iVar3 = param_2;
  }
  if (-1 < iVar1) {
    param_2 = iVar3;
  }
  if (param_2 < *(int *)((longlong)param_3 + 0xc)) {
    iVar1 = *(int *)((longlong)param_3 + 0xc) - param_2;
    *(int *)((longlong)param_3 + 0xc) = iVar1;
    if ((*(byte *)((longlong)param_3 + 9) & 4) == 0) {
      *(int *)((longlong)param_3 + 0xc) = iVar1 + -1;
      do {
        FUN_14000d050(0x20,param_3);
        iVar1 = *(int *)((longlong)param_3 + 0xc);
        *(int *)((longlong)param_3 + 0xc) = iVar1 + -1;
      } while (iVar1 != 0);
      if (param_2 < 1) goto LAB_14000d1cd;
    }
    else if (param_2 < 1) {
      *(int *)((longlong)param_3 + 0xc) = *(int *)((longlong)param_3 + 0xc) + -1;
      goto LAB_14000d1c0;
    }
  }
  else {
    *(undefined4 *)((longlong)param_3 + 0xc) = 0xffffffff;
    if (param_2 < 1) {
      *(undefined4 *)((longlong)param_3 + 0xc) = 0xfffffffe;
      return;
    }
  }
  lVar4 = 0;
  do {
    lVar2 = FUN_140011e20(local_58,*(WCHAR *)(param_1 + lVar4 * 2));
    if ((int)lVar2 < 1) goto LAB_14000d1cd;
    pCVar5 = local_58;
    do {
      while( true ) {
        pCVar6 = pCVar5 + 1;
        if (((*(uint *)(param_3 + 1) & 0x4000) != 0) ||
           (iVar1 = *(int *)((longlong)param_3 + 0x24), iVar1 < *(int *)(param_3 + 5))) break;
LAB_14000d15a:
        *(int *)((longlong)param_3 + 0x24) = iVar1 + 1;
        pCVar5 = pCVar6;
        if (pCVar6 == local_58 + (ulonglong)((int)lVar2 - 1) + 1) goto LAB_14000d19c;
      }
      if ((*(uint *)(param_3 + 1) & 0x2000) == 0) {
        *(CHAR *)((longlong)&((FILE *)*param_3)->_ptr + (longlong)*(int *)((longlong)param_3 + 0x24)
                 ) = *pCVar5;
        iVar1 = *(int *)((longlong)param_3 + 0x24);
        goto LAB_14000d15a;
      }
      fputc((int)*pCVar5,(FILE *)*param_3);
      *(int *)((longlong)param_3 + 0x24) = *(int *)((longlong)param_3 + 0x24) + 1;
      pCVar5 = pCVar6;
    } while (pCVar6 != local_58 + (ulonglong)((int)lVar2 - 1) + 1);
LAB_14000d19c:
    lVar4 = lVar4 + 1;
  } while (0 < param_2 - (int)lVar4);
  iVar1 = *(int *)((longlong)param_3 + 0xc);
  *(int *)((longlong)param_3 + 0xc) = iVar1 + -1;
  if (iVar1 < 1) {
    return;
  }
LAB_14000d1c0:
  do {
    FUN_14000d050(0x20,param_3);
LAB_14000d1cd:
    iVar1 = *(int *)((longlong)param_3 + 0xc);
    *(int *)((longlong)param_3 + 0xc) = iVar1 + -1;
  } while (0 < iVar1);
  return;
}


// Function: FUN_14000d250

void FUN_14000d250(char *param_1,uint param_2,undefined8 *param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  char *pcVar4;
  
  uVar1 = *(uint *)(param_3 + 2);
  uVar3 = uVar1;
  if ((int)param_2 <= (int)uVar1) {
    uVar3 = param_2;
  }
  if (-1 < (int)uVar1) {
    param_2 = uVar3;
  }
  if ((int)param_2 < *(int *)((longlong)param_3 + 0xc)) {
    iVar2 = *(int *)((longlong)param_3 + 0xc) - param_2;
    *(int *)((longlong)param_3 + 0xc) = iVar2;
    uVar1 = *(uint *)(param_3 + 1);
    if ((uVar1 & 0x400) == 0) {
      *(int *)((longlong)param_3 + 0xc) = iVar2 + -1;
      do {
        FUN_14000d050(0x20,param_3);
        iVar2 = *(int *)((longlong)param_3 + 0xc);
        *(int *)((longlong)param_3 + 0xc) = iVar2 + -1;
      } while (iVar2 != 0);
      if (param_2 == 0) goto LAB_14000d2f1;
      goto LAB_14000d294;
    }
    if (param_2 == 0) {
      *(int *)((longlong)param_3 + 0xc) = *(int *)((longlong)param_3 + 0xc) + -1;
      goto LAB_14000d301;
    }
  }
  else {
    *(undefined4 *)((longlong)param_3 + 0xc) = 0xffffffff;
    if (param_2 == 0) {
      *(undefined4 *)((longlong)param_3 + 0xc) = 0xfffffffe;
      return;
    }
LAB_14000d294:
    uVar1 = *(uint *)(param_3 + 1);
  }
  pcVar4 = param_1;
  while( true ) {
    if (((uVar1 & 0x4000) != 0) ||
       (iVar2 = *(int *)((longlong)param_3 + 0x24), iVar2 < *(int *)(param_3 + 5))) {
      if ((uVar1 & 0x2000) == 0) {
        *(char *)((longlong)&((FILE *)*param_3)->_ptr + (longlong)*(int *)((longlong)param_3 + 0x24)
                 ) = *pcVar4;
        iVar2 = *(int *)((longlong)param_3 + 0x24);
      }
      else {
        fputc((int)*pcVar4,(FILE *)*param_3);
        iVar2 = *(int *)((longlong)param_3 + 0x24);
      }
    }
    *(int *)((longlong)param_3 + 0x24) = iVar2 + 1;
    if (pcVar4 + 1 == param_1 + param_2) break;
    uVar1 = *(uint *)(param_3 + 1);
    pcVar4 = pcVar4 + 1;
  }
LAB_14000d2f1:
  while (iVar2 = *(int *)((longlong)param_3 + 0xc), *(int *)((longlong)param_3 + 0xc) = iVar2 + -1,
        0 < iVar2) {
    uVar1 = *(uint *)(param_3 + 1);
LAB_14000d301:
    if (((uVar1 & 0x4000) != 0) ||
       (iVar2 = *(int *)((longlong)param_3 + 0x24), iVar2 < *(int *)(param_3 + 5))) {
      if ((uVar1 & 0x2000) == 0) {
        *(undefined1 *)
         ((longlong)&((FILE *)*param_3)->_ptr + (longlong)*(int *)((longlong)param_3 + 0x24)) = 0x20
        ;
        iVar2 = *(int *)((longlong)param_3 + 0x24);
      }
      else {
        fputc(0x20,(FILE *)*param_3);
        iVar2 = *(int *)((longlong)param_3 + 0x24);
      }
    }
    *(int *)((longlong)param_3 + 0x24) = iVar2 + 1;
  }
  return;
}


// Function: FUN_14000d3a0

void FUN_14000d3a0(char *param_1,undefined8 *param_2)

{
  uint uVar1;
  size_t sVar3;
  ulonglong uVar2;
  
  if (param_1 == (char *)0x0) {
    param_1 = "(null)";
  }
  if (*(int *)(param_2 + 2) < 0) {
    sVar3 = strlen(param_1);
    uVar1 = (uint)sVar3;
  }
  else {
    uVar2 = FUN_140011be0(param_1,(longlong)*(int *)(param_2 + 2));
    uVar1 = (uint)uVar2;
  }
  FUN_14000d250(param_1,uVar1,param_2);
  return;
}


// Function: FUN_14000d3f0

void FUN_14000d3f0(int param_1,longlong param_2,undefined8 *param_3)

{
  uint uVar1;
  byte bVar2;
  longlong lVar3;
  byte *pbVar4;
  byte local_c [4];
  
  uVar1 = *(uint *)(param_3 + 1);
  *(undefined4 *)(param_3 + 2) = 0xffffffff;
  if (param_1 == 0) {
    bVar2 = 0x2b;
    if ((uVar1 & 0x100) == 0) {
      if ((uVar1 & 0x40) == 0) {
        pbVar4 = local_c;
      }
      else {
        pbVar4 = local_c + 1;
        local_c[0] = 0x20;
      }
      goto LAB_14000d42c;
    }
  }
  else {
    bVar2 = 0x2d;
  }
  pbVar4 = local_c + 1;
  local_c[0] = bVar2;
LAB_14000d42c:
  lVar3 = 0;
  do {
    pbVar4[lVar3] = *(byte *)(param_2 + lVar3) & 0xdf | (byte)uVar1 & 0x20;
    lVar3 = lVar3 + 1;
  } while (lVar3 != 3);
  FUN_14000d250((char *)local_c,((int)pbVar4 + 3) - (int)local_c,param_3);
  return;
}


// Function: FUN_14000d490

void FUN_14000d490(int param_1,ulonglong param_2,undefined8 *param_3)

{
  FILE *pFVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  byte bVar5;
  int iVar6;
  ulonglong uVar7;
  byte bVar8;
  int iVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  byte *pbVar12;
  byte *pbVar13;
  byte *pbVar14;
  uint uVar15;
  byte bVar16;
  byte bVar17;
  byte *pbVar18;
  byte bVar19;
  int iVar20;
  int iVar21;
  bool bVar22;
  undefined1 auStack_78 [32];
  byte abStack_58 [8];
  byte *local_50;
  
  bVar19 = (byte)param_1;
  if (param_1 == 0x6f) {
    iVar20 = *(int *)(param_3 + 2);
    uVar15 = *(uint *)(param_3 + 1);
    if ((uVar15 & 0x1000) == 0) {
      iVar21 = *(int *)((longlong)param_3 + 0xc);
      uVar7 = FUN_14000c120();
      bVar8 = 3;
      bVar16 = 7;
      puVar11 = auStack_78 + -uVar7;
      pbVar12 = abStack_58 + -uVar7;
      goto LAB_14000d5e5;
    }
    bVar8 = 3;
LAB_14000d4d9:
    iVar21 = *(int *)((longlong)param_3 + 0xc);
    uVar7 = FUN_14000c120();
    lVar2 = -uVar7;
    puVar11 = auStack_78 + lVar2;
    puVar10 = auStack_78 + lVar2;
    pbVar12 = abStack_58 + lVar2;
    bVar16 = (param_1 != 0x6f) * '\b' + 7;
    if (param_2 == 0) goto LAB_14000d538;
LAB_14000d5ee:
    local_50 = pbVar12;
    do {
      pbVar13 = pbVar12;
      pbVar14 = pbVar13 + 1;
      bVar5 = bVar16 & (byte)param_2;
      bVar17 = bVar5 + 0x30;
      bVar5 = bVar5 + 0x37 | bVar19 & 0x20;
      if (bVar17 < 0x3a) {
        bVar5 = bVar17;
      }
      param_2 = param_2 >> (bVar8 & 0x3f);
      *pbVar13 = bVar5;
      pbVar18 = local_50;
      pbVar12 = pbVar14;
    } while (param_2 != 0);
    puVar10 = puVar11;
    pbVar12 = local_50;
    if (pbVar14 == local_50) goto LAB_14000d538;
    iVar6 = (int)pbVar14;
    iVar3 = (int)local_50;
    if (0 < iVar20) {
      iVar9 = iVar6 - iVar3;
      iVar4 = iVar20 - iVar9;
      if (iVar20 - iVar9 < 1) {
        if (param_1 != 0x6f) {
          if (iVar21 <= iVar9) goto LAB_14000d8f0;
          iVar21 = iVar21 - iVar9;
          *(int *)((longlong)param_3 + 0xc) = iVar21;
          goto LAB_14000d66f;
        }
        goto LAB_14000d888;
      }
      goto LAB_14000d551;
    }
    if (param_1 == 0x6f) {
LAB_14000d888:
      if ((uVar15 & 0x800) != 0) {
        *pbVar14 = 0x30;
        pbVar12 = pbVar13 + 2;
        goto LAB_14000d56a;
      }
      iVar6 = iVar6 - iVar3;
      if (iVar6 < iVar21) goto LAB_14000d83a;
      *(undefined4 *)((longlong)param_3 + 0xc) = 0xffffffff;
      pbVar12 = pbVar14;
      goto LAB_14000d595;
    }
    if (iVar6 - iVar3 < iVar21) {
      iVar21 = iVar21 - (iVar6 - iVar3);
      *(int *)((longlong)param_3 + 0xc) = iVar21;
      goto LAB_14000d66f;
    }
LAB_14000d8f0:
    *(undefined4 *)((longlong)param_3 + 0xc) = 0xffffffff;
LAB_14000d8f7:
    iVar21 = -1;
    pbVar12 = pbVar14;
    if ((uVar15 & 0x800) != 0) {
      *pbVar14 = bVar19;
      iVar21 = -1;
      pbVar14[1] = 0x30;
      pbVar12 = pbVar14 + 2;
    }
  }
  else {
    iVar20 = *(int *)(param_3 + 2);
    uVar15 = *(uint *)(param_3 + 1);
    if ((uVar15 & 0x1000) != 0) {
      bVar8 = 4;
      goto LAB_14000d4d9;
    }
    iVar21 = *(int *)((longlong)param_3 + 0xc);
    uVar7 = FUN_14000c120();
    bVar8 = 4;
    bVar16 = 0xf;
    puVar11 = auStack_78 + -uVar7;
    pbVar12 = abStack_58 + -uVar7;
LAB_14000d5e5:
    puVar10 = puVar11;
    if (param_2 != 0) goto LAB_14000d5ee;
LAB_14000d538:
    *(uint *)(param_3 + 1) = uVar15 & 0xfffff7ff;
    pbVar14 = pbVar12;
    pbVar18 = pbVar12;
    iVar4 = iVar20;
    if (iVar20 < 1) {
LAB_14000d813:
      pbVar14 = pbVar12;
      if (iVar20 == 0) goto LAB_14000d573;
      pbVar14 = pbVar12 + 1;
      *pbVar12 = 0x30;
      iVar6 = (int)pbVar14 - (int)pbVar18;
      if (iVar6 < iVar21) goto LAB_14000d837;
LAB_14000d584:
      *(undefined4 *)((longlong)param_3 + 0xc) = 0xffffffff;
      puVar11 = puVar10;
      pbVar12 = pbVar14;
      if (param_1 == 0x6f) {
LAB_14000d595:
        if (pbVar12 <= pbVar18) {
          return;
        }
        uVar15 = *(uint *)(param_3 + 1);
        iVar20 = -2;
        iVar21 = -1;
        goto LAB_14000d6e0;
      }
      uVar15 = *(uint *)(param_3 + 1);
      goto LAB_14000d8f7;
    }
LAB_14000d551:
    pbVar12 = pbVar14 + iVar4;
    *(undefined8 *)(puVar10 + -8) = 0x14000d56a;
    memset(pbVar14,0x30,(longlong)iVar4);
LAB_14000d56a:
    pbVar14 = pbVar12;
    if (pbVar12 == pbVar18) goto LAB_14000d813;
LAB_14000d573:
    iVar6 = (int)pbVar14 - (int)pbVar18;
    if (iVar21 <= iVar6) goto LAB_14000d584;
LAB_14000d837:
    uVar15 = *(uint *)(param_3 + 1);
    puVar11 = puVar10;
LAB_14000d83a:
    iVar21 = iVar21 - iVar6;
    *(int *)((longlong)param_3 + 0xc) = iVar21;
    if (param_1 == 0x6f) {
      pbVar12 = pbVar14;
      if ((-1 < iVar20) || ((uVar15 & 0x600) != 0x200)) goto LAB_14000d684;
      *(undefined8 *)(puVar11 + -8) = 0x14000d879;
      memset(pbVar14,0x30,(longlong)iVar21);
      pbVar14 = pbVar14 + iVar21;
LAB_14000d87d:
      iVar21 = -1;
      pbVar12 = pbVar14;
    }
    else {
LAB_14000d66f:
      if ((uVar15 & 0x800) == 0) {
        pbVar12 = pbVar14;
        if ((-1 < iVar20) || ((uVar15 & 0x600) != 0x200)) {
LAB_14000d684:
          iVar20 = iVar21 + -1;
          if ((uVar15 & 0x400) == 0) {
            do {
              *(undefined8 *)(puVar11 + -8) = 0x14000d6ad;
              FUN_14000d050(0x20,param_3);
              bVar22 = iVar20 != 0;
              iVar20 = iVar20 + -1;
            } while (bVar22);
            iVar20 = -2;
            iVar21 = -1;
            if (pbVar18 < pbVar12) goto LAB_14000d6dd;
            return;
          }
          if (pbVar12 <= pbVar18) goto LAB_14000d73a;
          goto LAB_14000d6e0;
        }
LAB_14000d94b:
        *(undefined8 *)(puVar11 + -8) = 0x14000d95e;
        memset(pbVar14,0x30,(longlong)iVar21);
        pbVar14 = pbVar14 + iVar21;
        if ((uVar15 & 0x800) == 0) goto LAB_14000d87d;
        *pbVar14 = bVar19;
        iVar21 = -1;
        pbVar12 = pbVar14 + 2;
        pbVar14[1] = 0x30;
      }
      else {
        iVar21 = iVar21 + -2;
        if (0 < iVar21) {
          if ((iVar20 < 0) && ((uVar15 & 0x600) == 0x200)) goto LAB_14000d94b;
          *pbVar14 = bVar19;
          pbVar12 = pbVar14 + 2;
          pbVar14[1] = 0x30;
          goto LAB_14000d684;
        }
        *pbVar14 = bVar19;
        pbVar12 = pbVar14 + 2;
        pbVar14[1] = 0x30;
      }
    }
  }
  if (pbVar12 <= pbVar18) {
    return;
  }
  uVar15 = *(uint *)(param_3 + 1);
  iVar20 = iVar21 + -1;
LAB_14000d6e0:
  do {
    pbVar12 = pbVar12 + -1;
    if (((uVar15 & 0x4000) == 0) &&
       (iVar6 = *(int *)((longlong)param_3 + 0x24), *(int *)(param_3 + 5) <= iVar6)) {
LAB_14000d6d2:
      *(int *)((longlong)param_3 + 0x24) = iVar6 + 1;
    }
    else {
      bVar19 = *pbVar12;
      pFVar1 = (FILE *)*param_3;
      if ((uVar15 & 0x2000) == 0) {
        *(byte *)((longlong)&pFVar1->_ptr + (longlong)*(int *)((longlong)param_3 + 0x24)) = bVar19;
        iVar6 = *(int *)((longlong)param_3 + 0x24);
        goto LAB_14000d6d2;
      }
      *(undefined8 *)(puVar11 + -8) = 0x14000d707;
      fputc((int)(char)bVar19,pFVar1);
      *(int *)((longlong)param_3 + 0x24) = *(int *)((longlong)param_3 + 0x24) + 1;
    }
    if (pbVar12 <= pbVar18) break;
LAB_14000d6dd:
    uVar15 = *(uint *)(param_3 + 1);
  } while( true );
  if (iVar21 < 1) {
    return;
  }
  do {
    while( true ) {
      uVar15 = *(uint *)(param_3 + 1);
LAB_14000d73a:
      if (((uVar15 & 0x4000) != 0) ||
         (iVar21 = *(int *)((longlong)param_3 + 0x24), iVar21 < *(int *)(param_3 + 5))) break;
LAB_14000d72b:
      *(int *)((longlong)param_3 + 0x24) = iVar21 + 1;
      bVar22 = iVar20 == 0;
      iVar20 = iVar20 + -1;
      if (bVar22) {
        return;
      }
    }
    pFVar1 = (FILE *)*param_3;
    if ((uVar15 & 0x2000) == 0) {
      *(undefined1 *)((longlong)&pFVar1->_ptr + (longlong)*(int *)((longlong)param_3 + 0x24)) = 0x20
      ;
      iVar21 = *(int *)((longlong)param_3 + 0x24);
      goto LAB_14000d72b;
    }
    *(undefined8 *)(puVar11 + -8) = 0x14000d75f;
    fputc(0x20,pFVar1);
    *(int *)((longlong)param_3 + 0x24) = *(int *)((longlong)param_3 + 0x24) + 1;
    bVar22 = iVar20 == 0;
    iVar20 = iVar20 + -1;
    if (bVar22) {
      return;
    }
  } while( true );
}


// Function: FUN_14000d9b0

void FUN_14000d9b0(ulonglong param_1,undefined8 *param_2)

{
  char *pcVar1;
  char cVar2;
  FILE *pFVar3;
  longlong lVar4;
  int iVar5;
  ulonglong uVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  char *pcVar10;
  char *_Dst;
  bool bVar11;
  undefined8 auStack_70 [5];
  char local_48 [8];
  
  iVar5 = *(int *)(param_2 + 2);
  uVar8 = *(uint *)(param_2 + 1);
  iVar7 = *(int *)((longlong)param_2 + 0xc);
  auStack_70[0] = 0x14000da05;
  uVar6 = FUN_14000c120();
  lVar4 = -uVar6;
  pcVar1 = local_48 + lVar4;
  if ((uVar8 & 0x80) == 0) {
LAB_14000da23:
    if (param_1 != 0) goto LAB_14000da2c;
    bVar11 = true;
    pcVar10 = pcVar1;
    _Dst = pcVar1;
    iVar9 = iVar5;
    if (0 < iVar5) goto LAB_14000daca;
LAB_14000dae6:
    if ((iVar5 == 0) || (pcVar10 = _Dst, !bVar11)) goto LAB_14000daf3;
  }
  else {
    if (-1 < (longlong)param_1) {
      uVar8 = uVar8 & 0xffffff7f;
      *(uint *)(param_2 + 1) = uVar8;
      goto LAB_14000da23;
    }
    param_1 = -param_1;
LAB_14000da2c:
    pcVar10 = pcVar1;
    do {
      if ((((pcVar1 != pcVar10) && ((uVar8 & 0x1000) != 0)) && (*(short *)(param_2 + 4) != 0)) &&
         (((longlong)pcVar10 - (longlong)pcVar1 & 0x8000000000000003U) == 3)) {
        *pcVar10 = ',';
        pcVar10 = pcVar10 + 1;
      }
      _Dst = pcVar10 + 1;
      *pcVar10 = (char)param_1 + (char)(param_1 / 10) * -10 + '0';
      bVar11 = 9 < param_1;
      param_1 = param_1 / 10;
      pcVar10 = _Dst;
    } while (bVar11);
    if (iVar5 < 1) {
LAB_14000dae0:
      bVar11 = pcVar1 == _Dst;
      goto LAB_14000dae6;
    }
    iVar9 = iVar5 - ((int)_Dst - (int)pcVar1);
    if (0 < iVar9) {
LAB_14000daca:
      _Dst = pcVar10 + iVar9;
      *(undefined8 *)((longlong)auStack_70 + lVar4) = 0x14000dae0;
      memset(pcVar10,0x30,(longlong)iVar9);
      goto LAB_14000dae0;
    }
    pcVar10 = pcVar1;
    if (pcVar1 != _Dst) goto LAB_14000daf3;
  }
  *pcVar10 = '0';
  _Dst = pcVar10 + 1;
LAB_14000daf3:
  if (0 < iVar7) {
    iVar7 = iVar7 - ((int)_Dst - (int)pcVar1);
    *(int *)((longlong)param_2 + 0xc) = iVar7;
    if (0 < iVar7) {
      if ((uVar8 & 0x1c0) != 0) {
        *(int *)((longlong)param_2 + 0xc) = iVar7 + -1;
      }
      if ((iVar5 < 0) && ((uVar8 & 0x600) == 0x200)) {
        iVar5 = *(int *)((longlong)param_2 + 0xc);
        *(int *)((longlong)param_2 + 0xc) = iVar5 + -1;
        if (0 < iVar5) {
          *(undefined8 *)((longlong)auStack_70 + lVar4) = 0x14000dce8;
          memset(_Dst,0x30,(longlong)iVar5);
          *(undefined4 *)((longlong)param_2 + 0xc) = 0xffffffff;
          _Dst = _Dst + iVar5;
        }
      }
      else if (((uVar8 & 0x400) == 0) &&
              (iVar5 = *(int *)((longlong)param_2 + 0xc),
              *(int *)((longlong)param_2 + 0xc) = iVar5 + -1, 0 < iVar5)) {
        do {
          *(undefined8 *)((longlong)auStack_70 + lVar4) = 0x14000dd1d;
          FUN_14000d050(0x20,param_2);
          iVar5 = *(int *)((longlong)param_2 + 0xc);
          *(int *)((longlong)param_2 + 0xc) = iVar5 + -1;
        } while (0 < iVar5);
        uVar8 = *(uint *)(param_2 + 1);
      }
    }
  }
  if ((uVar8 & 0x80) == 0) {
    if ((uVar8 & 0x100) == 0) {
      if ((uVar8 & 0x40) != 0) {
        *_Dst = ' ';
        _Dst = _Dst + 1;
      }
    }
    else {
      *_Dst = '+';
      _Dst = _Dst + 1;
    }
  }
  else {
    *_Dst = '-';
    _Dst = _Dst + 1;
  }
  if (pcVar1 < _Dst) {
    do {
      _Dst = _Dst + -1;
      if (((uVar8 & 0x4000) == 0) &&
         (iVar5 = *(int *)((longlong)param_2 + 0x24), *(int *)(param_2 + 5) <= iVar5)) {
LAB_14000db5a:
        *(int *)((longlong)param_2 + 0x24) = iVar5 + 1;
      }
      else {
        cVar2 = *_Dst;
        pFVar3 = (FILE *)*param_2;
        if ((uVar8 & 0x2000) == 0) {
          *(char *)((longlong)&pFVar3->_ptr + (longlong)*(int *)((longlong)param_2 + 0x24)) = cVar2;
          iVar5 = *(int *)((longlong)param_2 + 0x24);
          goto LAB_14000db5a;
        }
        *(undefined8 *)((longlong)auStack_70 + lVar4) = 0x14000db8f;
        fputc((int)cVar2,pFVar3);
        *(int *)((longlong)param_2 + 0x24) = *(int *)((longlong)param_2 + 0x24) + 1;
      }
      if (pcVar1 == _Dst) break;
      uVar8 = *(uint *)(param_2 + 1);
    } while( true );
  }
  iVar5 = *(int *)((longlong)param_2 + 0xc);
  while( true ) {
    *(int *)((longlong)param_2 + 0xc) = iVar5 + -1;
    if (iVar5 < 1) break;
    if (((*(uint *)(param_2 + 1) & 0x4000) != 0) ||
       (iVar7 = *(int *)((longlong)param_2 + 0x24), iVar5 = iVar5 + -1,
       iVar7 < *(int *)(param_2 + 5))) {
      pFVar3 = (FILE *)*param_2;
      if ((*(uint *)(param_2 + 1) & 0x2000) == 0) {
        *(undefined1 *)((longlong)&pFVar3->_ptr + (longlong)*(int *)((longlong)param_2 + 0x24)) =
             0x20;
        iVar7 = *(int *)((longlong)param_2 + 0x24);
        iVar5 = *(int *)((longlong)param_2 + 0xc);
      }
      else {
        *(undefined8 *)((longlong)auStack_70 + lVar4) = 0x14000dbea;
        fputc(0x20,pFVar3);
        iVar7 = *(int *)((longlong)param_2 + 0x24);
        iVar5 = *(int *)((longlong)param_2 + 0xc);
      }
    }
    *(int *)((longlong)param_2 + 0x24) = iVar7 + 1;
  }
  return;
}


// Function: FUN_14000dd60

void FUN_14000dd60(undefined8 *param_1)

{
  char cVar1;
  FILE *_File;
  int iVar2;
  ulonglong uVar3;
  longlong lVar4;
  lconv *plVar5;
  longlong lVar6;
  WCHAR WVar7;
  LPSTR pCVar8;
  LPSTR pCVar9;
  undefined8 auStack_60 [5];
  CHAR aCStack_38 [6];
  WCHAR local_32;
  byte local_30 [8];
  
  if (*(int *)((longlong)param_1 + 0x14) == -3) {
    local_30[0] = 0;
    local_30[1] = 0;
    local_30[2] = 0;
    local_30[3] = 0;
    local_30[4] = 0;
    local_30[5] = 0;
    local_30[6] = 0;
    local_30[7] = 0;
    auStack_60[0] = 0x14000de61;
    plVar5 = localeconv();
    auStack_60[0] = 0x14000de76;
    lVar6 = FUN_1400120d0(&local_32,(byte *)plVar5->decimal_point,0x10,local_30);
    if ((int)lVar6 < 1) {
      local_32 = *(WCHAR *)(param_1 + 3);
    }
    else {
      *(WCHAR *)(param_1 + 3) = local_32;
    }
    *(int *)((longlong)param_1 + 0x14) = (int)lVar6;
    WVar7 = local_32;
  }
  else {
    WVar7 = *(WCHAR *)(param_1 + 3);
  }
  if (WVar7 == L'\0') {
    auStack_60[0] = 0x14000de3d;
    FUN_14000d050(0x2e,param_1);
    return;
  }
  auStack_60[0] = 0x14000dd9d;
  uVar3 = FUN_14000c120();
  lVar6 = -uVar3;
  local_30[0] = 0;
  local_30[1] = 0;
  local_30[2] = 0;
  local_30[3] = 0;
  local_30[4] = 0;
  local_30[5] = 0;
  local_30[6] = 0;
  local_30[7] = 0;
  *(undefined8 *)((longlong)auStack_60 + lVar6) = 0x14000ddb9;
  lVar4 = FUN_140011e20(aCStack_38 + lVar6,WVar7);
  if ((int)lVar4 < 1) {
    *(undefined8 *)((longlong)auStack_60 + lVar6) = 0x14000de9d;
    FUN_14000d050(0x2e,param_1);
  }
  else {
    pCVar8 = aCStack_38 + lVar6;
    do {
      while( true ) {
        pCVar9 = pCVar8 + 1;
        if (((*(uint *)(param_1 + 1) & 0x4000) != 0) ||
           (iVar2 = *(int *)((longlong)param_1 + 0x24), iVar2 < *(int *)(param_1 + 5))) break;
LAB_14000ddda:
        *(int *)((longlong)param_1 + 0x24) = iVar2 + 1;
        pCVar8 = pCVar9;
        if (aCStack_38 + (ulonglong)((int)lVar4 - 1) + lVar6 + 1 == pCVar9) {
          return;
        }
      }
      cVar1 = *pCVar8;
      _File = (FILE *)*param_1;
      if ((*(uint *)(param_1 + 1) & 0x2000) == 0) {
        *(char *)((longlong)&_File->_ptr + (longlong)*(int *)((longlong)param_1 + 0x24)) = cVar1;
        iVar2 = *(int *)((longlong)param_1 + 0x24);
        goto LAB_14000ddda;
      }
      *(undefined8 *)((longlong)auStack_60 + lVar6) = 0x14000de0d;
      fputc((int)cVar1,_File);
      *(int *)((longlong)param_1 + 0x24) = *(int *)((longlong)param_1 + 0x24) + 1;
      pCVar8 = pCVar9;
    } while (aCStack_38 + (ulonglong)((int)lVar4 - 1) + lVar6 + 1 != pCVar9);
  }
  return;
}


// Function: FUN_14000deb0

void FUN_14000deb0(int param_1,char *param_2,int param_3,undefined8 *param_4)

{
  char cVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  
  iVar2 = *(int *)((longlong)param_4 + 0xc);
  if (param_3 < 1) {
    if (iVar2 < 1) {
      if ((iVar2 != 0) || (-1 < *(int *)(param_4 + 2))) goto LAB_14000e037;
      iVar2 = -*(int *)(param_4 + 2);
      *(int *)((longlong)param_4 + 0xc) = iVar2;
      if ((*(byte *)((longlong)param_4 + 9) & 8) != 0) goto LAB_14000def9;
LAB_14000df14:
      if (param_1 == 0) {
        uVar4 = *(uint *)(param_4 + 1);
        if ((uVar4 & 0x1c0) != 0) {
          *(int *)((longlong)param_4 + 0xc) = iVar2 + -1;
          if ((iVar2 + -1 != 0) && ((uVar4 & 0x600) == 0)) goto LAB_14000e113;
          goto LAB_14000df5f;
        }
        if ((uVar4 & 0x600) == 0) {
          iVar2 = iVar2 + -1;
          goto LAB_14000e116;
        }
        goto LAB_14000df80;
      }
      *(int *)((longlong)param_4 + 0xc) = iVar2 + -1;
      if ((iVar2 + -1 != 0) && ((*(uint *)(param_4 + 1) & 0x600) == 0)) {
LAB_14000e113:
        iVar2 = iVar2 + -2;
LAB_14000e116:
        *(int *)((longlong)param_4 + 0xc) = iVar2;
        do {
          FUN_14000d050(0x20,param_4);
          iVar2 = *(int *)((longlong)param_4 + 0xc);
          *(int *)((longlong)param_4 + 0xc) = iVar2 + -1;
        } while (0 < iVar2);
        goto LAB_14000df53;
      }
    }
    else {
      iVar3 = *(int *)(param_4 + 2);
      iVar2 = iVar2 + -1;
      if (iVar3 < iVar2) goto LAB_14000deec;
LAB_14000e037:
      *(undefined4 *)((longlong)param_4 + 0xc) = 0xffffffff;
      if (param_1 == 0) goto LAB_14000df5c;
    }
LAB_14000e050:
    FUN_14000d050(0x2d,param_4);
  }
  else {
    if (iVar2 < param_3) {
      *(undefined4 *)((longlong)param_4 + 0xc) = 0xffffffff;
      if (((*(byte *)((longlong)param_4 + 9) & 0x10) != 0) && (*(short *)(param_4 + 4) != 0)) {
        iVar2 = -1;
LAB_14000e191:
        iVar3 = ((param_3 + 2U) / 3 - 1) - iVar2;
        if ((param_3 + 2U) / 3 != 1) {
          do {
            if (iVar2 < 1) goto LAB_14000df53;
            iVar2 = iVar2 + -1;
            *(int *)((longlong)param_4 + 0xc) = iVar2;
          } while (iVar3 + iVar2 != 0);
        }
        goto LAB_14000df10;
      }
    }
    else {
      iVar3 = *(int *)(param_4 + 2);
      iVar2 = iVar2 - param_3;
      if (iVar3 < iVar2) {
LAB_14000deec:
        iVar2 = iVar2 - iVar3;
        *(int *)((longlong)param_4 + 0xc) = iVar2;
        if ((iVar3 < 1) && ((*(uint *)(param_4 + 1) & 0x800) == 0)) {
          if ((param_3 < 1) || ((*(uint *)(param_4 + 1) & 0x1000) == 0)) goto LAB_14000df14;
        }
        else {
LAB_14000def9:
          iVar2 = iVar2 + -1;
          *(int *)((longlong)param_4 + 0xc) = iVar2;
          if ((param_3 < 1) || ((*(byte *)((longlong)param_4 + 9) & 0x10) == 0)) goto LAB_14000df10;
        }
LAB_14000e207:
        if (*(short *)(param_4 + 4) != 0) goto LAB_14000e191;
      }
      else {
        *(undefined4 *)((longlong)param_4 + 0xc) = 0xffffffff;
        iVar2 = -1;
        if ((*(byte *)((longlong)param_4 + 9) & 0x10) != 0) goto LAB_14000e207;
      }
LAB_14000df10:
      if (0 < iVar2) goto LAB_14000df14;
    }
LAB_14000df53:
    if (param_1 != 0) goto LAB_14000e050;
LAB_14000df5c:
    uVar4 = *(uint *)(param_4 + 1);
LAB_14000df5f:
    if ((uVar4 & 0x100) == 0) {
      if ((uVar4 & 0x40) != 0) {
        FUN_14000d050(0x20,param_4);
      }
    }
    else {
      FUN_14000d050(0x2b,param_4);
    }
  }
LAB_14000df80:
  if ((0 < *(int *)((longlong)param_4 + 0xc)) && ((*(uint *)(param_4 + 1) & 0x600) == 0x200)) {
    *(int *)((longlong)param_4 + 0xc) = *(int *)((longlong)param_4 + 0xc) + -1;
    do {
      FUN_14000d050(0x30,param_4);
      iVar2 = *(int *)((longlong)param_4 + 0xc);
      *(int *)((longlong)param_4 + 0xc) = iVar2 + -1;
    } while (0 < iVar2);
  }
  if (param_3 < 1) {
    FUN_14000d050(0x30,param_4);
    iVar2 = *(int *)(param_4 + 2);
    if ((0 < iVar2) || ((*(byte *)((longlong)param_4 + 9) & 8) != 0)) goto LAB_14000e0c8;
    if (param_3 == 0) goto LAB_14000e009;
  }
  else {
    while( true ) {
      cVar1 = *param_2;
      iVar2 = 0x30;
      if (cVar1 != '\0') {
        param_2 = param_2 + 1;
        iVar2 = (int)cVar1;
      }
      FUN_14000d050(iVar2,param_4);
      param_3 = param_3 + -1;
      if (param_3 == 0) break;
      if ((((*(byte *)((longlong)param_4 + 9) & 0x10) != 0) && (*(short *)(param_4 + 4) != 0)) &&
         ((uint)(param_3 * -0x55555555) < 0x55555556)) {
        FUN_14000d0b0((longlong)(param_4 + 4),1,param_4);
      }
    }
    iVar2 = *(int *)(param_4 + 2);
    if (0 < iVar2) {
      FUN_14000dd60(param_4);
      goto LAB_14000e093;
    }
    param_3 = 0;
    if ((*(byte *)((longlong)param_4 + 9) & 8) == 0) {
LAB_14000e009:
      *(int *)(param_4 + 2) = iVar2 + -1;
      return;
    }
LAB_14000e0c8:
    FUN_14000dd60(param_4);
    if (param_3 == 0) goto LAB_14000e093;
    iVar2 = *(int *)(param_4 + 2);
  }
  *(int *)(param_4 + 2) = iVar2 + param_3;
  do {
    FUN_14000d050(0x30,param_4);
    param_3 = param_3 + 1;
  } while (param_3 != 0);
LAB_14000e093:
  while (iVar2 = *(int *)(param_4 + 2), *(int *)(param_4 + 2) = iVar2 + -1, 0 < iVar2) {
    cVar1 = *param_2;
    iVar2 = 0x30;
    if (cVar1 != '\0') {
      param_2 = param_2 + 1;
      iVar2 = (int)cVar1;
    }
    FUN_14000d050(iVar2,param_4);
  }
  return;
}


// Function: FUN_14000e290

void FUN_14000e290(int param_1,char *param_2,int param_3,undefined8 *param_4)

{
  uint uVar1;
  ulonglong uVar2;
  int iVar3;
  int iVar4;
  
  iVar4 = 1;
  iVar3 = param_3 + -1;
  uVar2 = (ulonglong)iVar3;
  while (iVar3 = iVar3 / 10, iVar3 != 0) {
    iVar4 = iVar4 + 1;
  }
  iVar3 = *(int *)((longlong)param_4 + 0x2c);
  if (iVar3 == -1) {
    *(undefined4 *)((longlong)param_4 + 0x2c) = 2;
    iVar3 = 2;
  }
  if (iVar3 <= iVar4) {
    iVar3 = iVar4;
  }
  iVar4 = *(int *)((longlong)param_4 + 0xc) - (iVar3 + 2);
  if (*(int *)((longlong)param_4 + 0xc) <= iVar3 + 2) {
    iVar4 = -1;
  }
  *(int *)((longlong)param_4 + 0xc) = iVar4;
  FUN_14000deb0(param_1,param_2,1,param_4);
  uVar1 = *(uint *)(param_4 + 1);
  *(undefined4 *)(param_4 + 2) = *(undefined4 *)((longlong)param_4 + 0x2c);
  *(uint *)(param_4 + 1) = uVar1 | 0x1c0;
  FUN_14000d050(uVar1 & 0x20 | 0x45,param_4);
  *(int *)((longlong)param_4 + 0xc) = *(int *)((longlong)param_4 + 0xc) + iVar3 + 1;
  FUN_14000d9b0(uVar2,param_4);
  return;
}


// Function: FUN_14000e370

void FUN_14000e370(undefined1 (*param_1) [10],undefined8 *param_2)

{
  char *pcVar1;
  uint uVar2;
  undefined1 local_38 [2] [10];
  uint local_20;
  uint local_1c;
  
  local_38[0] = *param_1;
  if (*(int *)(param_2 + 2) < 0) {
    *(undefined4 *)(param_2 + 2) = 6;
    uVar2 = 7;
  }
  else {
    uVar2 = *(int *)(param_2 + 2) + 1;
  }
  pcVar1 = (char *)FUN_14000cf60(2,(ulonglong *)local_38,uVar2,&local_1c,&local_20);
  if (local_1c != 0xffff8000) {
    FUN_14000e290(local_20,pcVar1,local_1c,param_2);
    FUN_14000f5e0((longlong)pcVar1);
    return;
  }
  FUN_14000d3f0(local_20,(longlong)pcVar1,param_2);
  FUN_14000f5e0((longlong)pcVar1);
  return;
}


// Function: FUN_14000e410

void FUN_14000e410(undefined1 (*param_1) [10],undefined8 *param_2)

{
  int iVar1;
  char *pcVar2;
  int iVar3;
  uint uVar4;
  undefined1 local_38 [2] [10];
  uint local_20;
  uint local_1c;
  
  uVar4 = *(uint *)(param_2 + 2);
  local_38[0] = *param_1;
  if ((int)uVar4 < 0) {
    *(undefined4 *)(param_2 + 2) = 6;
    uVar4 = 6;
  }
  pcVar2 = (char *)FUN_14000cf60(3,(ulonglong *)local_38,uVar4,&local_1c,&local_20);
  if (local_1c == 0xffff8000) {
    FUN_14000d3f0(local_20,(longlong)pcVar2,param_2);
  }
  else {
    FUN_14000deb0(local_20,pcVar2,local_1c,param_2);
    iVar1 = *(int *)((longlong)param_2 + 0xc);
    while( true ) {
      *(int *)((longlong)param_2 + 0xc) = iVar1 + -1;
      if (iVar1 < 1) break;
      if (((*(uint *)(param_2 + 1) & 0x4000) != 0) ||
         (iVar3 = *(int *)((longlong)param_2 + 0x24), iVar1 = iVar1 + -1,
         iVar3 < *(int *)(param_2 + 5))) {
        if ((*(uint *)(param_2 + 1) & 0x2000) == 0) {
          *(undefined1 *)
           ((longlong)&((FILE *)*param_2)->_ptr + (longlong)*(int *)((longlong)param_2 + 0x24)) =
               0x20;
          iVar3 = *(int *)((longlong)param_2 + 0x24);
          iVar1 = *(int *)((longlong)param_2 + 0xc);
        }
        else {
          fputc(0x20,(FILE *)*param_2);
          iVar3 = *(int *)((longlong)param_2 + 0x24);
          iVar1 = *(int *)((longlong)param_2 + 0xc);
        }
      }
      *(int *)((longlong)param_2 + 0x24) = iVar3 + 1;
    }
  }
  FUN_14000f5e0((longlong)pcVar2);
  return;
}


// Function: FUN_14000e4f0

void FUN_14000e4f0(undefined1 (*param_1) [10],undefined8 *param_2)

{
  int iVar1;
  char *_Str;
  size_t sVar2;
  uint uVar3;
  undefined1 local_48 [2] [10];
  uint local_30;
  uint local_2c [3];
  
  uVar3 = *(uint *)(param_2 + 2);
  local_48[0] = *param_1;
  if ((int)uVar3 < 0) {
    *(undefined4 *)(param_2 + 2) = 6;
    uVar3 = 6;
  }
  else if (uVar3 == 0) {
    *(undefined4 *)(param_2 + 2) = 1;
    uVar3 = 1;
  }
  _Str = (char *)FUN_14000cf60(2,(ulonglong *)local_48,uVar3,local_2c,&local_30);
  if (local_2c[0] == 0xffff8000) {
    FUN_14000d3f0(local_30,(longlong)_Str,param_2);
  }
  else if (((int)local_2c[0] < -3) || (*(int *)(param_2 + 2) < (int)local_2c[0])) {
    if ((*(uint *)(param_2 + 1) & 0x800) == 0) {
      sVar2 = strlen(_Str);
      iVar1 = (int)sVar2;
    }
    else {
      iVar1 = *(int *)(param_2 + 2);
    }
    *(int *)(param_2 + 2) = iVar1 + -1;
    FUN_14000e290(local_30,_Str,local_2c[0],param_2);
  }
  else {
    if ((*(uint *)(param_2 + 1) & 0x800) == 0) {
      sVar2 = strlen(_Str);
      iVar1 = (int)sVar2 - local_2c[0];
      *(int *)(param_2 + 2) = iVar1;
      if ((iVar1 < 0) && (0 < *(int *)((longlong)param_2 + 0xc))) {
        *(int *)((longlong)param_2 + 0xc) = iVar1 + *(int *)((longlong)param_2 + 0xc);
      }
    }
    else {
      *(uint *)(param_2 + 2) = *(int *)(param_2 + 2) - local_2c[0];
    }
    FUN_14000deb0(local_30,_Str,local_2c[0],param_2);
    while (iVar1 = *(int *)((longlong)param_2 + 0xc), *(int *)((longlong)param_2 + 0xc) = iVar1 + -1
          , 0 < iVar1) {
      FUN_14000d050(0x20,param_2);
    }
  }
  FUN_14000f5e0((longlong)_Str);
  return;
}


// Function: FUN_14000e650

void FUN_14000e650(ulonglong param_1,short param_2,undefined8 *param_3)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  ulonglong uVar6;
  byte *pbVar7;
  short sVar8;
  int iVar9;
  uint uVar10;
  int iVar11;
  ulonglong uVar12;
  int iVar13;
  short local_5a;
  byte local_58;
  byte local_57 [31];
  
  uVar10 = *(uint *)(param_3 + 2);
  cVar1 = (char)uVar10;
  if ((param_2 == 0) && (param_1 == 0)) {
    if (uVar10 < 0xf) {
      uVar12 = 0;
      sVar8 = 0;
      uVar6 = 4L << (('\x0e' - cVar1) * '\x04' & 0x3fU);
LAB_14000e78b:
      param_1 = uVar6 * 2 >> (('\x0f' - cVar1) * '\x04' & 0x3fU);
      if ((param_1 == 0) && (uVar10 == 0)) goto LAB_14000e7a9;
LAB_14000e75c:
      iVar5 = uVar10 + 1;
    }
    else {
      if ((int)uVar10 < 1) {
        uVar10 = *(uint *)(param_3 + 1);
        uVar12 = 0;
        sVar8 = 0;
        goto LAB_14000e7b1;
      }
      uVar12 = 0;
      sVar8 = 0;
      param_1 = 0;
      iVar5 = 0x10;
    }
LAB_14000e69d:
    uVar10 = *(uint *)(param_3 + 1);
    pbVar7 = &local_58;
    do {
      uVar3 = (uint)param_1 & 0xf;
      cVar1 = (char)uVar3;
      if (iVar5 == 1) {
        if (((&local_58 < pbVar7) || ((uVar10 & 0x800) != 0)) || (0 < *(int *)(param_3 + 2))) {
          *pbVar7 = 0x2e;
          pbVar7 = pbVar7 + 1;
          goto LAB_14000e705;
        }
        if ((param_1 & 0xf) == 0) {
          if (*(int *)(param_3 + 2) == 0) {
            *pbVar7 = 0x30;
            pbVar7 = pbVar7 + 1;
          }
          break;
        }
LAB_14000e709:
        if (uVar3 < 10) {
LAB_14000e6d0:
          bVar2 = cVar1 + 0x30;
        }
        else {
          bVar2 = cVar1 + 0x37U | (byte)uVar10 & 0x20;
        }
        *pbVar7 = bVar2;
        pbVar7 = pbVar7 + 1;
      }
      else {
        if (0 < *(int *)(param_3 + 2)) {
          *(int *)(param_3 + 2) = *(int *)(param_3 + 2) + -1;
        }
LAB_14000e705:
        if ((param_1 & 0xf) != 0) goto LAB_14000e709;
        if ((&local_58 < pbVar7) || (-1 < *(int *)(param_3 + 2))) goto LAB_14000e6d0;
      }
      param_1 = param_1 >> 4;
      iVar5 = iVar5 + -1;
    } while (iVar5 != 0);
    if (pbVar7 == &local_58) {
      if (*(int *)(param_3 + 2) < 1) goto LAB_14000e7b1;
      goto LAB_14000e7bd;
    }
    iVar5 = *(int *)((longlong)param_3 + 0xc);
  }
  else {
    sVar8 = param_2 + -3;
    if (uVar10 < 0xf) {
      uVar6 = (4L << (('\x0e' - cVar1) * '\x04' & 0x3fU)) + (param_1 >> 1);
      if (-1 < (longlong)uVar6) {
        uVar12 = (ulonglong)sVar8;
        goto LAB_14000e78b;
      }
      sVar8 = param_2 + 1;
      uVar12 = (ulonglong)sVar8;
      param_1 = (uVar6 >> 3) >> (('\x0f' - cVar1) * '\x04' & 0x3fU);
      goto LAB_14000e75c;
    }
    uVar12 = (ulonglong)sVar8;
    iVar5 = 0x10;
    if ((param_1 != 0) || (0 < (int)uVar10)) goto LAB_14000e69d;
LAB_14000e7a9:
    uVar10 = *(uint *)(param_3 + 1);
LAB_14000e7b1:
    pbVar7 = &local_58;
    if ((uVar10 & 0x800) != 0) {
LAB_14000e7bd:
      local_58 = 0x2e;
      pbVar7 = local_57;
    }
    iVar5 = *(int *)((longlong)param_3 + 0xc);
    *pbVar7 = 0x30;
    pbVar7 = pbVar7 + 1;
  }
  iVar13 = 2;
  if (0 < iVar5) {
    iVar13 = 2;
    iVar9 = (int)pbVar7 - (int)&local_58;
    if (0 < *(int *)(param_3 + 2)) {
      iVar9 = *(int *)(param_3 + 2) + iVar9;
    }
    iVar4 = (iVar9 + 6) - (uint)((uVar10 & 0x1c0) == 0);
    iVar9 = (int)sVar8 / 10 - ((int)sVar8 >> 0x1f);
    iVar11 = iVar4;
    if (iVar9 != 0) {
      do {
        iVar11 = iVar11 + 1;
        iVar9 = iVar9 / 10;
      } while (iVar9 != 0);
      iVar13 = (int)(short)(((short)iVar11 - (short)iVar4) + 2);
    }
    if (iVar11 < iVar5) {
      iVar5 = iVar5 - iVar11;
      if ((uVar10 & 0x600) == 0) {
        *(int *)((longlong)param_3 + 0xc) = iVar5 + -1;
        do {
          FUN_14000d050(0x20,param_3);
          iVar5 = *(int *)((longlong)param_3 + 0xc);
          *(int *)((longlong)param_3 + 0xc) = iVar5 + -1;
        } while (0 < iVar5);
        uVar10 = *(uint *)(param_3 + 1);
        goto joined_r0x00014000e7e3;
      }
    }
    else {
      iVar5 = -1;
    }
    *(int *)((longlong)param_3 + 0xc) = iVar5;
  }
joined_r0x00014000e7e3:
  if ((uVar10 & 0x80) == 0) {
    if ((uVar10 & 0x100) == 0) {
      if ((uVar10 & 0x40) != 0) {
        FUN_14000d050(0x20,param_3);
      }
    }
    else {
      FUN_14000d050(0x2b,param_3);
    }
  }
  else {
    FUN_14000d050(0x2d,param_3);
  }
  FUN_14000d050(0x30,param_3);
  FUN_14000d050(*(uint *)(param_3 + 1) & 0x20 | 0x58,param_3);
  if ((0 < *(int *)((longlong)param_3 + 0xc)) && ((*(byte *)((longlong)param_3 + 9) & 2) != 0)) {
    *(int *)((longlong)param_3 + 0xc) = *(int *)((longlong)param_3 + 0xc) + -1;
    do {
      FUN_14000d050(0x30,param_3);
      iVar5 = *(int *)((longlong)param_3 + 0xc);
      *(int *)((longlong)param_3 + 0xc) = iVar5 + -1;
    } while (0 < iVar5);
  }
  if (&local_58 < pbVar7) {
    do {
      iVar5 = (int)(char)pbVar7[-1];
      pbVar7 = pbVar7 + -1;
      if (iVar5 == 0x2e) {
        FUN_14000dd60(param_3);
      }
      else if (iVar5 == 0x2c) {
        local_5a = *(short *)(param_3 + 4);
        if (local_5a != 0) {
          FUN_14000d0b0((longlong)&local_5a,1,param_3);
        }
      }
      else {
        FUN_14000d050(iVar5,param_3);
      }
    } while (pbVar7 != &local_58);
  }
  while (iVar5 = *(int *)(param_3 + 2), *(int *)(param_3 + 2) = iVar5 + -1, 0 < iVar5) {
    FUN_14000d050(0x30,param_3);
  }
  FUN_14000d050(*(uint *)(param_3 + 1) & 0x20 | 0x50,param_3);
  *(int *)((longlong)param_3 + 0xc) = *(int *)((longlong)param_3 + 0xc) + iVar13;
  *(uint *)(param_3 + 1) = *(uint *)(param_3 + 1) | 0x1c0;
  FUN_14000d9b0(uVar12,param_3);
  return;
}


// Function: FUN_14000eb10

/* WARNING: Type propagation algorithm not settling */

int FUN_14000eb10(uint param_1,FILE *param_2,int param_3,byte *param_4,ulonglong *param_5)

{
  int iVar1;
  longlong *plVar2;
  int extraout_EAX;
  int *piVar3;
  char *pcVar4;
  lconv *plVar5;
  longlong lVar6;
  size_t sVar7;
  uint uVar8;
  int iVar9;
  ulonglong uVar10;
  byte bVar11;
  ushort uVar12;
  uint uVar13;
  ulonglong *puVar14;
  undefined1 (*pauVar15) [10];
  byte *pbVar16;
  uint uVar17;
  ushort uVar18;
  uint *puVar19;
  int iVar20;
  wchar_t *_Str;
  byte *pbVar21;
  ulonglong local_c8;
  ushort uStack_c0;
  undefined1 local_a8 [3] [10];
  WCHAR local_8a;
  ulonglong local_88 [2];
  FILE *local_78;
  uint local_70;
  uint local_6c;
  uint auStack_68 [2];
  undefined2 local_60;
  int local_5c;
  WCHAR local_58;
  int local_54;
  int local_50;
  undefined4 local_4c;
  
  piVar3 = _errno();
  uVar17 = param_1 & 0x6000;
  local_50 = param_3;
  local_60 = 0;
  iVar1 = *piVar3;
  auStack_68[0] = 0xffffffff;
  auStack_68[1] = 0xfffffffd;
  local_58 = L'\0';
  uVar8 = (uint)(char)*param_4;
  local_6c = 0xffffffff;
  local_5c = 0;
  local_54 = 0;
  local_4c = 0xffffffff;
  if (*param_4 == 0) {
    return 0;
  }
  uVar13 = uVar8;
  local_78 = param_2;
  local_70 = uVar17;
LAB_14000ebe9:
  iVar20 = local_54;
  pbVar21 = param_4 + 1;
  if (uVar8 == 0x25) {
    bVar11 = *pbVar21;
    local_6c = 0xffffffff;
    auStack_68[0] = 0xffffffff;
    if (bVar11 == 0) {
      return local_54;
    }
    iVar20 = 0;
    uVar8 = 0;
    pbVar16 = pbVar21;
    puVar19 = &local_6c;
    local_70 = uVar17;
    do {
      param_4 = pbVar16 + 1;
      iVar9 = (int)(char)bVar11;
      puVar14 = param_5;
      switch(bVar11) {
      case 0x20:
        if (uVar8 != 0) goto LAB_14000ec80;
        bVar11 = pbVar16[1];
        local_70 = local_70 | 0x40;
        break;
      default:
        if ((9 < (byte)(bVar11 - 0x30)) || (3 < uVar8)) {
LAB_14000ee4a:
          FUN_14000d050(0x25,&local_78);
          param_4 = pbVar21;
          goto LAB_14000ebd6;
        }
        if (uVar8 == 0) {
          uVar8 = 1;
        }
        else {
LAB_14000f32f:
          if (uVar8 == 2) {
            uVar8 = 3;
          }
        }
        if (puVar19 != (uint *)0x0) {
          if ((int)*puVar19 < 0) {
            bVar11 = pbVar16[1];
            *puVar19 = iVar9 - 0x30;
            break;
          }
          *puVar19 = iVar9 + -0x30 + *puVar19 * 10;
        }
LAB_14000ec80:
        bVar11 = pbVar16[1];
        break;
      case 0x23:
        if (uVar8 != 0) goto LAB_14000ec80;
        bVar11 = pbVar16[1];
        local_70 = local_70 | 0x800;
        break;
      case 0x25:
        goto switchD_14000ec2a_caseD_25;
      case 0x27:
        if (uVar8 != 0) goto LAB_14000ec80;
        local_70 = local_70 | 0x1000;
        local_88[0] = local_88[0] & 0xffffffff00000000;
        plVar5 = localeconv();
        lVar6 = FUN_1400120d0(&local_8a,(byte *)plVar5->thousands_sep,0x10,(byte *)local_88);
        if (0 < (int)lVar6) {
          local_58 = local_8a;
        }
        bVar11 = pbVar16[1];
        local_5c = (int)lVar6;
        break;
      case 0x2a:
        if (puVar19 == (uint *)0x0) {
LAB_14000f028:
          bVar11 = pbVar16[1];
          uVar8 = 4;
        }
        else if ((uVar8 & 0xfffffffd) == 0) {
          uVar10 = *param_5;
          param_5 = param_5 + 1;
          *puVar19 = (uint)uVar10;
          if ((int)(uint)uVar10 < 0) {
            if (uVar8 != 0) {
              bVar11 = pbVar16[1];
              puVar19 = (uint *)0x0;
              auStack_68[0] = 0xffffffff;
              uVar8 = 2;
              break;
            }
            local_70 = local_70 | 0x400;
            local_6c = -local_6c;
          }
          bVar11 = pbVar16[1];
          puVar19 = (uint *)0x0;
        }
        else {
          bVar11 = pbVar16[1];
          puVar19 = (uint *)0x0;
          uVar8 = 4;
        }
        break;
      case 0x2b:
        if (uVar8 != 0) goto LAB_14000ec80;
        bVar11 = pbVar16[1];
        local_70 = local_70 | 0x100;
        break;
      case 0x2d:
        if (uVar8 != 0) goto LAB_14000ec80;
        bVar11 = pbVar16[1];
        local_70 = local_70 | 0x400;
        break;
      case 0x2e:
        if (1 < uVar8) goto LAB_14000f028;
        bVar11 = pbVar16[1];
        auStack_68[0] = 0;
        puVar19 = auStack_68;
        uVar8 = 2;
        break;
      case 0x30:
        if (uVar8 != 0) {
          if (uVar8 < 4) {
            iVar9 = 0x30;
            goto LAB_14000f32f;
          }
          goto LAB_14000ee4a;
        }
        bVar11 = pbVar16[1];
        local_70 = local_70 | 0x200;
        break;
      case 0x41:
        puVar14 = (ulonglong *)*param_5;
        if ((local_70 & 4) != 0) goto LAB_14000ee89;
LAB_14000f062:
        uVar8 = (uint)puVar14;
        uVar13 = (uint)((ulonglong)puVar14 >> 0x20);
        if (-1 < (int)(0x7ff00000 - ((-uVar8 | uVar8) >> 0x1f | uVar13 & 0x7fffffff))) {
          local_c8 = SUB108((float10)(double)puVar14,0);
          uStack_c0 = (ushort)((unkuint10)(float10)(double)puVar14 >> 0x40);
          if ((short)uStack_c0 < 0) {
            local_70 = local_70 | 0x80;
          }
          if (((uVar13 & 0x7ff00000) == 0x7ff00000 &&
               (((ulonglong)puVar14 & 0xfffff00000000) == 0 && uVar8 == 0)) &&
             ((((ulonglong)puVar14 & 0xfffff00000000) != 0 || uVar8 != 0) ||
              ((ulonglong)puVar14 & 0x7ff0000000000000) != 0)) {
            FUN_14000d3f0(uStack_c0 & 0x8000,0x14002674a,&local_78);
            goto LAB_14000ef90;
          }
          uVar12 = uStack_c0 & 0x7fff;
          if ((uStack_c0 & 0x7fff) == 0) {
LAB_14000f494:
            if (local_c8 != 0) {
              uVar12 = 0xfc05;
            }
          }
          else {
            if (uVar12 < 0x3c01) {
              local_c8 = local_c8 >> ((byte)(0x3c01 - uVar12) & 0x3f);
              uVar12 = (0x3c01 - uVar12) + uVar12;
            }
            else if ((uStack_c0 & 0x7fff) == 0) goto LAB_14000f494;
            uVar12 = uVar12 + 0xc004;
          }
          local_c8 = local_c8 >> 3;
          goto LAB_14000f2cf;
        }
LAB_14000f33f:
        FUN_14000d3f0(0,0x140026746,&local_78);
        goto LAB_14000ef90;
      case 0x43:
        goto LAB_14000f103;
      case 0x45:
        pauVar15 = (undefined1 (*) [10])*param_5;
        if ((local_70 & 4) != 0) goto LAB_14000efd8;
LAB_14000f135:
        local_a8[0] = (undefined1  [10])(float10)(double)pauVar15;
        FUN_14000e370(local_a8,&local_78);
        goto LAB_14000ef90;
      case 0x46:
        pauVar15 = (undefined1 (*) [10])*param_5;
        if ((local_70 & 4) != 0) goto LAB_14000efb0;
LAB_14000f15f:
        local_a8[0] = (undefined1  [10])(float10)(double)pauVar15;
        FUN_14000e410(local_a8,&local_78);
        goto LAB_14000ef90;
      case 0x47:
        pauVar15 = (undefined1 (*) [10])*param_5;
        if ((local_70 & 4) != 0) goto LAB_14000ef75;
LAB_14000f189:
        local_a8[0] = (undefined1  [10])(float10)(double)pauVar15;
        FUN_14000e4f0(local_a8,&local_78);
        goto LAB_14000ef90;
      case 0x49:
        bVar11 = pbVar16[1];
        if (bVar11 == 0x36) {
          if (pbVar16[2] != 0x34) goto LAB_14000ee4a;
          bVar11 = pbVar16[3];
          iVar20 = 3;
          param_4 = pbVar16 + 3;
          uVar8 = 4;
        }
        else if (bVar11 == 0x33) {
          if (pbVar16[2] != 0x32) goto LAB_14000ee4a;
          bVar11 = pbVar16[3];
          iVar20 = 2;
          param_4 = pbVar16 + 3;
          uVar8 = 4;
        }
        else {
          iVar20 = 3;
          uVar8 = 4;
        }
        break;
      case 0x4c:
        bVar11 = pbVar16[1];
        local_70 = local_70 | 4;
        uVar8 = 4;
        break;
      case 0x53:
        goto LAB_14000f2e1;
      case 0x58:
      case 0x6f:
      case 0x75:
      case 0x78:
        local_70 = local_70 & 0xfffffeff;
        if (iVar20 == 3) {
          local_88[0] = *param_5;
        }
        else if (iVar20 == 2) {
          local_88[0] = (ulonglong)(uint)*param_5;
        }
        else {
          uVar8 = (uint)*param_5;
          local_88[0] = (ulonglong)(uVar8 & 0xffff);
          if (iVar20 != 1) {
            local_88[0] = (ulonglong)uVar8;
            if (iVar20 == 5) {
              local_88[0] = (ulonglong)(uVar8 & 0xff);
            }
          }
        }
        if (iVar9 == 0x75) {
          FUN_14000d9b0(local_88[0],&local_78);
        }
        else {
          FUN_14000d490(iVar9,local_88[0],&local_78);
        }
        goto LAB_14000ef90;
      case 0x61:
        puVar14 = (ulonglong *)*param_5;
        uVar13 = local_70 | 0x20;
        uVar8 = local_70 & 4;
        local_70 = uVar13;
        if (uVar8 == 0) goto LAB_14000f062;
LAB_14000ee89:
        local_c8 = *puVar14;
        uVar18 = (ushort)(uint)puVar14[1];
        uVar8 = (uint)(local_c8 >> 0x20) & 0x7fffffff | (uint)local_c8;
        if (0xfffe - ((-uVar8 | uVar8) >> 0x1f | (short)uVar18 * 2 & 0xffffU) >> 0x10 != 0)
        goto LAB_14000f33f;
        if ((short)uVar18 < 0) {
          local_70 = local_70 | 0x80;
        }
        uVar12 = uVar18 & 0x7fff;
        if (((uint)puVar14[1] & 0x7fff) == 0) {
          if (local_c8 != 0) {
            uVar12 = 0xc002;
          }
        }
        else {
          if ((uVar12 == 0x7fff) && (uVar8 == 0)) {
            FUN_14000d3f0((int)(short)uVar18 & 0x8000,0x14002674a,&local_78);
            goto LAB_14000ef90;
          }
          uVar12 = uVar12 + 0xc001;
        }
LAB_14000f2cf:
        FUN_14000e650(local_c8,uVar12,&local_78);
        goto LAB_14000ef90;
      case 99:
        auStack_68[0] = 0xffffffff;
        if (iVar20 - 2U < 2) {
LAB_14000f103:
          auStack_68[0] = 0xffffffff;
          local_88[0] = CONCAT62(local_88[0]._2_6_,(short)(uint)*param_5);
          FUN_14000d0b0((longlong)local_88,1,&local_78);
          puVar14 = param_5 + 1;
        }
        else {
          local_88[0] = CONCAT71(local_88[0]._1_7_,(char)(uint)*param_5);
          FUN_14000d250((char *)local_88,1,&local_78);
          puVar14 = param_5 + 1;
        }
        goto LAB_14000ebd6;
      case 100:
      case 0x69:
        local_70 = local_70 | 0x80;
        if (iVar20 == 3) {
          uVar10 = *param_5;
        }
        else {
          uVar8 = (uint)*param_5;
          uVar10 = (longlong)(int)uVar8;
          if (iVar20 != 2) {
            if (iVar20 == 1) {
              uVar10 = (ulonglong)(short)uVar8;
            }
            else if (iVar20 == 5) {
              uVar10 = (longlong)(char)uVar8;
            }
          }
        }
        FUN_14000d9b0(uVar10,&local_78);
        puVar14 = param_5 + 1;
        goto LAB_14000ebd6;
      case 0x65:
        pauVar15 = (undefined1 (*) [10])*param_5;
        uVar13 = local_70 | 0x20;
        uVar8 = local_70 & 4;
        local_70 = uVar13;
        if (uVar8 == 0) goto LAB_14000f135;
LAB_14000efd8:
        local_a8[0] = *pauVar15;
        FUN_14000e370(local_a8,&local_78);
        goto LAB_14000ef90;
      case 0x66:
        pauVar15 = (undefined1 (*) [10])*param_5;
        uVar13 = local_70 | 0x20;
        uVar8 = local_70 & 4;
        local_70 = uVar13;
        if (uVar8 == 0) goto LAB_14000f15f;
LAB_14000efb0:
        local_a8[0] = *pauVar15;
        FUN_14000e410(local_a8,&local_78);
        goto LAB_14000ef90;
      case 0x67:
        pauVar15 = (undefined1 (*) [10])*param_5;
        uVar13 = local_70 | 0x20;
        uVar8 = local_70 & 4;
        local_70 = uVar13;
        if (uVar8 == 0) goto LAB_14000f189;
LAB_14000ef75:
        local_a8[0] = *pauVar15;
        FUN_14000e4f0(local_a8,&local_78);
        goto LAB_14000ef90;
      case 0x68:
        bVar11 = pbVar16[1];
        if (bVar11 == 0x68) {
          bVar11 = pbVar16[2];
          iVar20 = 5;
          param_4 = pbVar16 + 2;
          uVar8 = 4;
        }
        else {
          iVar20 = 1;
          uVar8 = 4;
        }
        break;
      case 0x6a:
      case 0x74:
      case 0x7a:
        bVar11 = pbVar16[1];
        iVar20 = 3;
        uVar8 = 4;
        break;
      case 0x6c:
        bVar11 = pbVar16[1];
        if (bVar11 == 0x6c) {
          bVar11 = pbVar16[2];
          iVar20 = 3;
          param_4 = pbVar16 + 2;
          uVar8 = 4;
        }
        else {
          iVar20 = 2;
          uVar8 = 4;
        }
        break;
      case 0x6d:
        pcVar4 = strerror(iVar1);
        FUN_14000d3a0(pcVar4,&local_78);
        goto LAB_14000ebd6;
      case 0x6e:
        plVar2 = (longlong *)*param_5;
        if (iVar20 == 5) {
          *(char *)plVar2 = (char)local_54;
        }
        else if (iVar20 == 1) {
          *(short *)plVar2 = (short)local_54;
        }
        else if ((iVar20 == 2) || (iVar20 != 3)) {
          *(int *)plVar2 = local_54;
        }
        else {
          *plVar2 = (longlong)local_54;
        }
LAB_14000ef90:
        puVar14 = param_5 + 1;
        goto LAB_14000ebd6;
      case 0x70:
        if ((uVar8 == 0) && (local_70 == uVar17)) {
          auStack_68[0] = 0x10;
          local_70 = uVar17 | 0x200;
        }
        FUN_14000d490(0x78,*param_5,&local_78);
        puVar14 = param_5 + 1;
        goto LAB_14000ebd6;
      case 0x73:
        if (iVar20 - 2U < 2) {
LAB_14000f2e1:
          puVar14 = param_5 + 1;
          _Str = (wchar_t *)*param_5;
          if (_Str == (wchar_t *)0x0) {
            _Str = L"(null)";
          }
          if ((int)auStack_68[0] < 0) {
            sVar7 = wcslen(_Str);
            FUN_14000d0b0((longlong)_Str,(int)sVar7,&local_78);
          }
          else {
            FUN_140011c10((longlong)_Str,(longlong)(int)auStack_68[0]);
            FUN_14000d0b0((longlong)_Str,extraout_EAX,&local_78);
          }
        }
        else {
          FUN_14000d3a0((char *)*param_5,&local_78);
          puVar14 = param_5 + 1;
        }
        goto LAB_14000ebd6;
      }
      pbVar16 = param_4;
      if (bVar11 == 0) {
        return local_54;
      }
    } while( true );
  }
  if (((local_70 & 0x4000) != 0) || (local_54 < local_50)) {
    if ((local_70 & 0x2000) == 0) {
      *(char *)((longlong)&local_78->_ptr + (longlong)local_54) = (char)uVar13;
    }
    else {
      fputc(uVar8,local_78);
    }
  }
  local_54 = iVar20 + 1;
  puVar14 = param_5;
  param_4 = pbVar21;
  goto LAB_14000ebd6;
switchD_14000ec2a_caseD_25:
  FUN_14000d050(0x25,&local_78);
LAB_14000ebd6:
  bVar11 = *param_4;
  uVar13 = (uint)bVar11;
  uVar8 = (uint)(char)bVar11;
  param_5 = puVar14;
  if (bVar11 == 0) {
    return local_54;
  }
  goto LAB_14000ebe9;
}


// Function: FUN_14000f520

int * FUN_14000f520(int param_1)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  
  iVar3 = 0;
  if (0x1b < param_1) {
    iVar1 = 4;
    do {
      iVar1 = iVar1 * 2;
      iVar3 = iVar3 + 1;
    } while (iVar1 + 0x17 < param_1);
  }
  piVar2 = (int *)FUN_140011040(iVar3);
  *piVar2 = iVar3;
  return piVar2 + 1;
}


// Function: FUN_14000f560

int * FUN_14000f560(char *param_1,undefined8 *param_2,int param_3)

{
  char cVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  int iVar5;
  
  if (param_3 < 0x1c) {
    iVar5 = 0;
  }
  else {
    iVar2 = 4;
    iVar5 = 0;
    do {
      iVar2 = iVar2 * 2;
      iVar5 = iVar5 + 1;
    } while (iVar2 + 0x17 < param_3);
  }
  piVar3 = (int *)FUN_140011040(iVar5);
  *piVar3 = iVar5;
  cVar1 = *param_1;
  *(char *)(piVar3 + 1) = cVar1;
  piVar4 = piVar3 + 1;
  while (cVar1 != '\0') {
    param_1 = param_1 + 1;
    cVar1 = *param_1;
    piVar4 = (int *)((longlong)piVar4 + 1);
    *(char *)piVar4 = cVar1;
  }
  if (param_2 != (undefined8 *)0x0) {
    *param_2 = piVar4;
  }
  return piVar3 + 1;
}


// Function: FUN_14000f5e0

void FUN_14000f5e0(longlong param_1)

{
  *(ulonglong *)(param_1 + 4) =
       CONCAT44(1 << ((byte)*(undefined4 *)(param_1 + -4) & 0x1f),*(undefined4 *)(param_1 + -4));
  FUN_140011140((undefined8 *)(param_1 + -4));
  return;
}


// Function: FUN_14000f610

int FUN_14000f610(longlong param_1,longlong param_2)

{
  uint *puVar1;
  uint *puVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  longlong lVar6;
  uint *puVar7;
  ulonglong uVar8;
  uint *puVar9;
  ulonglong uVar10;
  int iVar11;
  uint *puVar12;
  uint *puVar13;
  ulonglong uVar14;
  
  if (*(int *)(param_1 + 0x14) < *(int *)(param_2 + 0x14)) {
    return 0;
  }
  iVar11 = *(int *)(param_2 + 0x14) + -1;
  puVar7 = (uint *)(param_2 + 0x18);
  puVar1 = (uint *)(param_1 + 0x18);
  puVar2 = puVar7 + iVar11;
  puVar9 = puVar1 + iVar11;
  uVar10 = (ulonglong)*puVar9 / (ulonglong)(*puVar2 + 1);
  iVar4 = (int)uVar10;
  if (*puVar2 + 1 <= *puVar9) {
    uVar14 = 0;
    uVar8 = 0;
    puVar12 = puVar1;
    puVar13 = puVar7;
    do {
      uVar3 = *puVar13;
      puVar13 = puVar13 + 1;
      uVar5 = uVar3 * uVar10 + uVar14;
      uVar14 = uVar5 >> 0x20;
      lVar6 = ((ulonglong)*puVar12 - (uVar5 & 0xffffffff)) - uVar8;
      *puVar12 = (uint)lVar6;
      uVar8 = (ulonglong)((uint)((ulonglong)lVar6 >> 0x20) & 1);
      puVar12 = puVar12 + 1;
    } while (puVar13 <= puVar2);
    if (*puVar9 == 0) {
      while ((puVar9 = puVar9 + -1, puVar1 < puVar9 && (*puVar9 == 0))) {
        iVar11 = iVar11 + -1;
      }
      *(int *)(param_1 + 0x14) = iVar11;
      uVar3 = FUN_140011760(param_1,param_2);
      goto joined_r0x00014000f6d3;
    }
  }
  uVar3 = FUN_140011760(param_1,param_2);
joined_r0x00014000f6d3:
  if (-1 < (int)uVar3) {
    uVar10 = 0;
    puVar9 = puVar1;
    do {
      uVar3 = *puVar7;
      puVar7 = puVar7 + 1;
      lVar6 = ((ulonglong)*puVar9 - (ulonglong)uVar3) - uVar10;
      *puVar9 = (uint)lVar6;
      uVar10 = (ulonglong)((uint)((ulonglong)lVar6 >> 0x20) & 1);
      puVar9 = puVar9 + 1;
    } while (puVar7 <= puVar2);
    puVar7 = puVar1 + iVar11;
    if (*puVar7 == 0) {
      while ((puVar7 = puVar7 + -1, puVar1 < puVar7 && (*puVar7 == 0))) {
        iVar11 = iVar11 + -1;
      }
      *(int *)(param_1 + 0x14) = iVar11;
      iVar4 = iVar4 + 1;
    }
    else {
      iVar4 = iVar4 + 1;
    }
  }
  return iVar4;
}


// Function: FUN_14000f790

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int * FUN_14000f790(int *param_1,int param_2,uint *param_3,uint *param_4,uint param_5,uint param_6,
                   uint *param_7,undefined8 *param_8)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  bool bVar5;
  byte *pbVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  undefined8 *puVar11;
  uint *puVar12;
  longlong lVar13;
  int *piVar14;
  undefined8 *puVar15;
  undefined8 *puVar16;
  undefined8 *puVar17;
  undefined8 *puVar18;
  byte bVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  uint uVar23;
  char *pcVar24;
  int iVar25;
  uint uVar26;
  uint uVar27;
  uint *puVar28;
  byte *pbVar29;
  byte *pbVar30;
  byte *pbVar31;
  int iVar32;
  uint uVar33;
  longlong lVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  ulonglong uVar38;
  double dVar39;
  double dVar40;
  double dVar41;
  double dVar42;
  double dVar43;
  uint local_d8;
  uint local_bc;
  byte *local_a8;
  uint local_80;
  uint local_7c;
  uint local_4c [3];
  
  uVar37 = *param_4;
  local_7c = param_6;
  *param_4 = uVar37 & 0xffffffcf;
  uVar7 = uVar37 & 7;
  if (uVar7 == 3) {
    iVar8 = 8;
    pcVar24 = "Infinity";
    *param_7 = 0xffff8000;
  }
  else {
    uVar9 = uVar37 & 4;
    if ((uVar37 & 4) == 0) {
      if (uVar7 != 0) {
        iVar8 = *param_1;
        iVar25 = 0x20;
        iVar20 = 0;
        if (0x20 < iVar8) {
          do {
            iVar25 = iVar25 * 2;
            iVar20 = iVar20 + 1;
          } while (iVar25 < iVar8);
        }
        puVar11 = (undefined8 *)FUN_140011040(iVar20);
        lVar34 = (longlong)(iVar8 + -1 >> 5);
        puVar12 = param_3;
        puVar28 = (uint *)(puVar11 + 3);
        do {
          uVar7 = *puVar12;
          puVar12 = puVar12 + 1;
          *puVar28 = uVar7;
          puVar28 = puVar28 + 1;
        } while (puVar12 <= param_3 + lVar34);
        lVar13 = lVar34 * 4 + 4;
        if ((longlong)(param_3 + lVar34) + 1U < (longlong)param_3 + 1U) {
          lVar13 = 4;
        }
        lVar34 = lVar13 + (longlong)puVar11;
        uVar38 = lVar13 >> 2;
LAB_14000f89d:
        iVar25 = (int)uVar38;
        uVar7 = iVar25 - 1;
        uVar38 = (ulonglong)uVar7;
        if (*(int *)(lVar34 + 0x14) == 0) goto LAB_14000f890;
        *(int *)((longlong)puVar11 + 0x14) = iVar25;
        puVar12 = (uint *)((longlong)puVar11 + (longlong)(int)uVar7 * 4 + 0x18);
        uVar7 = 0x1f;
        if (*puVar12 != 0) {
          for (; *puVar12 >> uVar7 == 0; uVar7 = uVar7 - 1) {
          }
        }
        iVar25 = iVar25 * 0x20 - (uVar7 ^ 0x1f);
        goto LAB_14000f8c4;
      }
      goto LAB_14000fa78;
    }
    if (uVar7 != 4) {
      return (int *)0x0;
    }
    iVar8 = 3;
    pcVar24 = "NaN";
    *param_7 = 0xffff8000;
  }
  piVar14 = FUN_14000f560(pcVar24,param_8,iVar8);
  return piVar14;
LAB_14000f890:
  lVar34 = lVar34 + -4;
  if (uVar7 == 0) goto LAB_14000fae0;
  goto LAB_14000f89d;
LAB_140010998:
  while( true ) {
    pbVar29 = pbVar30 + 1;
    uVar7 = FUN_140011760((longlong)puVar17,(longlong)puVar15);
    if ((int)uVar7 < 1) break;
    *pbVar30 = (byte)uVar37;
    puVar18 = FUN_1400111b0(puVar15,10,0);
    if (puVar16 == puVar15) {
      puVar16 = puVar18;
    }
    puVar11 = FUN_1400111b0(puVar11,10,0);
    iVar8 = FUN_14000f610((longlong)puVar11,(longlong)puVar17);
    uVar37 = iVar8 + 0x30;
    puVar15 = puVar18;
    pbVar30 = pbVar29;
  }
  if (uVar37 == 0x39) {
LAB_140010d3b:
    *pbVar30 = 0x39;
    pbVar30 = pbVar29;
    goto LAB_1400107a9;
  }
  uVar37 = uVar37 + 1;
  local_80 = 0x20;
LAB_1400109d5:
  *pbVar30 = (byte)uVar37;
  uVar9 = local_80;
LAB_1400103e0:
  FUN_140011140(puVar17);
  pbVar31 = local_a8;
  if (puVar15 == (undefined8 *)0x0) goto LAB_14000ff66;
  if ((puVar16 != (undefined8 *)0x0) && (puVar16 != puVar15)) {
    FUN_140011140(puVar16);
  }
  goto LAB_14000ff5e;
code_r0x00014000fd91:
  bVar19 = (char)uVar23 + 1;
LAB_14000fd98:
  *pbVar29 = bVar19;
  local_7c = uVar33 + 1;
  uVar9 = 0x20;
  pbVar31 = local_a8;
  pbVar29 = pbVar30;
  goto LAB_14000ff66;
LAB_14000fae0:
  *(undefined4 *)((longlong)puVar11 + 0x14) = 0;
  iVar25 = 0;
LAB_14000f8c4:
  local_4c[0] = FUN_140010ec0((longlong)puVar11);
  iVar20 = param_2;
  if (local_4c[0] != 0) {
    FUN_140010db0((longlong)puVar11,local_4c[0]);
    iVar20 = param_2 + local_4c[0];
    iVar25 = iVar25 - local_4c[0];
  }
  if (*(int *)((longlong)puVar11 + 0x14) == 0) {
    FUN_140011140(puVar11);
LAB_14000fa78:
    *param_7 = 1;
    piVar14 = FUN_14000f560("0",param_8,1);
    return piVar14;
  }
  uVar38 = FUN_140011980((longlong)puVar11,(int *)local_4c);
  iVar32 = iVar20 + iVar25;
  iVar21 = iVar32 + -1;
  uVar7 = (uint)(uVar38 >> 0x20) & 0xfffff | 0x3ff00000;
  iVar22 = 1 - iVar32;
  if (-1 < iVar21) {
    iVar22 = iVar21;
  }
  dVar39 = ((double)(uVar38 & 0xffffffff | (ulonglong)uVar7 << 0x20) - _DAT_1400268d0) *
           _DAT_1400268d8 + _DAT_1400268e0 + (double)iVar21 * _DAT_1400268e8;
  if (0 < iVar22 + -0x435) {
    dVar39 = dVar39 + (double)(iVar22 + -0x435) * _DAT_1400268f0;
  }
  uVar35 = (uint)dVar39;
  if ((dVar39 < 0.0) && ((double)(int)uVar35 != dVar39)) {
    uVar35 = uVar35 - 1;
  }
  dVar39 = (double)(uVar38 & 0xffffffff | (ulonglong)(uVar7 + iVar21 * 0x100000) << 0x20);
  iVar21 = iVar25 - iVar21;
  uVar7 = iVar21 - 1;
  if (uVar35 < 0x17) {
    if (dVar39 < *(double *)(PTR_DAT_140026d30 + (longlong)(int)uVar35 * 8)) {
      bVar4 = false;
      uVar35 = uVar35 - 1;
      goto LAB_14000fb17;
    }
    bVar4 = false;
    uVar26 = 0;
    if (iVar21 < 1) {
      uVar7 = 0;
      uVar26 = 1 - iVar21;
    }
LAB_14000fa18:
    uVar7 = uVar7 + uVar35;
    local_bc = 0;
    uVar36 = uVar35;
  }
  else {
    bVar4 = true;
LAB_14000fb17:
    uVar26 = 0;
    if ((int)uVar7 < 0) {
      uVar7 = 0;
      uVar26 = 1 - iVar21;
    }
    if (-1 < (int)uVar35) goto LAB_14000fa18;
    uVar26 = uVar26 - uVar35;
    local_bc = -uVar35;
    uVar36 = 0;
  }
  uVar27 = local_bc;
  uVar10 = uVar26;
  if (param_5 < 10) {
    if ((int)param_5 < 6) {
      bVar2 = iVar32 + 0x3fdU < 0x7f8;
      if (param_5 == 4) {
LAB_1400101d4:
        bVar5 = true;
      }
      else {
        if (param_5 == 5) {
LAB_1400105ef:
          bVar5 = true;
          goto LAB_14000fbb0;
        }
        bVar5 = false;
        if (param_5 != 2) {
          if (param_5 == 3) goto LAB_14000fbb0;
          goto LAB_14000fdd0;
        }
      }
LAB_1400101db:
      local_d8 = 1;
      local_4c[0] = local_d8;
      local_7c = local_d8;
      uVar1 = local_d8;
      if (0 < (int)param_6) {
        local_4c[0] = param_6;
        local_d8 = param_6;
        local_7c = param_6;
        uVar1 = param_6;
      }
    }
    else {
      bVar2 = false;
      param_5 = param_5 - 4;
      if (param_5 == 4) goto LAB_1400101d4;
      if (param_5 == 5) goto LAB_1400105ef;
      bVar5 = false;
      if (param_5 == 2) goto LAB_1400101db;
      param_5 = 3;
LAB_14000fbb0:
      local_d8 = uVar35 + param_6;
      uVar1 = local_d8 + 1;
      local_4c[0] = 1;
      if (0 < (int)uVar1) {
        local_4c[0] = uVar1;
      }
    }
    local_a8 = (byte *)FUN_14000f520(local_4c[0]);
    local_80 = param_1[3] - 1;
    if (local_80 != 0) {
LAB_14000fbff:
      uVar33 = 2;
      if (-1 < (int)local_80) {
        uVar33 = local_80;
      }
      local_80 = uVar33;
      if ((uVar37 & 8) != 0) {
        local_80 = 3 - uVar33;
        goto LAB_14000fc24;
      }
LAB_14000fff0:
      if (iVar20 < 0) {
LAB_14000fffb:
        if (bVar5) goto LAB_140010006;
        puVar15 = (undefined8 *)0x0;
        bVar2 = false;
        goto LAB_14001008e;
      }
LAB_14000fee0:
      if (param_1[5] < (int)uVar35) goto LAB_14000fffb;
      dVar42 = *(double *)(PTR_DAT_140026d30 + (longlong)(int)uVar35 * 8);
      if ((-1 < (int)local_7c) || (0 < (int)uVar1)) {
LAB_1400106bc:
        local_4c[0] = 1;
        uVar37 = (uint)(dVar39 / dVar42);
        *local_a8 = (char)uVar37 + 0x30;
        dVar41 = DAT_140026908;
        local_7c = uVar35 + 1;
        pbVar6 = local_a8;
        for (dVar39 = dVar39 - (double)(int)uVar37 * dVar42; pbVar30 = pbVar6 + 1,
            pbVar31 = local_a8, pbVar29 = pbVar30, dVar39 != 0.0;
            dVar39 = dVar39 * dVar41 - (double)(int)uVar37 * dVar42) {
          if (local_4c[0] == uVar1) {
            uVar33 = uVar35;
            if (local_80 == 0) {
              uVar23 = (uint)*pbVar6;
              if ((dVar42 < dVar39 + dVar39) || ((dVar39 + dVar39 == dVar42 && ((uVar37 & 1) != 0)))
                 ) goto LAB_14000fd88;
              uVar9 = 0x10;
              goto LAB_140010bc0;
            }
            if (local_80 == 1) {
              uVar23 = (uint)*pbVar6;
              goto LAB_14000fd88;
            }
            uVar9 = 0x10;
            break;
          }
          local_4c[0] = local_4c[0] + 1;
          uVar37 = (uint)((dVar39 * dVar41) / dVar42);
          *pbVar30 = (char)uVar37 + 0x30;
          pbVar6 = pbVar30;
        }
        goto LAB_14000ff66;
      }
      if ((uVar1 == 0) && (dVar42 * _DAT_140026920 < dVar39)) {
        local_7c = uVar35 + 2;
        puVar17 = (undefined8 *)0x0;
        puVar15 = (undefined8 *)0x0;
        goto LAB_14000ff42;
      }
LAB_1400101fb:
      puVar17 = (undefined8 *)0x0;
      puVar15 = (undefined8 *)0x0;
      goto LAB_140010200;
    }
LAB_14000fc24:
    dVar42 = DAT_140026908;
    bVar2 = (bool)(bVar2 & uVar1 < 0xf);
    if ((!bVar2) || (uVar35 != 0 || local_80 != 0)) goto LAB_14000fff0;
    local_4c[0] = 0;
    if ((bVar4) && (dVar39 < DAT_140026900)) {
      if (uVar1 == 0) {
        dVar42 = dVar39 + dVar39 + _DAT_140026918;
        dVar41 = (double)((ulonglong)dVar42 & 0xffffffff |
                         (ulonglong)((int)((ulonglong)dVar42 >> 0x20) + 0xfcc00000) << 0x20);
        goto LAB_14000ffbf;
      }
      if (0 < (int)local_d8) {
        dVar40 = dVar39 * DAT_140026908;
        uVar33 = 0xffffffff;
        dVar41 = DAT_140026910 * dVar40 + _DAT_140026918;
        dVar41 = (double)((ulonglong)dVar41 & 0xffffffff |
                         (ulonglong)((int)((ulonglong)dVar41 >> 0x20) + 0xfcc00000) << 0x20);
        uVar37 = local_d8;
        goto LAB_14000fcae;
      }
LAB_14000ffe8:
      local_80 = 0;
      goto LAB_14000fff0;
    }
    dVar41 = dVar39 + dVar39 + _DAT_140026918;
    dVar41 = (double)((ulonglong)dVar41 & 0xffffffff |
                     (ulonglong)((int)((ulonglong)dVar41 >> 0x20) + 0xfcc00000) << 0x20);
    if (uVar1 != 0) {
      uVar33 = 0;
      uVar37 = uVar1;
      dVar40 = dVar39;
LAB_14000fcae:
      if (bVar5) {
        pbVar29 = local_a8 + 1;
        dVar41 = DAT_140026940 / *(double *)(PTR_DAT_140026d30 + (longlong)(int)(uVar37 - 1) * 8) -
                 dVar41;
        *local_a8 = (char)(int)dVar40 + 0x30;
        dVar43 = DAT_140026908;
        dVar42 = DAT_140026900;
        dVar40 = dVar40 - (double)(int)dVar40;
        pbVar30 = pbVar29;
        if (dVar41 <= dVar40) {
          do {
            if (dVar42 - dVar40 < dVar41) {
              uVar23 = (uint)pbVar30[-1];
              goto LAB_14000fd88;
            }
            local_4c[0] = local_4c[0] + 1;
            if ((int)uVar37 <= (int)local_4c[0]) goto LAB_14000ffe8;
            dVar40 = dVar40 * dVar43;
            pbVar29 = pbVar30 + 1;
            dVar41 = dVar41 * dVar43;
            iVar22 = (int)dVar40;
            *pbVar30 = (char)iVar22 + 0x30;
            dVar40 = dVar40 - (double)iVar22;
            pbVar30 = pbVar29;
          } while (dVar41 <= dVar40);
        }
        uVar9 = (uint)NAN(dVar40);
        if (dVar40 != 0.0) {
          uVar9 = 1;
        }
        uVar9 = uVar9 << 4;
        local_7c = uVar33 + 1;
        pbVar31 = local_a8;
        goto LAB_14000ff66;
      }
      dVar41 = dVar41 * *(double *)(PTR_DAT_140026d30 + (longlong)(int)(uVar37 - 1) * 8);
      local_4c[0] = 1;
      pbVar29 = local_a8;
      dVar43 = dVar40;
      bVar5 = false;
      while( true ) {
        iVar8 = (int)dVar43;
        if (iVar8 != 0) {
          dVar43 = dVar43 - (double)iVar8;
          bVar5 = bVar2;
        }
        pbVar30 = pbVar29 + 1;
        uVar23 = iVar8 + 0x30;
        *pbVar29 = (byte)uVar23;
        if (local_4c[0] == uVar37) break;
        dVar43 = dVar43 * dVar42;
        local_4c[0] = local_4c[0] + 1;
        pbVar29 = pbVar30;
        bVar5 = bVar2;
      }
      if (!bVar5) {
        dVar43 = dVar40;
      }
      if (dVar41 + DAT_140026940 < dVar43) {
LAB_14000fd88:
        do {
          pbVar29 = pbVar30 + -1;
          if ((char)uVar23 != '9') goto code_r0x00014000fd91;
          if (pbVar29 == local_a8) {
            uVar33 = uVar33 + 1;
            bVar19 = 0x31;
            goto LAB_14000fd98;
          }
          uVar23 = (uint)pbVar30[-2];
          pbVar30 = pbVar29;
        } while( true );
      }
      if (dVar43 < DAT_140026940 - dVar41) {
        uVar9 = (uint)NAN(dVar43);
        if (dVar43 != 0.0) {
          uVar9 = 1;
        }
        uVar9 = uVar9 << 4;
LAB_140010bc0:
        do {
          pbVar29 = pbVar30;
          pbVar30 = pbVar29 + -1;
        } while (pbVar29[-1] == 0x30);
        local_7c = uVar33 + 1;
        pbVar31 = local_a8;
        goto LAB_14000ff66;
      }
      if ((-1 < iVar20) && (-1 < param_1[5])) {
        local_80 = 0;
        dVar42 = *(double *)PTR_DAT_140026d30;
        goto LAB_1400106bc;
      }
      local_80 = 0;
      puVar15 = (undefined8 *)0x0;
      bVar2 = false;
      goto LAB_14001008e;
    }
LAB_14000ffbf:
    if (dVar39 - _DAT_140026920 <= dVar41) {
      if ((double)((ulonglong)dVar41 ^ _DAT_140026930) <= dVar39 - _DAT_140026920)
      goto LAB_14000ffe8;
      goto LAB_1400101fb;
    }
    local_7c = 2;
    puVar17 = (undefined8 *)0x0;
    puVar15 = (undefined8 *)0x0;
LAB_14000ff42:
    *local_a8 = 0x31;
    uVar9 = 0x20;
    pbVar31 = local_a8;
    local_a8 = local_a8 + 1;
  }
  else {
    param_5 = 0;
    bVar2 = iVar32 + 0x3fdU < 0x7f8;
LAB_14000fdd0:
    local_4c[0] = (int)((double)iVar8 * _DAT_1400268f8) + 3;
    local_a8 = (byte *)FUN_14000f520(local_4c[0]);
    local_80 = param_1[3] - 1;
    if (local_80 != 0) {
      local_7c = 0;
      bVar5 = true;
      local_d8 = 0xffffffff;
      uVar1 = 0xffffffff;
      goto LAB_14000fbff;
    }
    local_7c = 0;
    if (-1 < iVar20) {
      bVar5 = true;
      local_d8 = 0xffffffff;
      uVar1 = 0xffffffff;
      goto LAB_14000fee0;
    }
    local_d8 = 0xffffffff;
    uVar1 = 0xffffffff;
LAB_140010006:
    local_4c[0] = (iVar8 - iVar25) + 1;
    if (iVar20 - (iVar8 - iVar25) < param_1[1]) {
      if ((param_5 - 3 & 0xfffffffd) == 0) {
LAB_1400105ba:
        if ((int)(uVar1 - 1) <= (int)local_bc) {
          uVar27 = local_bc - (uVar1 - 1);
          if ((int)uVar1 < 0) {
            local_4c[0] = 0;
            uVar26 = uVar26 - uVar1;
          }
          else {
            uVar7 = uVar7 + uVar1;
            uVar10 = uVar1 + uVar26;
            local_4c[0] = uVar1;
          }
          goto LAB_14001006a;
        }
      }
      else {
        local_4c[0] = (iVar20 - param_1[1]) + 1;
        if (((int)param_5 < 2 || (int)uVar1 < 1) || ((int)local_4c[0] <= (int)uVar1))
        goto LAB_140010058;
        if ((int)(uVar1 - 1) <= (int)local_bc) {
          uVar27 = local_bc - (uVar1 - 1);
          uVar7 = uVar7 + uVar1;
          local_4c[0] = uVar1;
          uVar10 = uVar26 + uVar1;
          goto LAB_14001006a;
        }
      }
      uVar27 = 0;
      uVar7 = uVar7 + uVar1;
      uVar36 = uVar36 + ((uVar1 - 1) - local_bc);
      local_bc = uVar1 - 1;
      local_4c[0] = uVar1;
      uVar10 = uVar1 + uVar26;
    }
    else {
      if (1 < (int)param_5) goto LAB_1400105ba;
LAB_140010058:
      uVar7 = uVar7 + local_4c[0];
      uVar10 = local_4c[0] + uVar26;
    }
LAB_14001006a:
    puVar15 = (undefined8 *)FUN_140011270(1);
    bVar2 = true;
LAB_14001008e:
    if ((0 < (int)uVar26) && (0 < (int)uVar7)) {
      local_4c[0] = uVar7;
      if ((int)uVar26 <= (int)uVar7) {
        local_4c[0] = uVar26;
      }
      uVar10 = uVar10 - local_4c[0];
      uVar7 = uVar7 - local_4c[0];
      uVar26 = uVar26 - local_4c[0];
    }
    puVar16 = puVar11;
    if (local_bc != 0) {
      if ((bVar2) && (uVar27 != 0)) {
        puVar15 = FUN_1400114a0(puVar15,uVar27);
        puVar16 = (undefined8 *)FUN_140011330((longlong)puVar15,(longlong)puVar11);
        FUN_140011140(puVar11);
        local_bc = local_bc - uVar27;
        if (local_bc == 0) goto LAB_1400100e2;
      }
      puVar16 = FUN_1400114a0(puVar16,local_bc);
    }
LAB_1400100e2:
    puVar17 = (undefined8 *)FUN_140011270(1);
    if (uVar36 == 0) {
      bVar5 = false;
      if ((((int)param_5 < 2) && (iVar25 == 1)) && (param_1[1] + 1 < param_2)) {
        uVar10 = uVar10 + 1;
        bVar5 = true;
        uVar7 = uVar7 + 1;
      }
      uVar37 = 0x1f;
    }
    else {
      puVar17 = FUN_1400114a0(puVar17,uVar36);
      if ((((int)param_5 < 2) && (iVar25 == 1)) && (param_1[1] + 1 < param_2)) {
        uVar10 = uVar10 + 1;
        bVar5 = true;
        uVar7 = uVar7 + 1;
      }
      else {
        bVar5 = false;
      }
      puVar12 = (uint *)((longlong)puVar17 +
                        (longlong)(*(int *)((longlong)puVar17 + 0x14) + -1) * 4 + 0x18);
      uVar37 = 0x1f;
      if (*puVar12 != 0) {
        for (; *puVar12 >> uVar37 == 0; uVar37 = uVar37 - 1) {
        }
      }
      uVar37 = uVar37 ^ 0x1f;
    }
    uVar37 = (uVar37 - uVar7) - 4 & 0x1f;
    puVar11 = puVar16;
    local_4c[0] = uVar37;
    if (0 < (int)(uVar10 + uVar37)) {
      puVar11 = (undefined8 *)FUN_140011630(puVar16,uVar10 + uVar37);
    }
    if (0 < (int)(uVar7 + local_4c[0])) {
      puVar17 = (undefined8 *)FUN_140011630(puVar17,uVar7 + local_4c[0]);
    }
    bVar3 = (int)param_5 < 3;
    if ((bVar4) && (uVar7 = FUN_140011760((longlong)puVar11,(longlong)puVar17), (int)uVar7 < 0)) {
      uVar7 = uVar35 - 1;
      puVar11 = FUN_1400111b0(puVar11,10,0);
      if (bVar2) {
        puVar15 = FUN_1400111b0(puVar15,10,0);
        uVar36 = uVar35;
        if (bVar3 || 0 < (int)local_d8) {
LAB_140010244:
          local_7c = uVar36;
          puVar16 = puVar15;
          if (0 < (int)(uVar37 + uVar26)) {
            puVar16 = (undefined8 *)FUN_140011630(puVar15,uVar37 + uVar26);
          }
          puVar15 = puVar16;
          if (bVar5) {
            puVar15 = (undefined8 *)FUN_140011040(*(int *)(puVar16 + 1));
            memcpy(puVar15 + 2,puVar16 + 2,(longlong)*(int *)((longlong)puVar16 + 0x14) * 4 + 8);
            puVar15 = (undefined8 *)FUN_140011630(puVar15,1);
          }
          local_4c[0] = 1;
          pbVar30 = local_a8;
          while( true ) {
            iVar8 = FUN_14000f610((longlong)puVar11,(longlong)puVar17);
            uVar37 = iVar8 + 0x30;
            uVar7 = FUN_140011760((longlong)puVar11,(longlong)puVar16);
            puVar18 = (undefined8 *)FUN_1400117b0((longlong)puVar17,(longlong)puVar15);
            bVar19 = (byte)uVar37;
            if (*(int *)(puVar18 + 2) == 0) {
              uVar35 = FUN_140011760((longlong)puVar11,(longlong)puVar18);
              FUN_140011140(puVar18);
              if ((uVar35 == 0 && param_5 == 0) &&
                 (uVar35 = 0, (*param_3 & 1) == 0 && local_80 == 0)) {
                if (uVar37 == 0x39) {
                  pbVar29 = pbVar30 + 1;
                  goto LAB_140010d3b;
                }
                if ((int)uVar7 < 1) {
                  uVar9 = 0x10;
                  if (*(int *)((longlong)puVar11 + 0x14) < 2) {
                    uVar9 = (uint)(*(int *)(puVar11 + 3) != 0) << 4;
                  }
                }
                else {
                  uVar9 = 0x20;
                  bVar19 = (char)iVar8 + 0x31;
                }
                *pbVar30 = bVar19;
                pbVar29 = pbVar30 + 1;
                goto LAB_1400103e0;
              }
            }
            else {
              FUN_140011140(puVar18);
              uVar35 = 1;
            }
            if (((int)uVar7 < 0) || ((uVar7 == 0 && param_5 == 0 && ((*param_3 & 1) == 0)))) break;
            pbVar29 = pbVar30 + 1;
            if ((0 < (int)uVar35) && (local_80 != 2)) {
              if (uVar37 == 0x39) goto LAB_140010d3b;
              *pbVar30 = bVar19 + 1;
              uVar9 = 0x20;
              goto LAB_1400103e0;
            }
            *pbVar30 = bVar19;
            if (local_4c[0] == local_d8) goto LAB_1400104f6;
            puVar11 = FUN_1400111b0(puVar11,10,0);
            if (puVar16 == puVar15) {
              puVar16 = FUN_1400111b0(puVar16,10,0);
              puVar15 = puVar16;
            }
            else {
              puVar16 = FUN_1400111b0(puVar16,10,0);
              puVar15 = FUN_1400111b0(puVar15,10,0);
            }
            local_4c[0] = local_4c[0] + 1;
            pbVar30 = pbVar29;
          }
          if (local_80 == 0) {
            if (0 < (int)uVar35) goto LAB_140010aed;
          }
          else {
            if ((1 < *(int *)((longlong)puVar11 + 0x14)) || (*(int *)(puVar11 + 3) != 0)) {
              if (local_80 != 2) goto LAB_140010998;
              goto LAB_140010b48;
            }
            if ((int)uVar35 < 1) {
              pbVar29 = pbVar30 + 1;
              local_80 = uVar9;
              goto LAB_1400109d5;
            }
LAB_140010aed:
            puVar11 = (undefined8 *)FUN_140011630(puVar11,1);
            uVar7 = FUN_140011760((longlong)puVar11,(longlong)puVar17);
            if (((int)uVar7 < 1) && ((uVar7 != 0 || ((uVar37 & 1) == 0)))) {
              local_80 = 0x20;
              goto LAB_140010b3e;
            }
            if (uVar37 == 0x39) {
              pbVar29 = pbVar30 + 1;
              goto LAB_140010d3b;
            }
            local_80 = 0x20;
            uVar37 = iVar8 + 0x31;
          }
LAB_140010b3e:
          if (*(int *)((longlong)puVar11 + 0x14) < 2) {
            if (*(int *)(puVar11 + 3) == 0) {
              pbVar29 = pbVar30 + 1;
            }
            else {
              local_80 = 0x10;
              pbVar29 = pbVar30 + 1;
            }
            goto LAB_1400109d5;
          }
LAB_140010b48:
          pbVar29 = pbVar30 + 1;
          local_80 = 0x10;
          goto LAB_1400109d5;
        }
      }
      else if (bVar3 || 0 < (int)local_d8) goto LAB_1400104a0;
    }
    else {
      local_d8 = uVar1;
      if ((0 < (int)uVar1) || (uVar7 = uVar35, bVar3)) {
        uVar36 = uVar35 + 1;
        uVar35 = uVar35 + 1;
        if (bVar2) goto LAB_140010244;
LAB_1400104a0:
        local_7c = uVar35;
        local_4c[0] = 1;
        pbVar30 = local_a8;
        while( true ) {
          pbVar29 = pbVar30 + 1;
          iVar8 = FUN_14000f610((longlong)puVar11,(longlong)puVar17);
          uVar37 = iVar8 + 0x30;
          *pbVar30 = (byte)uVar37;
          if ((int)local_d8 <= (int)local_4c[0]) break;
          puVar11 = FUN_1400111b0(puVar11,10,0);
          local_4c[0] = local_4c[0] + 1;
          pbVar30 = pbVar29;
        }
        puVar16 = (undefined8 *)0x0;
LAB_1400104f6:
        if (local_80 == 0) {
          puVar11 = (undefined8 *)FUN_140011630(puVar11,1);
          uVar7 = FUN_140011760((longlong)puVar11,(longlong)puVar17);
          pbVar30 = pbVar29;
          if ((0 < (int)uVar7) || ((uVar7 == 0 && ((uVar37 & 1) != 0)))) {
LAB_1400107a9:
            do {
              pbVar29 = pbVar30;
              pbVar30 = pbVar29 + -1;
              if (pbVar29[-1] != 0x39) {
                *pbVar30 = pbVar29[-1] + 1;
                uVar9 = 0x20;
                goto LAB_1400103e0;
              }
            } while (pbVar30 != local_a8);
            local_7c = local_7c + 1;
            *local_a8 = 0x31;
            uVar9 = 0x20;
            goto LAB_1400103e0;
          }
LAB_1400108ea:
          uVar9 = 0x10;
          pbVar30 = pbVar29;
          if (*(int *)((longlong)puVar11 + 0x14) < 2) {
            iVar8 = *(int *)(puVar11 + 3);
            goto LAB_140010521;
          }
        }
        else {
          if (local_80 == 2) goto LAB_1400108ea;
          pbVar30 = pbVar29;
          if ((1 < *(int *)((longlong)puVar11 + 0x14)) || (iVar8 = 0, *(int *)(puVar11 + 3) != 0))
          goto LAB_1400107a9;
LAB_140010521:
          uVar9 = (uint)(iVar8 != 0) << 4;
          pbVar30 = pbVar29;
        }
        do {
          pbVar29 = pbVar30;
          pbVar30 = pbVar29 + -1;
        } while (pbVar29[-1] == 0x30);
        goto LAB_1400103e0;
      }
    }
    if (local_d8 == 0) {
      puVar17 = FUN_1400111b0(puVar17,5,0);
      uVar37 = FUN_140011760((longlong)puVar11,(longlong)puVar17);
      if (0 < (int)uVar37) {
        local_7c = uVar7 + 2;
        goto LAB_14000ff42;
      }
    }
LAB_140010200:
    uVar9 = 0x10;
    local_7c = -local_7c;
    pbVar31 = local_a8;
  }
  FUN_140011140(puVar17);
  pbVar29 = local_a8;
  if (puVar15 == (undefined8 *)0x0) goto LAB_14000ff66;
LAB_14000ff5e:
  local_a8 = pbVar29;
  FUN_140011140(puVar15);
  pbVar29 = local_a8;
LAB_14000ff66:
  local_a8 = pbVar29;
  FUN_140011140(puVar11);
  *local_a8 = 0;
  *param_7 = local_7c;
  if (param_8 != (undefined8 *)0x0) {
    *param_8 = local_a8;
  }
  *param_4 = *param_4 | uVar9;
  return (int *)pbVar31;
}


// Function: FUN_140010db0

void FUN_140010db0(longlong param_1,uint param_2)

{
  uint *puVar1;
  uint *puVar2;
  uint uVar3;
  sbyte sVar4;
  int iVar5;
  uint *puVar6;
  longlong lVar7;
  uint *puVar8;
  uint *puVar9;
  uint uVar10;
  longlong lVar11;
  
  lVar7 = (longlong)*(int *)(param_1 + 0x14);
  if ((int)param_2 >> 5 < *(int *)(param_1 + 0x14)) {
    puVar1 = (uint *)(param_1 + 0x18);
    lVar11 = (longlong)((int)param_2 >> 5);
    puVar2 = puVar1 + lVar7;
    puVar6 = puVar1 + lVar11;
    if ((param_2 & 0x1f) == 0) {
      puVar8 = puVar1;
      if (puVar2 <= puVar6) goto LAB_140010dcf;
      do {
        puVar9 = puVar6 + 1;
        *puVar8 = *puVar6;
        puVar6 = puVar9;
        puVar8 = puVar8 + 1;
      } while (puVar9 < puVar2);
      puVar6 = puVar1 + (lVar7 - lVar11);
    }
    else {
      uVar3 = *puVar6;
      puVar6 = puVar6 + 1;
      sVar4 = (sbyte)(param_2 & 0x1f);
      uVar10 = uVar3 >> sVar4;
      puVar8 = puVar1;
      if (puVar6 < puVar2) {
        do {
          puVar9 = puVar6 + 1;
          *puVar8 = *puVar6 << (0x20U - sVar4 & 0x1f) | uVar10;
          uVar3 = *puVar6;
          uVar10 = uVar3 >> sVar4;
          puVar8 = puVar8 + 1;
          puVar6 = puVar9;
        } while (puVar9 < puVar2);
        puVar6 = (uint *)(param_1 + 0x14 + (lVar7 - lVar11) * 4);
        *puVar6 = uVar10;
        if (uVar3 >> sVar4 == 0) goto LAB_140010e86;
      }
      else {
        *(uint *)(param_1 + 0x18) = uVar10;
        puVar6 = puVar1;
        if (uVar3 >> sVar4 == 0) goto LAB_140010dcf;
      }
      puVar6 = puVar6 + 1;
    }
LAB_140010e86:
    iVar5 = (int)((longlong)puVar6 - (longlong)puVar1 >> 2);
    *(int *)(param_1 + 0x14) = iVar5;
    if (iVar5 != 0) {
      return;
    }
  }
  else {
LAB_140010dcf:
    *(undefined4 *)(param_1 + 0x14) = 0;
  }
  *(undefined4 *)(param_1 + 0x18) = 0;
  return;
}


// Function: FUN_140010ec0

int FUN_140010ec0(longlong param_1)

{
  uint *puVar1;
  uint uVar2;
  int iVar3;
  uint *puVar4;
  int iVar5;
  
  puVar4 = (uint *)(param_1 + 0x18);
  puVar1 = puVar4 + *(int *)(param_1 + 0x14);
  iVar5 = 0;
  while( true ) {
    if (puVar1 <= puVar4) {
      return iVar5;
    }
    if (*puVar4 != 0) break;
    puVar4 = puVar4 + 1;
    iVar5 = iVar5 + 0x20;
  }
  if (puVar1 <= puVar4) {
    return iVar5;
  }
  iVar3 = 0;
  for (uVar2 = *puVar4; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x80000000) {
    iVar3 = iVar3 + 1;
  }
  return iVar5 + iVar3;
}


// Function: FUN_140010f00

/* WARNING: Removing unreachable block (ram,0x000140010fd3) */
/* WARNING: Removing unreachable block (ram,0x000140010fb8) */
/* WARNING: Removing unreachable block (ram,0x000140010fc4) */

void FUN_140010f00(int param_1)

{
  if (DAT_14002eb10 != 2) {
    if (DAT_14002eb10 != 0) {
      if (DAT_14002eb10 == 1) {
        do {
          Sleep(1);
        } while (DAT_14002eb10 == 1);
        if (DAT_14002eb10 == 2) goto LAB_140010f96;
      }
      return;
    }
    LOCK();
    DAT_14002eb10 = 1;
    UNLOCK();
    InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb20);
    InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb48);
    FUN_140001440(FUN_140010ff0);
    DAT_14002eb10 = 2;
  }
LAB_140010f96:
                    /* WARNING: Could not recover jumptable at 0x000140010faa. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection((LPCRITICAL_SECTION)(&DAT_14002eb20 + (-param_1 & 0x28)));
  return;
}


// Function: FUN_140010ff0

void FUN_140010ff0(void)

{
  int iVar1;
  
  iVar1 = DAT_14002eb10;
  LOCK();
  DAT_14002eb10 = 3;
  UNLOCK();
  if (iVar1 != 2) {
    return;
  }
  DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb20);
                    /* WARNING: Could not recover jumptable at 0x000140011038. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb48);
  return;
}


// Function: FUN_140011040

void FUN_140011040(int param_1)

{
  int iVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  int iVar4;
  
  FUN_140010f00(0);
  iVar1 = DAT_14002eb10;
  if (param_1 < 10) {
    puVar2 = *(undefined8 **)(&DAT_14002eac0 + (longlong)param_1 * 8);
    if (puVar2 != (undefined8 *)0x0) {
      *(undefined8 *)(&DAT_14002eac0 + (longlong)param_1 * 8) = *puVar2;
      goto joined_r0x0001400110cf;
    }
    iVar4 = 1 << ((byte)param_1 & 0x1f);
    uVar3 = (longlong)(iVar4 + -1) * 4 + 0x27U >> 3;
    if (0x120 < ((longlong)(PTR_DAT_140023060 + -0x14002e1c0) >> 3) + uVar3) goto LAB_1400110b4;
    puVar2 = (undefined8 *)PTR_DAT_140023060;
    PTR_DAT_140023060 = PTR_DAT_140023060 + uVar3 * 8;
  }
  else {
    iVar4 = 1 << ((byte)param_1 & 0x1f);
    uVar3 = (longlong)(iVar4 + -1) * 4 + 0x27U >> 3 & 0xffffffff;
LAB_1400110b4:
    puVar2 = malloc(uVar3 << 3);
    if (puVar2 == (undefined8 *)0x0) {
      return;
    }
  }
  iVar1 = DAT_14002eb10;
  *(int *)(puVar2 + 1) = param_1;
  *(int *)((longlong)puVar2 + 0xc) = iVar4;
joined_r0x0001400110cf:
  if (iVar1 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb20);
  }
  puVar2[2] = 0;
  return;
}


// Function: FUN_140011140

void FUN_140011140(undefined8 *param_1)

{
  undefined8 uVar1;
  bool bVar2;
  
  if (param_1 != (undefined8 *)0x0) {
    if (9 < *(int *)(param_1 + 1)) {
      free(param_1);
      return;
    }
    FUN_140010f00(0);
    bVar2 = DAT_14002eb10 == 2;
    uVar1 = *(undefined8 *)(&DAT_14002eac0 + (longlong)*(int *)(param_1 + 1) * 8);
    *(undefined8 **)(&DAT_14002eac0 + (longlong)*(int *)(param_1 + 1) * 8) = param_1;
    *param_1 = uVar1;
    if (bVar2) {
                    /* WARNING: Could not recover jumptable at 0x0001400111a5. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb20);
      return;
    }
  }
  return;
}


// Function: FUN_1400111b0

undefined8 * FUN_1400111b0(undefined8 *param_1,int param_2,int param_3)

{
  int iVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  longlong lVar4;
  undefined4 uVar5;
  ulonglong uVar6;
  
  iVar1 = *(int *)((longlong)param_1 + 0x14);
  uVar6 = (ulonglong)param_3;
  lVar4 = 0;
  do {
    uVar2 = (ulonglong)*(uint *)((longlong)param_1 + lVar4 * 4 + 0x18) * (longlong)param_2 + uVar6;
    *(int *)((longlong)param_1 + lVar4 * 4 + 0x18) = (int)uVar2;
    lVar4 = lVar4 + 1;
    uVar6 = uVar2 >> 0x20;
  } while ((int)lVar4 < iVar1);
  puVar3 = param_1;
  if (uVar6 != 0) {
    uVar5 = (undefined4)(uVar2 >> 0x20);
    if (iVar1 < *(int *)((longlong)param_1 + 0xc)) {
      *(undefined4 *)((longlong)param_1 + (longlong)iVar1 * 4 + 0x18) = uVar5;
      *(int *)((longlong)param_1 + 0x14) = iVar1 + 1;
    }
    else {
      puVar3 = (undefined8 *)FUN_140011040(*(int *)(param_1 + 1) + 1);
      if (puVar3 != (undefined8 *)0x0) {
        memcpy(puVar3 + 2,param_1 + 2,(longlong)*(int *)((longlong)param_1 + 0x14) * 4 + 8);
        FUN_140011140(param_1);
        *(undefined4 *)((longlong)puVar3 + (longlong)iVar1 * 4 + 0x18) = uVar5;
        *(int *)((longlong)puVar3 + 0x14) = iVar1 + 1;
      }
    }
  }
  return puVar3;
}


// Function: FUN_140011270

void FUN_140011270(undefined4 param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  FUN_140010f00(0);
  if (DAT_14002eac8 == (undefined8 *)0x0) {
    if (((longlong)(PTR_DAT_140023060 + -0x14002e1c0) >> 3) + 5U < 0x121) {
      puVar3 = (undefined8 *)PTR_DAT_140023060;
      PTR_DAT_140023060 = PTR_DAT_140023060 + 0x28;
    }
    else {
      puVar3 = malloc(0x28);
      if (puVar3 == (undefined8 *)0x0) {
        return;
      }
    }
    iVar1 = DAT_14002eb10;
    puVar3[1] = DAT_140026aa8;
  }
  else {
    puVar3 = DAT_14002eac8;
    DAT_14002eac8 = (undefined8 *)*DAT_14002eac8;
    iVar1 = DAT_14002eb10;
  }
  if (iVar1 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb20);
  }
  uVar2 = DAT_140026ab0;
  *(undefined4 *)(puVar3 + 3) = param_1;
  puVar3[2] = uVar2;
  return;
}


// Function: FUN_140011330

longlong FUN_140011330(longlong param_1,longlong param_2)

{
  uint *puVar1;
  uint *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  longlong lVar7;
  ulonglong uVar8;
  int iVar9;
  uint *puVar10;
  uint *puVar11;
  int iVar12;
  uint *puVar13;
  ulonglong uVar14;
  longlong lVar15;
  uint *puVar16;
  uint *puVar17;
  
  iVar3 = *(int *)(param_1 + 0x14);
  iVar9 = *(int *)(param_2 + 0x14);
  lVar15 = param_1;
  iVar4 = iVar9;
  if (iVar9 <= iVar3) {
    lVar15 = param_2;
    param_2 = param_1;
    iVar4 = iVar3;
    iVar3 = iVar9;
  }
  iVar9 = *(int *)(param_2 + 8);
  iVar12 = iVar4 + iVar3;
  if (*(int *)(param_2 + 0xc) < iVar12) {
    iVar9 = iVar9 + 1;
  }
  lVar7 = FUN_140011040(iVar9);
  if (lVar7 != 0) {
    puVar17 = (uint *)(lVar7 + 0x18);
    puVar13 = puVar17 + iVar12;
    if (puVar17 < puVar13) {
      memset(puVar17,0,((longlong)puVar13 + (-0x19 - lVar7) & 0xfffffffffffffffcU) + 4);
    }
    puVar16 = (uint *)(lVar15 + 0x18);
    puVar1 = puVar16 + iVar3;
    puVar2 = (uint *)(param_2 + 0x18) + iVar4;
    if (puVar16 < puVar1) {
      lVar15 = 4;
      if ((uint *)(param_2 + 0x19U) <= puVar2) {
        lVar15 = ((longlong)puVar2 + (-0x19 - param_2) & 0xfffffffffffffffcU) + 4;
      }
      do {
        while( true ) {
          uVar5 = *puVar16;
          puVar16 = puVar16 + 1;
          if (uVar5 == 0) break;
          uVar14 = 0;
          puVar10 = puVar17;
          puVar11 = (uint *)(param_2 + 0x18);
          do {
            uVar6 = *puVar11;
            puVar11 = puVar11 + 1;
            uVar8 = (ulonglong)uVar6 * (ulonglong)uVar5 + (ulonglong)*puVar10 + uVar14;
            *puVar10 = (uint)uVar8;
            uVar14 = uVar8 >> 0x20;
            puVar10 = puVar10 + 1;
          } while (puVar11 < puVar2);
          *(int *)((longlong)puVar17 + lVar15) = (int)(uVar8 >> 0x20);
          puVar17 = puVar17 + 1;
          if (puVar1 <= puVar16) goto LAB_140011468;
        }
        puVar17 = puVar17 + 1;
      } while (puVar16 < puVar1);
    }
LAB_140011468:
    if (0 < iVar12) {
      do {
        puVar17 = puVar13 + -1;
        puVar13 = puVar13 + -1;
        if (*puVar17 != 0) break;
        iVar12 = iVar12 + -1;
      } while (iVar12 != 0);
    }
    *(int *)(lVar7 + 0x14) = iVar12;
  }
  return lVar7;
}


// Function: FUN_1400114a0

undefined8 * FUN_1400114a0(undefined8 *param_1,uint param_2)

{
  uint uVar1;
  undefined8 *puVar2;
  uint uVar3;
  undefined8 *puVar4;
  
  if (((param_2 & 3) == 0) ||
     (param_1 = FUN_1400111b0(param_1,*(int *)(&DAT_140026960 +
                                              (longlong)(int)((param_2 & 3) - 1) * 4),0),
     param_1 != (undefined8 *)0x0)) {
    uVar3 = (int)param_2 >> 2;
    if (uVar3 == 0) {
      return param_1;
    }
    puVar2 = DAT_14002e1a0;
    if (DAT_14002e1a0 == (undefined8 *)0x0) {
      FUN_140010f00(1);
      puVar2 = DAT_14002e1a0;
      if (DAT_14002e1a0 == (undefined8 *)0x0) {
        puVar2 = (undefined8 *)FUN_140011040(1);
        if (puVar2 == (undefined8 *)0x0) {
          DAT_14002e1a0 = (undefined8 *)0x0;
          goto LAB_1400115a8;
        }
        DAT_14002e1a0 = puVar2;
        *(undefined8 *)((longlong)puVar2 + 0x14) = 0x27100000001;
        *puVar2 = 0;
      }
      if (DAT_14002eb10 == 2) {
        LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb48);
      }
    }
    while( true ) {
      puVar4 = puVar2;
      uVar1 = uVar3 & 1;
      uVar3 = (int)uVar3 >> 1;
      if (uVar1 != 0) {
        puVar2 = (undefined8 *)FUN_140011330((longlong)param_1,(longlong)puVar4);
        if (puVar2 == (undefined8 *)0x0) goto LAB_1400115a8;
        FUN_140011140(param_1);
        param_1 = puVar2;
      }
      if (uVar3 == 0) break;
      puVar2 = (undefined8 *)*puVar4;
      if ((undefined8 *)*puVar4 == (undefined8 *)0x0) {
        FUN_140010f00(1);
        puVar2 = (undefined8 *)*puVar4;
        if (puVar2 == (undefined8 *)0x0) {
          puVar2 = (undefined8 *)FUN_140011330((longlong)puVar4,(longlong)puVar4);
          *puVar4 = puVar2;
          if (puVar2 == (undefined8 *)0x0) goto LAB_1400115a8;
          *puVar2 = 0;
        }
        if (DAT_14002eb10 == 2) {
          LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_14002eb48);
        }
      }
    }
  }
  else {
LAB_1400115a8:
    param_1 = (undefined8 *)0x0;
  }
  return param_1;
}


// Function: FUN_140011630

longlong FUN_140011630(undefined8 *param_1,uint param_2)

{
  uint *puVar1;
  int iVar2;
  uint uVar3;
  byte bVar4;
  sbyte sVar5;
  longlong lVar6;
  longlong lVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  uint *puVar11;
  uint *puVar12;
  uint *puVar13;
  uint *puVar14;
  int iVar15;
  
  iVar8 = *(int *)(param_1 + 1);
  uVar10 = (int)param_2 >> 5;
  iVar9 = *(int *)((longlong)param_1 + 0x14) + uVar10;
  iVar15 = iVar9 + 1;
  for (iVar2 = *(int *)((longlong)param_1 + 0xc); iVar2 < iVar15; iVar2 = iVar2 * 2) {
    iVar8 = iVar8 + 1;
  }
  lVar6 = FUN_140011040(iVar8);
  if (lVar6 == 0) {
    return 0;
  }
  puVar12 = (uint *)(lVar6 + 0x18);
  puVar13 = puVar12;
  if (0 < (int)uVar10) {
    puVar13 = puVar12 + uVar10;
    memset(puVar12,0,(ulonglong)uVar10 * 4);
  }
  puVar12 = (uint *)(param_1 + 3);
  puVar1 = puVar12 + *(int *)((longlong)param_1 + 0x14);
  if ((param_2 & 0x1f) == 0) {
    do {
      puVar11 = puVar13 + 1;
      puVar14 = puVar12 + 1;
      *puVar13 = *puVar12;
      if (puVar1 <= puVar14) break;
      puVar13 = puVar13 + 2;
      puVar12 = puVar12 + 2;
      *puVar11 = *puVar14;
    } while (puVar12 < puVar1);
  }
  else {
    uVar10 = 0;
    sVar5 = (sbyte)(param_2 & 0x1f);
    puVar14 = puVar13;
    do {
      puVar11 = puVar12 + 1;
      *puVar14 = *puVar12 << sVar5 | uVar10;
      uVar3 = *puVar12;
      bVar4 = 0x20U - sVar5 & 0x1f;
      uVar10 = uVar3 >> bVar4;
      puVar12 = puVar11;
      puVar14 = puVar14 + 1;
    } while (puVar11 < puVar1);
    lVar7 = ((longlong)puVar1 + (-0x19 - (longlong)param_1) & 0xfffffffffffffffcU) + 4;
    if (puVar1 < (uint *)((longlong)param_1 + 0x19U)) {
      lVar7 = 4;
    }
    *(uint *)((longlong)puVar13 + lVar7) = uVar10;
    if (uVar3 >> bVar4 != 0) goto LAB_140011722;
  }
  iVar15 = iVar9;
LAB_140011722:
  *(int *)(lVar6 + 0x14) = iVar15;
  FUN_140011140(param_1);
  return lVar6;
}


// Function: FUN_140011760

uint FUN_140011760(longlong param_1,longlong param_2)

{
  int iVar1;
  uint *puVar2;
  uint *puVar3;
  uint uVar4;
  
  iVar1 = *(int *)(param_2 + 0x14);
  uVar4 = *(int *)(param_1 + 0x14) - iVar1;
  if (uVar4 == 0) {
    puVar2 = (uint *)(param_1 + 0x18) + iVar1;
    puVar3 = (uint *)(param_2 + 0x18 + (longlong)iVar1 * 4);
    do {
      puVar2 = puVar2 + -1;
      puVar3 = puVar3 + -1;
      if (*puVar2 != *puVar3) {
        return -(uint)(*puVar2 < *puVar3) | 1;
      }
    } while ((uint *)(param_1 + 0x18) < puVar2);
  }
  return uVar4;
}


// Function: FUN_1400117b0

longlong FUN_1400117b0(longlong param_1,longlong param_2)

{
  int *piVar1;
  uint uVar2;
  int iVar3;
  uint *puVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  uint *puVar10;
  ulonglong uVar11;
  int *piVar12;
  undefined4 uVar13;
  uint uVar14;
  uint *puVar15;
  ulonglong uVar16;
  bool bVar17;
  
  iVar3 = *(int *)(param_2 + 0x14);
  lVar8 = param_1;
  if (*(int *)(param_1 + 0x14) == iVar3) {
    puVar4 = (uint *)(param_1 + 0x18U) + iVar3;
    puVar10 = (uint *)(param_2 + 0x18 + (longlong)iVar3 * 4);
    do {
      puVar4 = puVar4 + -1;
      puVar10 = puVar10 + -1;
      if (*puVar4 != *puVar10) {
        uVar13 = 1;
        if (*puVar10 <= *puVar4) goto LAB_14001180e;
        goto LAB_140011819;
      }
    } while ((uint *)(param_1 + 0x18U) < puVar4);
    lVar5 = FUN_140011040(0);
    if (lVar5 != 0) {
      *(undefined8 *)(lVar5 + 0x14) = 1;
    }
  }
  else {
    uVar13 = 1;
    if (-1 < *(int *)(param_1 + 0x14) - iVar3) {
LAB_14001180e:
      uVar13 = 0;
      lVar8 = param_2;
      param_2 = param_1;
    }
LAB_140011819:
    lVar5 = FUN_140011040(*(int *)(param_2 + 8));
    if (lVar5 != 0) {
      *(undefined4 *)(lVar5 + 0x10) = uVar13;
      uVar14 = *(uint *)(param_2 + 0x14);
      uVar6 = (ulonglong)(int)uVar14;
      lVar9 = 0x18;
      uVar11 = 0;
      puVar4 = (uint *)(param_2 + 0x18 + uVar6 * 4);
      uVar16 = lVar8 + 0x18 + (longlong)*(int *)(lVar8 + 0x14) * 4;
      do {
        lVar7 = ((ulonglong)*(uint *)(param_2 + lVar9) - (ulonglong)*(uint *)(lVar8 + lVar9)) -
                uVar11;
        iVar3 = (int)lVar7;
        *(int *)(lVar5 + lVar9) = iVar3;
        lVar9 = lVar9 + 4;
        uVar11 = (ulonglong)((uint)((ulonglong)lVar7 >> 0x20) & 1);
      } while ((ulonglong)(lVar9 + lVar8) < uVar16);
      bVar17 = uVar16 < lVar8 + 0x19U;
      uVar16 = (uVar16 - lVar8) - 0x19 >> 2;
      lVar8 = uVar16 * 4 + 4;
      if (bVar17) {
        lVar8 = 4;
      }
      puVar15 = (uint *)(param_2 + 0x18 + lVar8);
      piVar1 = (int *)(lVar5 + 0x18 + lVar8);
      puVar10 = puVar15;
      piVar12 = piVar1;
      if (puVar15 < puVar4) {
        do {
          uVar2 = *puVar10;
          puVar10 = puVar10 + 1;
          iVar3 = (int)(uVar2 - uVar11);
          *piVar12 = iVar3;
          uVar11 = (ulonglong)((uint)(uVar2 - uVar11 >> 0x20) & 1);
          piVar12 = piVar12 + 1;
        } while (puVar10 < puVar4);
        lVar8 = (longlong)piVar1 +
                ((longlong)puVar4 + (-1 - (longlong)puVar15) & 0xfffffffffffffffcU);
      }
      else {
        lVar8 = uVar16 << 2;
        if (bVar17) {
          lVar8 = 0;
        }
        lVar8 = lVar5 + 0x18 + lVar8;
      }
      while (iVar3 == 0) {
        piVar1 = (int *)(lVar8 + -4);
        lVar8 = lVar8 + -4;
        uVar14 = (int)uVar6 - 1;
        uVar6 = (ulonglong)uVar14;
        iVar3 = *piVar1;
      }
      *(uint *)(lVar5 + 0x14) = uVar14;
    }
  }
  return lVar5;
}


// Function: FUN_140011980

ulonglong FUN_140011980(longlong param_1,int *param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  ulonglong uVar6;
  uint uVar7;
  
  uVar1 = param_1 + 0x18;
  lVar2 = uVar1 + (longlong)*(int *)(param_1 + 0x14) * 4;
  uVar3 = *(uint *)(lVar2 + -4);
  uVar7 = 0x1f;
  if (uVar3 != 0) {
    for (; uVar3 >> uVar7 == 0; uVar7 = uVar7 - 1) {
    }
  }
  uVar7 = uVar7 ^ 0x1f;
  *param_2 = 0x20 - uVar7;
  if (10 < (int)uVar7) {
    bVar4 = (byte)(uVar7 - 0xb);
    if (uVar1 < lVar2 - 4U) {
      uVar5 = *(uint *)(lVar2 + -8);
      uVar6 = (ulonglong)uVar5;
      if (uVar7 - 0xb != 0) {
        uVar3 = uVar3 << (bVar4 & 0x1f) | uVar5 >> (0x20 - bVar4 & 0x1f);
        uVar5 = uVar5 << (bVar4 & 0x1f);
        uVar6 = (ulonglong)uVar5;
        if (uVar1 < lVar2 - 8U) {
          return CONCAT44(uVar3,uVar5 | *(uint *)(lVar2 + -0xc) >> (0x20 - bVar4 & 0x1f)) |
                 0x3ff0000000000000;
        }
      }
    }
    else {
      uVar6 = 0;
      if (uVar7 != 0xb) {
        return (ulonglong)(uVar3 << (bVar4 & 0x1f) | 0x3ff00000) << 0x20;
      }
    }
    return (ulonglong)(uVar3 | 0x3ff00000) << 0x20 | uVar6;
  }
  uVar5 = 0;
  bVar4 = 0xb - (char)uVar7;
  if (uVar1 < lVar2 - 4U) {
    uVar5 = *(uint *)(lVar2 + -8) >> (bVar4 & 0x1f);
  }
  return CONCAT44(uVar3 >> (bVar4 & 0x1f),uVar3 << ((char)uVar7 + 0x15U & 0x1f) | uVar5) |
         0x3ff0000000000000;
}


// Function: FUN_140011a90

longlong FUN_140011a90(undefined8 param_1,int *param_2,int *param_3)

{
  uint *puVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  longlong lVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  
  lVar7 = FUN_140011040(1);
  if (lVar7 != 0) {
    uVar9 = (uint)((ulonglong)param_1 >> 0x20);
    uVar10 = uVar9 & 0xfffff;
    uVar9 = uVar9 >> 0x14 & 0x7ff;
    if (uVar9 != 0) {
      uVar10 = uVar10 | 0x100000;
    }
    uVar5 = (uint)param_1;
    if (uVar5 == 0) {
      iVar6 = 1;
      iVar3 = 0;
      for (uVar5 = uVar10; (uVar5 & 1) == 0; uVar5 = uVar5 >> 1 | 0x80000000) {
        iVar3 = iVar3 + 1;
      }
      *(undefined4 *)(lVar7 + 0x14) = 1;
      iVar2 = iVar3 + 0x20;
      *(uint *)(lVar7 + 0x18) = uVar10 >> ((byte)iVar3 & 0x1f);
    }
    else {
      iVar2 = 0;
      for (uVar4 = uVar5; (uVar4 & 1) == 0; uVar4 = uVar4 >> 1 | 0x80000000) {
        iVar2 = iVar2 + 1;
      }
      bVar8 = (byte)iVar2;
      uVar5 = uVar5 >> (bVar8 & 0x1f);
      if (iVar2 != 0) {
        uVar5 = uVar5 | uVar10 << (0x20 - bVar8 & 0x1f);
        uVar10 = uVar10 >> (bVar8 & 0x1f);
      }
      *(uint *)(lVar7 + 0x18) = uVar5;
      iVar6 = 2 - (uint)(uVar10 == 0);
      *(uint *)(lVar7 + 0x1c) = uVar10;
      *(int *)(lVar7 + 0x14) = iVar6;
    }
    if (uVar9 != 0) {
      *param_2 = (uVar9 - 0x433) + iVar2;
      *param_3 = 0x35 - iVar2;
      return lVar7;
    }
    puVar1 = (uint *)(lVar7 + 0x14 + (longlong)iVar6 * 4);
    uVar10 = 0x1f;
    if (*puVar1 != 0) {
      for (; *puVar1 >> uVar10 == 0; uVar10 = uVar10 - 1) {
      }
    }
    *param_2 = iVar2 + -0x432;
    *param_3 = iVar6 * 0x20 - (uVar10 ^ 0x1f);
  }
  return lVar7;
}


// Function: FUN_140011bb0

void FUN_140011bb0(char *param_1,char *param_2)

{
  char cVar1;
  
  cVar1 = *param_2;
  *param_1 = cVar1;
  while (cVar1 != '\0') {
    param_2 = param_2 + 1;
    cVar1 = *param_2;
    param_1 = param_1 + 1;
    *param_1 = cVar1;
  }
  return;
}


// Function: FUN_140011be0

ulonglong FUN_140011be0(char *param_1,ulonglong param_2)

{
  char *pcVar1;
  ulonglong uVar2;
  
  uVar2 = 0;
  pcVar1 = param_1;
  if (param_2 != 0) {
    do {
      if (*pcVar1 == '\0') {
        return uVar2;
      }
      pcVar1 = pcVar1 + 1;
      uVar2 = (longlong)pcVar1 - (longlong)param_1;
    } while (uVar2 < param_2);
  }
  return uVar2;
}


// Function: FUN_140011c10

longlong FUN_140011c10(longlong param_1,longlong param_2)

{
  longlong lVar1;
  
  lVar1 = 0;
  if (param_2 != 0) {
    do {
      if (*(short *)(param_1 + lVar1 * 2) == 0) {
        return param_2;
      }
      lVar1 = lVar1 + 1;
    } while (param_2 != lVar1);
  }
  return param_2;
}


// Function: FUN_140011c40

undefined * FUN_140011c40(void)

{
  return *(undefined **)PTR_PTR__fmode_140026cb0;
}


// Function: FUN_140011c50

undefined * FUN_140011c50(void)

{
  return *(undefined **)PTR_PTR__commode_140026ca0;
}


// Function: FUN_140011c60

undefined * FUN_140011c60(void)

{
  return *(undefined **)PTR_PTR__acmdln_140026c90;
}


// Function: FUN_140011c70

undefined8 FUN_140011c70(longlong param_1)

{
  char cVar1;
  
  if ((param_1 != 0) && (DAT_14002eb80 != (code *)0x0)) {
    cVar1 = (*DAT_14002eb80)(param_1,4);
    if (cVar1 != '\0') {
      return 0;
    }
  }
  return 0x16;
}


// Function: FUN_140011cb0

void FUN_140011cb0(undefined8 param_1)

{
  HMODULE pHVar1;
  code *pcVar2;
  
  pHVar1 = GetModuleHandleW(L"msvcrt.dll");
  pcVar2 = GetProcAddress(pHVar1,"rand_s");
  if (pcVar2 == (FARPROC)0x0) {
    pHVar1 = LoadLibraryW(L"advapi32.dll");
    DAT_14002eb80 = GetProcAddress(pHVar1,"SystemFunction036");
    pcVar2 = FUN_140011c70;
  }
  PTR_FUN_140023070 = pcVar2;
  (*pcVar2)(param_1);
  return;
}


// Function: FUN_140011d40

undefined8 FUN_140011d40(void)

{
  return DAT_14002eb90;
}


// Function: FUN_140011d50

undefined8 FUN_140011d50(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = DAT_14002eb90;
  LOCK();
  DAT_14002eb90 = param_1;
  UNLOCK();
  return uVar1;
}


// Function: FUN_140011d60

FILE * FUN_140011d60(uint param_1)

{
  FILE *pFVar1;
  
  pFVar1 = __iob_func();
  return pFVar1 + param_1;
}


// Function: FUN_140011d90

int FUN_140011d90(LPSTR param_1,WCHAR param_2,UINT param_3,int param_4)

{
  int iVar1;
  int *piVar2;
  WCHAR local_res10 [12];
  BOOL local_c;
  
  local_res10[0] = param_2;
  if (param_3 == 0) {
    if (0xff < (ushort)param_2) {
LAB_140011e00:
      piVar2 = _errno();
      *piVar2 = 0x2a;
      return -1;
    }
    *param_1 = (CHAR)param_2;
    iVar1 = 1;
  }
  else {
    local_c = 0;
    iVar1 = WideCharToMultiByte(param_3,0,local_res10,1,param_1,param_4,(LPCSTR)0x0,&local_c);
    if ((iVar1 == 0) || (local_c != 0)) goto LAB_140011e00;
  }
  return iVar1;
}


// Function: FUN_140011e20

longlong FUN_140011e20(LPSTR param_1,WCHAR param_2)

{
  int iVar1;
  UINT UVar2;
  CHAR local_2d [13];
  
  if (param_1 == (LPSTR)0x0) {
    param_1 = local_2d;
  }
  iVar1 = ___mb_cur_max_func();
  UVar2 = ___lc_codepage_func();
  iVar1 = FUN_140011d90(param_1,param_2,UVar2,iVar1);
  return (longlong)iVar1;
}


// Function: FUN_140011e70

ulonglong FUN_140011e70(LPSTR param_1,undefined8 *param_2,ulonglong param_3)

{
  UINT UVar1;
  int iVar2;
  int iVar3;
  WCHAR *pWVar4;
  ulonglong uVar5;
  CHAR local_4d [13];
  
  uVar5 = 0;
  UVar1 = ___lc_codepage_func();
  iVar2 = ___mb_cur_max_func();
  pWVar4 = (WCHAR *)*param_2;
  if (pWVar4 != (WCHAR *)0x0) {
    if (param_1 == (LPSTR)0x0) {
      while (iVar3 = FUN_140011d90(local_4d,*pWVar4,UVar1,iVar2), 0 < iVar3) {
        uVar5 = uVar5 + (longlong)iVar3;
        if (local_4d[iVar3 + -1] == '\0') {
          return uVar5 - 1;
        }
        pWVar4 = pWVar4 + 1;
      }
LAB_140011ef3:
      uVar5 = 0xffffffffffffffff;
    }
    else {
      if (param_3 != 0) {
        do {
          iVar3 = FUN_140011d90(param_1,*pWVar4,UVar1,iVar2);
          if (iVar3 < 1) goto LAB_140011ef3;
          param_1 = param_1 + iVar3;
          uVar5 = uVar5 + (longlong)iVar3;
          if (param_1[-1] == '\0') {
            *param_2 = 0;
            return uVar5 - 1;
          }
          pWVar4 = pWVar4 + 1;
        } while (uVar5 < param_3);
      }
      *param_2 = pWVar4;
    }
  }
  return uVar5;
}


// Function: FUN_140011f80

undefined8
FUN_140011f80(LPWSTR param_1,byte *param_2,longlong param_3,byte *param_4,UINT param_5,uint param_6)

{
  byte TestChar;
  uint uVar1;
  char cVar2;
  BOOL BVar3;
  int iVar4;
  int *piVar5;
  undefined4 local_1c;
  
  if (param_2 == (byte *)0x0) {
    return 0;
  }
  if (param_3 == 0) {
    return 0xfffffffe;
  }
  local_1c = *(undefined4 *)param_4;
  TestChar = *param_2;
  param_4[0] = 0;
  param_4[1] = 0;
  param_4[2] = 0;
  param_4[3] = 0;
  if (TestChar == 0) {
    *param_1 = L'\0';
    return 0;
  }
  if (param_6 < 2) {
LAB_140012030:
    if (param_5 == 0) {
      *param_1 = (ushort)*param_2;
      return 1;
    }
    iVar4 = MultiByteToWideChar(param_5,8,(LPCSTR)param_2,1,param_1,1);
    if (iVar4 != 0) {
      return 1;
    }
  }
  else {
    cVar2 = (char)local_1c;
    if (cVar2 == '\0') {
      BVar3 = IsDBCSLeadByteEx(param_5,TestChar);
      if (BVar3 == 0) goto LAB_140012030;
      if (param_3 == 1) {
        *param_4 = *param_2;
        return 0xfffffffe;
      }
    }
    else {
      uVar1 = (uint)local_1c >> 0x10;
      local_1c._2_2_ = (undefined2)uVar1;
      local_1c._0_2_ = CONCAT11(TestChar,cVar2);
      param_2 = (byte *)&local_1c;
    }
    iVar4 = MultiByteToWideChar(param_5,8,(LPCSTR)param_2,2,param_1,1);
    if (iVar4 != 0) {
      return 2;
    }
  }
  piVar5 = _errno();
  *piVar5 = 0x2a;
  return 0xffffffff;
}


// Function: FUN_1400120d0

longlong FUN_1400120d0(LPWSTR param_1,byte *param_2,longlong param_3,byte *param_4)

{
  uint uVar1;
  UINT UVar2;
  undefined8 uVar3;
  byte *pbVar4;
  WCHAR local_3a [5];
  
  local_3a[0] = L'\0';
  if (param_1 == (LPWSTR)0x0) {
    param_1 = local_3a;
  }
  uVar1 = ___mb_cur_max_func();
  UVar2 = ___lc_codepage_func();
  pbVar4 = &DAT_14002eba8;
  if (param_4 != (byte *)0x0) {
    pbVar4 = param_4;
  }
  uVar3 = FUN_140011f80(param_1,param_2,param_3,pbVar4,UVar2,uVar1);
  return (longlong)(int)uVar3;
}


// Function: FUN_140012140

ulonglong FUN_140012140(LPWSTR param_1,longlong *param_2,ulonglong param_3,byte *param_4)

{
  UINT UVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  WCHAR local_4a [5];
  
  if (param_4 == (byte *)0x0) {
    param_4 = &DAT_14002eba4;
  }
  UVar1 = ___lc_codepage_func();
  uVar2 = ___mb_cur_max_func();
  if ((param_2 == (longlong *)0x0) || (pbVar5 = (byte *)*param_2, pbVar5 == (byte *)0x0)) {
    uVar6 = 0;
  }
  else if (param_1 == (LPWSTR)0x0) {
    uVar6 = 0;
    local_4a[0] = L'\0';
    while( true ) {
      uVar4 = FUN_140011f80(local_4a,pbVar5 + uVar6,(ulonglong)uVar2,param_4,UVar1,uVar2);
      if ((int)uVar4 < 1) break;
      pbVar5 = (byte *)*param_2;
      uVar6 = uVar6 + (longlong)(int)uVar4;
    }
  }
  else {
    uVar6 = 0;
    if (param_3 != 0) {
      do {
        uVar4 = FUN_140011f80(param_1,pbVar5,param_3 - uVar6,param_4,UVar1,uVar2);
        iVar3 = (int)uVar4;
        if (iVar3 < 1) {
          if (param_3 <= uVar6) {
            return uVar6;
          }
          if (iVar3 != 0) {
            return uVar6;
          }
          *param_2 = 0;
          return uVar6;
        }
        param_1 = param_1 + 1;
        uVar6 = uVar6 + (longlong)iVar3;
        pbVar5 = (byte *)(*param_2 + (longlong)iVar3);
        *param_2 = (longlong)pbVar5;
      } while (uVar6 < param_3);
    }
  }
  return uVar6;
}


// Function: FUN_140012260

longlong FUN_140012260(byte *param_1,longlong param_2,byte *param_3)

{
  uint uVar1;
  UINT UVar2;
  undefined8 uVar3;
  WCHAR local_2a;
  
  local_2a = L'\0';
  uVar1 = ___mb_cur_max_func();
  UVar2 = ___lc_codepage_func();
  if (param_3 == (byte *)0x0) {
    param_3 = &DAT_14002eba0;
  }
  uVar3 = FUN_140011f80(&local_2a,param_1,param_2,param_3,UVar2,uVar1);
  return (longlong)(int)uVar3;
}


// Function: FUN_140012420

undefined8 FUN_140012420(undefined4 param_1,longlong param_2)

{
  undefined8 uVar1;
  
  if (param_2 == 0) {
    return 0;
  }
  uVar1 = FUN_14000bb00(param_1,param_2);
  return uVar1;
}


// Function: FUN_140012440

undefined4 FUN_140012440(HINSTANCE param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  BOOL BVar1;
  HCURSOR pHVar2;
  HWND hWnd;
  undefined4 uVar3;
  LPCSTR local_f0 [2];
  CHAR local_e0 [16];
  LPCSTR local_d0 [2];
  CHAR local_c0 [16];
  tagMSG local_b0;
  undefined1 local_80 [32];
  undefined1 local_60 [16];
  undefined1 local_50 [16];
  undefined1 local_40 [16];
  
  FUN_140013330((longlong *)local_f0,param_2);
  FUN_140013270((longlong *)local_d0,param_2);
  local_60 = (undefined1  [16])0x0;
  local_80._0_4_ = (UINT)DAT_140024098;
  local_80._4_4_ = DAT_140024098._4_4_;
  local_50 = (undefined1  [16])0x0;
  local_40 = (undefined1  [16])0x0;
  local_80._8_8_ = &LAB_140014880;
  local_80._24_8_ = 0;
  local_80._16_8_ = param_1;
  local_80._16_16_ = local_80._16_16_ << 0x40;
  pHVar2 = LoadCursorA((HINSTANCE)0x0,(LPCSTR)0x7f00);
  local_60._8_8_ = pHVar2;
  local_40._0_8_ = local_f0[0];
  RegisterClassExA((WNDCLASSEXA *)local_80);
  hWnd = CreateWindowExA(0,local_f0[0],local_d0[0],0xa0000,-0x80000000,-0x80000000,0x182,500,
                         (HWND)0x0,(HMENU)0x0,param_1,(LPVOID)0x0);
  uVar3 = 1;
  if (hWnd != (HWND)0x0) {
    ShowWindow(hWnd,param_4);
    UpdateWindow(hWnd);
    while (BVar1 = GetMessageA(&local_b0,(HWND)0x0,0,0), uVar3 = (undefined4)local_b0.wParam,
          0 < BVar1) {
      TranslateMessage(&local_b0);
      DispatchMessageA(&local_b0);
    }
  }
  if (local_d0[0] != local_c0) {
    free(local_d0[0]);
  }
  if (local_f0[0] != local_e0) {
    free(local_f0[0]);
  }
  return uVar3;
}


// Function: FUN_140012610

void FUN_140012610(void)

{
  return;
}


// Function: FUN_140012620

void FUN_140012620(void)

{
  return;
}


// Function: FUN_140012630

void FUN_140012630(longlong *param_1,longlong *param_2,undefined8 *param_3)

{
  char cVar1;
  undefined8 *local_20;
  
  local_20 = (undefined8 *)*param_3;
  cVar1 = (**(code **)(*param_2 + 0x10))(param_2);
  if (cVar1 != '\0') {
    local_20 = (undefined8 *)*local_20;
  }
  cVar1 = (**(code **)(*param_1 + 0x20))(param_1,param_2,&local_20,1);
  if (cVar1 != '\0') {
    *param_3 = local_20;
  }
  return;
}


// Function: FUN_140012690

/* WARNING: Type propagation algorithm not settling */

byte * FUN_140012690(longlong param_1,byte *param_2,longlong *param_3)

{
  byte bVar1;
  byte bVar2;
  longlong lVar3;
  ulonglong *puVar4;
  ulonglong *puVar5;
  byte bVar6;
  byte *pbVar7;
  byte *pbVar8;
  ulonglong uVar9;
  
  lVar3 = 0;
  if (param_1 != 0) {
    lVar3 = FUN_14000c650(param_1);
  }
  *param_3 = lVar3;
  bVar6 = *param_2;
  puVar5 = (ulonglong *)(param_2 + 1);
  if (bVar6 == 0xff) {
    param_3[1] = lVar3;
  }
  else {
    puVar4 = (ulonglong *)FUN_140012890(bVar6,param_1);
    puVar5 = FUN_140012940(bVar6,puVar4,puVar5,param_3 + 1);
  }
  uVar9 = *puVar5;
  pbVar8 = (byte *)((longlong)puVar5 + 1);
  pbVar7 = (byte *)0x0;
  *(char *)(param_3 + 5) = (char)uVar9;
  if ((char)uVar9 != -1) {
    bVar6 = 0;
    do {
      bVar1 = *pbVar8;
      pbVar8 = pbVar8 + 1;
      bVar2 = bVar6 & 0x3f;
      bVar6 = bVar6 + 7;
      pbVar7 = (byte *)((ulonglong)pbVar7 | (ulonglong)(bVar1 & 0x7f) << bVar2);
    } while ((char)bVar1 < '\0');
    pbVar7 = pbVar7 + (longlong)pbVar8;
  }
  param_3[3] = (longlong)pbVar7;
  pbVar7 = pbVar8 + 1;
  uVar9 = 0;
  bVar6 = 0;
  *(byte *)((longlong)param_3 + 0x29) = *pbVar8;
  do {
    bVar1 = *pbVar7;
    pbVar7 = pbVar7 + 1;
    bVar2 = bVar6 & 0x3f;
    bVar6 = bVar6 + 7;
    uVar9 = uVar9 | (ulonglong)(bVar1 & 0x7f) << bVar2;
  } while ((char)bVar1 < '\0');
  param_3[4] = (longlong)(pbVar7 + uVar9);
  return pbVar7;
}


// Function: FUN_140012780

undefined8 FUN_140012780(longlong param_1,longlong *param_2,undefined8 param_3,ulonglong param_4)

{
  byte bVar1;
  byte bVar2;
  undefined8 uVar3;
  byte bVar4;
  byte *pbVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined8 local_res18 [2];
  longlong *local_30;
  
  pbVar5 = (byte *)(~param_4 + *(longlong *)(param_1 + 0x18));
  local_res18[0] = param_3;
  do {
    uVar7 = 0;
    bVar4 = 0;
    do {
      bVar2 = *pbVar5;
      pbVar5 = pbVar5 + 1;
      bVar1 = bVar4 & 0x3f;
      bVar4 = bVar4 + 7;
      uVar7 = uVar7 | (ulonglong)(bVar2 & 0x7f) << bVar1;
    } while ((char)bVar2 < '\0');
    if (uVar7 == 0) {
      return 0;
    }
    bVar4 = *(byte *)(param_1 + 0x28);
    if (bVar4 == 0xff) {
      lVar6 = 0;
    }
    else {
      bVar2 = bVar4 & 7;
      if (bVar2 == 2) {
        lVar6 = uVar7 * -2;
      }
      else {
        if (bVar2 < 3) {
          if (bVar2 != 0) {
LAB_14001286c:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        else {
          lVar6 = uVar7 * -4;
          if (bVar2 == 3) goto LAB_140012800;
          if (bVar2 != 4) goto LAB_14001286c;
        }
        lVar6 = uVar7 * -8;
      }
    }
LAB_140012800:
    FUN_140012940(bVar4,*(ulonglong **)(param_1 + 0x10),
                  (ulonglong *)(lVar6 + *(longlong *)(param_1 + 0x18)),&local_30);
    uVar3 = FUN_140012630(local_30,param_2,local_res18);
    if ((char)uVar3 != '\0') {
      return uVar3;
    }
  } while( true );
}


// Function: FUN_140012890

longlong FUN_140012890(byte param_1,longlong param_2)

{
  byte bVar1;
  longlong lVar2;
  
  if (param_1 != 0xff) {
    bVar1 = param_1 & 0x70;
    if (bVar1 == 0x30) {
      lVar2 = FUN_14000c690();
      return lVar2;
    }
    if (bVar1 < 0x31) {
      if (bVar1 == 0x20) {
        lVar2 = FUN_14000c6a0(param_2);
        return lVar2;
      }
      if (0x20 < bVar1) {
LAB_1400128e4:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    else {
      if (bVar1 == 0x40) {
        lVar2 = FUN_14000c650(param_2);
        return lVar2;
      }
      if (bVar1 != 0x50) goto LAB_1400128e4;
    }
  }
  return 0;
}


// Function: FUN_140012900

void FUN_140012900(uint param_1,longlong param_2)

{
  int *piVar1;
  
  if (1 < param_1) {
                    /* WARNING: Subroutine does not return */
    FUN_140012aa0(*(undefined **)(param_2 + -0x38));
  }
  LOCK();
  piVar1 = (int *)(param_2 + -0x60);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 == 0) {
    if (*(code **)(param_2 + -0x48) != (code *)0x0) {
      (**(code **)(param_2 + -0x48))(param_2 + 0x40);
    }
    FUN_1400214c0(param_2 + 0x40);
    return;
  }
  return;
}


// Function: FUN_140012940

ulonglong * FUN_140012940(byte param_1,ulonglong *param_2,ulonglong *param_3,undefined8 *param_4)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong *puVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  ulonglong uVar7;
  
  if (param_1 == 0x50) {
    puVar2 = (undefined8 *)((longlong)param_3 + 7U & 0xfffffffffffffff8);
    *param_4 = *puVar2;
    return puVar2 + 1;
  }
  puVar3 = param_3;
  switch(param_1 & 0xf) {
  case 0:
  case 4:
  case 0xc:
    uVar7 = *param_3;
    puVar3 = param_3 + 1;
    break;
  case 1:
    uVar7 = 0;
    bVar4 = 0;
    do {
      uVar1 = *puVar3;
      puVar3 = (ulonglong *)((longlong)puVar3 + 1);
      bVar5 = bVar4 & 0x3f;
      bVar4 = bVar4 + 7;
      uVar7 = uVar7 | (ulonglong)((byte)uVar1 & 0x7f) << bVar5;
    } while ((char)(byte)uVar1 < '\0');
    break;
  case 2:
    uVar7 = (ulonglong)(ushort)*param_3;
    puVar3 = (ulonglong *)((longlong)param_3 + 2);
    break;
  case 3:
    uVar7 = (ulonglong)(uint)*param_3;
    puVar3 = (ulonglong *)((longlong)param_3 + 4);
    break;
  default:
                    /* WARNING: Subroutine does not return */
    abort();
  case 9:
    uVar7 = 0;
    uVar6 = 0;
    do {
      bVar4 = (byte)*puVar3;
      puVar3 = (ulonglong *)((longlong)puVar3 + 1);
      bVar5 = (byte)uVar6;
      uVar6 = uVar6 + 7;
      uVar7 = uVar7 | (ulonglong)(bVar4 & 0x7f) << (bVar5 & 0x3f);
    } while ((char)bVar4 < '\0');
    if ((0x3f < uVar6) || ((bVar4 & 0x40) == 0)) break;
    uVar7 = uVar7 | -1L << ((byte)uVar6 & 0x3f);
    goto LAB_140012984;
  case 10:
    uVar7 = (ulonglong)(short)*param_3;
    puVar3 = (ulonglong *)((longlong)param_3 + 2);
    break;
  case 0xb:
    uVar7 = (ulonglong)(int)*param_3;
    puVar3 = (ulonglong *)((longlong)param_3 + 4);
  }
  puVar2 = (undefined8 *)0x0;
  if (uVar7 != 0) {
LAB_140012984:
    if ((param_1 & 0x70) == 0x10) {
      param_2 = param_3;
    }
    puVar2 = (undefined8 *)(uVar7 + (longlong)param_2);
    if ((char)param_1 < '\0') {
      *param_4 = *puVar2;
      return puVar3;
    }
  }
  *param_4 = puVar2;
  return puVar3;
}


// Function: FUN_140012aa0

void FUN_140012aa0(undefined *param_1)

{
  (*(code *)param_1)();
                    /* WARNING: Subroutine does not return */
  abort();
}


// Function: FUN_140012ac0

void FUN_140012ac0(undefined *param_1)

{
  (*(code *)param_1)();
                    /* WARNING: Subroutine does not return */
  FUN_140020c70();
}


// Function: FUN_140012ae0

void FUN_140012ae0(void)

{
  return;
}


// Function: FUN_140012af0

void FUN_140012af0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027660;
  FUN_140020ae0();
  free(param_1);
  return;
}


// Function: FUN_140012b20

void FUN_140012b20(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027660;
  FUN_140020ae0();
  return;
}


// Function: FUN_140012b30

void FUN_140012b30(void *param_1)

{
  free(param_1);
  return;
}


// Function: FUN_140012b40

void FUN_140012b40(void)

{
  return;
}


// Function: FUN_140012b50

void FUN_140012b50(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400276c0;
  FUN_140012b20(param_1);
  free(param_1);
  return;
}


// Function: FUN_140012b80

void FUN_140012b80(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400276c0;
  FUN_140012b20(param_1);
  return;
}


// Function: FUN_140012b90

undefined8 FUN_140012b90(int param_1,uint param_2,longlong param_3,byte *param_4,longlong param_5)

{
  bool bVar1;
  byte bVar2;
  bool bVar3;
  char cVar4;
  ulonglong uVar5;
  ulonglong *puVar6;
  ulonglong *puVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined8 uVar10;
  longlong *plVar11;
  byte bVar12;
  byte bVar13;
  uint uVar14;
  byte *pbVar15;
  byte unaff_BL;
  longlong lVar16;
  byte *pbVar17;
  longlong **unaff_RBP;
  longlong lVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong in_R10;
  uint uVar21;
  ulonglong *unaff_R12;
  ulonglong *puVar22;
  ulonglong *unaff_R13;
  byte *pbVar23;
  longlong unaff_R14;
  undefined **ppuVar24;
  longlong *local_e8;
  longlong *local_e0;
  byte *local_d0;
  byte local_c5;
  byte local_c4;
  ulonglong *local_c0;
  longlong *local_b8;
  int local_9c;
  byte *local_98;
  longlong local_90;
  longlong local_88;
  longlong *local_80;
  longlong local_78;
  longlong local_70;
  ulonglong *local_68;
  longlong local_60;
  ulonglong *local_58;
  byte local_50;
  byte local_4f;
  
  local_98 = (byte *)0x0;
  local_9c = 0;
  if (param_1 != 1) {
    return 3;
  }
  uVar5 = param_3 + 0xb8b1aabcbcd4d500;
  bVar1 = uVar5 < 2;
  bVar3 = param_2 == 6 && bVar1;
  if (param_2 != 6 || !bVar1) {
    local_d0 = (byte *)FUN_14000c640(param_5);
    if (local_d0 == (byte *)0x0) {
      return 8;
    }
    local_b8 = &local_78;
    unaff_R13 = (ulonglong *)FUN_140012690(param_5,local_d0,local_b8);
    local_c4 = local_50;
    local_c5 = local_50;
    local_c0 = (ulonglong *)FUN_140012890(local_50,param_5);
    local_68 = local_c0;
    lVar16 = FUN_14000c620(param_5,&local_9c);
    uVar19 = lVar16 - (ulonglong)(local_9c == 0);
    if (local_58 <= unaff_R13) goto LAB_140012dd9;
    local_e8 = &local_90;
    unaff_RBP = &local_80;
    local_e0 = &local_88;
    puVar22 = local_58;
    unaff_R14 = local_78;
    unaff_BL = local_4f;
    do {
      puVar6 = (ulonglong *)FUN_140012890(unaff_BL,0);
      puVar6 = FUN_140012940(unaff_BL,puVar6,unaff_R13,local_e8);
      puVar7 = (ulonglong *)FUN_140012890(unaff_BL,0);
      puVar6 = FUN_140012940(unaff_BL,puVar7,puVar6,local_e0);
      puVar7 = (ulonglong *)FUN_140012890(unaff_BL,0);
      unaff_R13 = FUN_140012940(unaff_BL,puVar7,puVar6,unaff_RBP);
      in_R10 = 0;
      bVar12 = 0;
      do {
        uVar8 = *unaff_R13;
        unaff_R13 = (ulonglong *)((longlong)unaff_R13 + 1);
        bVar13 = bVar12 & 0x3f;
        bVar12 = bVar12 + 7;
        in_R10 = in_R10 | (ulonglong)((byte)uVar8 & 0x7f) << bVar13;
      } while ((char)(byte)uVar8 < '\0');
      uVar8 = local_90 + unaff_R14;
      local_58 = puVar22;
      if (uVar8 <= uVar19) goto LAB_140012e00;
LAB_140012dd9:
      do {
        if ((param_2 & 1) != 0) {
          uVar19 = 0;
          lVar16 = 0;
          pbVar23 = (byte *)0x0;
          goto LAB_140012e27;
        }
        if (((param_2 & 8) != 0) || (param_2 = 0, unaff_R12 = local_58, 1 < uVar5))
        goto LAB_140012de4;
LAB_140012df1:
        uVar8 = FUN_1400212a0((longlong *)param_4);
        local_58 = unaff_R12;
LAB_140012e00:
        if (uVar19 < uVar8 + local_88) {
          if (local_80 == (longlong *)0x0) {
            return 8;
          }
          lVar16 = (longlong)local_80 + local_70;
          if (in_R10 == 0) {
            if (lVar16 == 0) {
              return 8;
            }
            goto joined_r0x000140012f79;
          }
          pbVar23 = (byte *)((longlong)local_58 + (in_R10 - 1));
          if (lVar16 == 0) {
            return 8;
          }
          ppuVar24 = &PTR_PTR_140026fc0;
          uVar21 = param_2 & 8;
          if ((uVar21 == 0) && (ppuVar24 = &PTR_PTR_140026ff0, uVar5 < 2)) {
            local_98 = param_4 + 0x40;
            if ((*param_4 & 1) != 0) {
              local_98 = *(byte **)(param_4 + -0x50);
            }
            ppuVar24 = *(undefined ***)(local_98 + -0x90);
          }
          local_e8._0_1_ = local_c5 & 7;
          goto LAB_140012ed0;
        }
        puVar22 = local_58;
      } while (local_58 <= unaff_R13);
    } while( true );
  }
  local_d0 = *(byte **)(param_4 + -0x18);
  lVar16 = *(longlong *)(param_4 + -0x10);
  uVar19 = (ulonglong)*(uint *)(param_4 + -0x24);
  unaff_BL = 0;
  if (lVar16 == 0) goto LAB_140012df1;
LAB_140012c0f:
  lVar18 = (longlong)(int)uVar19;
  if ((int)uVar19 < 0) {
    FUN_140012690(param_5,local_d0,&local_78);
    FUN_140012890(local_50,param_5);
    lVar9 = FUN_140012890(local_50,param_5);
    *(longlong *)(param_4 + -0x10) = lVar9;
  }
LAB_140012c1a:
  FUN_14000c5e0(param_5,0,param_4);
  FUN_14000c5e0(param_5,1,lVar18);
  FUN_14000c630(param_5,lVar16);
  return 7;
LAB_140012ed0:
  uVar19 = 0;
  uVar14 = 0;
  pbVar17 = pbVar23;
  do {
    bVar12 = *pbVar17;
    pbVar17 = pbVar17 + 1;
    bVar13 = (byte)uVar14;
    uVar14 = uVar14 + 7;
    uVar19 = uVar19 | (ulonglong)(bVar12 & 0x7f) << (bVar13 & 0x3f);
  } while ((char)bVar12 < '\0');
  if ((uVar14 < 0x40) && ((bVar12 & 0x40) != 0)) {
    uVar19 = uVar19 | -(1L << ((byte)uVar14 & 0x3f));
  }
  uVar8 = 0;
  uVar14 = 0;
  pbVar15 = pbVar17;
  do {
    bVar12 = *pbVar15;
    pbVar15 = pbVar15 + 1;
    bVar13 = (byte)uVar14;
    uVar14 = uVar14 + 7;
    uVar8 = uVar8 | (ulonglong)(bVar12 & 0x7f) << (bVar13 & 0x3f);
  } while ((char)bVar12 < '\0');
  if ((0x3f < uVar14) || ((bVar12 & 0x40) == 0)) {
    if (uVar19 != 0) goto LAB_140012ff0;
    bVar3 = true;
    goto LAB_140012fbb;
  }
  uVar8 = uVar8 | -(1L << ((byte)uVar14 & 0x3f));
  if (uVar19 == 0) {
    bVar3 = true;
  }
  else {
LAB_140012ff0:
    if ((longlong)uVar19 < 1) {
      if ((bVar1 && uVar21 == 0) && (ppuVar24 != (undefined **)0x0)) {
        uVar10 = FUN_140012780((longlong)local_b8,(longlong *)ppuVar24,local_98,uVar19);
        if ((char)uVar10 == '\0') {
LAB_140013045:
          if ((param_2 & 1) != 0) {
LAB_140012e27:
            if (uVar5 < 2) {
              *(int *)(param_4 + -0x24) = (int)uVar19;
              *(byte **)(param_4 + -0x20) = pbVar23;
              *(byte **)(param_4 + -0x18) = local_d0;
              *(longlong *)(param_4 + -0x10) = lVar16;
              *(byte **)(param_4 + -8) = local_98;
            }
            return 6;
          }
          if ((uVar5 < 2) && (uVar21 == 0)) goto LAB_140012c0f;
          if ((int)uVar19 < 0) {
            plVar11 = (longlong *)FUN_140020af0();
            FUN_140021220(plVar11);
LAB_140012de4:
                    /* WARNING: Subroutine does not return */
            FUN_140020c70();
          }
          lVar18 = (longlong)(int)uVar19;
          goto LAB_140012c1a;
        }
      }
      else {
        uVar20 = 0;
        bVar12 = 0;
        pbVar15 = (byte *)(~uVar19 + local_60);
        do {
          bVar13 = *pbVar15;
          pbVar15 = pbVar15 + 1;
          bVar2 = bVar12 & 0x3f;
          bVar12 = bVar12 + 7;
          uVar20 = uVar20 | (ulonglong)(bVar13 & 0x7f) << bVar2;
        } while ((char)bVar13 < '\0');
        if (uVar20 == 0) goto LAB_140013045;
      }
    }
    else {
      if (local_c5 == 0xff) {
        lVar18 = 0;
      }
      else if ((byte)local_e8 == 2) {
        lVar18 = uVar19 * -2;
      }
      else {
        if ((byte)local_e8 < 3) {
          if ((byte)local_e8 != 0) {
LAB_140013175:
                    /* WARNING: Subroutine does not return */
            abort();
          }
        }
        else {
          lVar18 = uVar19 * -4;
          if ((byte)local_e8 == 3) goto LAB_1400130b3;
          if ((byte)local_e8 != 4) goto LAB_140013175;
        }
        lVar18 = uVar19 * -8;
      }
LAB_1400130b3:
      FUN_140012940(local_c4,local_c0,(ulonglong *)(lVar18 + local_60),unaff_RBP);
      if ((local_80 == (longlong *)0x0) ||
         ((ppuVar24 != (undefined **)0x0 &&
          (cVar4 = FUN_140012630(local_80,(longlong *)ppuVar24,&local_98), cVar4 != '\0'))))
      goto LAB_140013045;
    }
LAB_140012fbb:
    if (uVar8 == 0) goto code_r0x000140012fc0;
  }
  pbVar23 = pbVar17 + uVar8;
  goto LAB_140012ed0;
code_r0x000140012fc0:
  if (!bVar3) {
    return 8;
  }
joined_r0x000140012f79:
  if ((param_2 & 1) != 0) {
    return 8;
  }
  lVar18 = 0;
  goto LAB_140012c1a;
}


// Function: FUN_1400131e0

longlong * FUN_1400131e0(longlong *param_1)

{
  undefined8 uVar1;
  
  param_1[1] = 10;
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = s_user32_dMessageB_140024080._0_8_;
  *(undefined1 *)((longlong)param_1 + 0x1a) = 0;
  param_1[2] = uVar1;
  *(undefined2 *)(param_1 + 3) = 0x6c6c;
  return param_1;
}


// Function: FUN_140013210

longlong * FUN_140013210(longlong *param_1)

{
  undefined8 uVar1;
  
  param_1[1] = 0xb;
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = s_user32_dMessageB_140024080._8_8_;
  *(undefined4 *)(param_1 + 3) = 0x41786f;
  param_1[2] = uVar1;
  return param_1;
}


// Function: FUN_140013240

longlong * FUN_140013240(longlong *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar2 = s_Wrong_passcode__140024070._8_8_;
  uVar1 = s_Wrong_passcode__140024070._0_8_;
  *param_1 = (longlong)(param_1 + 2);
  param_1[1] = 0xf;
  param_1[2] = uVar1;
  param_1[3] = uVar2;
  return param_1;
}


// Function: FUN_140013270

longlong * FUN_140013270(longlong *param_1,undefined8 param_2)

{
  undefined1 *puVar1;
  longlong lVar2;
  byte bVar3;
  byte bVar4;
  
  *param_1 = (longlong)(param_1 + 2);
  param_1[1] = 0;
  *(undefined1 *)(param_1 + 2) = 0;
  puVar1 = (undefined1 *)FUN_1400210d0(0x1f,param_2);
  if (param_1 + 2 != (longlong *)*param_1) {
    free((longlong *)*param_1);
  }
  *param_1 = (longlong)puVar1;
  bVar3 = 0x6d;
  param_1[2] = 0x1e;
  *(undefined1 (*) [16])(puVar1 + 1) = (undefined1  [16])0x0;
  *(undefined4 *)(puVar1 + 0x10) = 0;
  param_1[1] = 0x14;
  puVar1[0x14] = 0;
  *puVar1 = 0x49;
  lVar2 = 1;
  do {
    bVar4 = (&DAT_140026fa0)[lVar2] ^ bVar3;
    bVar3 = bVar3 + 0x13;
    *(byte *)(*param_1 + lVar2) = bVar4;
    lVar2 = lVar2 + 1;
  } while (lVar2 != 0x14);
  return param_1;
}


// Function: FUN_140013330

longlong * FUN_140013330(longlong *param_1,undefined8 param_2)

{
  undefined1 *puVar1;
  longlong lVar2;
  byte bVar3;
  byte bVar4;
  
  *param_1 = (longlong)(param_1 + 2);
  param_1[1] = 0;
  *(undefined1 *)(param_1 + 2) = 0;
  puVar1 = (undefined1 *)FUN_1400210d0(0x1f,param_2);
  if (param_1 + 2 != (longlong *)*param_1) {
    free((longlong *)*param_1);
  }
  *param_1 = (longlong)puVar1;
  bVar3 = 0x6d;
  param_1[2] = 0x1e;
  *(undefined1 (*) [16])(puVar1 + 1) = (undefined1  [16])0x0;
  *(undefined8 *)(puVar1 + 0x10) = 0;
  param_1[1] = 0x18;
  puVar1[0x18] = 0;
  *puVar1 = 0x49;
  lVar2 = 1;
  do {
    bVar4 = (&DAT_140026f80)[lVar2] ^ bVar3;
    bVar3 = bVar3 + 0x13;
    *(byte *)(*param_1 + lVar2) = bVar4;
    lVar2 = lVar2 + 1;
  } while (lVar2 != 0x18);
  return param_1;
}


// Function: FUN_1400133f0

longlong * FUN_1400133f0(longlong *param_1)

{
  *(undefined1 *)((longlong)param_1 + 0x16) = 0;
  *param_1 = (longlong)(param_1 + 2);
  param_1[1] = 6;
  *(undefined4 *)(param_1 + 2) = 0x75736552;
  *(undefined2 *)((longlong)param_1 + 0x14) = 0x746c;
  return param_1;
}


// Function: FUN_140013420

longlong * FUN_140013420(longlong *param_1)

{
  undefined8 uVar1;
  
  param_1[1] = 8;
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = s_Correct__140024060._0_8_;
  *(undefined1 *)(param_1 + 3) = 0;
  param_1[2] = uVar1;
  return param_1;
}


// Function: FUN_140013450

bool FUN_140013450(uint param_1)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = FUN_140015200(param_1,param_1);
  uVar1 = FUN_140015150(uVar1,param_1);
  iVar2 = FUN_1400151d0(uVar1,1);
  return iVar2 == 0;
}


// Function: FUN_140013480

void FUN_140013480(int param_1)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  
  uVar2 = FUN_140015450(param_1 + 0xb);
  uVar3 = FUN_140014810(uVar2,(char)param_1 + 9);
  uVar2 = FUN_140015450(param_1 + 2);
  uVar4 = FUN_1400147e0(uVar2,(char)param_1 + 5);
  uVar2 = param_1 + 1;
  uVar3 = FUN_140015340(uVar4,uVar3);
  uVar4 = FUN_140015250(uVar2);
  uVar3 = FUN_140015150(uVar3,uVar4);
  uVar4 = FUN_140015450(param_1 + 7);
  uVar4 = FUN_140015150(uVar4,0xd00dfeed);
  iVar5 = 0;
  uVar3 = FUN_140015340(uVar3,uVar4);
  do {
    iVar5 = iVar5 + 1;
    uVar4 = FUN_140015450(uVar2);
    uVar3 = FUN_140015340(uVar3,uVar4);
    cVar1 = (char)uVar2;
    uVar2 = uVar2 + 1;
    uVar3 = FUN_1400147e0(uVar3,cVar1 + 2);
    uVar4 = FUN_140015200(iVar5,0x1021);
    uVar3 = FUN_140015150(uVar3,uVar4 ^ 0x9e3779b9);
  } while (iVar5 != 3);
  FUN_1400151d0(uVar3,0xffffff);
  return;
}


// Function: FUN_140013550

bool FUN_140013550(uint param_1)

{
  uint uVar1;
  int iVar2;
  
  uVar1 = FUN_140015200(param_1,param_1);
  uVar1 = FUN_140015150(uVar1,param_1);
  iVar2 = FUN_1400151d0(uVar1,1);
  return iVar2 == 1;
}


// Function: FUN_140013580

void FUN_140013580(undefined8 param_1)

{
  FARPROC pFVar1;
  ulonglong uVar2;
  undefined8 uVar3;
  undefined1 *local_60 [2];
  undefined1 local_50 [16];
  undefined1 *local_40 [2];
  undefined1 local_30 [24];
  
  pFVar1 = FUN_1400143c0();
  if (pFVar1 != (FARPROC)0x0) {
    FUN_1400133f0((longlong *)local_60);
    uVar2 = FUN_1400140f0();
    if ((char)uVar2 == '\0') {
      FUN_140013240((longlong *)local_40);
      uVar3 = 0x10;
    }
    else {
      FUN_140013420((longlong *)local_40);
      uVar3 = 0x40;
    }
    (*pFVar1)(param_1,local_40[0],local_60[0],uVar3);
    if (local_40[0] != local_30) {
      free(local_40[0]);
    }
    if (local_60[0] != local_50) {
      free(local_60[0]);
    }
  }
  return;
}


// Function: FUN_140013630

void FUN_140013630(uint param_1,uint param_2)

{
  int iVar1;
  byte bVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  undefined4 local_54;
  
  uVar14 = 0x1021;
  uVar13 = param_1 + 9;
  uVar4 = FUN_140015150(param_2,0x30);
  uVar5 = FUN_140015450(param_1 + 1);
  uVar5 = FUN_1400147e0(uVar5,(byte)param_1);
  uVar4 = FUN_140015340(uVar4,uVar5);
  uVar5 = FUN_140015450(param_1 + 3);
  uVar4 = FUN_140015150(uVar4,uVar5);
  uVar5 = FUN_140015450(param_1 + 5);
  uVar5 = FUN_140014850(uVar5,0x13579bdf);
  uVar4 = FUN_1400152e0(uVar4,uVar5);
  iVar12 = param_2 + 2;
  uVar5 = FUN_140015200(param_1 + 1,0x9e3779b9);
  uVar4 = FUN_140015340(uVar4,uVar5);
  uVar5 = FUN_140015450(uVar13);
  uVar5 = FUN_1400147e0(uVar5,(char)(param_2 + param_1) + 7U & 0x1f);
  uVar11 = 0;
  local_54 = FUN_140015150(uVar4,uVar5);
  iVar1 = param_1 + 7;
  do {
    uVar4 = param_1 + uVar11;
    uVar5 = FUN_140015450(uVar4);
    uVar6 = FUN_140015450(uVar13 - 5);
    uVar7 = FUN_140015450(uVar13);
    bVar2 = (byte)uVar11;
    uVar11 = uVar11 + 1;
    uVar8 = FUN_1400147e0(local_54,((byte)param_1 ^ bVar2) + 3 & 0x1f);
    uVar8 = FUN_140015340(uVar8,uVar5);
    uVar9 = FUN_140014810(uVar6,(byte)iVar12 - 1);
    uVar8 = FUN_140015150(uVar8,uVar9);
    iVar10 = FUN_140015150(param_1,uVar11);
    uVar9 = FUN_140015200(iVar10,uVar14);
    uVar8 = FUN_140015150(uVar8,uVar9);
    uVar4 = FUN_140015200(uVar4,0x1010101);
    uVar4 = FUN_140015150(uVar7,uVar4 ^ 0xa5a5a5a5);
    uVar4 = FUN_140015340(uVar8,uVar4);
    bVar3 = FUN_140013450(param_2 + param_1 + -1 + uVar11);
    if (bVar3) {
      uVar6 = FUN_1400151d0(uVar5,uVar6);
      uVar4 = FUN_140015150(uVar4,uVar6);
    }
    else {
      uVar6 = FUN_140014850(uVar6,uVar7);
      uVar4 = FUN_1400152e0(uVar4,uVar6);
    }
    uVar13 = uVar13 + 1;
    uVar14 = uVar14 + 0x33;
    uVar4 = FUN_140014810(uVar4,(byte)iVar1 & 0x1f);
    uVar5 = FUN_140015150(uVar5,uVar7);
    uVar5 = FUN_1400147e0(uVar5,(byte)iVar12);
    uVar4 = FUN_140015340(uVar4,uVar5);
    iVar10 = iVar12 + 3;
    iVar12 = iVar12 + 1;
    uVar5 = FUN_140015200(iVar10,0x1f123bb5);
    local_54 = FUN_140015150(uVar4,uVar5);
    iVar1 = iVar1 + 5;
  } while (uVar11 != 8);
  uVar13 = FUN_1400153e0(0x6d2b79f5,0xffffffff);
  uVar13 = FUN_140015340(local_54,uVar13);
  uVar4 = FUN_140015450(param_1 + 6);
  uVar4 = FUN_140014800(uVar4);
  uVar13 = FUN_140015150(uVar13,uVar4);
  uVar4 = FUN_140015450(param_1 + 0xe);
  uVar4 = FUN_140014840(uVar4);
  uVar13 = FUN_1400152e0(uVar13,uVar4);
  FUN_1400151d0(uVar13,0xffffff);
  return;
}


// Function: FUN_1400138e0

void FUN_1400138e0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = param_1;
  uVar1 = FUN_140015340((&DAT_140026de0)[param_1],(&DAT_140026e40)[param_1]);
  uVar2 = FUN_1400147e0((&DAT_140026ea0)[param_1],(char)param_1 + 9);
  uVar1 = FUN_140015340(uVar1,uVar2);
  uVar3 = FUN_140013480(uVar3);
  uVar3 = FUN_140015340(uVar1,uVar3);
  FUN_1400151d0(uVar3,0xffffff);
  return;
}


// Function: FUN_140013950

void FUN_140013950(int param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = FUN_140015200(param_1 + 3,0x1b873593);
  uVar2 = FUN_140015450(param_1 + 8);
  uVar1 = FUN_140015150(uVar2,uVar1);
  uVar2 = FUN_140015450(param_1 + 0xc);
  uVar2 = FUN_1400147e0(uVar2,(char)param_1 + 0x11U & 0x1f);
  uVar1 = FUN_140015340(uVar1,uVar2);
  FUN_1400151d0(uVar1,0xffff);
  return;
}


// Function: FUN_1400139b0

uint FUN_1400139b0(void)

{
  undefined *puVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  
  uVar2 = DAT_1400231e8;
  puVar1 = PTR_DAT_1400231e0;
  if (DAT_1400231e8 != 0) {
    uVar5 = 0;
    uVar4 = 0x71337a5b;
    uVar6 = 0;
    do {
      uVar3 = FUN_140015340((uint)(byte)puVar1[uVar5],uVar6);
      uVar4 = FUN_140015150(uVar4,uVar3);
      uVar4 = FUN_140014820(uVar4);
      uVar3 = FUN_140015450((uint)uVar5);
      uVar4 = FUN_140015340(uVar4,uVar3);
      uVar5 = (ulonglong)((uint)uVar5 + 1);
      uVar6 = uVar6 + 0x3d;
    } while (uVar5 < uVar2);
    return uVar4;
  }
  return 0x71337a5b;
}


// Function: FUN_140013a50

void FUN_140013a50(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong *puVar1;
  ulonglong *_Memory;
  ulonglong *unaff_RBX;
  size_t _Size;
  ulonglong uVar2;
  ulonglong _Size_00;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong *local_60;
  ulonglong local_58;
  ulonglong local_50 [2];
  
  local_50[0] = local_50[0] & 0xffffffffffffff00;
  local_58 = 0;
  local_60 = local_50;
  if (0xf < DAT_1400231e8) {
    if ((longlong)DAT_1400231e8 < 0) {
LAB_140013d95:
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    if (DAT_1400231e8 < 0x1e) {
      uVar3 = 0x1e;
      param_1 = (ulonglong *)0x1f;
    }
    else {
      param_1 = (ulonglong *)(DAT_1400231e8 + 1);
      uVar3 = DAT_1400231e8;
      if ((longlong)param_1 < 0) {
LAB_140013c89:
        FUN_140021b90(param_1,(byte)param_2);
        goto LAB_140013c90;
      }
    }
    unaff_RBX = (ulonglong *)FUN_1400210d0((size_t)param_1,param_2);
    _Size_00 = local_58;
    puVar1 = local_60;
    _Size = local_58 + 1;
    if (local_58 == 0) {
      *(char *)unaff_RBX = (char)*local_60;
      if (local_60 == local_50) {
        local_60 = unaff_RBX;
        local_50[0] = uVar3;
        if (DAT_1400231e8 != 0) goto LAB_140013aa3;
        goto LAB_140013c95;
      }
    }
    else {
      if (_Size != 0) {
        param_1 = unaff_RBX;
        param_2 = local_60;
        memcpy(unaff_RBX,local_60,_Size);
      }
      if (puVar1 == local_50) {
        local_60 = unaff_RBX;
        local_50[0] = uVar3;
        if (DAT_1400231e8 != 0) goto LAB_140013aa3;
        goto LAB_140013ba1;
      }
    }
    param_2 = (ulonglong *)(local_50[0] + 1);
    free(puVar1);
    _Size = local_58 + 1;
    param_1 = puVar1;
    _Size_00 = local_58;
    local_60 = unaff_RBX;
    local_50[0] = uVar3;
    if (DAT_1400231e8 != 0) {
LAB_140013aa3:
      uVar3 = 0;
      do {
        uVar2 = _Size;
        uVar4 = local_50[0];
        puVar1 = local_60;
        if (local_60 == local_50) {
          if (uVar2 == 0x10) {
            param_1 = (ulonglong *)0x1f;
            uVar4 = 0x1e;
            puVar1 = (ulonglong *)FUN_1400210d0(0x1f,param_2);
LAB_140013b6d:
            _Memory = local_60;
            if (_Size_00 == 1) {
              *(char *)puVar1 = (char)*local_60;
            }
            else {
              param_1 = puVar1;
              param_2 = local_60;
              memcpy(puVar1,local_60,_Size_00);
            }
            goto LAB_140013b28;
          }
        }
        else if (local_50[0] < uVar2) {
          if ((longlong)uVar2 < 0) goto LAB_140013d95;
          uVar4 = local_50[0] * 2;
          unaff_RBX = local_60;
          if (uVar2 < uVar4) {
            if ((longlong)uVar4 < 0) goto LAB_140013c89;
            param_1 = (ulonglong *)(uVar4 + 1);
          }
          else {
            param_1 = (ulonglong *)(_Size_00 + 2);
            uVar4 = uVar2;
            if ((longlong)param_1 < 0) goto LAB_140013c89;
          }
          puVar1 = (ulonglong *)FUN_1400210d0((size_t)param_1,param_2);
          _Memory = local_60;
          if (_Size_00 != 0) goto LAB_140013b6d;
LAB_140013b28:
          if (_Memory != local_50) {
            param_2 = (ulonglong *)(local_50[0] + 1);
            free(_Memory);
            param_1 = _Memory;
          }
        }
        local_50[0] = uVar4;
        local_60 = puVar1;
        *(undefined1 *)((longlong)local_60 + _Size_00) = 0x2a;
        uVar3 = uVar3 + 1;
        *(undefined1 *)((longlong)local_60 + uVar2) = 0;
        local_58 = uVar2;
        if (DAT_1400231e8 <= uVar3) goto LAB_140013b90;
        _Size = uVar2 + 1;
        _Size_00 = uVar2;
      } while( true );
    }
    if (local_58 != 0) goto LAB_140013ba1;
    goto LAB_140013c95;
  }
  _Size = 1;
  unaff_RBX = local_50;
  _Size_00 = 0;
  if (DAT_1400231e8 != 0) goto LAB_140013aa3;
LAB_140013ca1:
  if ((&DAT_140024034 < unaff_RBX) || (unaff_RBX < &DAT_140024034)) {
    *(undefined1 *)unaff_RBX = 0x20;
  }
  else {
    FUN_14001d850(&local_60,(undefined1 *)unaff_RBX,0,&DAT_140024034,1,0);
  }
  goto LAB_140013cbe;
LAB_140013b90:
  unaff_RBX = local_60;
  if (uVar2 != 0) goto LAB_140013ba1;
LAB_140013c90:
  if (unaff_RBX == local_50) goto LAB_140013ca1;
LAB_140013c95:
  if (local_50[0] != 0) goto LAB_140013ca1;
  puVar1 = (ulonglong *)FUN_1400210d0(2,param_2);
  *(undefined1 *)puVar1 = 0x20;
  if (local_60 != local_50) {
    free(local_60);
  }
  local_50[0] = 1;
  local_60 = puVar1;
LAB_140013cbe:
  local_58 = 1;
  *(undefined1 *)((longlong)local_60 + 1) = 0;
LAB_140013ba1:
  SetWindowTextA(DAT_140023200,(LPCSTR)local_60);
  if (local_60 != local_50) {
    free(local_60);
  }
  return;
}


// Function: FUN_140013db0

void FUN_140013db0(void)

{
  ulonglong uVar1;
  int iVar2;
  ulonglong uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  byte bVar8;
  
  uVar3 = DAT_1400231e8;
  if (DAT_1400231e8 == 0xffffffffffffffe0) {
    uVar4 = 0xa3b1c2d3;
    uVar6 = 0x1f2e3d4c;
LAB_140013e8e:
    FUN_140015340(uVar4,uVar6);
    return;
  }
  uVar1 = DAT_1400231e8 + 0x20;
  bVar8 = 0x31;
  uVar7 = 0;
  uVar4 = 0xa3b1c2d3;
  uVar6 = 0x1f2e3d4c;
  if (DAT_1400231e8 == 0) goto LAB_140013e5c;
LAB_140013e00:
  uVar5 = (uint)(byte)PTR_DAT_1400231e0[uVar7];
  do {
    iVar2 = (int)uVar7;
    switch(bVar8 & 7) {
    case 0:
      uVar5 = FUN_140015150(uVar5,uVar6);
      uVar5 = FUN_1400147e0(uVar5,bVar8 & 0x1f);
      uVar4 = FUN_140015340(uVar4,uVar5);
      break;
    case 1:
      uVar5 = FUN_140015250(uVar5 + 1);
      uVar6 = FUN_140015150(uVar6,uVar5);
      break;
    case 2:
      uVar5 = FUN_1400153c0(uVar5,uVar6);
      uVar4 = FUN_140015150(uVar4,uVar5);
      uVar4 = FUN_140014810(uVar4,(char)uVar7 + bVar8 & 0x1f);
      break;
    case 3:
      uVar5 = FUN_1400152b0(uVar5,uVar4);
      uVar6 = FUN_140015340(uVar6,uVar5);
      uVar6 = FUN_1400147e0(uVar6,bVar8 + 3 & 0x1f);
      break;
    case 4:
      uVar5 = FUN_1400153e0(uVar5,uVar6);
      uVar4 = FUN_140015150(uVar4,uVar5);
      uVar7 = (ulonglong)(iVar2 + 1);
      if (uVar7 < uVar1) goto LAB_140013e4c;
      goto LAB_140013e8e;
    case 5:
      uVar5 = FUN_140014850(uVar5,uVar4);
      uVar6 = FUN_1400152e0(uVar6,uVar5);
      break;
    case 6:
      uVar5 = FUN_140015200(uVar5 + 3 + iVar2,0x1f123bb5);
      uVar4 = FUN_140015340(uVar4,uVar5);
      break;
    default:
      uVar5 = FUN_1400147e0(uVar5 ^ uVar4,(char)uVar7 + 0xbU & 0x1f);
      uVar6 = FUN_140015340(uVar6,uVar5);
    }
    uVar7 = (ulonglong)(iVar2 + 1);
    if (uVar1 <= uVar7) goto LAB_140013e8e;
LAB_140013e4c:
    bVar8 = (&DAT_140027aa0)[(uint)uVar7 & 0x1f];
    if (uVar7 < uVar3) goto LAB_140013e00;
LAB_140013e5c:
    uVar5 = FUN_140015450((uint)uVar7);
  } while( true );
}


// Function: FUN_140013fa0

void FUN_140013fa0(int param_1,uint param_2,uint param_3)

{
  char cVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  
  uVar2 = FUN_140015200(param_1 + 7,0x1021);
  uVar3 = FUN_140015340(param_2,0xa5);
  uVar2 = FUN_140015150(uVar3,uVar2);
  uVar3 = FUN_140014810(param_3,(char)param_1 + 3U & 0xf);
  uVar2 = FUN_140015340(uVar2,uVar3);
  uVar3 = FUN_140015450(param_1 + 10);
  iVar6 = 0;
  uVar3 = FUN_140015150(uVar2,uVar3);
  uVar2 = param_1 + 1;
  do {
    cVar1 = (char)iVar6;
    iVar6 = iVar6 + 1;
    uVar4 = FUN_140015450(uVar2 + 1);
    uVar5 = FUN_140015450(uVar2 + 6);
    uVar4 = FUN_140015150(uVar4,uVar5);
    uVar4 = FUN_1400147e0(uVar4,cVar1 + (char)param_2 + '\x01');
    uVar3 = FUN_140015340(uVar3,uVar4);
    uVar4 = FUN_140015200(iVar6,param_1 + 0x9e37);
    uVar3 = FUN_140015150(uVar3,uVar4);
    uVar3 = FUN_140014810(uVar3,(byte)uVar2);
    uVar2 = uVar2 + 1;
  } while (iVar6 != 6);
  FUN_1400151d0(uVar3,0xffff);
  return;
}


// Function: FUN_1400140a0

void FUN_1400140a0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = FUN_140015340((uint)*(ushort *)(&DAT_140026f00 + (ulonglong)param_1 * 2),
                        (uint)*(ushort *)(&DAT_140026f40 + (ulonglong)param_1 * 2));
  uVar2 = FUN_140013950(param_1);
  uVar1 = FUN_140015340(uVar1,uVar2);
  FUN_1400151d0(uVar1,0xffff);
  return;
}


// Function: FUN_1400140f0

ulonglong FUN_1400140f0(void)

{
  byte bVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  ulonglong uVar6;
  int iVar7;
  uint local_1c;
  
  iVar3 = FUN_140014450();
  if ((iVar3 == 0x7b860235) &&
     ((uVar4 = FUN_140013db0(), (uVar4 & 0x1fff) != 0x11a3 ||
      (uVar4 = FUN_140015400(uVar4), (char)uVar4 == '\0')))) {
    bVar1 = FUN_140014270();
    uVar6 = CONCAT71(extraout_var,bVar1) & 0xffffffff;
    if ((bVar1 != 0) && (uVar4 = FUN_1400139b0(), uVar4 == 0xfd4e8cd4)) {
      bVar2 = FUN_1400141b0();
      if ((int)CONCAT71(extraout_var_00,bVar2) == 0) {
        return uVar6;
      }
      local_1c = 0;
      iVar3 = 0;
      do {
        uVar4 = FUN_140015200(iVar3 + 5,0x9e3779b9);
        uVar4 = FUN_140015150(local_1c,uVar4);
        iVar7 = iVar3 + 1;
        uVar5 = FUN_1400147e0(0xa5a5a5a5,(byte)iVar3);
        local_1c = FUN_140015340(uVar4,uVar5);
        iVar3 = iVar7;
      } while (iVar7 != 0x18);
      return uVar6;
    }
  }
  return 0;
}


// Function: FUN_1400141b0

bool FUN_1400141b0(void)

{
  BOOL BVar1;
  BOOL BVar2;
  BOOL BVar3;
  HANDLE hProcess;
  bool bVar4;
  BOOL local_34;
  LARGE_INTEGER local_30;
  LARGE_INTEGER local_28;
  LARGE_INTEGER local_20;
  
  local_34 = 0;
  hProcess = GetCurrentProcess();
  CheckRemoteDebuggerPresent(hProcess,&local_34);
  BVar2 = IsDebuggerPresent();
  BVar1 = local_34;
  bVar4 = BVar2 != 0 || local_34 != 0;
  local_30.QuadPart = 0;
  local_28.QuadPart = 0;
  local_20.QuadPart = 0;
  BVar3 = QueryPerformanceFrequency(&local_20);
  if (BVar3 != 0) {
    BVar3 = QueryPerformanceCounter(&local_30);
    if (BVar3 != 0) {
      Sleep(1);
      BVar3 = QueryPerformanceCounter(&local_28);
      if (((BVar3 != 0) && (0 < local_20.QuadPart)) &&
         (local_20.QuadPart >> 2 < local_28.QuadPart - (longlong)local_30)) {
        bVar4 = BVar2 == 0 && BVar1 == 0;
      }
    }
  }
  return bVar4;
}


// Function: FUN_140014270

byte FUN_140014270(void)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  byte bVar10;
  char *pcVar11;
  
  if (DAT_1400231e8 != 0x15) {
    return 0;
  }
  bVar10 = 0;
  uVar8 = 0x9f3c4a11;
  pcVar11 = PTR_DAT_1400231e0;
  uVar9 = 0;
  while( true ) {
    if (9 < (byte)(*pcVar11 - 0x30U)) {
      return 0;
    }
    uVar4 = (int)*pcVar11 - 0x30;
    uVar1 = uVar9 + 1;
    uVar3 = FUN_140013630(uVar9,uVar4);
    uVar4 = FUN_140013fa0(uVar9,uVar4,uVar3);
    uVar4 = FUN_140015340(uVar4,uVar3 >> 7 & 0xffff);
    uVar5 = FUN_1400138e0(uVar9);
    uVar6 = FUN_1400140a0(uVar9);
    uVar7 = FUN_140015200(uVar1,0x1000193);
    uVar7 = FUN_140015340(uVar3,uVar7);
    uVar8 = FUN_1400147f0(uVar8);
    uVar8 = FUN_140015150(uVar8,uVar7);
    uVar7 = FUN_140015250(uVar9 + 3);
    uVar7 = FUN_140015150(uVar4,uVar7);
    uVar8 = FUN_140015340(uVar8,uVar7);
    bVar2 = FUN_140013550(uVar3 + uVar4 + uVar9);
    if (bVar2) {
      bVar10 = 1;
    }
    else {
      bVar10 = bVar10 | (uVar3 != uVar5 || uVar4 != uVar6);
    }
    if (uVar1 == 0x15) break;
    pcVar11 = pcVar11 + 1;
    uVar9 = uVar1;
  }
  return uVar8 == 0xf178ad4b & (bVar10 ^ 1);
}


// Function: FUN_1400143c0

FARPROC FUN_1400143c0(void)

{
  HMODULE hModule;
  FARPROC pFVar1;
  LPCSTR local_50 [2];
  CHAR local_40 [16];
  LPCSTR local_30 [2];
  CHAR local_20 [16];
  
  FUN_1400131e0((longlong *)local_50);
  FUN_140013210((longlong *)local_30);
  hModule = LoadLibraryA(local_50[0]);
  if (hModule == (HMODULE)0x0) {
    pFVar1 = (FARPROC)0x0;
  }
  else {
    pFVar1 = GetProcAddress(hModule,local_30[0]);
  }
  if (local_30[0] != local_20) {
    free(local_30[0]);
  }
  if (local_50[0] != local_40) {
    free(local_50[0]);
  }
  return pFVar1;
}


// Function: FUN_140014450

void FUN_140014450(void)

{
  int iVar1;
  char cVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  longlong lVar7;
  
  uVar6 = 0;
  uVar4 = 0xa17c9e31;
  do {
    uVar3 = FUN_140015450(uVar6);
    uVar4 = FUN_140015150(uVar4,uVar3);
    cVar2 = (char)uVar6;
    uVar6 = uVar6 + 1;
    uVar4 = FUN_1400147e0(uVar4,cVar2 + 3);
    uVar4 = FUN_140015380(uVar4);
  } while (uVar6 != 0x10);
  lVar7 = 0;
  uVar6 = 0;
  do {
    uVar3 = FUN_140015340((&DAT_140026de0)[lVar7],(&DAT_140026e40)[lVar7]);
    uVar5 = FUN_1400147e0((&DAT_140026ea0)[lVar7],(char)lVar7 + 9);
    uVar3 = FUN_140015340(uVar3,uVar5);
    uVar5 = FUN_140015190(uVar6);
    uVar3 = FUN_140015340(uVar3,uVar5);
    uVar4 = FUN_140015150(uVar4,uVar3);
    uVar4 = FUN_140014830(uVar4);
    iVar1 = (int)lVar7;
    lVar7 = lVar7 + 1;
    uVar3 = FUN_140015250(iVar1 + 1);
    uVar4 = FUN_140015340(uVar4,uVar3);
    uVar6 = uVar6 + 0x1021;
  } while (lVar7 != 0x15);
  uVar6 = 0;
  do {
    uVar3 = FUN_1400140a0(uVar6);
    uVar5 = FUN_140015450(uVar6 + 5);
    uVar3 = FUN_140015340(uVar3,uVar5);
    uVar4 = FUN_140015150(uVar4,uVar3);
    cVar2 = (char)uVar6;
    uVar6 = uVar6 + 1;
    uVar4 = FUN_1400147e0(uVar4,cVar2 + 7);
  } while (uVar6 != 0x15);
  return;
}


// Function: FUN_140014570

ulonglong * FUN_140014570(longlong param_1,byte param_2)

{
  undefined *puVar1;
  ulonglong *in_RAX;
  ulonglong *puVar2;
  ulonglong *puVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  uint uVar6;
  undefined *puVar7;
  ulonglong *puVar8;
  ulonglong *puVar9;
  int *piVar10;
  int iVar11;
  ulonglong uVar12;
  ulonglong *puVar13;
  
  piVar10 = (int *)PTR_DAT_140026b10;
  if (*(int *)PTR_DAT_140026b10 != 0) goto LAB_140014640;
  piVar10 = *(int **)(param_1 + -0x10);
  iVar11 = 0;
  if (DAT_140023188 == (ulonglong *)0x0) {
    *(undefined8 *)(param_1 + -8) = 0;
    DAT_140023188 = (ulonglong *)(param_1 + -0x10);
    return in_RAX;
  }
  do {
    puVar9 = (ulonglong *)(param_1 + -0x10);
    puVar3 = (ulonglong *)((longlong)puVar9 + (longlong)piVar10);
    if (puVar3 < DAT_140023188) goto LAB_14001466b;
    in_RAX = (ulonglong *)DAT_140023188[1];
    puVar8 = DAT_140023188;
    if (puVar3 == DAT_140023188) {
      piVar10 = (int *)((longlong)piVar10 + *DAT_140023188);
      *(ulonglong **)(param_1 + -8) = in_RAX;
      *(int **)(param_1 + -0x10) = piVar10;
      DAT_140023188 = puVar9;
    }
    else {
      puVar13 = (ulonglong *)&DAT_140023188;
      if (in_RAX != (ulonglong *)0x0) {
        do {
          puVar2 = in_RAX;
          if (puVar3 <= puVar2) {
            if (puVar3 == puVar2) {
              piVar10 = (int *)((longlong)piVar10 + *puVar3);
              puVar8[1] = puVar3[1];
            }
            break;
          }
          puVar13 = puVar8 + 1;
          in_RAX = (ulonglong *)puVar2[1];
          puVar8 = puVar2;
        } while ((ulonglong *)puVar2[1] != (ulonglong *)0x0);
        puVar8 = (ulonglong *)*puVar13;
      }
      if (puVar9 == (ulonglong *)((longlong)puVar8 + *puVar8)) {
        in_RAX = (ulonglong *)(*puVar8 + (longlong)piVar10);
        *puVar8 = (ulonglong)in_RAX;
      }
      else {
        uVar4 = puVar8[1];
        *(int **)(param_1 + -0x10) = piVar10;
        *(ulonglong *)(param_1 + -8) = uVar4;
        in_RAX = (ulonglong *)*puVar13;
        in_RAX[1] = (ulonglong)puVar9;
      }
    }
    while( true ) {
      if (iVar11 == 0) {
        return in_RAX;
      }
      param_2 = (byte)puVar8;
      puVar3 = (ulonglong *)FUN_14000c520((LPCRITICAL_SECTION)&DAT_140023160);
      if ((int)puVar3 == 0) {
        return puVar3;
      }
      FUN_140015bf0();
LAB_140014640:
      puVar7 = &DAT_140023160;
      in_RAX = (ulonglong *)FUN_14000c4c0((LPCRITICAL_SECTION)&DAT_140023160);
      if ((int)in_RAX != 0) {
        FUN_140015bc0();
        puVar1 = PTR_DAT_140026b10;
        if (*(int *)PTR_DAT_140026b10 == 0) {
          puVar7 = puVar7 + 0x10;
          if (puVar7 < (undefined *)0x10) {
            puVar7 = (undefined *)0x10;
          }
          iVar11 = 0;
          if (DAT_140023188 == (ulonglong *)0x0) {
            return (ulonglong *)0x0;
          }
        }
        else {
          uVar6 = 0x40023160;
          uVar5 = FUN_14000c4c0((LPCRITICAL_SECTION)&DAT_140023160);
          if ((int)uVar5 != 0) goto LAB_1400147d3;
          puVar7 = puVar7 + 0x10;
          puVar3 = (ulonglong *)&DAT_00000010;
          iVar11 = *(int *)puVar1;
          if (puVar7 < (undefined *)0x10) {
            puVar7 = (undefined *)0x10;
          }
          if (DAT_140023188 == (ulonglong *)0x0) goto LAB_1400147ca;
        }
        uVar4 = (ulonglong)(puVar7 + 0xf) & 0xfffffffffffffff0;
        puVar3 = (ulonglong *)&DAT_140023188;
        puVar9 = DAT_140023188;
        goto LAB_140014731;
      }
      iVar11 = *piVar10;
      piVar10 = *(int **)(param_1 + -0x10);
      if (DAT_140023188 != (ulonglong *)0x0) break;
LAB_14001466b:
      *(ulonglong **)(param_1 + -8) = DAT_140023188;
      puVar8 = DAT_140023188;
      DAT_140023188 = (ulonglong *)(param_1 + -0x10);
    }
  } while( true );
  while( true ) {
    puVar3 = puVar9 + 1;
    puVar9 = (ulonglong *)puVar9[1];
    if (puVar9 == (ulonglong *)0x0) break;
LAB_140014731:
    if (uVar4 <= *puVar9) {
      uVar12 = *puVar9 - uVar4;
      if (uVar12 < 0x10) {
        *puVar9 = *puVar9;
        puVar8 = (ulonglong *)puVar9[1];
      }
      else {
        puVar8 = (ulonglong *)((longlong)puVar9 + uVar4);
        puVar8[1] = puVar9[1];
        puVar9 = (ulonglong *)*puVar3;
        *puVar8 = uVar12;
        *puVar9 = uVar4;
      }
      *puVar3 = (ulonglong)puVar8;
      puVar9 = puVar9 + 2;
      goto LAB_140014756;
    }
  }
LAB_1400147ca:
  puVar9 = (ulonglong *)0x0;
LAB_140014756:
  param_2 = (byte)puVar3;
  if (iVar11 != 0) {
    uVar6 = 0x40023160;
    uVar5 = FUN_14000c520((LPCRITICAL_SECTION)&DAT_140023160);
    if ((int)uVar5 != 0) {
      FUN_140015bf0();
LAB_1400147d3:
      FUN_140015bc0();
      return (ulonglong *)(ulonglong)(uVar6 << (param_2 & 0x1f) | uVar6 >> 0x20 - (param_2 & 0x1f));
    }
  }
  return puVar9;
}


// Function: FUN_1400146d0

ulonglong * FUN_1400146d0(longlong param_1,byte param_2)

{
  undefined *puVar1;
  ulonglong uVar2;
  undefined8 uVar3;
  int iVar4;
  uint uVar5;
  ulonglong *puVar6;
  ulonglong *puVar7;
  ulonglong *puVar8;
  ulonglong uVar9;
  
  puVar1 = PTR_DAT_140026b10;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    uVar2 = param_1 + 0x10;
    if (uVar2 < 0x10) {
      uVar2 = 0x10;
    }
    iVar4 = 0;
    if (DAT_140023188 == (ulonglong *)0x0) {
      return (ulonglong *)0x0;
    }
LAB_14001470e:
    uVar2 = uVar2 + 0xf & 0xfffffffffffffff0;
    puVar6 = (ulonglong *)&DAT_140023188;
    puVar7 = DAT_140023188;
    do {
      if (uVar2 <= *puVar7) {
        uVar9 = *puVar7 - uVar2;
        if (uVar9 < 0x10) {
          *puVar7 = *puVar7;
          puVar8 = (ulonglong *)puVar7[1];
        }
        else {
          puVar8 = (ulonglong *)((longlong)puVar7 + uVar2);
          puVar8[1] = puVar7[1];
          puVar7 = (ulonglong *)*puVar6;
          *puVar8 = uVar9;
          *puVar7 = uVar2;
        }
        *puVar6 = (ulonglong)puVar8;
        puVar7 = puVar7 + 2;
        goto LAB_140014756;
      }
      puVar6 = puVar7 + 1;
      puVar7 = (ulonglong *)puVar7[1];
    } while (puVar7 != (ulonglong *)0x0);
  }
  else {
    uVar5 = 0x40023160;
    uVar3 = FUN_14000c4c0((LPCRITICAL_SECTION)&DAT_140023160);
    if ((int)uVar3 != 0) goto LAB_1400147d3;
    uVar2 = param_1 + 0x10;
    puVar6 = (ulonglong *)&DAT_00000010;
    iVar4 = *(int *)puVar1;
    if (uVar2 < 0x10) {
      uVar2 = 0x10;
    }
    if (DAT_140023188 != (ulonglong *)0x0) goto LAB_14001470e;
  }
  puVar7 = (ulonglong *)0x0;
LAB_140014756:
  param_2 = (byte)puVar6;
  if (iVar4 != 0) {
    uVar5 = 0x40023160;
    uVar3 = FUN_14000c520((LPCRITICAL_SECTION)&DAT_140023160);
    if ((int)uVar3 != 0) {
      FUN_140015bf0();
LAB_1400147d3:
      FUN_140015bc0();
      return (ulonglong *)(ulonglong)(uVar5 << (param_2 & 0x1f) | uVar5 >> 0x20 - (param_2 & 0x1f));
    }
  }
  return puVar7;
}


// Function: FUN_1400147e0

uint FUN_1400147e0(uint param_1,byte param_2)

{
  return param_1 << (param_2 & 0x1f) | param_1 >> 0x20 - (param_2 & 0x1f);
}


// Function: FUN_1400147f0

uint FUN_1400147f0(uint param_1)

{
  return param_1 << 5 | param_1 >> 0x1b;
}


// Function: FUN_140014800

uint FUN_140014800(uint param_1)

{
  return param_1 << 0xb | param_1 >> 0x15;
}


// Function: FUN_140014810

uint FUN_140014810(uint param_1,byte param_2)

{
  return param_1 >> (param_2 & 0x1f) | param_1 << 0x20 - (param_2 & 0x1f);
}


// Function: FUN_140014820

uint FUN_140014820(uint param_1)

{
  return param_1 >> 3 | param_1 << 0x1d;
}


// Function: FUN_140014830

uint FUN_140014830(uint param_1)

{
  return param_1 >> 7 | param_1 << 0x19;
}


// Function: FUN_140014840

uint FUN_140014840(uint param_1)

{
  return param_1 >> 0xd | param_1 << 0x13;
}


// Function: FUN_140014850

void FUN_140014850(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = FUN_1400152d0(param_1);
  uVar2 = FUN_1400152d0(param_2);
  FUN_1400152d0(uVar1 & uVar2);
  return;
}


// Function: FUN_140015150

void FUN_140015150(uint param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  ulonglong uVar4;
  
  uVar4 = (ulonglong)param_2;
  iVar3 = 0x20;
  do {
    uVar2 = (uint)uVar4;
    iVar1 = FUN_1400151d0(param_1,uVar2);
    uVar4 = (ulonglong)(uint)(iVar1 * 2);
    param_1 = FUN_140015340(param_1,uVar2);
    iVar3 = iVar3 + -1;
  } while (iVar3 != 0);
  return;
}


// Function: FUN_140015190

void FUN_140015190(uint param_1)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  ulonglong uVar4;
  
  iVar3 = 0x20;
  uVar4 = 0x77;
  do {
    uVar2 = (uint)uVar4;
    iVar1 = FUN_1400151d0(param_1,uVar2);
    uVar4 = (ulonglong)(uint)(iVar1 * 2);
    param_1 = FUN_140015340(param_1,uVar2);
    iVar3 = iVar3 + -1;
  } while (iVar3 != 0);
  return;
}


// Function: FUN_1400151d0

void FUN_1400151d0(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = FUN_1400152d0(param_1);
  uVar2 = FUN_1400152d0(param_2);
  FUN_1400152d0(uVar1 | uVar2);
  return;
}


// Function: FUN_140015200

void FUN_140015200(int param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  int iVar4;
  
  uVar2 = 0;
  iVar4 = 0;
  do {
    bVar3 = (byte)iVar4;
    uVar1 = FUN_140015310(param_2 >> (bVar3 & 0x1f) & 1);
    iVar4 = iVar4 + 1;
    uVar1 = FUN_1400151d0(param_1 << (bVar3 & 0x1f),uVar1);
    uVar2 = FUN_140015150(uVar2,uVar1);
  } while (iVar4 != 0x20);
  return;
}


// Function: FUN_140015250

void FUN_140015250(int param_1)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  int iVar4;
  
  uVar2 = 0;
  iVar4 = 0;
  do {
    bVar3 = (byte)iVar4;
    uVar1 = FUN_140015310(0x45d9f3bU >> (bVar3 & 0x1f) & 1);
    iVar4 = iVar4 + 1;
    uVar1 = FUN_1400151d0(param_1 << (bVar3 & 0x1f),uVar1);
    uVar2 = FUN_140015150(uVar2,uVar1);
  } while (iVar4 != 0x20);
  return;
}


// Function: FUN_1400152b0

void FUN_1400152b0(uint param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = FUN_140014850(param_1,param_2);
  FUN_1400152d0(uVar1);
  return;
}


// Function: FUN_1400152d0

uint FUN_1400152d0(uint param_1)

{
  return ~param_1;
}


// Function: FUN_1400152e0

void FUN_1400152e0(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = 1;
  uVar1 = FUN_1400152d0(param_2);
  uVar1 = FUN_140015150(uVar1,uVar2);
  FUN_140015150(param_1,uVar1);
  return;
}


// Function: FUN_140015310

void FUN_140015310(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = 1;
  uVar1 = FUN_1400152d0(param_1);
  uVar1 = FUN_140015150(uVar1,uVar2);
  FUN_140015150(0,uVar1);
  return;
}


// Function: FUN_140015340

void FUN_140015340(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = FUN_1400152d0(param_1);
  uVar1 = FUN_1400151d0(uVar1,param_2);
  uVar2 = FUN_1400152d0(param_2);
  uVar2 = FUN_1400151d0(param_1,uVar2);
  FUN_140014850(uVar2,uVar1);
  return;
}


// Function: FUN_140015380

void FUN_140015380(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = 0x9e3779b9;
  uVar1 = FUN_1400152d0(param_1);
  uVar1 = FUN_1400151d0(uVar1,uVar2);
  uVar2 = FUN_1400152d0(0x9e3779b9);
  uVar2 = FUN_1400151d0(param_1,uVar2);
  FUN_140014850(uVar2,uVar1);
  return;
}


// Function: FUN_1400153c0

void FUN_1400153c0(uint param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = FUN_1400151d0(param_1,param_2);
  FUN_1400152d0(uVar1);
  return;
}


// Function: FUN_1400153e0

void FUN_1400153e0(uint param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = FUN_140015340(param_1,param_2);
  FUN_1400152d0(uVar1);
  return;
}


// Function: FUN_140015400

uint FUN_140015400(uint param_1)

{
  uint uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  
  if (DAT_1400231e8 == 0x15) {
    uVar1 = FUN_140015200(param_1,param_1);
    uVar1 = FUN_140015150(uVar1,param_1);
    uVar3 = 0;
    uVar2 = FUN_1400151d0(uVar1,1);
    return (uint)CONCAT71((int7)((ulonglong)uVar2 >> 8),(int)uVar2 == 1) &
           (uint)CONCAT71((int7)((ulonglong)uVar3 >> 8),param_1 == 0x2d4b63a1);
  }
  return 0;
}


// Function: FUN_140015450

undefined4 FUN_140015450(uint param_1)

{
  bool bVar1;
  uint uVar2;
  
  uVar2 = FUN_140015340(param_1,0xa5a5a5a5);
  uVar2 = FUN_140015340(uVar2,0xa5a5a5a5);
  uVar2 = FUN_1400151d0(uVar2,0xf);
  bVar1 = FUN_140013550(param_1 + 9);
  if (bVar1) {
    uVar2 = FUN_140015150(uVar2,1);
    uVar2 = FUN_1400151d0(uVar2,0xf);
  }
  return *(undefined4 *)(&DAT_1400231a0 + (ulonglong)uVar2 * 4);
}


// Function: FUN_1400154c0

void FUN_1400154c0(void)

{
  if (*(int *)PTR_DAT_140026b10 == 0) {
    DAT_140023220 = &DAT_140023210;
    return;
  }
  InitializeConditionVariable((PCONDITION_VARIABLE)&DAT_140023210);
  DAT_140023220 = &DAT_140023210;
  return;
}


// Function: FUN_140015510

void FUN_140015510(void)

{
  if (*(int *)PTR_DAT_140026b10 == 0) {
    DAT_140023230 = &DAT_140023100;
    return;
  }
  InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_140023100);
  DAT_140023230 = &DAT_140023100;
  return;
}


// Function: FUN_140015560

ulonglong FUN_140015560(void *param_1,ulonglong param_2,ulonglong param_3)

{
  bool bVar1;
  ulonglong uVar2;
  char *pcVar3;
  char local_31 [9];
  
  pcVar3 = local_31 + 1;
  do {
    pcVar3 = pcVar3 + -1;
    *pcVar3 = "0123456789"[param_3 % 10];
    bVar1 = 9 < param_3;
    param_3 = param_3 / 10;
  } while (bVar1);
  uVar2 = (longlong)(local_31 + 1) - (longlong)pcVar3;
  if (param_2 < uVar2) {
    uVar2 = 0xffffffff;
  }
  else {
    memcpy(param_1,local_31 + (1 - uVar2),uVar2);
    uVar2 = uVar2 & 0xffffffff;
  }
  return uVar2;
}


// Function: FUN_140015600

int FUN_140015600(char *param_1,longlong param_2,char *param_3,ulonglong *param_4)

{
  char *pcVar1;
  char cVar2;
  int iVar3;
  ulonglong uVar4;
  char *pcVar5;
  char *pcVar6;
  char *pcVar7;
  
  cVar2 = *param_3;
  pcVar1 = param_1 + param_2 + -1;
  pcVar6 = param_1;
  if (cVar2 == '\0') {
    iVar3 = 0;
  }
  else {
    do {
      if (pcVar1 <= pcVar6) {
LAB_140015714:
                    /* WARNING: Subroutine does not return */
        FUN_140015830(param_1,(longlong)pcVar6);
      }
      if (cVar2 != '%') goto LAB_140015630;
      cVar2 = param_3[1];
      if (cVar2 == 's') {
        pcVar5 = (char *)*param_4;
        param_4 = param_4 + 1;
        cVar2 = *pcVar5;
        if (cVar2 != '\0') {
          pcVar7 = pcVar6;
          if (pcVar1 <= pcVar6) {
LAB_1400156ff:
                    /* WARNING: Subroutine does not return */
            FUN_140015830(param_1,(longlong)pcVar7);
          }
          while( true ) {
            pcVar5 = pcVar5 + 1;
            *pcVar6 = cVar2;
            pcVar6 = pcVar6 + 1;
            cVar2 = *pcVar5;
            if (cVar2 == '\0') break;
            pcVar7 = pcVar1;
            if (pcVar1 == pcVar6) goto LAB_1400156ff;
          }
        }
        cVar2 = param_3[2];
        param_3 = param_3 + 2;
      }
      else {
        if (cVar2 == 'z') {
          if (param_3[2] != 'u') goto LAB_140015630;
          uVar4 = *param_4;
          param_4 = param_4 + 1;
          uVar4 = FUN_140015560(pcVar6,(longlong)pcVar1 - (longlong)pcVar6,uVar4);
          if ((int)uVar4 < 1) goto LAB_140015714;
          param_3 = param_3 + 3;
          pcVar6 = pcVar6 + (int)uVar4;
        }
        else {
          if (cVar2 == '%') {
            param_3 = param_3 + 1;
            cVar2 = '%';
          }
          else {
LAB_140015630:
            cVar2 = *param_3;
          }
          *pcVar6 = cVar2;
          param_3 = param_3 + 1;
          pcVar6 = pcVar6 + 1;
        }
        cVar2 = *param_3;
      }
    } while (cVar2 != '\0');
    iVar3 = (int)pcVar6 - (int)param_1;
    param_1 = pcVar6;
  }
  *param_1 = '\0';
  return iVar3;
}


// Function: FUN_140015720

void FUN_140015720(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027720;
  return;
}


// Function: FUN_140015730

void FUN_140015730(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027720;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_140015760

void FUN_140015760(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027720;
  FUN_140020ac0();
  return;
}


// Function: FUN_140015770

void FUN_140015770(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027750;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_1400157a0

void FUN_1400157a0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027750;
  FUN_140020ac0();
  return;
}


// Function: FUN_1400157b0

void FUN_1400157b0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027780;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_1400157e0

void FUN_1400157e0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027780;
  FUN_140020ac0();
  return;
}


// Function: FUN_1400157f0

void FUN_1400157f0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400277b0;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_140015820

void FUN_140015820(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400277b0;
  FUN_140020ac0();
  return;
}


// Function: FUN_140015830

void FUN_140015830(void *param_1,longlong param_2)

{
  longlong lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  size_t _Size;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 auStack_d0 [5];
  char local_a8 [8];
  undefined8 local_a0 [10];
  undefined1 uStack_50;
  undefined7 uStack_4f;
  undefined1 uStack_48;
  undefined7 local_47;
  undefined1 auStack_40 [16];
  
  uVar6 = 0x756f6e6520746f6e;
  uVar7 = 0x6563617073206867;
  uVar8 = 0x726f6620726f6620;
  local_a0[6] = 0x657220677562206c;
  _Size = param_2 - (longlong)param_1;
  local_a0[5] = 0x6c75662074696d62;
  local_a0[8] = 0x2f2f3a7370747468;
  uStack_50 = 0x6f;
  local_a0[7] = 0x2074612074726f70;
  local_a0[9] = 0x2e756e672e636367;
  local_47 = 0x202020200a3a29;
  auStack_40[0] = 0;
  builtin_strncpy(local_a8,"not enou",8);
  local_a0[0] = 0x6563617073206867;
  local_a0[1] = 0x726f6620726f6620;
  local_a0[2] = 0x617078652074616d;
  local_a0[3] = 0x5028206e6f69736e;
  local_a0[4] = 0x757320657361656c;
  uStack_4f = 0x736775622f6772;
  uStack_48 = 0x2f;
  auStack_d0[0] = 0x14001591f;
  uVar5 = FUN_14000c120();
  uVar4 = local_a0[9];
  uVar2 = CONCAT71(uStack_4f,uStack_50);
  lVar1 = -uVar5;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x28) = 0x6c75662074696d62;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x38) = 0x2074612074726f70;
  uVar3 = CONCAT71(local_47,uStack_48);
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x30) = 0x657220677562206c;
  *(undefined8 *)(&uStack_48 + lVar1) = uVar3;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x40) = 0x2f2f3a7370747468;
  *(undefined8 *)(local_a8 + lVar1) = uVar6;
  *(undefined8 *)((longlong)local_a0 + lVar1) = uVar7;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 8) = uVar8;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x10) = 0x617078652074616d;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x18) = 0x5028206e6f69736e;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x20) = 0x757320657361656c;
  *(undefined8 *)((longlong)local_a0 + lVar1 + 0x48) = uVar4;
  *(undefined8 *)(&uStack_50 + lVar1) = uVar2;
  *(undefined8 *)((longlong)auStack_d0 + lVar1) = 0x1400159ad;
  memcpy(auStack_40 + lVar1,param_1,_Size);
  auStack_40[_Size + lVar1] = 0;
                    /* WARNING: Subroutine does not return */
  *(undefined **)((longlong)auStack_d0 + lVar1) = &UNK_1400159bd;
  FUN_140021c90(local_a8 + lVar1,(byte)param_1);
}


// Function: FUN_140015b80

void FUN_140015b80(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400277e0;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_140015bb0

void FUN_140015bb0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400277e0;
  FUN_140020ac0();
  return;
}


// Function: FUN_140015bc0

void FUN_140015bc0(void)

{
  ulonglong *puVar1;
  byte in_DL;
  
  puVar1 = FUN_1400211b0(8,in_DL);
  *puVar1 = (ulonglong)&PTR_FUN_140027750;
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027040,FUN_1400157a0);
}


// Function: FUN_140015bf0

void FUN_140015bf0(void)

{
  ulonglong *puVar1;
  byte in_DL;
  
  puVar1 = FUN_1400211b0(8,in_DL);
  *puVar1 = (ulonglong)&PTR_FUN_1400277b0;
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027080,FUN_140015820);
}


// Function: FUN_140015c20

void FUN_140015c20(undefined8 param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(8,param_2);
  *puVar1 = (ulonglong)&PTR_FUN_1400277e0;
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_1400270a0,FUN_140015bb0);
}


// Function: FUN_140015c60

undefined8 FUN_140015c60(longlong *param_1,longlong *param_2)

{
  return CONCAT71((int7)((ulonglong)*param_2 >> 8),*param_1 == *param_2);
}


// Function: FUN_140015c70

undefined8 FUN_140015c70(longlong *param_1,longlong *param_2)

{
  return CONCAT71((int7)((ulonglong)*param_2 >> 8),*param_1 == *param_2);
}


// Function: FUN_140015c80

undefined8 FUN_140015c80(longlong *param_1,longlong *param_2)

{
  return CONCAT71((int7)((ulonglong)*param_2 >> 8),*param_1 == *param_2);
}


// Function: FUN_140015c90

void FUN_140015c90(longlong param_1,longlong *param_2,undefined8 param_3,uint param_4)

{
  undefined8 uVar1;
  
  uVar1 = FUN_140018150(param_1,(longlong)param_2);
  if (((char)uVar1 == '\0') && (param_4 < 4)) {
                    /* WARNING: Could not recover jumptable at 0x000140015cca. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(*param_2 + 0x28))(param_2,param_1,param_3);
    return;
  }
  return;
}


// Function: FUN_140015ce0

void FUN_140015ce0(longlong param_1,longlong param_2,undefined8 param_3,undefined8 *param_4)

{
  undefined8 uVar1;
  
  uVar1 = FUN_140018150(param_1,param_2);
  if ((char)uVar1 != '\0') {
    *param_4 = param_3;
    param_4[2] = 0x10;
    *(undefined4 *)(param_4 + 1) = 6;
  }
  return;
}


// Function: FUN_140015d10

bool FUN_140015d10(longlong *param_1,undefined8 param_2,undefined8 *param_3)

{
  bool bVar1;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 local_18;
  
  local_20 = 0x1000000000;
  local_28 = 0;
  local_18 = 0;
  (**(code **)(*param_1 + 0x30))(param_1,param_2,*param_3,&local_28);
  bVar1 = (~(uint)local_20 & 6) == 0;
  if (bVar1) {
    *param_3 = local_28;
  }
  return bVar1;
}


// Function: FUN_140015d70

undefined8
FUN_140015d70(longlong param_1,undefined8 param_2,undefined4 param_3,longlong param_4,
             longlong param_5,longlong param_6,longlong param_7,longlong *param_8)

{
  undefined8 uVar1;
  
  if (param_5 == param_7) {
    uVar1 = FUN_140018150(param_1,param_6);
    if ((char)uVar1 != '\0') {
      *(undefined4 *)((longlong)param_8 + 0xc) = param_3;
      return 0;
    }
  }
  uVar1 = FUN_140018150(param_1,param_4);
  if ((char)uVar1 != '\0') {
    *param_8 = param_5;
    *(undefined4 *)(param_8 + 1) = param_3;
    *(undefined4 *)(param_8 + 2) = 1;
  }
  return 0;
}


// Function: FUN_140015df0

char FUN_140015df0(undefined8 param_1,undefined8 param_2,longlong param_3,undefined8 param_4,
                  longlong param_5)

{
  return (param_5 == param_3) * '\x05' + '\x01';
}


// Function: FUN_140015e00

void FUN_140015e00(longlong param_1,longlong param_2,undefined8 param_3,undefined8 *param_4)

{
  char cVar1;
  
  cVar1 = FUN_140015ce0(param_1,param_2,param_3,param_4);
  if (cVar1 == '\0') {
                    /* WARNING: Could not recover jumptable at 0x000140015e39. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(**(longlong **)(param_1 + 0x10) + 0x30))
              (*(longlong **)(param_1 + 0x10),param_2,param_3,param_4);
    return;
  }
  return;
}


// Function: FUN_140015e50

undefined8
FUN_140015e50(longlong param_1,longlong param_2,undefined4 param_3,longlong param_4,longlong param_5
             ,longlong param_6,longlong param_7,longlong *param_8)

{
  undefined8 uVar1;
  
  uVar1 = FUN_140018150(param_1,param_4);
  if ((char)uVar1 != '\0') {
    *param_8 = param_5;
    *(undefined4 *)(param_8 + 1) = param_3;
    if (param_2 < 0) {
      if (param_2 == -2) {
        *(undefined4 *)(param_8 + 2) = 1;
      }
    }
    else {
      *(uint *)(param_8 + 2) = (uint)(param_7 == param_5 + param_2) * 5 + 1;
    }
    return 0;
  }
  if ((param_5 == param_7) && (uVar1 = FUN_140018150(param_1,param_6), (char)uVar1 != '\0')) {
    *(undefined4 *)((longlong)param_8 + 0xc) = param_3;
    return 0;
  }
                    /* WARNING: Could not recover jumptable at 0x000140015ee5. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar1 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x38))
                    (*(longlong **)(param_1 + 0x10),param_2,param_3,param_4);
  return uVar1;
}


// Function: FUN_140015f60

undefined8
FUN_140015f60(longlong param_1,undefined8 param_2,longlong param_3,longlong param_4,longlong param_5
             )

{
  undefined8 uVar1;
  
  if (param_5 == param_3) {
    uVar1 = FUN_140018150(param_1,param_4);
    if ((char)uVar1 != '\0') {
      return 6;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x000140015f91. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  uVar1 = (**(code **)(**(longlong **)(param_1 + 0x10) + 0x40))
                    (*(longlong **)(param_1 + 0x10),param_2,param_3,param_4);
  return uVar1;
}


// Function: FUN_140015fd0

char * FUN_140015fd0(void)

{
  return "__gnu_cxx::__concurrence_lock_error";
}


// Function: FUN_140015fe0

char * FUN_140015fe0(void)

{
  return "__gnu_cxx::__concurrence_wait_error";
}


// Function: FUN_140015ff0

char * FUN_140015ff0(void)

{
  return "__gnu_cxx::__concurrence_unlock_error";
}


// Function: FUN_140016000

char * FUN_140016000(void)

{
  return "__gnu_cxx::__concurrence_broadcast_error";
}


// Function: FUN_140016010

bool FUN_140016010(ulonglong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  bool bVar2;
  
  uVar1 = *param_1;
  bVar2 = true;
  if (uVar1 <= param_2) {
    bVar2 = uVar1 + *(longlong *)(uVar1 - 0x18) < param_2;
  }
  return bVar2;
}


// Function: FUN_140016030

void FUN_140016030(longlong *param_1,char *param_2,ulonglong param_3)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140016060(param_1,param_2,param_3,sVar1);
  return;
}


// Function: FUN_140016060

ulonglong FUN_140016060(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  longlong lVar1;
  longlong lVar2;
  void *pvVar3;
  ulonglong uVar4;
  bool bVar5;
  
  lVar1 = *param_1;
  lVar2 = *(longlong *)(lVar1 + -0x18);
  if ((lVar2 != 0) && (param_4 != 0)) {
    uVar4 = lVar2 - 1;
    if (param_3 < uVar4) {
      uVar4 = param_3;
    }
    do {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar1 + uVar4),param_4);
      if (pvVar3 != (void *)0x0) {
        return uVar4;
      }
      bVar5 = uVar4 != 0;
      uVar4 = uVar4 - 1;
    } while (bVar5);
    return 0xffffffffffffffff;
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400160e0

void FUN_1400160e0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  FUN_140016060(param_1,(void *)*param_2,param_3,*(size_t *)((longlong)*param_2 + -0x18));
  return;
}


// Function: FUN_1400160f0

ulonglong FUN_1400160f0(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  
  uVar2 = 0xffffffffffffffff;
  lVar1 = *(longlong *)(*param_1 + -0x18);
  if (lVar1 != 0) {
    uVar2 = lVar1 - 1;
    if (uVar2 <= param_3) {
      param_3 = uVar2;
    }
    do {
      uVar2 = param_3 - 1;
      if (param_2 == *(char *)(*param_1 + 1 + uVar2)) {
        return param_3;
      }
      param_3 = uVar2;
    } while (uVar2 != 0xffffffffffffffff);
  }
  return uVar2;
}


// Function: FUN_140016140

ulonglong FUN_140016140(longlong *param_1,char *param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  size_t _MaxCount;
  void *pvVar3;
  
  _MaxCount = strlen(param_2);
  if (_MaxCount != 0) {
    lVar1 = *param_1;
    uVar2 = *(ulonglong *)(lVar1 + -0x18);
    for (; param_3 < uVar2; param_3 = param_3 + 1) {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar1 + param_3),_MaxCount);
      if (pvVar3 != (void *)0x0) {
        return param_3;
      }
    }
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400161b0

ulonglong FUN_1400161b0(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  void *pvVar3;
  
  if (param_4 != 0) {
    lVar1 = *param_1;
    uVar2 = *(ulonglong *)(lVar1 + -0x18);
    for (; param_3 < uVar2; param_3 = param_3 + 1) {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar1 + param_3),param_4);
      if (pvVar3 != (void *)0x0) {
        return param_3;
      }
    }
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140016220

ulonglong FUN_140016220(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  void *_Buf;
  size_t _MaxCount;
  longlong lVar1;
  ulonglong uVar2;
  void *pvVar3;
  
  _Buf = (void *)*param_2;
  _MaxCount = *(size_t *)((longlong)_Buf + -0x18);
  if (_MaxCount != 0) {
    lVar1 = *param_1;
    uVar2 = *(ulonglong *)(lVar1 + -0x18);
    for (; param_3 < uVar2; param_3 = param_3 + 1) {
      pvVar3 = memchr(_Buf,(int)*(char *)(lVar1 + param_3),_MaxCount);
      if (pvVar3 != (void *)0x0) {
        return param_3;
      }
    }
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140016290

longlong FUN_140016290(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  
  lVar1 = *param_1;
  lVar3 = -1;
  if (param_3 < *(ulonglong *)(lVar1 + -0x18)) {
    pvVar2 = memchr((void *)(lVar1 + param_3),(int)param_2,*(ulonglong *)(lVar1 + -0x18) - param_3);
    if (pvVar2 != (void *)0x0) {
      lVar3 = (longlong)pvVar2 - lVar1;
    }
  }
  return lVar3;
}


// Function: FUN_1400162e0

undefined8 FUN_1400162e0(undefined8 param_1)

{
  return param_1;
}


// Function: FUN_1400162f0

void FUN_1400162f0(longlong *param_1,longlong param_2,ulonglong param_3,char *param_4)

{
  ulonglong uVar1;
  
  uVar1 = (param_2 + 0x3ffffffffffffff9) - *(longlong *)(*param_1 + -0x18);
  if (param_3 <= uVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80(param_4,(byte)uVar1);
}


// Function: FUN_1400163a0

ulonglong FUN_1400163a0(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  void *pvVar4;
  ulonglong uVar5;
  
  uVar5 = 0xffffffffffffffff;
  lVar1 = *param_1;
  lVar2 = *(longlong *)(lVar1 + -0x18);
  if (lVar2 != 0) {
    uVar5 = lVar2 - 1;
    uVar3 = param_4;
    if (uVar5 <= param_3) {
      param_3 = uVar5;
    }
    while ((uVar5 = param_3, uVar3 != 0 &&
           (pvVar4 = memchr(param_2,(int)*(char *)(lVar1 + uVar5),param_4), pvVar4 != (void *)0x0)))
    {
      param_3 = uVar5 - 1;
      uVar3 = uVar5;
    }
  }
  return uVar5;
}


// Function: FUN_140016400

size_t FUN_140016400(longlong *param_1,undefined8 *param_2,size_t param_3)

{
  longlong lVar1;
  longlong lVar2;
  void *_Buf;
  size_t _MaxCount;
  size_t sVar3;
  ulonglong uVar4;
  void *pvVar5;
  size_t sVar6;
  
  sVar6 = 0xffffffffffffffff;
  lVar1 = *param_1;
  lVar2 = *(longlong *)(lVar1 + -0x18);
  if (lVar2 != 0) {
    _Buf = (void *)*param_2;
    uVar4 = lVar2 - 1;
    _MaxCount = *(size_t *)((longlong)_Buf + -0x18);
    sVar3 = _MaxCount;
    if (uVar4 <= param_3) {
      param_3 = uVar4;
    }
    while ((sVar6 = param_3, sVar3 != 0 &&
           (pvVar5 = memchr(_Buf,(int)*(char *)(lVar1 + sVar6),_MaxCount), pvVar5 != (void *)0x0)))
    {
      param_3 = sVar6 - 1;
      sVar3 = sVar6;
    }
  }
  return sVar6;
}


// Function: FUN_140016470

ulonglong FUN_140016470(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  bool bVar3;
  
  uVar2 = 0xffffffffffffffff;
  lVar1 = *(longlong *)(*param_1 + -0x18);
  if (lVar1 != 0) {
    uVar2 = lVar1 - 1;
    if (uVar2 <= param_3) {
      param_3 = uVar2;
    }
    do {
      if (*(char *)(*param_1 + param_3) != param_2) {
        return param_3;
      }
      bVar3 = param_3 != 0;
      uVar2 = param_3 - 1;
      param_3 = uVar2;
    } while (bVar3);
  }
  return uVar2;
}


// Function: FUN_1400164b0

ulonglong FUN_1400164b0(longlong *param_1,char *param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  size_t _MaxCount;
  void *pvVar3;
  
  _MaxCount = strlen(param_2);
  lVar1 = *param_1;
  uVar2 = *(ulonglong *)(lVar1 + -0x18);
  if (param_3 < uVar2) {
    if (_MaxCount == 0) {
      return param_3;
    }
    do {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar1 + param_3),_MaxCount);
      if (pvVar3 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (uVar2 != param_3);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140016530

ulonglong FUN_140016530(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  void *pvVar3;
  
  lVar1 = *param_1;
  uVar2 = *(ulonglong *)(lVar1 + -0x18);
  if (param_3 < uVar2) {
    if (param_4 == 0) {
      return param_3;
    }
    do {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar1 + param_3),param_4);
      if (pvVar3 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (param_3 != uVar2);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400165b0

ulonglong FUN_1400165b0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  longlong lVar1;
  void *_Buf;
  ulonglong uVar2;
  size_t _MaxCount;
  void *pvVar3;
  
  lVar1 = *param_1;
  _Buf = (void *)*param_2;
  uVar2 = *(ulonglong *)(lVar1 + -0x18);
  _MaxCount = *(size_t *)((longlong)_Buf + -0x18);
  if (param_3 < uVar2) {
    if (_MaxCount == 0) {
      return param_3;
    }
    do {
      pvVar3 = memchr(_Buf,(int)*(char *)(lVar1 + param_3),_MaxCount);
      if (pvVar3 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (uVar2 != param_3);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140016630

ulonglong FUN_140016630(longlong *param_1,char param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (param_3 < uVar1) {
    do {
      if (*(char *)(*param_1 + param_3) != param_2) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (param_3 != uVar1);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140016660

longlong FUN_140016660(longlong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (param_2 < uVar1) {
    return *param_1 + param_2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("basic_string::at: __n (which is %zu) >= this->size() (which is %zu)",param_2,uVar1,
                param_4);
}


// Function: FUN_1400166a0

uint FUN_1400166a0(longlong param_1)

{
  return *(uint *)(param_1 + 0x10) >> 0x1f;
}


// Function: FUN_1400166b0

undefined4 FUN_1400166b0(longlong param_1)

{
  if (*(int *)PTR_DAT_140026b10 == 0) {
    return CONCAT31((int3)((uint)*(int *)(param_1 + 0x10) >> 8),0 < *(int *)(param_1 + 0x10));
  }
  return CONCAT31((int3)((uint)*(int *)(param_1 + 0x10) >> 8),0 < *(int *)(param_1 + 0x10));
}


// Function: FUN_1400166e0

longlong FUN_1400166e0(longlong *param_1)

{
  return *param_1 + -1 + *(longlong *)(*param_1 + -0x18);
}


// Function: FUN_1400166f0

longlong FUN_1400166f0(longlong *param_1)

{
  return *param_1 + *(longlong *)(*param_1 + -0x18);
}


// Function: FUN_140016700

size_t FUN_140016700(longlong *param_1,undefined1 *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  undefined1 *_Src;
  ulonglong _Size;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (uVar1 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400245cc,param_4,uVar1
                 );
  }
  _Size = uVar1 - param_4;
  if (param_3 < uVar1 - param_4) {
    _Size = param_3;
  }
  if (_Size != 0) {
    _Src = (undefined1 *)(*param_1 + param_4);
    if (_Size == 1) {
      *param_2 = *_Src;
      return 1;
    }
    memcpy(param_2,_Src,_Size);
  }
  return _Size;
}


// Function: FUN_140016780

void FUN_140016780(longlong *param_1,char *param_2,ulonglong param_3)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_1400167b0(param_1,param_2,param_3,sVar1);
  return;
}


// Function: FUN_1400167b0

ulonglong FUN_1400167b0(longlong *param_1,char *param_2,ulonglong param_3,ulonglong param_4)

{
  char cVar1;
  longlong lVar2;
  ulonglong uVar3;
  int iVar4;
  size_t _MaxCount;
  void *pvVar5;
  ulonglong uVar6;
  
  lVar2 = *param_1;
  uVar3 = *(ulonglong *)(lVar2 + -0x18);
  if (param_4 == 0) {
    uVar6 = 0xffffffffffffffff;
    if (param_3 <= uVar3) {
      uVar6 = param_3;
    }
  }
  else {
    uVar6 = 0xffffffffffffffff;
    if (param_3 < uVar3) {
      pvVar5 = (void *)(lVar2 + param_3);
      if (param_4 <= uVar3 - param_3) {
        _MaxCount = (uVar3 - param_3) + (1 - param_4);
        if (_MaxCount != 0) {
          cVar1 = *param_2;
          while (pvVar5 = memchr(pvVar5,(int)cVar1,_MaxCount), pvVar5 != (void *)0x0) {
            iVar4 = memcmp(pvVar5,param_2,param_4);
            if (iVar4 == 0) {
              return (longlong)pvVar5 - lVar2;
            }
            pvVar5 = (void *)((longlong)pvVar5 + 1);
            uVar6 = (lVar2 + uVar3) - (longlong)pvVar5;
            if ((uVar6 < param_4) || (_MaxCount = uVar6 + (1 - param_4), _MaxCount == 0)) break;
          }
          uVar6 = 0xffffffffffffffff;
        }
      }
    }
  }
  return uVar6;
}


// Function: FUN_140016870

void FUN_140016870(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  FUN_1400167b0(param_1,(char *)*param_2,param_3,*(ulonglong *)((char *)*param_2 + -0x18));
  return;
}


// Function: FUN_140016880

longlong FUN_140016880(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  
  lVar1 = *param_1;
  lVar3 = -1;
  if (param_3 < *(ulonglong *)(lVar1 + -0x18)) {
    pvVar2 = memchr((void *)(lVar1 + param_3),(int)param_2,*(ulonglong *)(lVar1 + -0x18) - param_3);
    if (pvVar2 != (void *)0x0) {
      lVar3 = (longlong)pvVar2 - lVar1;
    }
  }
  return lVar3;
}


// Function: FUN_1400168d0

undefined8 * FUN_1400168d0(undefined8 *param_1,undefined8 *param_2)

{
  *param_1 = *param_2;
  return param_1;
}


// Function: FUN_1400168e0

undefined8 FUN_1400168e0(longlong *param_1)

{
  return *(undefined8 *)(*param_1 + -0x18);
}


// Function: FUN_1400168f0

undefined8 FUN_1400168f0(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140016900

undefined8 FUN_140016900(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140016910

undefined8 * FUN_140016910(undefined8 *param_1,undefined8 *param_2)

{
  *param_1 = *param_2;
  return param_1;
}


// Function: FUN_140016920

undefined8 FUN_140016920(longlong *param_1)

{
  return CONCAT71((int7)((ulonglong)*param_1 >> 8),*(longlong *)(*param_1 + -0x18) == 0);
}


// Function: FUN_140016930

undefined8 FUN_140016930(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140016940

void FUN_140016940(longlong *param_1,char *param_2,ulonglong param_3)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140016970(param_1,param_2,param_3,sVar1);
  return;
}


// Function: FUN_140016970

ulonglong FUN_140016970(longlong *param_1,void *param_2,ulonglong param_3,ulonglong param_4)

{
  longlong lVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar4 = 0xffffffffffffffff;
  lVar1 = *param_1;
  uVar3 = *(ulonglong *)(lVar1 + -0x18);
  if (param_4 <= uVar3) {
    uVar3 = uVar3 - param_4;
    uVar4 = param_3;
    if (uVar3 <= param_3) {
      uVar4 = uVar3;
    }
    if (param_4 != 0) {
      do {
        iVar2 = memcmp((void *)(lVar1 + uVar4),param_2,param_4);
        if (iVar2 == 0) {
          return uVar4;
        }
        bVar5 = uVar4 != 0;
        uVar4 = uVar4 - 1;
      } while (bVar5);
      uVar4 = 0xffffffffffffffff;
    }
  }
  return uVar4;
}


// Function: FUN_1400169f0

ulonglong FUN_1400169f0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  void *_Buf2;
  longlong lVar1;
  ulonglong _Size;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar4 = 0xffffffffffffffff;
  _Buf2 = (void *)*param_2;
  lVar1 = *param_1;
  _Size = *(ulonglong *)((longlong)_Buf2 + -0x18);
  uVar3 = *(ulonglong *)(lVar1 + -0x18);
  if (_Size <= uVar3) {
    uVar3 = uVar3 - _Size;
    uVar4 = param_3;
    if (uVar3 <= param_3) {
      uVar4 = uVar3;
    }
    if (_Size != 0) {
      do {
        iVar2 = memcmp((void *)(lVar1 + uVar4),_Buf2,_Size);
        if (iVar2 == 0) {
          return uVar4;
        }
        bVar5 = uVar4 != 0;
        uVar4 = uVar4 - 1;
      } while (bVar5);
      uVar4 = 0xffffffffffffffff;
    }
  }
  return uVar4;
}


// Function: FUN_140016a70

ulonglong FUN_140016a70(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  
  uVar2 = 0xffffffffffffffff;
  lVar1 = *(longlong *)(*param_1 + -0x18);
  if (lVar1 != 0) {
    uVar2 = lVar1 - 1;
    if (uVar2 <= param_3) {
      param_3 = uVar2;
    }
    do {
      uVar2 = param_3 - 1;
      if (*(char *)(*param_1 + 1 + uVar2) == param_2) {
        return param_3;
      }
      param_3 = uVar2;
    } while (uVar2 != 0xffffffffffffffff);
  }
  return uVar2;
}


// Function: FUN_140016ac0

longlong FUN_140016ac0(longlong *param_1)

{
  return *param_1 + -0x18;
}


// Function: FUN_140016ad0

undefined8 FUN_140016ad0(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140016ae0

undefined8 FUN_140016ae0(longlong *param_1)

{
  return *(undefined8 *)(*param_1 + -0x18);
}


// Function: FUN_140016af0

longlong * FUN_140016af0(longlong *param_1,longlong *param_2)

{
  *param_1 = *param_2 + *(longlong *)(*param_2 + -0x18);
  return param_1;
}


// Function: FUN_140016b00

undefined8 *
FUN_140016b00(undefined8 *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong *puVar3;
  ulonglong uVar4;
  
  lVar1 = *param_2;
  uVar2 = *(ulonglong *)(lVar1 + -0x18);
  if (param_3 <= uVar2) {
    uVar4 = uVar2 - param_3;
    if (param_4 < uVar2 - param_3) {
      uVar4 = param_4;
    }
    puVar3 = FUN_140018460((undefined1 *)(lVar1 + param_3),uVar4 + param_3 + lVar1);
    *param_1 = puVar3;
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400246ef,param_3,uVar2);
}


// Function: FUN_140016b70

longlong FUN_140016b70(longlong *param_1)

{
  return *param_1 + *(longlong *)(*param_1 + -0x18);
}


// Function: FUN_140016b80

ulonglong FUN_140016b80(undefined8 *param_1,char *param_2)

{
  void *_Buf1;
  int iVar1;
  size_t sVar2;
  undefined4 extraout_var;
  ulonglong uVar3;
  ulonglong uVar4;
  
  _Buf1 = (void *)*param_1;
  uVar4 = *(ulonglong *)((longlong)_Buf1 + -0x18);
  sVar2 = strlen(param_2);
  uVar3 = uVar4;
  if (sVar2 <= uVar4) {
    uVar3 = sVar2;
  }
  if (uVar3 != 0) {
    iVar1 = memcmp(_Buf1,param_2,uVar3);
    if (iVar1 != 0) {
      return CONCAT44(extraout_var,iVar1);
    }
  }
  uVar4 = uVar4 - sVar2;
  uVar3 = 0x7fffffff;
  if (((longlong)uVar4 < 0x80000000) && (uVar3 = 0x80000000, -0x80000001 < (longlong)uVar4)) {
    uVar3 = uVar4 & 0xffffffff;
  }
  return uVar3;
}


// Function: FUN_140016bf0

ulonglong FUN_140016bf0(undefined8 *param_1,undefined8 *param_2)

{
  int iVar1;
  undefined4 extraout_var;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong _Size;
  
  uVar3 = *(ulonglong *)((longlong)*param_1 + -0x18);
  uVar2 = *(ulonglong *)((longlong)*param_2 + -0x18);
  _Size = uVar3;
  if (uVar2 <= uVar3) {
    _Size = uVar2;
  }
  if (_Size != 0) {
    iVar1 = memcmp((void *)*param_1,(void *)*param_2,_Size);
    if (iVar1 != 0) {
      return CONCAT44(extraout_var,iVar1);
    }
  }
  uVar3 = uVar3 - uVar2;
  uVar2 = 0x7fffffff;
  if (((longlong)uVar3 < 0x80000000) && (uVar2 = 0x80000000, -0x80000001 < (longlong)uVar3)) {
    uVar2 = uVar3 & 0xffffffff;
  }
  return uVar2;
}


// Function: FUN_140016c50

ulonglong FUN_140016c50(longlong *param_1,ulonglong param_2,ulonglong param_3,char *param_4)

{
  longlong lVar1;
  int iVar2;
  size_t sVar3;
  undefined4 extraout_var;
  ulonglong uVar4;
  ulonglong uVar5;
  
  lVar1 = *param_1;
  uVar4 = *(ulonglong *)(lVar1 + -0x18);
  if (uVar4 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400245df,param_2,uVar4
                 );
  }
  uVar5 = uVar4 - param_2;
  if (param_3 < uVar4 - param_2) {
    uVar5 = param_3;
  }
  sVar3 = strlen(param_4);
  uVar4 = uVar5;
  if (sVar3 <= uVar5) {
    uVar4 = sVar3;
  }
  if (uVar4 != 0) {
    iVar2 = memcmp((void *)(lVar1 + param_2),param_4,uVar4);
    if (iVar2 != 0) {
      return CONCAT44(extraout_var,iVar2);
    }
  }
  uVar5 = uVar5 - sVar3;
  uVar4 = 0x7fffffff;
  if (((longlong)uVar5 < 0x80000000) && (uVar4 = 0x80000000, -0x80000001 < (longlong)uVar5)) {
    uVar4 = uVar5 & 0xffffffff;
  }
  return uVar4;
}


// Function: FUN_140016ed0

void FUN_140016ed0(longlong *param_1,ulonglong param_2,ulonglong param_3)

{
  if (param_2 <= *(ulonglong *)(*param_1 + -0x18)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",param_3,param_2,
                *(ulonglong *)(*param_1 + -0x18));
}


// Function: FUN_140016f20

undefined8 FUN_140016f20(longlong *param_1)

{
  return *(undefined8 *)(*param_1 + -0x10);
}


// Function: FUN_140016f30

undefined8 FUN_140016f30(void)

{
  return 0x3ffffffffffffff9;
}


// Function: FUN_140016f40

undefined8 FUN_140016f40(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140016f50

longlong FUN_140016f50(longlong *param_1,longlong param_2)

{
  return *param_1 + param_2;
}


// Function: FUN_140016f60

char * FUN_140016f60(void)

{
  return "std::bad_typeid";
}


// Function: FUN_140016f70

undefined8 FUN_140016f70(longlong param_1)

{
  return *(undefined8 *)(param_1 + 8);
}


// Function: FUN_140016f80

char * FUN_140016f80(void)

{
  return "std::bad_exception";
}


// Function: FUN_140016f90

undefined8 FUN_140016f90(longlong param_1)

{
  code *pcVar1;
  
  pcVar1 = *(code **)(param_1 + 8);
  if ((pcVar1 != FUN_14001b900) &&
     ((pcVar1 == FUN_14001b8a0 || pcVar1 == FUN_14001b930 || (pcVar1 == FUN_14001b850)))) {
    return DAT_140024880;
  }
  return 0;
}


// Function: FUN_140016fe0

char * FUN_140016fe0(void)

{
  return "std::bad_array_new_length";
}


// Function: FUN_140016ff0

longlong * FUN_140016ff0(longlong *param_1,longlong *param_2)

{
  int *piVar1;
  int iVar2;
  undefined1 *local_10;
  
  (**(code **)(*param_2 + 0x18))(&local_10);
  FUN_14001bce0(param_1,local_10,*(ulonglong *)(local_10 + -0x18));
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(local_10 + -8);
    *(int *)(local_10 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(local_10 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    return param_1;
  }
  free(local_10 + -0x18);
  return param_1;
}


// Function: FUN_140017090

bool FUN_140017090(ulonglong *param_1,ulonglong param_2)

{
  bool bVar1;
  
  bVar1 = true;
  if (*param_1 <= param_2) {
    bVar1 = *param_1 + param_1[1] < param_2;
  }
  return bVar1;
}


// Function: FUN_1400170b0

undefined8 FUN_1400170b0(longlong *param_1)

{
  return CONCAT71((int7)((ulonglong)(param_1 + 2) >> 8),param_1 + 2 == (longlong *)*param_1);
}


// Function: FUN_1400170c0

ulonglong FUN_1400170c0(longlong *param_1,char *param_2,ulonglong param_3)

{
  longlong lVar1;
  size_t _MaxCount;
  void *pvVar2;
  ulonglong uVar3;
  bool bVar4;
  
  _MaxCount = strlen(param_2);
  if ((param_1[1] != 0) && (_MaxCount != 0)) {
    uVar3 = param_1[1] - 1;
    lVar1 = *param_1;
    if (param_3 < uVar3) {
      uVar3 = param_3;
    }
    do {
      pvVar2 = memchr(param_2,(int)*(char *)(lVar1 + uVar3),_MaxCount);
      if (pvVar2 != (void *)0x0) {
        return uVar3;
      }
      bVar4 = uVar3 != 0;
      uVar3 = uVar3 - 1;
    } while (bVar4);
    return 0xffffffffffffffff;
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140017150

ulonglong FUN_140017150(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  longlong lVar1;
  void *pvVar2;
  ulonglong uVar3;
  bool bVar4;
  
  if ((param_1[1] != 0) && (param_4 != 0)) {
    uVar3 = param_1[1] - 1;
    lVar1 = *param_1;
    if (param_3 < uVar3) {
      uVar3 = param_3;
    }
    do {
      pvVar2 = memchr(param_2,(int)*(char *)(lVar1 + uVar3),param_4);
      if (pvVar2 != (void *)0x0) {
        return uVar3;
      }
      bVar4 = uVar3 != 0;
      uVar3 = uVar3 - 1;
    } while (bVar4);
    return 0xffffffffffffffff;
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400171d0

ulonglong FUN_1400171d0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  size_t _MaxCount;
  void *_Buf;
  longlong lVar1;
  void *pvVar2;
  ulonglong uVar3;
  bool bVar4;
  
  _MaxCount = param_2[1];
  if ((param_1[1] != 0) && (_MaxCount != 0)) {
    uVar3 = param_1[1] - 1;
    _Buf = (void *)*param_2;
    lVar1 = *param_1;
    if (param_3 < uVar3) {
      uVar3 = param_3;
    }
    do {
      pvVar2 = memchr(_Buf,(int)*(char *)(lVar1 + uVar3),_MaxCount);
      if (pvVar2 != (void *)0x0) {
        return uVar3;
      }
      bVar4 = uVar3 != 0;
      uVar3 = uVar3 - 1;
    } while (bVar4);
    return 0xffffffffffffffff;
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140017250

ulonglong FUN_140017250(longlong *param_1,char param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  uVar1 = 0xffffffffffffffff;
  if (param_1[1] != 0) {
    uVar1 = param_1[1] - 1;
    if (uVar1 <= param_3) {
      param_3 = uVar1;
    }
    do {
      uVar1 = param_3 - 1;
      if (param_2 == *(char *)(*param_1 + param_3)) {
        return param_3;
      }
      param_3 = uVar1;
    } while (uVar1 != 0xffffffffffffffff);
  }
  return uVar1;
}


// Function: FUN_1400172a0

longlong FUN_1400172a0(longlong param_1)

{
  return param_1 + 0x10;
}


// Function: FUN_1400172b0

ulonglong FUN_1400172b0(longlong *param_1,char *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  size_t _MaxCount;
  void *pvVar2;
  
  _MaxCount = strlen(param_2);
  if (_MaxCount != 0) {
    uVar1 = param_1[1];
    for (; param_3 < uVar1; param_3 = param_3 + 1) {
      pvVar2 = memchr(param_2,(int)*(char *)(*param_1 + param_3),_MaxCount);
      if (pvVar2 != (void *)0x0) {
        return param_3;
      }
    }
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140017330

ulonglong FUN_140017330(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  ulonglong uVar1;
  void *pvVar2;
  
  if (param_4 != 0) {
    uVar1 = param_1[1];
    for (; param_3 < uVar1; param_3 = param_3 + 1) {
      pvVar2 = memchr(param_2,(int)*(char *)(*param_1 + param_3),param_4);
      if (pvVar2 != (void *)0x0) {
        return param_3;
      }
    }
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400173a0

ulonglong FUN_1400173a0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  size_t _MaxCount;
  void *_Buf;
  ulonglong uVar1;
  void *pvVar2;
  
  _MaxCount = param_2[1];
  _Buf = (void *)*param_2;
  if (_MaxCount != 0) {
    uVar1 = param_1[1];
    for (; param_3 < uVar1; param_3 = param_3 + 1) {
      pvVar2 = memchr(_Buf,(int)*(char *)(*param_1 + param_3),_MaxCount);
      if (pvVar2 != (void *)0x0) {
        return param_3;
      }
    }
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140017410

longlong FUN_140017410(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  
  lVar3 = -1;
  if (param_3 < (ulonglong)param_1[1]) {
    lVar1 = *param_1;
    pvVar2 = memchr((void *)(lVar1 + param_3),(int)param_2,param_1[1] - param_3);
    if (pvVar2 != (void *)0x0) {
      lVar3 = (longlong)pvVar2 - lVar1;
    }
  }
  return lVar3;
}


// Function: FUN_140017460

undefined8 FUN_140017460(undefined8 param_1)

{
  return param_1;
}


// Function: FUN_140017470

void FUN_140017470(longlong param_1,longlong param_2,ulonglong param_3,char *param_4)

{
  ulonglong uVar1;
  
  uVar1 = (param_2 + 0x3fffffffffffffff) - *(longlong *)(param_1 + 8);
  if (param_3 <= uVar1) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80(param_4,(byte)uVar1);
}


// Function: FUN_1400174b0

ulonglong FUN_1400174b0(longlong *param_1,char *param_2,ulonglong param_3)

{
  longlong lVar1;
  size_t _MaxCount;
  void *pvVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar3 = 0xffffffffffffffff;
  if (param_1[1] != 0) {
    uVar4 = param_1[1] - 1;
    _MaxCount = strlen(param_2);
    uVar3 = param_3;
    if (uVar4 <= param_3) {
      uVar3 = uVar4;
    }
    if (_MaxCount != 0) {
      lVar1 = *param_1;
      do {
        pvVar2 = memchr(param_2,(int)*(char *)(lVar1 + uVar3),_MaxCount);
        if (pvVar2 == (void *)0x0) {
          return uVar3;
        }
        bVar5 = uVar3 != 0;
        uVar3 = uVar3 - 1;
      } while (bVar5);
    }
  }
  return uVar3;
}


// Function: FUN_140017530

ulonglong FUN_140017530(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  void *pvVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar4 = 0xffffffffffffffff;
  if (param_1[1] != 0) {
    uVar2 = param_1[1] - 1;
    uVar4 = param_3;
    if (uVar2 <= param_3) {
      uVar4 = uVar2;
    }
    if (param_4 != 0) {
      lVar1 = *param_1;
      do {
        pvVar3 = memchr(param_2,(int)*(char *)(lVar1 + uVar4),param_4);
        if (pvVar3 == (void *)0x0) {
          return uVar4;
        }
        bVar5 = uVar4 != 0;
        uVar4 = uVar4 - 1;
      } while (bVar5);
    }
  }
  return uVar4;
}


// Function: FUN_1400175a0

ulonglong FUN_1400175a0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  size_t _MaxCount;
  void *_Buf;
  longlong lVar1;
  ulonglong uVar2;
  void *pvVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar4 = 0xffffffffffffffff;
  if (param_1[1] != 0) {
    uVar2 = param_1[1] - 1;
    _MaxCount = param_2[1];
    uVar4 = param_3;
    if (uVar2 <= param_3) {
      uVar4 = uVar2;
    }
    if (_MaxCount != 0) {
      _Buf = (void *)*param_2;
      lVar1 = *param_1;
      do {
        pvVar3 = memchr(_Buf,(int)*(char *)(lVar1 + uVar4),_MaxCount);
        if (pvVar3 == (void *)0x0) {
          return uVar4;
        }
        bVar5 = uVar4 != 0;
        uVar4 = uVar4 - 1;
      } while (bVar5);
    }
  }
  return uVar4;
}


// Function: FUN_140017610

ulonglong FUN_140017610(longlong *param_1,char param_2,ulonglong param_3)

{
  ulonglong uVar1;
  bool bVar2;
  
  uVar1 = 0xffffffffffffffff;
  if (param_1[1] != 0) {
    uVar1 = param_1[1] - 1;
    if (uVar1 <= param_3) {
      param_3 = uVar1;
    }
    do {
      if (*(char *)(*param_1 + param_3) != param_2) {
        return param_3;
      }
      bVar2 = param_3 != 0;
      uVar1 = param_3 - 1;
      param_3 = uVar1;
    } while (bVar2);
  }
  return uVar1;
}


// Function: FUN_140017650

ulonglong FUN_140017650(longlong *param_1,char *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  size_t _MaxCount;
  void *pvVar3;
  
  _MaxCount = strlen(param_2);
  uVar1 = param_1[1];
  if (param_3 < uVar1) {
    lVar2 = *param_1;
    if (_MaxCount == 0) {
      return param_3;
    }
    do {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar2 + param_3),_MaxCount);
      if (pvVar3 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (param_3 != uVar1);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400176d0

ulonglong FUN_1400176d0(longlong *param_1,void *param_2,ulonglong param_3,size_t param_4)

{
  ulonglong uVar1;
  longlong lVar2;
  void *pvVar3;
  
  uVar1 = param_1[1];
  if (param_3 < uVar1) {
    lVar2 = *param_1;
    if (param_4 == 0) {
      return param_3;
    }
    do {
      pvVar3 = memchr(param_2,(int)*(char *)(lVar2 + param_3),param_4);
      if (pvVar3 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (param_3 != uVar1);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140017750

ulonglong FUN_140017750(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  size_t _MaxCount;
  longlong lVar2;
  void *_Buf;
  void *pvVar3;
  
  uVar1 = param_1[1];
  _MaxCount = param_2[1];
  if (param_3 < uVar1) {
    lVar2 = *param_1;
    if (_MaxCount == 0) {
      return param_3;
    }
    _Buf = (void *)*param_2;
    do {
      pvVar3 = memchr(_Buf,(int)*(char *)(lVar2 + param_3),_MaxCount);
      if (pvVar3 == (void *)0x0) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (param_3 != uVar1);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_1400177d0

ulonglong FUN_1400177d0(longlong *param_1,char param_2,ulonglong param_3)

{
  if (param_3 < (ulonglong)param_1[1]) {
    do {
      if (*(char *)(*param_1 + param_3) != param_2) {
        return param_3;
      }
      param_3 = param_3 + 1;
    } while (param_3 != param_1[1]);
  }
  return 0xffffffffffffffff;
}


// Function: FUN_140017810

longlong FUN_140017810(longlong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  if (param_2 < (ulonglong)param_1[1]) {
    return *param_1 + param_2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("basic_string::at: __n (which is %zu) >= this->size() (which is %zu)",param_2,
                param_1[1],param_4);
}


// Function: FUN_140017850

longlong FUN_140017850(longlong *param_1)

{
  return *param_1 + -1 + param_1[1];
}


// Function: FUN_140017860

longlong FUN_140017860(longlong *param_1)

{
  return *param_1 + param_1[1];
}


// Function: FUN_140017870

size_t FUN_140017870(longlong *param_1,undefined1 *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong _Size;
  
  uVar1 = param_1[1];
  if (uVar1 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x140024293,param_4,uVar1
                 );
  }
  _Size = uVar1 - param_4;
  if (param_3 < uVar1 - param_4) {
    _Size = param_3;
  }
  if (_Size != 0) {
    if (_Size == 1) {
      *param_2 = *(undefined1 *)(param_4 + *param_1);
      return 1;
    }
    memcpy(param_2,(undefined1 *)(param_4 + *param_1),_Size);
  }
  return _Size;
}


// Function: FUN_1400178f0

void FUN_1400178f0(longlong *param_1,char *param_2,ulonglong param_3)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140017920(param_1,param_2,param_3,sVar1);
  return;
}


// Function: FUN_140017920

ulonglong FUN_140017920(longlong *param_1,char *param_2,ulonglong param_3,ulonglong param_4)

{
  char cVar1;
  ulonglong uVar2;
  longlong lVar3;
  int iVar4;
  size_t _MaxCount;
  void *pvVar5;
  ulonglong uVar6;
  
  uVar2 = param_1[1];
  if (param_4 == 0) {
    uVar6 = 0xffffffffffffffff;
    if (param_3 <= uVar2) {
      uVar6 = param_3;
    }
  }
  else {
    uVar6 = 0xffffffffffffffff;
    if (param_3 < uVar2) {
      lVar3 = *param_1;
      pvVar5 = (void *)(lVar3 + param_3);
      if (param_4 <= uVar2 - param_3) {
        _MaxCount = (uVar2 - param_3) + (1 - param_4);
        if (_MaxCount != 0) {
          cVar1 = *param_2;
          while (pvVar5 = memchr(pvVar5,(int)cVar1,_MaxCount), pvVar5 != (void *)0x0) {
            iVar4 = memcmp(pvVar5,param_2,param_4);
            if (iVar4 == 0) {
              return (longlong)pvVar5 - lVar3;
            }
            pvVar5 = (void *)((longlong)pvVar5 + 1);
            uVar6 = (lVar3 + uVar2) - (longlong)pvVar5;
            if ((uVar6 < param_4) || (_MaxCount = uVar6 + (1 - param_4), _MaxCount == 0)) break;
          }
          uVar6 = 0xffffffffffffffff;
        }
      }
    }
  }
  return uVar6;
}


// Function: FUN_1400179f0

void FUN_1400179f0(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  FUN_140017920(param_1,(char *)*param_2,param_3,param_2[1]);
  return;
}


// Function: FUN_140017a00

longlong FUN_140017a00(longlong *param_1,char param_2,ulonglong param_3)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  
  lVar3 = -1;
  if (param_3 < (ulonglong)param_1[1]) {
    lVar1 = *param_1;
    pvVar2 = memchr((void *)(lVar1 + param_3),(int)param_2,param_1[1] - param_3);
    if (pvVar2 != (void *)0x0) {
      lVar3 = (longlong)pvVar2 - lVar1;
    }
  }
  return lVar3;
}


// Function: FUN_140017a50

undefined8 * FUN_140017a50(undefined8 *param_1,undefined8 *param_2)

{
  *param_1 = *param_2;
  return param_1;
}


// Function: FUN_140017a60

undefined8 FUN_140017a60(longlong param_1)

{
  return *(undefined8 *)(param_1 + 8);
}


// Function: FUN_140017a70

undefined8 FUN_140017a70(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140017a80

undefined8 FUN_140017a80(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140017a90

undefined8 * FUN_140017a90(undefined8 *param_1,undefined8 *param_2)

{
  *param_1 = *param_2;
  return param_1;
}


// Function: FUN_140017aa0

bool FUN_140017aa0(longlong param_1)

{
  return *(longlong *)(param_1 + 8) == 0;
}


// Function: FUN_140017ab0

undefined8 FUN_140017ab0(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140017ac0

void FUN_140017ac0(longlong *param_1,char *param_2,ulonglong param_3)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140017af0(param_1,param_2,param_3,sVar1);
  return;
}


// Function: FUN_140017af0

ulonglong FUN_140017af0(longlong *param_1,void *param_2,ulonglong param_3,ulonglong param_4)

{
  longlong lVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar4 = 0xffffffffffffffff;
  if (param_4 <= (ulonglong)param_1[1]) {
    uVar3 = param_1[1] - param_4;
    uVar4 = param_3;
    if (uVar3 <= param_3) {
      uVar4 = uVar3;
    }
    if (param_4 != 0) {
      lVar1 = *param_1;
      do {
        iVar2 = memcmp((void *)(lVar1 + uVar4),param_2,param_4);
        if (iVar2 == 0) {
          return uVar4;
        }
        bVar5 = uVar4 != 0;
        uVar4 = uVar4 - 1;
      } while (bVar5);
      uVar4 = 0xffffffffffffffff;
    }
  }
  return uVar4;
}


// Function: FUN_140017b70

ulonglong FUN_140017b70(longlong *param_1,undefined8 *param_2,ulonglong param_3)

{
  ulonglong _Size;
  void *_Buf2;
  longlong lVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  bool bVar5;
  
  uVar4 = 0xffffffffffffffff;
  _Size = param_2[1];
  if (_Size <= (ulonglong)param_1[1]) {
    uVar3 = param_1[1] - _Size;
    uVar4 = param_3;
    if (uVar3 <= param_3) {
      uVar4 = uVar3;
    }
    if (_Size != 0) {
      _Buf2 = (void *)*param_2;
      lVar1 = *param_1;
      do {
        iVar2 = memcmp((void *)(lVar1 + uVar4),_Buf2,_Size);
        if (iVar2 == 0) {
          return uVar4;
        }
        bVar5 = uVar4 != 0;
        uVar4 = uVar4 - 1;
      } while (bVar5);
      uVar4 = 0xffffffffffffffff;
    }
  }
  return uVar4;
}


// Function: FUN_140017c00

ulonglong FUN_140017c00(longlong *param_1,char param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  uVar1 = 0xffffffffffffffff;
  if (param_1[1] != 0) {
    uVar1 = param_1[1] - 1;
    if (uVar1 <= param_3) {
      param_3 = uVar1;
    }
    do {
      uVar1 = param_3 - 1;
      if (*(char *)(*param_1 + param_3) == param_2) {
        return param_3;
      }
      param_3 = uVar1;
    } while (uVar1 != 0xffffffffffffffff);
  }
  return uVar1;
}


// Function: FUN_140017c50

undefined8 FUN_140017c50(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_140017c60

undefined8 FUN_140017c60(longlong param_1)

{
  return *(undefined8 *)(param_1 + 8);
}


// Function: FUN_140017c70

void FUN_140017c70(longlong *param_1,longlong *param_2)

{
  *param_1 = *param_2 + param_2[1];
  return;
}


// Function: FUN_140017c80

longlong * FUN_140017c80(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    *param_1 = (longlong)(param_1 + 2);
    uVar2 = uVar1 - param_3;
    if (param_4 < uVar1 - param_3) {
      uVar2 = param_4;
    }
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),
                  (longlong)((undefined1 *)(*param_2 + param_3) + uVar2));
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002431a,param_3,uVar1);
}


// Function: FUN_140017cf0

ulonglong FUN_140017cf0(undefined8 *param_1,char *param_2)

{
  int iVar1;
  size_t sVar2;
  undefined4 extraout_var;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar4 = param_1[1];
  sVar2 = strlen(param_2);
  uVar3 = uVar4;
  if (sVar2 <= uVar4) {
    uVar3 = sVar2;
  }
  if (uVar3 != 0) {
    iVar1 = memcmp((void *)*param_1,param_2,uVar3);
    if (iVar1 != 0) {
      return CONCAT44(extraout_var,iVar1);
    }
  }
  uVar4 = uVar4 - sVar2;
  uVar3 = 0x7fffffff;
  if (((longlong)uVar4 < 0x80000000) && (uVar3 = 0x80000000, -0x80000001 < (longlong)uVar4)) {
    uVar3 = uVar4 & 0xffffffff;
  }
  return uVar3;
}


// Function: FUN_140017d60

ulonglong FUN_140017d60(undefined8 *param_1,undefined8 *param_2)

{
  int iVar1;
  undefined4 extraout_var;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong _Size;
  
  uVar3 = param_1[1];
  uVar2 = param_2[1];
  _Size = uVar3;
  if (uVar2 <= uVar3) {
    _Size = uVar2;
  }
  if (_Size != 0) {
    iVar1 = memcmp((void *)*param_1,(void *)*param_2,_Size);
    if (iVar1 != 0) {
      return CONCAT44(extraout_var,iVar1);
    }
  }
  uVar3 = uVar3 - uVar2;
  uVar2 = 0x7fffffff;
  if (((longlong)uVar3 < 0x80000000) && (uVar2 = 0x80000000, -0x80000001 < (longlong)uVar3)) {
    uVar2 = uVar3 & 0xffffffff;
  }
  return uVar2;
}


// Function: FUN_140017dc0

ulonglong FUN_140017dc0(longlong *param_1,ulonglong param_2,ulonglong param_3,char *param_4)

{
  int iVar1;
  size_t sVar2;
  undefined4 extraout_var;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar3 = param_1[1];
  if (uVar3 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242a6,param_2,uVar3
                 );
  }
  uVar4 = uVar3 - param_2;
  if (param_3 < uVar3 - param_2) {
    uVar4 = param_3;
  }
  sVar2 = strlen(param_4);
  uVar3 = uVar4;
  if (sVar2 <= uVar4) {
    uVar3 = sVar2;
  }
  if (uVar3 != 0) {
    iVar1 = memcmp((void *)(param_2 + *param_1),param_4,uVar3);
    if (iVar1 != 0) {
      return CONCAT44(extraout_var,iVar1);
    }
  }
  uVar4 = uVar4 - sVar2;
  uVar3 = 0x7fffffff;
  if (((longlong)uVar4 < 0x80000000) && (uVar3 = 0x80000000, -0x80000001 < (longlong)uVar4)) {
    uVar3 = uVar4 & 0xffffffff;
  }
  return uVar3;
}


// Function: FUN_140018040

void FUN_140018040(longlong param_1,ulonglong param_2,ulonglong param_3)

{
  if (param_2 <= *(ulonglong *)(param_1 + 8)) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",param_3,param_2,
                *(ulonglong *)(param_1 + 8));
}


// Function: FUN_140018080

longlong FUN_140018080(longlong *param_1)

{
  if ((longlong *)*param_1 != param_1 + 2) {
    return param_1[2];
  }
  return 0xf;
}


// Function: FUN_1400180a0

undefined8 FUN_1400180a0(void)

{
  return 0x3fffffffffffffff;
}


// Function: FUN_1400180b0

longlong FUN_1400180b0(longlong *param_1,longlong param_2)

{
  return *param_1 + param_2;
}


// Function: FUN_1400180c0

char * FUN_1400180c0(void)

{
  return "std::bad_cast";
}


// Function: FUN_1400180d0

char * FUN_1400180d0(void)

{
  return "std::bad_alloc";
}


// Function: FUN_1400180e0

char * FUN_1400180e0(void)

{
  return "std::exception";
}


// Function: FUN_1400180f0

undefined8 FUN_1400180f0(longlong param_1,longlong param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined4 extraout_var;
  
  uVar2 = 1;
  if (param_1 != param_2) {
    uVar2 = 0;
    if (**(char **)(param_1 + 8) != '*') {
      iVar1 = strcmp(*(char **)(param_1 + 8),
                     *(char **)(param_2 + 8) + (**(char **)(param_2 + 8) == '*'));
      uVar2 = CONCAT71((int7)(CONCAT44(extraout_var,iVar1) >> 8),iVar1 == 0);
    }
  }
  return uVar2;
}


// Function: FUN_140018130

undefined8 FUN_140018130(void)

{
  return 0;
}


// Function: FUN_140018140

undefined8 FUN_140018140(void)

{
  return 0;
}


// Function: FUN_140018150

undefined8 FUN_140018150(longlong param_1,longlong param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined4 extraout_var;
  
  uVar2 = 1;
  if (param_2 != param_1) {
    uVar2 = 0;
    if (**(char **)(param_1 + 8) != '*') {
      iVar1 = strcmp(*(char **)(param_1 + 8),
                     *(char **)(param_2 + 8) + (**(char **)(param_2 + 8) == '*'));
      uVar2 = CONCAT71((int7)(CONCAT44(extraout_var,iVar1) >> 8),iVar1 == 0);
    }
  }
  return uVar2;
}


// Function: FUN_140018190

ulonglong FUN_140018190(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = 0x7fffffff;
  uVar2 = param_1 - param_2;
  if (((longlong)uVar2 < 0x80000000) && (uVar1 = 0x80000000, -0x80000001 < (longlong)uVar2)) {
    uVar1 = uVar2 & 0xffffffff;
  }
  return uVar1;
}


// Function: FUN_1400181c0

void FUN_1400181c0(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_1400181d0

void FUN_1400181d0(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_1400181e0

void FUN_1400181e0(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if (*(longlong *)(lVar1 + -0x18) == 0) {
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_14001820e;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_1;
    goto LAB_14001820e;
  }
  FUN_14001a130(param_1,0,0,0);
  lVar1 = *param_1;
LAB_14001820e:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  return;
}


// Function: FUN_140018250

ulonglong * FUN_140018250(ulonglong param_1,char param_2)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  puVar1 = (ulonglong *)FUN_140018930(param_1,0);
  _Dst = puVar1 + 3;
  if (param_1 != 0) {
    if (param_1 == 1) {
      *(char *)(puVar1 + 3) = param_2;
    }
    else {
      _Dst = memset(_Dst,(int)param_2,param_1);
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_1;
  *(undefined1 *)((longlong)puVar1 + param_1 + 0x18) = 0;
  return _Dst;
}


// Function: FUN_1400182b0

ulonglong * FUN_1400182b0(undefined1 *param_1,longlong param_2)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  
  _Size = param_2 - (longlong)param_1;
  puVar1 = (ulonglong *)FUN_140018930(_Size,0);
  _Dst = puVar1 + 3;
  if (_Size == 1) {
    *(undefined1 *)(puVar1 + 3) = *param_1;
  }
  else if (_Size != 0) {
    _Dst = memcpy(_Dst,param_1,_Size);
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)((longlong)puVar1 + _Size + 0x18) = 0;
  return _Dst;
}


// Function: FUN_140018320

ulonglong * FUN_140018320(undefined1 *param_1,longlong param_2)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  ulonglong *puVar2;
  
  if (param_1 == (undefined1 *)0x0) {
    if (param_2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021c90("basic_string::_S_construct null not valid",(byte)param_2);
    }
    _Size = 0;
    puVar1 = (ulonglong *)FUN_140018930(0,0);
    _Dst = puVar1 + 3;
    puVar2 = _Dst;
  }
  else {
    _Size = param_2 - (longlong)param_1;
    puVar1 = (ulonglong *)FUN_140018930(_Size,0);
    _Dst = puVar1 + 3;
    if (_Size == 1) {
      *(undefined1 *)(puVar1 + 3) = *param_1;
      puVar2 = (ulonglong *)((longlong)puVar1 + 0x19);
    }
    else {
      puVar2 = (ulonglong *)((longlong)puVar1 + _Size + 0x18);
      if (_Size != 0) {
        _Dst = memcpy(_Dst,param_1,_Size);
      }
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)puVar2 = 0;
  return _Dst;
}


// Function: FUN_1400183c0

size_t * FUN_1400183c0(undefined1 *param_1,longlong param_2)

{
  ulonglong *puVar1;
  size_t *_Dst;
  ulonglong _Size;
  size_t *psVar2;
  
  if (param_1 == (undefined1 *)0x0) {
    if (param_2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021c90("basic_string::_S_construct null not valid",(byte)param_2);
    }
    _Size = 0;
    puVar1 = (ulonglong *)FUN_140018930(0,0);
    _Dst = puVar1 + 3;
    psVar2 = _Dst;
  }
  else {
    _Size = param_2 - (longlong)param_1;
    puVar1 = (ulonglong *)FUN_140018930(_Size,0);
    _Dst = puVar1 + 3;
    if (_Size == 1) {
      *(undefined1 *)(puVar1 + 3) = *param_1;
      psVar2 = (size_t *)((longlong)puVar1 + 0x19);
    }
    else {
      psVar2 = (size_t *)((longlong)puVar1 + _Size + 0x18);
      if (_Size != 0) {
        _Dst = memcpy(_Dst,param_1,_Size);
      }
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)psVar2 = 0;
  return _Dst;
}


// Function: FUN_140018460

ulonglong * FUN_140018460(undefined1 *param_1,longlong param_2)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  ulonglong *puVar2;
  
  if (param_1 == (undefined1 *)0x0) {
    if (param_2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021c90("basic_string::_S_construct null not valid",(byte)param_2);
    }
    _Size = 0;
    puVar1 = (ulonglong *)FUN_140018930(0,0);
    _Dst = puVar1 + 3;
    puVar2 = _Dst;
  }
  else {
    _Size = param_2 - (longlong)param_1;
    puVar1 = (ulonglong *)FUN_140018930(_Size,0);
    _Dst = puVar1 + 3;
    if (_Size == 1) {
      *(undefined1 *)(puVar1 + 3) = *param_1;
      puVar2 = (ulonglong *)((longlong)puVar1 + 0x19);
    }
    else {
      puVar2 = (ulonglong *)((longlong)puVar1 + _Size + 0x18);
      if (_Size != 0) {
        _Dst = memcpy(_Dst,param_1,_Size);
      }
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)puVar2 = 0;
  return _Dst;
}


// Function: FUN_140018510

void FUN_140018510(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_140018530

void FUN_140018530(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_140018550

void FUN_140018550(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_140018570

void FUN_140018570(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_140018590

void FUN_140018590(longlong *param_1)

{
  FUN_140019f40(param_1);
  return;
}


// Function: FUN_1400185a0

longlong *
FUN_1400185a0(longlong *param_1,size_t param_2,longlong param_3,ulonglong param_4,char param_5)

{
  if ((ulonglong)((param_3 + 0x3ffffffffffffff9) - *(longlong *)(*param_1 + -0x18)) < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::_M_replace_aux",(byte)*param_1);
  }
  FUN_14001a130(param_1,param_2,param_3,param_4);
  if (param_4 != 0) {
    if (param_4 == 1) {
      *(char *)(param_2 + *param_1) = param_5;
      return param_1;
    }
    memset((char *)(param_2 + *param_1),(int)param_5,param_4);
  }
  return param_1;
}


// Function: FUN_140018620

longlong *
FUN_140018620(longlong *param_1,size_t param_2,longlong param_3,undefined1 *param_4,size_t param_5)

{
  FUN_14001a130(param_1,param_2,param_3,param_5);
  if (param_5 != 0) {
    if (param_5 == 1) {
      *(undefined1 *)(param_2 + *param_1) = *param_4;
      return param_1;
    }
    memcpy((undefined1 *)(param_2 + *param_1),param_4,param_5);
  }
  return param_1;
}


// Function: FUN_140018690

ulonglong * FUN_140018690(ulonglong param_1,char param_2)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  puVar1 = (ulonglong *)FUN_140018930(param_1,0);
  _Dst = puVar1 + 3;
  if (param_1 != 0) {
    if (param_1 == 1) {
      *(char *)(puVar1 + 3) = param_2;
    }
    else {
      _Dst = memset(_Dst,(int)param_2,param_1);
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_1;
  *(undefined1 *)((longlong)puVar1 + param_1 + 0x18) = 0;
  return _Dst;
}


// Function: FUN_1400186f0

longlong FUN_1400186f0(longlong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if (param_2 < *(ulonglong *)(lVar1 + -0x18)) {
    if (-1 < *(int *)(lVar1 + -8)) {
      FUN_1400181e0(param_1);
      lVar1 = *param_1;
    }
    return lVar1 + param_2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("basic_string::at: __n (which is %zu) >= this->size() (which is %zu)",param_2,
                *(ulonglong *)(lVar1 + -0x18),param_4);
}


// Function: FUN_140018730

longlong FUN_140018730(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  lVar2 = *(longlong *)(lVar1 + -0x18);
  if ((*(int *)(lVar1 + -8) < 0) || (lVar2 == 0)) {
    return lVar1 + lVar2;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_14001876d;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_1;
    lVar2 = *(longlong *)(lVar1 + -0x18);
    goto LAB_14001876d;
  }
  FUN_14001a130(param_1,0,0,0);
  lVar1 = *param_1;
  lVar2 = *(longlong *)(lVar1 + -0x18);
LAB_14001876d:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  return lVar1 + lVar2;
}


// Function: FUN_140018800

longlong FUN_140018800(longlong param_1)

{
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + 1;
    return param_1 + 0x18;
  }
  LOCK();
  *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + 1;
  UNLOCK();
  return param_1 + 0x18;
}


// Function: FUN_140018830

longlong FUN_140018830(longlong param_1)

{
  return param_1 + 0x18;
}


// Function: FUN_140018840

undefined * FUN_140018840(void)

{
  return &DAT_140023240;
}


// Function: FUN_140018850

void FUN_140018850(longlong param_1)

{
  *(undefined4 *)(param_1 + 0x10) = 0xffffffff;
  return;
}


// Function: FUN_140018860

void FUN_140018860(longlong param_1)

{
  *(undefined4 *)(param_1 + 0x10) = 0;
  return;
}


// Function: FUN_140018870

void FUN_140018870(longlong *param_1,longlong param_2)

{
  *(undefined4 *)(param_1 + 2) = 0;
  *param_1 = param_2;
  *(undefined1 *)((longlong)param_1 + param_2 + 0x18) = 0;
  return;
}


// Function: FUN_140018880

size_t * FUN_140018880(size_t *param_1,undefined8 param_2)

{
  size_t *psVar1;
  
  if ((int)param_1[2] < 0) {
    psVar1 = FUN_1400188c0(param_1,param_2,0);
    return psVar1;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(param_1 + 2) = (int)param_1[2] + 1;
    return param_1 + 3;
  }
  LOCK();
  *(int *)(param_1 + 2) = (int)param_1[2] + 1;
  UNLOCK();
  return param_1 + 3;
}


// Function: FUN_1400188c0

size_t * FUN_1400188c0(size_t *param_1,undefined8 param_2,longlong param_3)

{
  size_t _Size;
  size_t *psVar1;
  size_t *_Dst;
  size_t sVar2;
  
  psVar1 = (size_t *)FUN_140018930(*param_1 + param_3,param_1[1]);
  _Size = *param_1;
  _Dst = psVar1 + 3;
  sVar2 = 0;
  if (_Size != 0) {
    if (_Size == 1) {
      *(char *)(psVar1 + 3) = (char)param_1[3];
      sVar2 = *param_1;
    }
    else {
      _Dst = memcpy(_Dst,param_1 + 3,_Size);
      sVar2 = *param_1;
    }
  }
  *(undefined4 *)(psVar1 + 2) = 0;
  *psVar1 = sVar2;
  *(undefined1 *)((longlong)psVar1 + sVar2 + 0x18) = 0;
  return _Dst;
}


// Function: FUN_140018930

void FUN_140018930(ulonglong param_1,ulonglong param_2)

{
  longlong lVar1;
  
  if (param_1 < 0x3ffffffffffffffa) {
    if (param_2 < param_1) {
      if (param_1 < param_2 * 2) {
        param_1 = param_2 * 2;
      }
      if (((0x1000 < param_1 + 0x39) && (param_2 < param_1)) &&
         (param_1 = (param_1 + 0x1000) - (ulonglong)((uint)(param_1 + 0x39) & 0xfff),
         0x3ffffffffffffff9 < param_1)) {
        param_1 = 0x3ffffffffffffff9;
      }
    }
    lVar1 = FUN_1400210d0(param_1 + 0x19,param_2);
    *(ulonglong *)(lVar1 + 8) = param_1;
    *(undefined4 *)(lVar1 + 0x10) = 0;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80("basic_string::_S_create",(byte)param_2);
}


// Function: FUN_140018a30

void FUN_140018a30(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  
  lVar1 = *param_2;
  if ((*(int *)(lVar1 + -8) < 0) || (*(longlong *)(lVar1 + -0x18) == 0)) {
    *param_1 = lVar1;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_140018a6c;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_2;
    goto LAB_140018a6c;
  }
  FUN_14001a130(param_2,0,0,0);
  lVar1 = *param_2;
LAB_140018a6c:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  *param_1 = lVar1;
  return;
}


// Function: FUN_140018ab0

void FUN_140018ab0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  if (*(int *)(lVar1 + -8) < 0) {
    *(undefined4 *)(lVar1 + -8) = 0;
  }
  lVar2 = *param_2;
  if (*(int *)(lVar2 + -8) < 0) {
    *(undefined4 *)(lVar2 + -8) = 0;
  }
  *param_1 = lVar2;
  *param_2 = lVar1;
  return;
}


// Function: FUN_140018ae0

void FUN_140018ae0(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if ((*(int *)(lVar1 + -8) < 0) || (*(longlong *)(lVar1 + -0x18) == 0)) {
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_140018b15;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_1;
    goto LAB_140018b15;
  }
  FUN_14001a130(param_1,0,0,0);
  lVar1 = *param_1;
LAB_140018b15:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  return;
}


// Function: FUN_140018b60

void FUN_140018b60(longlong *param_1)

{
  FUN_14001a130(param_1,0,*(longlong *)(*param_1 + -0x18),0);
  return;
}


// Function: FUN_140018b80

longlong FUN_140018b80(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  FUN_14001a130(param_1,param_2 - lVar1,1,0);
  lVar2 = *param_1;
  *(undefined4 *)(lVar2 + -8) = 0xffffffff;
  return lVar2 + (param_2 - lVar1);
}


// Function: FUN_140018bc0

longlong FUN_140018bc0(longlong *param_1,longlong param_2,longlong param_3)

{
  longlong lVar1;
  longlong lVar2;
  
  if (param_3 - param_2 == 0) {
    return param_2;
  }
  lVar1 = *param_1;
  FUN_14001a130(param_1,param_2 - lVar1,param_3 - param_2,0);
  lVar2 = *param_1;
  *(undefined4 *)(lVar2 + -8) = 0xffffffff;
  return lVar2 + (param_2 - lVar1);
}


// Function: FUN_140018c10

longlong * FUN_140018c10(longlong *param_1,ulonglong param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (uVar1 - param_2 <= param_3) {
    param_3 = uVar1 - param_2;
  }
  if (param_2 <= uVar1) {
    FUN_14001a130(param_1,param_2,param_3,0);
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002460d,param_2,uVar1);
}


// Function: FUN_140018c60

void FUN_140018c60(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if ((*(int *)(lVar1 + -8) < 0) || (*(longlong *)(lVar1 + -0x18) == 0)) {
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_140018c95;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_1;
    goto LAB_140018c95;
  }
  FUN_14001a130(param_1,0,0,0);
  lVar1 = *param_1;
LAB_140018c95:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  return;
}


// Function: FUN_140018ce0

void FUN_140018ce0(longlong *param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140018d10(param_1,param_2,sVar1);
  return;
}


// Function: FUN_140018d10

longlong * FUN_140018d10(longlong *param_1,undefined1 *param_2,ulonglong param_3)

{
  int *piVar1;
  ulonglong uVar2;
  undefined1 *puVar3;
  longlong lVar4;
  
  if (param_3 == 0) {
    return param_1;
  }
  puVar3 = (undefined1 *)*param_1;
  lVar4 = *(longlong *)(puVar3 + -0x18);
  if (0x3ffffffffffffff9U - lVar4 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::append",(byte)(0x3ffffffffffffff9U - lVar4));
  }
  uVar2 = param_3 + lVar4;
  if (*(ulonglong *)(puVar3 + -0x10) < uVar2) {
LAB_140018d51:
    if ((param_2 < puVar3) || (puVar3 + *(longlong *)(puVar3 + -0x18) < param_2)) {
      FUN_14001a020(param_1,uVar2);
      puVar3 = (undefined1 *)*param_1;
      lVar4 = *(longlong *)(puVar3 + -0x18);
LAB_140018d74:
      puVar3 = puVar3 + lVar4;
      goto joined_r0x000140018dcf;
    }
    lVar4 = (longlong)param_2 - (longlong)puVar3;
    FUN_14001a020(param_1,uVar2);
    puVar3 = (undefined1 *)*param_1;
    param_2 = puVar3 + lVar4;
  }
  else {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (0 < *(int *)(puVar3 + -8)) goto LAB_140018d51;
      goto LAB_140018d74;
    }
    piVar1 = (int *)(puVar3 + -8);
    puVar3 = (undefined1 *)*param_1;
    if (0 < *piVar1) goto LAB_140018d51;
  }
  puVar3 = puVar3 + *(longlong *)(puVar3 + -0x18);
joined_r0x000140018dcf:
  if (param_3 == 1) {
    *puVar3 = *param_2;
  }
  else {
    memcpy(puVar3,param_2,param_3);
  }
  lVar4 = *param_1;
  *(undefined4 *)(lVar4 + -8) = 0;
  *(ulonglong *)(lVar4 + -0x18) = uVar2;
  *(undefined1 *)(lVar4 + uVar2) = 0;
  return param_1;
}


// Function: FUN_140018e20

longlong * FUN_140018e20(longlong *param_1,undefined8 *param_2)

{
  ulonglong uVar1;
  size_t _Size;
  longlong lVar2;
  longlong lVar3;
  undefined1 *_Src;
  
  _Src = (undefined1 *)*param_2;
  _Size = *(size_t *)(_Src + -0x18);
  if (_Size == 0) {
    return param_1;
  }
  lVar3 = *param_1;
  lVar2 = *(longlong *)(lVar3 + -0x18);
  uVar1 = lVar2 + _Size;
  if (uVar1 <= *(ulonglong *)(lVar3 + -0x10)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar3 + -8) < 1) goto LAB_140018e60;
    }
    else if (*(int *)(lVar3 + -8) < 1) {
      lVar3 = *param_1;
      _Src = (undefined1 *)*param_2;
      lVar2 = *(longlong *)(lVar3 + -0x18);
      goto LAB_140018e60;
    }
  }
  FUN_14001a020(param_1,uVar1);
  lVar3 = *param_1;
  _Src = (undefined1 *)*param_2;
  lVar2 = *(longlong *)(lVar3 + -0x18);
LAB_140018e60:
  if (_Size == 1) {
    *(undefined1 *)(lVar3 + lVar2) = *_Src;
  }
  else {
    memcpy((undefined1 *)(lVar3 + lVar2),_Src,_Size);
  }
  lVar3 = *param_1;
  *(undefined4 *)(lVar3 + -8) = 0;
  *(ulonglong *)(lVar3 + -0x18) = uVar1;
  *(undefined1 *)(lVar3 + uVar1) = 0;
  return param_1;
}


// Function: FUN_140018ed0

longlong * FUN_140018ed0(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong _Size;
  
  lVar4 = *param_2;
  uVar1 = *(ulonglong *)(lVar4 + -0x18);
  if (uVar1 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400246aa,param_3,uVar1
                 );
  }
  _Size = uVar1 - param_3;
  if (param_4 < uVar1 - param_3) {
    _Size = param_4;
  }
  if (_Size == 0) {
    return param_1;
  }
  lVar3 = *param_1;
  lVar2 = *(longlong *)(lVar3 + -0x18);
  uVar1 = lVar2 + _Size;
  if (uVar1 <= *(ulonglong *)(lVar3 + -0x10)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar3 + -8) < 1) goto LAB_140018f41;
    }
    else if (*(int *)(lVar3 + -8) < 1) {
      lVar3 = *param_1;
      lVar4 = *param_2;
      lVar2 = *(longlong *)(lVar3 + -0x18);
      goto LAB_140018f41;
    }
  }
  FUN_14001a020(param_1,uVar1);
  lVar3 = *param_1;
  lVar4 = *param_2;
  lVar2 = *(longlong *)(lVar3 + -0x18);
LAB_140018f41:
  if (_Size == 1) {
    *(undefined1 *)(lVar3 + lVar2) = *(undefined1 *)(lVar4 + param_3);
  }
  else {
    memcpy((undefined1 *)(lVar3 + lVar2),(undefined1 *)(lVar4 + param_3),_Size);
  }
  lVar4 = *param_1;
  *(undefined4 *)(lVar4 + -8) = 0;
  *(ulonglong *)(lVar4 + -0x18) = uVar1;
  *(undefined1 *)(lVar4 + uVar1) = 0;
  return param_1;
}


// Function: FUN_140018fd0

longlong * FUN_140018fd0(longlong *param_1,ulonglong param_2,char param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  
  if (param_2 == 0) {
    return param_1;
  }
  lVar3 = *param_1;
  lVar2 = *(longlong *)(lVar3 + -0x18);
  if (0x3ffffffffffffff9U - lVar2 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::append",(byte)(0x3ffffffffffffff9U - lVar2));
  }
  uVar1 = param_2 + lVar2;
  if (uVar1 <= *(ulonglong *)(lVar3 + -0x10)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar3 + -8) < 1) goto LAB_140019035;
    }
    else if (*(int *)(lVar3 + -8) < 1) {
      lVar3 = *param_1;
      lVar2 = *(longlong *)(lVar3 + -0x18);
      goto LAB_140019035;
    }
  }
  FUN_14001a020(param_1,uVar1);
  lVar3 = *param_1;
  lVar2 = *(longlong *)(lVar3 + -0x18);
LAB_140019035:
  if (param_2 == 1) {
    *(char *)(lVar3 + lVar2) = param_3;
  }
  else {
    memset((char *)(lVar3 + lVar2),(int)param_3,param_2);
  }
  lVar3 = *param_1;
  *(undefined4 *)(lVar3 + -8) = 0;
  *(ulonglong *)(lVar3 + -0x18) = uVar1;
  *(undefined1 *)(lVar3 + uVar1) = 0;
  return param_1;
}


// Function: FUN_1400190e0

void FUN_1400190e0(longlong *param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140019110(param_1,param_2,sVar1);
  return;
}


// Function: FUN_140019110

longlong * FUN_140019110(longlong *param_1,undefined1 *param_2,ulonglong param_3)

{
  undefined1 *_Dst;
  longlong lVar1;
  
  _Dst = (undefined1 *)*param_1;
  lVar1 = *(longlong *)(_Dst + -0x18);
  if (0x3ffffffffffffff9 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::assign",(byte)param_2);
  }
  if ((param_2 < _Dst) || (_Dst + lVar1 < param_2)) {
LAB_1400191c8:
    FUN_14001a130(param_1,0,lVar1,param_3);
    if (param_3 == 0) {
      return param_1;
    }
    if (param_3 == 1) {
      *(undefined1 *)*param_1 = *param_2;
      return param_1;
    }
    memcpy((undefined1 *)*param_1,param_2,param_3);
    return param_1;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (0 < *(int *)(_Dst + -8)) goto LAB_1400191c8;
  }
  else {
    if (0 < *(int *)(_Dst + -8)) {
      lVar1 = *(longlong *)(*param_1 + -0x18);
      goto LAB_1400191c8;
    }
    _Dst = (undefined1 *)*param_1;
  }
  if ((ulonglong)((longlong)param_2 - (longlong)_Dst) < param_3) {
    if (param_2 == _Dst) goto LAB_140019190;
    if (param_3 != 1) {
      memmove(_Dst,param_2,param_3);
      _Dst = (undefined1 *)*param_1;
      goto LAB_140019190;
    }
  }
  else if (param_3 != 1) {
    if (param_3 != 0) {
      memcpy(_Dst,param_2,param_3);
      _Dst = (undefined1 *)*param_1;
    }
    goto LAB_140019190;
  }
  *_Dst = *param_2;
  _Dst = (undefined1 *)*param_1;
LAB_140019190:
  *(undefined4 *)(_Dst + -8) = 0;
  *(ulonglong *)(_Dst + -0x18) = param_3;
  _Dst[param_3] = 0;
  return param_1;
}


// Function: FUN_140019260

longlong * FUN_140019260(longlong *param_1,longlong *param_2)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  undefined *puVar4;
  size_t *psVar5;
  undefined1 local_19 [9];
  
  puVar4 = PTR_DAT_140026b10;
  psVar5 = (size_t *)*param_2;
  if ((size_t *)*param_1 != psVar5) {
    if ((int)psVar5[-1] < 0) {
      psVar5 = FUN_1400188c0(psVar5 + -3,local_19,0);
      lVar3 = *param_1;
      iVar2 = *(int *)PTR_DAT_140026b10;
    }
    else {
      if (*(int *)PTR_DAT_140026b10 == 0) {
        *(int *)(psVar5 + -1) = (int)psVar5[-1] + 1;
      }
      else {
        LOCK();
        *(int *)(psVar5 + -1) = (int)psVar5[-1] + 1;
        UNLOCK();
      }
      iVar2 = *(int *)puVar4;
      lVar3 = *param_1;
    }
    if (iVar2 == 0) {
      iVar2 = *(int *)(lVar3 + -8);
      *(int *)(lVar3 + -8) = iVar2 + -1;
    }
    else {
      LOCK();
      piVar1 = (int *)(lVar3 + -8);
      iVar2 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
    }
    if (iVar2 < 1) {
      free((void *)(lVar3 + -0x18));
    }
    *param_1 = (longlong)psVar5;
    return param_1;
  }
  return param_1;
}


// Function: FUN_140019300

void FUN_140019300(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = *(ulonglong *)(*param_2 + -0x18);
  uVar2 = uVar1 - param_3;
  if (param_4 < uVar1 - param_3) {
    uVar2 = param_4;
  }
  if (param_3 <= uVar1) {
    FUN_140019110(param_1,(undefined1 *)(*param_2 + param_3),uVar2);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x140024654,param_3,uVar1);
}


// Function: FUN_140019360

longlong * FUN_140019360(longlong *param_1,ulonglong param_2,char param_3)

{
  if (0x3ffffffffffffff9 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::_M_replace_aux",(byte)param_2);
  }
  FUN_14001a130(param_1,0,*(longlong *)(*param_1 + -0x18),param_2);
  if (param_2 != 0) {
    if (param_2 == 1) {
      *(char *)*param_1 = param_3;
      return param_1;
    }
    memset((char *)*param_1,(int)param_3,param_2);
  }
  return param_1;
}


// Function: FUN_1400193f0

longlong FUN_1400193f0(longlong *param_1,longlong param_2,undefined1 param_3)

{
  longlong lVar1;
  size_t sVar2;
  
  sVar2 = param_2 - *param_1;
  if (*(longlong *)(*param_1 + -0x18) != 0x3ffffffffffffff9) {
    FUN_14001a130(param_1,sVar2,0,1);
    *(undefined1 *)(*param_1 + sVar2) = param_3;
    lVar1 = *param_1;
    *(undefined4 *)(lVar1 + -8) = 0xffffffff;
    return lVar1 + sVar2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80("basic_string::_M_replace_aux",0xf9);
}


// Function: FUN_140019510

longlong * FUN_140019510(longlong *param_1,ulonglong param_2,undefined1 *param_3,ulonglong param_4)

{
  undefined1 *_Src;
  ulonglong uVar1;
  undefined1 *_Dst;
  undefined1 *puVar2;
  undefined1 *_Src_00;
  size_t sVar3;
  
  puVar2 = (undefined1 *)*param_1;
  uVar1 = *(ulonglong *)(puVar2 + -0x18);
  if (uVar1 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x140024669,param_2,uVar1
                 );
  }
  if (0x3ffffffffffffff9 - uVar1 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::insert",(byte)puVar2);
  }
  if ((puVar2 <= param_3) && (param_3 <= puVar2 + uVar1)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(puVar2 + -8) < 1) {
LAB_1400195ba:
        FUN_14001a130(param_1,param_2,0,param_4);
        _Src_00 = (undefined1 *)(*param_1 + ((longlong)param_3 - (longlong)puVar2));
        _Dst = (undefined1 *)(*param_1 + param_2);
        _Src = _Src_00 + param_4;
        if (_Dst < _Src) {
          if (_Dst <= _Src_00) {
            if (param_4 == 1) {
              *_Dst = *_Src;
              return param_1;
            }
            if (param_4 == 0) {
              return param_1;
            }
            memcpy(_Dst,_Src,param_4);
            return param_1;
          }
          sVar3 = param_2 - ((longlong)param_3 - (longlong)puVar2);
          if (sVar3 == 1) {
            *_Dst = *_Src_00;
          }
          else {
            _Dst = memcpy(_Dst,_Src_00,sVar3);
          }
          _Src_00 = _Dst + param_4;
          _Dst = _Dst + sVar3;
          sVar3 = param_4 - sVar3;
          if (sVar3 != 1) {
            if (sVar3 == 0) {
              return param_1;
            }
            memcpy(_Dst,_Src_00,sVar3);
            return param_1;
          }
        }
        else if (param_4 != 1) {
          if (param_4 == 0) {
            return param_1;
          }
          memcpy(_Dst,_Src_00,param_4);
          return param_1;
        }
        *_Dst = *_Src_00;
        return param_1;
      }
    }
    else if (*(int *)(puVar2 + -8) < 1) {
      puVar2 = (undefined1 *)*param_1;
      goto LAB_1400195ba;
    }
  }
  FUN_14001a130(param_1,param_2,0,param_4);
  if (param_4 != 0) {
    if (param_4 == 1) {
      *(undefined1 *)(param_2 + *param_1) = *param_3;
      return param_1;
    }
    memcpy((undefined1 *)(param_2 + *param_1),param_3,param_4);
  }
  return param_1;
}


// Function: FUN_1400196d0

void FUN_1400196d0(longlong *param_1,ulonglong param_2,longlong *param_3,ulonglong param_4,
                  ulonglong param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = *(ulonglong *)(*param_3 + -0x18);
  uVar2 = uVar1 - param_4;
  if (param_5 < uVar1 - param_4) {
    uVar2 = param_5;
  }
  if (param_4 <= uVar1) {
    FUN_140019510(param_1,param_2,(undefined1 *)(*param_3 + param_4),uVar2);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x140024669,param_4,uVar1);
}


// Function: FUN_1400197d0

void FUN_1400197d0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar2 = *param_2;
  lVar1 = *(longlong *)(lVar2 + -0x18);
  if ((*(int *)(lVar2 + -8) < 0) || (lVar1 == 0)) {
    *param_1 = lVar2 + lVar1;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar2 + -8) < 1) goto LAB_14001981c;
  }
  else if (*(int *)(lVar2 + -8) < 1) {
    lVar2 = *param_2;
    lVar1 = *(longlong *)(lVar2 + -0x18);
    goto LAB_14001981c;
  }
  FUN_14001a130(param_2,0,0,0);
  lVar2 = *param_2;
  lVar1 = *(longlong *)(lVar2 + -0x18);
LAB_14001981c:
  *(undefined4 *)(lVar2 + -8) = 0xffffffff;
  *param_1 = lVar2 + lVar1;
  return;
}


// Function: FUN_140019870

void FUN_140019870(longlong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (0x3ffffffffffffff9 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::resize",(byte)param_2);
  }
  if (param_2 <= uVar1) {
    if (uVar1 <= param_2) {
      return;
    }
    FUN_14001a130(param_1,param_2,uVar1 - param_2,0);
    return;
  }
  FUN_140018fd0(param_1,param_2 - uVar1,'\0');
  return;
}


// Function: FUN_1400198d0

void FUN_1400198d0(longlong *param_1,ulonglong param_2,char param_3)

{
  ulonglong uVar1;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (0x3ffffffffffffff9 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::resize",(byte)param_2);
  }
  if (param_2 <= uVar1) {
    if (uVar1 <= param_2) {
      return;
    }
    FUN_14001a130(param_1,param_2,uVar1 - param_2,0);
    return;
  }
  FUN_140018fd0(param_1,param_2 - uVar1,param_3);
  return;
}


// Function: FUN_140019960

undefined8 FUN_140019960(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return param_2;
}


// Function: FUN_140019970

void FUN_140019970(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if ((*(int *)(lVar1 + -8) < 0) || (*(longlong *)(lVar1 + -0x18) == 0)) {
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_1400199a5;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_1;
    goto LAB_1400199a5;
  }
  FUN_14001a130(param_1,0,0,0);
  lVar1 = *param_1;
LAB_1400199a5:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  return;
}


// Function: FUN_1400199f0

void FUN_1400199f0(undefined1 *param_1,undefined1 *param_2,size_t param_3)

{
  if (param_3 == 1) {
    *param_1 = *param_2;
    return;
  }
  if (param_3 == 0) {
    return;
  }
  memmove(param_1,param_2,param_3);
  return;
}


// Function: FUN_140019a10

void FUN_140019a10(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,param_4,param_5 - (longlong)param_4);
  return;
}


// Function: FUN_140019a30

void FUN_140019a30(ulonglong *param_1,longlong param_2,longlong param_3,char *param_4)

{
  size_t sVar1;
  
  sVar1 = strlen(param_4);
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,param_4,sVar1);
  return;
}


// Function: FUN_140019a80

void FUN_140019a80(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,param_4,param_5 - (longlong)param_4);
  return;
}


// Function: FUN_140019aa0

void FUN_140019aa0(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  ulonglong param_5)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,param_4,param_5);
  return;
}


// Function: FUN_140019ac0

void FUN_140019ac0(ulonglong *param_1,longlong param_2,longlong param_3,undefined8 *param_4)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,(undefined1 *)*param_4,
                *(ulonglong *)((undefined1 *)*param_4 + -0x18));
  return;
}


// Function: FUN_140019af0

void FUN_140019af0(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,param_4,param_5 - (longlong)param_4);
  return;
}


// Function: FUN_140019b10

void FUN_140019b10(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,param_4,param_5 - (longlong)param_4);
  return;
}


// Function: FUN_140019b30

void FUN_140019b30(ulonglong *param_1,longlong param_2,longlong param_3,undefined8 *param_4)

{
  FUN_140019c30(param_1,param_2 - *param_1,param_3 - param_2,(undefined1 *)*param_4,param_4[1]);
  return;
}


// Function: FUN_140019b60

longlong *
FUN_140019b60(longlong *param_1,longlong param_2,longlong param_3,ulonglong param_4,char param_5)

{
  size_t sVar1;
  char *_Dst;
  
  sVar1 = param_2 - *param_1;
  if ((ulonglong)(((param_3 - param_2) + 0x3ffffffffffffff9) - *(longlong *)(*param_1 + -0x18)) <
      param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::_M_replace_aux",(byte)param_2);
  }
  FUN_14001a130(param_1,sVar1,param_3 - param_2,param_4);
  if (param_4 != 0) {
    _Dst = (char *)(sVar1 + *param_1);
    if (param_4 == 1) {
      *_Dst = param_5;
      return param_1;
    }
    memset(_Dst,(int)param_5,param_4);
  }
  return param_1;
}


// Function: FUN_140019c30

ulonglong *
FUN_140019c30(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined1 *param_4,
             ulonglong param_5)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined *puVar4;
  int iVar5;
  ulonglong *_Src;
  undefined1 *puVar6;
  ulonglong uVar7;
  
  puVar4 = PTR_DAT_140026b10;
  puVar6 = (undefined1 *)*param_1;
  uVar2 = *(ulonglong *)(puVar6 + -0x18);
  if (uVar2 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002463e,param_2,uVar2
                 );
  }
  uVar7 = uVar2 - param_2;
  if (param_3 < uVar2 - param_2) {
    uVar7 = param_3;
  }
  if ((0x3ffffffffffffff9 - uVar2) + uVar7 < param_5) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::replace",(byte)puVar6);
  }
  if ((param_4 < puVar6) || (puVar6 + uVar2 < param_4)) {
LAB_140019d40:
    FUN_14001a130((longlong *)param_1,param_2,uVar7,param_5);
    if (param_5 != 0) {
      if (param_5 == 1) {
        *(undefined1 *)(param_2 + *param_1) = *param_4;
      }
      else {
        memcpy((undefined1 *)(param_2 + *param_1),param_4,param_5);
      }
    }
  }
  else {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (0 < *(int *)(puVar6 + -8)) goto LAB_140019d40;
    }
    else {
      if (0 < *(int *)(puVar6 + -8)) goto LAB_140019d40;
      puVar6 = (undefined1 *)*param_1;
    }
    if (puVar6 + param_2 < param_4 + param_5) {
      if (param_4 < puVar6 + param_2 + uVar7) {
        _Src = FUN_140018320(param_4,(longlong)(param_4 + param_5));
        FUN_14001a130((longlong *)param_1,param_2,uVar7,param_5);
        if (param_5 != 0) {
          if (param_5 == 1) {
            *(undefined1 *)(param_2 + *param_1) = (char)*_Src;
          }
          else {
            memcpy((undefined1 *)(param_2 + *param_1),_Src,param_5);
          }
        }
        if (*(int *)puVar4 == 0) {
          iVar5 = (int)_Src[-1];
          *(int *)(_Src + -1) = iVar5 + -1;
        }
        else {
          LOCK();
          puVar1 = _Src + -1;
          iVar5 = (int)*puVar1;
          *(int *)puVar1 = (int)*puVar1 + -1;
          UNLOCK();
        }
        if (0 < iVar5) {
          return param_1;
        }
        free(_Src + -3);
        return param_1;
      }
      lVar3 = (param_5 - uVar7) - (longlong)puVar6;
    }
    else {
      lVar3 = -(longlong)puVar6;
    }
    FUN_14001a130((longlong *)param_1,param_2,uVar7,param_5);
    puVar6 = (undefined1 *)(*param_1 + param_2);
    if (param_5 == 1) {
      *puVar6 = param_4[*param_1 + lVar3];
    }
    else if (param_5 != 0) {
      memcpy(puVar6,param_4 + *param_1 + lVar3,param_5);
    }
  }
  return param_1;
}


// Function: FUN_140019e70

void FUN_140019e70(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 *param_4)

{
  FUN_140019c30(param_1,param_2,param_3,(undefined1 *)*param_4,
                *(ulonglong *)((undefined1 *)*param_4 + -0x18));
  return;
}


// Function: FUN_140019e90

void FUN_140019e90(ulonglong *param_1,ulonglong param_2,ulonglong param_3,longlong *param_4,
                  ulonglong param_5,ulonglong param_6)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = *(ulonglong *)(*param_4 + -0x18);
  uVar2 = uVar1 - param_5;
  if (param_6 < uVar1 - param_5) {
    uVar2 = param_6;
  }
  if (param_5 <= uVar1) {
    FUN_140019c30(param_1,param_2,param_3,(undefined1 *)(*param_4 + param_5),uVar2);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002463e,param_5,uVar1);
}


// Function: FUN_140019ef0

void FUN_140019ef0(longlong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  char param_5)

{
  ulonglong uVar1;
  
  uVar1 = *(ulonglong *)(*param_1 + -0x18);
  if (uVar1 - param_2 <= param_3) {
    param_3 = uVar1 - param_2;
  }
  if (param_2 <= uVar1) {
    FUN_1400185a0(param_1,param_2,param_3,param_4,param_5);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002463e,param_2,uVar1);
}


// Function: FUN_140019f40

void FUN_140019f40(longlong *param_1)

{
  int *piVar1;
  int iVar2;
  size_t *psVar3;
  longlong lVar4;
  undefined1 local_19 [9];
  
  lVar4 = *param_1;
  if (*(ulonglong *)(lVar4 + -0x10) <= *(ulonglong *)(lVar4 + -0x18)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar4 + -8) < 1) {
        return;
      }
    }
    else {
      if (*(int *)(lVar4 + -8) < 1) {
        return;
      }
      lVar4 = *param_1;
    }
  }
  psVar3 = FUN_1400188c0((size_t *)(lVar4 + -0x18),local_19,0);
  lVar4 = *param_1;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar4 + -8);
    *(int *)(lVar4 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar4 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (iVar2 < 1) {
    free((void *)(lVar4 + -0x18));
  }
  *param_1 = (longlong)psVar3;
  return;
}


// Function: FUN_14001a020

void FUN_14001a020(longlong *param_1,ulonglong param_2)

{
  int *piVar1;
  int iVar2;
  ulonglong uVar3;
  undefined *puVar4;
  longlong lVar5;
  size_t *psVar6;
  undefined1 local_19;
  
  puVar4 = PTR_DAT_140026b10;
  lVar5 = *param_1;
  uVar3 = *(ulonglong *)(lVar5 + -0x10);
  if (param_2 <= uVar3) {
    param_2 = uVar3;
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar5 + -8) < 1) {
        return;
      }
    }
    else {
      if (*(int *)(lVar5 + -8) < 1) {
        return;
      }
      lVar5 = *param_1;
    }
  }
  psVar6 = FUN_1400188c0((size_t *)(lVar5 + -0x18),&local_19,param_2 - *(longlong *)(lVar5 + -0x18))
  ;
  lVar5 = *param_1;
  if (*(int *)puVar4 == 0) {
    iVar2 = *(int *)(lVar5 + -8);
    *(int *)(lVar5 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar5 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (iVar2 < 1) {
    free((void *)(lVar5 + -0x18));
  }
  *param_1 = (longlong)psVar6;
  return;
}


// Function: FUN_14001a0c0

void FUN_14001a0c0(longlong *param_1)

{
  size_t sVar1;
  
  sVar1 = *(ulonglong *)(*param_1 + -0x18) - 1;
  if (sVar1 <= *(ulonglong *)(*param_1 + -0x18)) {
    FUN_14001a130(param_1,sVar1,1,0);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002460d,
                0xffffffffffffffff,0);
}


// Function: FUN_14001a130

void FUN_14001a130(longlong *param_1,size_t param_2,longlong param_3,longlong param_4)

{
  int *piVar1;
  undefined1 *puVar2;
  int iVar3;
  undefined *puVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  size_t _Size;
  
  puVar4 = PTR_DAT_140026b10;
  lVar5 = *param_1;
  lVar6 = param_3 + param_2;
  uVar7 = *(ulonglong *)(lVar5 + -0x10);
  uVar8 = (param_4 - param_3) + *(longlong *)(lVar5 + -0x18);
  _Size = *(longlong *)(lVar5 + -0x18) - lVar6;
  if (uVar8 <= uVar7) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar5 + -8) < 1) {
LAB_14001a253:
        if ((_Size != 0) && (param_4 != param_3)) {
          puVar2 = (undefined1 *)(lVar5 + param_4 + param_2);
          if (_Size == 1) {
            *puVar2 = *(undefined1 *)(lVar5 + lVar6);
            lVar5 = *param_1;
          }
          else {
            memmove(puVar2,(undefined1 *)(lVar5 + lVar6),_Size);
            lVar5 = *param_1;
          }
        }
        goto LAB_14001a1e5;
      }
    }
    else {
      if (*(int *)(lVar5 + -8) < 1) {
        lVar5 = *param_1;
        goto LAB_14001a253;
      }
      uVar7 = *(ulonglong *)(*param_1 + -0x10);
    }
  }
  lVar5 = FUN_140018930(uVar8,uVar7);
  if (param_2 == 0) {
LAB_14001a1c6:
    if (_Size == 0) goto LAB_14001a1cb;
LAB_14001a208:
    puVar2 = (undefined1 *)(lVar5 + param_2 + 0x18 + param_4);
    if (_Size == 1) {
      *puVar2 = *(undefined1 *)(lVar6 + *param_1);
      goto LAB_14001a1cb;
    }
    memcpy(puVar2,(undefined1 *)(lVar6 + *param_1),_Size);
    lVar6 = *param_1;
    if (*(int *)puVar4 != 0) goto LAB_14001a233;
LAB_14001a1d5:
    iVar3 = *(int *)(lVar6 + -8);
    *(int *)(lVar6 + -8) = iVar3 + -1;
  }
  else {
    if (param_2 != 1) {
      memcpy((void *)(lVar5 + 0x18),(undefined1 *)*param_1,param_2);
      goto LAB_14001a1c6;
    }
    *(undefined1 *)(lVar5 + 0x18) = *(undefined1 *)*param_1;
    if (_Size != 0) goto LAB_14001a208;
LAB_14001a1cb:
    lVar6 = *param_1;
    if (*(int *)puVar4 == 0) goto LAB_14001a1d5;
LAB_14001a233:
    LOCK();
    piVar1 = (int *)(lVar6 + -8);
    iVar3 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (iVar3 < 1) {
    free((void *)(lVar6 + -0x18));
  }
  lVar5 = lVar5 + 0x18;
  *param_1 = lVar5;
LAB_14001a1e5:
  *(undefined4 *)(lVar5 + -8) = 0;
  *(ulonglong *)(lVar5 + -0x18) = uVar8;
  *(undefined1 *)(lVar5 + uVar8) = 0;
  return;
}


// Function: FUN_14001a2d0

void FUN_14001a2d0(longlong *param_1,undefined1 param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar2 = *param_1;
  lVar3 = *(longlong *)(lVar2 + -0x18);
  uVar1 = lVar3 + 1;
  if (uVar1 <= *(ulonglong *)(lVar2 + -0x10)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar2 + -8) < 1) goto LAB_14001a315;
    }
    else if (*(int *)(lVar2 + -8) < 1) {
      lVar2 = *param_1;
      lVar3 = *(longlong *)(lVar2 + -0x18);
      goto LAB_14001a315;
    }
  }
  FUN_14001a020(param_1,uVar1);
  lVar2 = *param_1;
  lVar3 = *(longlong *)(lVar2 + -0x18);
LAB_14001a315:
  *(undefined1 *)(lVar2 + lVar3) = param_2;
  lVar2 = *param_1;
  *(undefined4 *)(lVar2 + -8) = 0;
  *(ulonglong *)(lVar2 + -0x18) = uVar1;
  *(undefined1 *)(lVar2 + uVar1) = 0;
  return;
}


// Function: FUN_14001a350

void FUN_14001a350(longlong *param_1,longlong *param_2)

{
  undefined *puVar1;
  longlong lVar2;
  int iVar3;
  
  puVar1 = PTR_DAT_140026b10;
  lVar2 = *param_2;
  iVar3 = *(int *)PTR_DAT_140026b10;
  *param_1 = lVar2;
  if (iVar3 == 0) {
    iVar3 = *(int *)(lVar2 + -8);
    if (iVar3 < 1) {
LAB_14001a382:
      *(undefined4 *)(lVar2 + -8) = 1;
      return;
    }
  }
  else {
    if (*(int *)(lVar2 + -8) < 1) {
      lVar2 = *param_1;
      goto LAB_14001a382;
    }
    lVar2 = *param_1;
    if (*(int *)puVar1 != 0) {
      LOCK();
      *(int *)(lVar2 + -8) = *(int *)(lVar2 + -8) + 1;
      UNLOCK();
      return;
    }
    iVar3 = *(int *)(lVar2 + -8);
  }
  *(int *)(lVar2 + -8) = iVar3 + 1;
  return;
}


// Function: FUN_14001a3b0

void FUN_14001a3b0(undefined8 *param_1,undefined8 *param_2)

{
  undefined1 (*pauVar1) [16];
  
  *param_1 = *param_2;
  pauVar1 = (undefined1 (*) [16])FUN_1400210d0(0x19,param_2);
  *(undefined4 *)pauVar1[1] = 0;
  *pauVar1 = (undefined1  [16])0x0;
  pauVar1[1][8] = 0;
  *param_2 = pauVar1[1] + 8;
  return;
}


// Function: FUN_14001a3f0

void FUN_14001a3f0(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  ulonglong *puVar2;
  char *pcVar3;
  
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  puVar2 = FUN_140018320(param_2,(longlong)pcVar3);
  *param_1 = puVar2;
  return;
}


// Function: FUN_14001a440

void FUN_14001a440(undefined8 *param_1,undefined1 *param_2,ulonglong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  if ((param_2 + param_3 != (undefined1 *)0x0) && (param_2 == (undefined1 *)0x0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string::_S_construct null not valid",0);
  }
  puVar1 = (ulonglong *)FUN_140018930(param_3,0);
  _Dst = puVar1 + 3;
  if (param_3 == 1) {
    *(undefined1 *)(puVar1 + 3) = *param_2;
  }
  else if (param_3 != 0) {
    _Dst = memcpy(_Dst,param_2,param_3);
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_3;
  *(undefined1 *)((longlong)puVar1 + param_3 + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001a510

void FUN_14001a510(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_9;
  
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),&local_9,0);
    *param_1 = (longlong)psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    *param_1 = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  *param_1 = lVar1;
  return;
}


// Function: FUN_14001a570

void FUN_14001a570(longlong *param_1,longlong *param_2,undefined8 param_3)

{
  longlong lVar1;
  size_t *psVar2;
  
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),param_3,0);
    *param_1 = (longlong)psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    *param_1 = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  *param_1 = lVar1;
  return;
}


// Function: FUN_14001a5e0

void FUN_14001a5e0(undefined8 *param_1,longlong *param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong *puVar3;
  
  lVar1 = *param_2;
  uVar2 = *(ulonglong *)(lVar1 + -0x18);
  if (param_3 <= uVar2) {
    puVar3 = FUN_140018460((undefined1 *)(lVar1 + param_3),lVar1 + uVar2);
    *param_1 = puVar3;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400246d4,param_3,uVar2);
}


// Function: FUN_14001a780

void FUN_14001a780(undefined8 *param_1,undefined8 param_2)

{
  undefined1 (*pauVar1) [16];
  
  pauVar1 = (undefined1 (*) [16])FUN_1400210d0(0x19,param_2);
  *(undefined4 *)pauVar1[1] = 0;
  *pauVar1 = (undefined1  [16])0x0;
  pauVar1[1][8] = 0;
  *param_1 = pauVar1[1] + 8;
  return;
}


// Function: FUN_14001a7c0

void FUN_14001a7c0(undefined8 *param_1,ulonglong param_2,char param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  puVar1 = (ulonglong *)FUN_140018930(param_2,0);
  _Dst = puVar1 + 3;
  if (param_2 != 0) {
    if (param_2 == 1) {
      *(char *)(puVar1 + 3) = param_3;
    }
    else {
      _Dst = memset(_Dst,(int)param_3,param_2);
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_2;
  *(undefined1 *)((longlong)puVar1 + param_2 + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001a830

void FUN_14001a830(undefined8 *param_1,undefined1 *param_2,longlong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  
  _Size = param_3 - (longlong)param_2;
  puVar1 = (ulonglong *)FUN_140018930(_Size,0);
  _Dst = puVar1 + 3;
  if (_Size == 1) {
    *(undefined1 *)(puVar1 + 3) = *param_2;
  }
  else if (_Size != 0) {
    _Dst = memcpy(_Dst,param_2,_Size);
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)((longlong)puVar1 + _Size + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001a8a0

void FUN_14001a8a0(undefined8 *param_1,undefined1 *param_2,longlong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  ulonglong *puVar2;
  
  if (param_2 == (undefined1 *)0x0) {
    if (param_3 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021c90("basic_string::_S_construct null not valid",0);
    }
    _Size = 0;
    puVar1 = (ulonglong *)FUN_140018930(0,0);
    _Dst = puVar1 + 3;
    puVar2 = _Dst;
  }
  else {
    _Size = param_3 - (longlong)param_2;
    puVar1 = (ulonglong *)FUN_140018930(_Size,0);
    _Dst = puVar1 + 3;
    if (_Size == 1) {
      *(undefined1 *)(puVar1 + 3) = *param_2;
      puVar2 = (ulonglong *)((longlong)puVar1 + 0x19);
    }
    else {
      puVar2 = (ulonglong *)((longlong)puVar1 + _Size + 0x18);
      if (_Size != 0) {
        _Dst = memcpy(_Dst,param_2,_Size);
      }
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)puVar2 = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001aa60

void FUN_14001aa60(undefined8 *param_1,undefined8 *param_2)

{
  undefined1 (*pauVar1) [16];
  
  *param_1 = *param_2;
  pauVar1 = (undefined1 (*) [16])FUN_1400210d0(0x19,param_2);
  *(undefined4 *)pauVar1[1] = 0;
  *pauVar1 = (undefined1  [16])0x0;
  pauVar1[1][8] = 0;
  *param_2 = pauVar1[1] + 8;
  return;
}


// Function: FUN_14001aaa0

void FUN_14001aaa0(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  ulonglong *puVar2;
  char *pcVar3;
  
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  puVar2 = FUN_140018320(param_2,(longlong)pcVar3);
  *param_1 = puVar2;
  return;
}


// Function: FUN_14001aaf0

void FUN_14001aaf0(undefined8 *param_1,undefined1 *param_2,ulonglong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  if ((param_2 + param_3 != (undefined1 *)0x0) && (param_2 == (undefined1 *)0x0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string::_S_construct null not valid",0);
  }
  puVar1 = (ulonglong *)FUN_140018930(param_3,0);
  _Dst = puVar1 + 3;
  if (param_3 == 1) {
    *(undefined1 *)(puVar1 + 3) = *param_2;
  }
  else if (param_3 != 0) {
    _Dst = memcpy(_Dst,param_2,param_3);
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_3;
  *(undefined1 *)((longlong)puVar1 + param_3 + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001abc0

void FUN_14001abc0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_9;
  
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),&local_9,0);
    *param_1 = (longlong)psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    *param_1 = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  *param_1 = lVar1;
  return;
}


// Function: FUN_14001ac20

void FUN_14001ac20(longlong *param_1,longlong *param_2,undefined8 param_3)

{
  longlong lVar1;
  size_t *psVar2;
  
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),param_3,0);
    *param_1 = (longlong)psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    *param_1 = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  *param_1 = lVar1;
  return;
}


// Function: FUN_14001ac90

void FUN_14001ac90(undefined8 *param_1,longlong *param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong *puVar3;
  
  lVar1 = *param_2;
  uVar2 = *(ulonglong *)(lVar1 + -0x18);
  if (param_3 <= uVar2) {
    puVar3 = FUN_140018460((undefined1 *)(lVar1 + param_3),lVar1 + uVar2);
    *param_1 = puVar3;
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400246d4,param_3,uVar2);
}


// Function: FUN_14001ae30

void FUN_14001ae30(undefined8 *param_1,undefined8 param_2)

{
  undefined1 (*pauVar1) [16];
  
  pauVar1 = (undefined1 (*) [16])FUN_1400210d0(0x19,param_2);
  *(undefined4 *)pauVar1[1] = 0;
  *pauVar1 = (undefined1  [16])0x0;
  pauVar1[1][8] = 0;
  *param_1 = pauVar1[1] + 8;
  return;
}


// Function: FUN_14001ae70

void FUN_14001ae70(undefined8 *param_1,ulonglong param_2,char param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  puVar1 = (ulonglong *)FUN_140018930(param_2,0);
  _Dst = puVar1 + 3;
  if (param_2 != 0) {
    if (param_2 == 1) {
      *(char *)(puVar1 + 3) = param_3;
    }
    else {
      _Dst = memset(_Dst,(int)param_3,param_2);
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_2;
  *(undefined1 *)((longlong)puVar1 + param_2 + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001aee0

void FUN_14001aee0(undefined8 *param_1,undefined1 *param_2,longlong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  
  _Size = param_3 - (longlong)param_2;
  puVar1 = (ulonglong *)FUN_140018930(_Size,0);
  _Dst = puVar1 + 3;
  if (_Size == 1) {
    *(undefined1 *)(puVar1 + 3) = *param_2;
  }
  else if (_Size != 0) {
    _Dst = memcpy(_Dst,param_2,_Size);
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)((longlong)puVar1 + _Size + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001af50

void FUN_14001af50(undefined8 *param_1,undefined1 *param_2,longlong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  ulonglong _Size;
  ulonglong *puVar2;
  
  if (param_2 == (undefined1 *)0x0) {
    if (param_3 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021c90("basic_string::_S_construct null not valid",0);
    }
    _Size = 0;
    puVar1 = (ulonglong *)FUN_140018930(0,0);
    _Dst = puVar1 + 3;
    puVar2 = _Dst;
  }
  else {
    _Size = param_3 - (longlong)param_2;
    puVar1 = (ulonglong *)FUN_140018930(_Size,0);
    _Dst = puVar1 + 3;
    if (_Size == 1) {
      *(undefined1 *)(puVar1 + 3) = *param_2;
      puVar2 = (ulonglong *)((longlong)puVar1 + 0x19);
    }
    else {
      puVar2 = (ulonglong *)((longlong)puVar1 + _Size + 0x18);
      if (_Size != 0) {
        _Dst = memcpy(_Dst,param_2,_Size);
      }
    }
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = _Size;
  *(undefined1 *)puVar2 = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001b0f0

void FUN_14001b0f0(longlong *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  lVar3 = *param_1;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    return;
  }
  free((void *)(lVar3 + -0x18));
  return;
}


// Function: FUN_14001b130

void FUN_14001b130(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = *param_1;
  if (*(int *)(lVar1 + -8) < 0) {
    *(undefined4 *)(lVar1 + -8) = 0;
  }
  lVar2 = *param_2;
  if (*(int *)(lVar2 + -8) < 0) {
    *(undefined4 *)(lVar2 + -8) = 0;
  }
  *param_1 = lVar2;
  *param_2 = lVar1;
  return;
}


// Function: FUN_14001b170

void FUN_14001b170(longlong *param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140019110(param_1,param_2,sVar1);
  return;
}


// Function: FUN_14001b1a0

longlong * FUN_14001b1a0(longlong *param_1,longlong *param_2)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  undefined *puVar4;
  size_t *psVar5;
  undefined1 local_19 [9];
  
  puVar4 = PTR_DAT_140026b10;
  psVar5 = (size_t *)*param_2;
  if ((size_t *)*param_1 != psVar5) {
    if ((int)psVar5[-1] < 0) {
      psVar5 = FUN_1400188c0(psVar5 + -3,local_19,0);
      lVar3 = *param_1;
      iVar2 = *(int *)PTR_DAT_140026b10;
    }
    else {
      if (*(int *)PTR_DAT_140026b10 == 0) {
        *(int *)(psVar5 + -1) = (int)psVar5[-1] + 1;
      }
      else {
        LOCK();
        *(int *)(psVar5 + -1) = (int)psVar5[-1] + 1;
        UNLOCK();
      }
      iVar2 = *(int *)puVar4;
      lVar3 = *param_1;
    }
    if (iVar2 == 0) {
      iVar2 = *(int *)(lVar3 + -8);
      *(int *)(lVar3 + -8) = iVar2 + -1;
    }
    else {
      LOCK();
      piVar1 = (int *)(lVar3 + -8);
      iVar2 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
    }
    if (iVar2 < 1) {
      free((void *)(lVar3 + -0x18));
    }
    *param_1 = (longlong)psVar5;
    return param_1;
  }
  return param_1;
}


// Function: FUN_14001b240

longlong * FUN_14001b240(longlong *param_1,undefined8 *param_2)

{
  FUN_140019110(param_1,(undefined1 *)*param_2,param_2[1]);
  return param_1;
}


// Function: FUN_14001b260

longlong * FUN_14001b260(longlong *param_1,undefined1 param_2)

{
  FUN_14001a130(param_1,0,*(longlong *)(*param_1 + -0x18),1);
  *(undefined1 *)*param_1 = param_2;
  return param_1;
}


// Function: FUN_14001b290

longlong FUN_14001b290(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if ((*(int *)(lVar1 + -8) < 0) || (*(longlong *)(lVar1 + -0x18) == 0)) {
    return lVar1 + param_2;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    if (*(int *)(lVar1 + -8) < 1) goto LAB_14001b2cd;
  }
  else if (*(int *)(lVar1 + -8) < 1) {
    lVar1 = *param_1;
    goto LAB_14001b2cd;
  }
  FUN_14001a130(param_1,0,0,0);
  lVar1 = *param_1;
LAB_14001b2cd:
  *(undefined4 *)(lVar1 + -8) = 0xffffffff;
  return lVar1 + param_2;
}


// Function: FUN_14001b310

void FUN_14001b310(longlong *param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_140018d10(param_1,param_2,sVar1);
  return;
}


// Function: FUN_14001b350

void FUN_14001b350(longlong *param_1,undefined8 *param_2)

{
  FUN_140018d10(param_1,(undefined1 *)*param_2,param_2[1]);
  return;
}


// Function: FUN_14001b360

longlong * FUN_14001b360(longlong *param_1,undefined1 param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar2 = *param_1;
  lVar3 = *(longlong *)(lVar2 + -0x18);
  uVar1 = lVar3 + 1;
  if (uVar1 <= *(ulonglong *)(lVar2 + -0x10)) {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      if (*(int *)(lVar2 + -8) < 1) goto LAB_14001b3a5;
    }
    else if (*(int *)(lVar2 + -8) < 1) {
      lVar2 = *param_1;
      lVar3 = *(longlong *)(lVar2 + -0x18);
      goto LAB_14001b3a5;
    }
  }
  FUN_14001a020(param_1,uVar1);
  lVar2 = *param_1;
  lVar3 = *(longlong *)(lVar2 + -0x18);
LAB_14001b3a5:
  *(undefined1 *)(lVar2 + lVar3) = param_2;
  lVar2 = *param_1;
  *(undefined4 *)(lVar2 + -8) = 0;
  *(ulonglong *)(lVar2 + -0x18) = uVar1;
  *(undefined1 *)(lVar2 + uVar1) = 0;
  return param_1;
}


// Function: FUN_14001b3e0

void FUN_14001b3e0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027810;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_14001b410

void FUN_14001b410(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027810;
  FUN_140020ac0();
  return;
}


// Function: FUN_14001b420

void FUN_14001b420(undefined8 *param_1,longlong param_2)

{
  undefined *puVar1;
  longlong lVar2;
  int iVar3;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  puVar1 = PTR_DAT_140026b10;
  lVar2 = *(longlong *)(param_2 + 8);
  param_1[1] = lVar2;
  if (*(int *)puVar1 == 0) {
    iVar3 = *(int *)(lVar2 + -8);
    if (iVar3 < 1) {
LAB_14001b463:
      *(undefined4 *)(lVar2 + -8) = 1;
      return;
    }
  }
  else {
    if (*(int *)(lVar2 + -8) < 1) {
      lVar2 = param_1[1];
      goto LAB_14001b463;
    }
    lVar2 = param_1[1];
    if (*(int *)puVar1 != 0) {
      LOCK();
      *(int *)(lVar2 + -8) = *(int *)(lVar2 + -8) + 1;
      UNLOCK();
      return;
    }
    iVar3 = *(int *)(lVar2 + -8);
  }
  *(int *)(lVar2 + -8) = iVar3 + 1;
  return;
}


// Function: FUN_14001b490

void FUN_14001b490(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  return;
}


// Function: FUN_14001b4f0

void FUN_14001b4f0(undefined8 *param_1,longlong param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_9;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  lVar1 = *(longlong *)(param_2 + 8);
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),&local_9,0);
    param_1[1] = psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    param_1[1] = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  param_1[1] = lVar1;
  return;
}


// Function: FUN_14001b560

void FUN_14001b560(undefined8 *param_1,longlong *param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027840;
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),local_19,0);
    param_1[1] = psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    param_1[1] = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  param_1[1] = lVar1;
  return;
}


// Function: FUN_14001b5f0

void FUN_14001b5f0(undefined8 *param_1)

{
  FUN_14001b610(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001b610

void FUN_14001b610(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027840;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001b680

longlong FUN_14001b680(longlong param_1,longlong param_2)

{
  FUN_140018ab0((longlong *)(param_1 + 8),(longlong *)(param_2 + 8));
  return param_1;
}


// Function: FUN_14001b6a0

longlong FUN_14001b6a0(longlong param_1,longlong param_2)

{
  FUN_140019260((longlong *)(param_1 + 8),(longlong *)(param_2 + 8));
  return param_1;
}


// Function: FUN_14001b6c0

void FUN_14001b6c0(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026bc0 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026b70 + 0x10;
  return;
}


// Function: FUN_14001b730

void FUN_14001b730(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027960;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_140027870;
  return;
}


// Function: FUN_14001b7b0

void FUN_14001b7b0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027870;
  FUN_14001cae0(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001b7e0

void FUN_14001b7e0(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027960;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001b850

int FUN_14001b850(void)

{
  int iVar1;
  int iVar2;
  int iVar3;
  bool bVar4;
  
  iVar3 = 100;
  while( true ) {
    iVar1 = rdrand();
    bVar4 = (bool)rdrandIsValid();
    iVar2 = iVar1;
    if (bVar4) {
      iVar2 = 1;
    }
    if (iVar2 != 0) break;
    iVar3 = iVar3 + -1;
    if (iVar3 == 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021e20("random_device: rdrand failed",1);
    }
  }
  return iVar1;
}


// Function: FUN_14001b8a0

ulonglong FUN_14001b8a0(undefined *param_1)

{
  ulonglong uVar1;
  int iVar2;
  bool bVar3;
  uint local_c;
  
  local_c = rdseed();
  bVar3 = (bool)rdseedIsValid();
  if (bVar3) {
LAB_14001b8b0:
    uVar1 = (ulonglong)local_c;
  }
  else {
    iVar2 = 99;
    do {
      local_c = rdseed();
      bVar3 = (bool)rdseedIsValid();
      if (bVar3) goto LAB_14001b8b0;
      iVar2 = iVar2 + -1;
    } while (iVar2 != 0);
    if (param_1 == (undefined *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021e20("random_device: rdseed failed",(byte)local_c);
    }
    uVar1 = (*(code *)param_1)(0);
  }
  return uVar1;
}


// Function: FUN_14001b900

undefined4 FUN_14001b900(undefined8 param_1,byte param_2)

{
  int iVar1;
  undefined4 local_c [3];
  
  iVar1 = (*(code *)PTR_FUN_140023070)(local_c);
  if (iVar1 == 0) {
    return local_c[0];
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021e20("random_device: rand_s failed",param_2);
}


// Function: FUN_14001b930

int FUN_14001b930(void)

{
  int iVar1;
  int iVar2;
  bool bVar3;
  
  iVar1 = rdseed();
  bVar3 = (bool)rdseedIsValid();
  if (!bVar3) {
    iVar1 = 99;
    do {
      iVar2 = rdseed();
      bVar3 = (bool)rdseedIsValid();
      if (bVar3) {
        return iVar2;
      }
      iVar1 = iVar1 + -1;
    } while (iVar1 != 0);
    iVar1 = FUN_14001b850();
  }
  return iVar1;
}


// Function: FUN_14001b980

void FUN_14001b980(longlong *param_1,longlong *param_2)

{
  undefined *puVar1;
  longlong lVar2;
  int iVar3;
  
  puVar1 = PTR_DAT_140026b10;
  lVar2 = *param_2;
  iVar3 = *(int *)PTR_DAT_140026b10;
  *param_1 = lVar2;
  if (iVar3 == 0) {
    iVar3 = *(int *)(lVar2 + -8);
    if (iVar3 < 1) {
LAB_14001b9b2:
      *(undefined4 *)(lVar2 + -8) = 1;
      return;
    }
  }
  else {
    if (*(int *)(lVar2 + -8) < 1) {
      lVar2 = *param_1;
      goto LAB_14001b9b2;
    }
    lVar2 = *param_1;
    if (*(int *)puVar1 != 0) {
      LOCK();
      *(int *)(lVar2 + -8) = *(int *)(lVar2 + -8) + 1;
      UNLOCK();
      return;
    }
    iVar3 = *(int *)(lVar2 + -8);
  }
  *(int *)(lVar2 + -8) = iVar3 + 1;
  return;
}


// Function: FUN_14001b9e0

void FUN_14001b9e0(undefined8 *param_1,undefined1 *param_2,ulonglong param_3)

{
  ulonglong *puVar1;
  ulonglong *_Dst;
  
  if ((param_2 + param_3 != (undefined1 *)0x0) && (param_2 == (undefined1 *)0x0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string::_S_construct null not valid",0);
  }
  puVar1 = (ulonglong *)FUN_140018930(param_3,0);
  _Dst = puVar1 + 3;
  if (param_3 == 1) {
    *(undefined1 *)(puVar1 + 3) = *param_2;
  }
  else if (param_3 != 0) {
    _Dst = memcpy(_Dst,param_2,param_3);
  }
  *(undefined4 *)(puVar1 + 2) = 0;
  *puVar1 = param_3;
  *(undefined1 *)((longlong)puVar1 + param_3 + 0x18) = 0;
  *param_1 = _Dst;
  return;
}


// Function: FUN_14001bad0

void FUN_14001bad0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_9;
  
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),&local_9,0);
    *param_1 = (longlong)psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    *param_1 = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  *param_1 = lVar1;
  return;
}


// Function: FUN_14001bb30

void FUN_14001bb30(undefined8 *param_1)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_140018250(0,'\0');
  *param_1 = puVar1;
  return;
}


// Function: FUN_14001bb50

void FUN_14001bb50(longlong *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  lVar3 = *param_1;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    return;
  }
  free((void *)(lVar3 + -0x18));
  return;
}


// Function: FUN_14001bbb0

longlong * FUN_14001bbb0(longlong *param_1,longlong *param_2)

{
  FUN_140018ab0(param_1,param_2);
  return param_1;
}


// Function: FUN_14001bbd0

longlong * FUN_14001bbd0(longlong *param_1,longlong *param_2)

{
  FUN_140019260(param_1,param_2);
  return param_1;
}


// Function: FUN_14001bbf0

void FUN_14001bbf0(longlong *param_1,longlong *param_2)

{
  longlong *plVar1;
  uint uVar2;
  longlong lVar3;
  uint uVar4;
  ulonglong uVar5;
  
  *param_1 = (longlong)(param_1 + 2);
  plVar1 = param_2 + 2;
  lVar3 = param_2[1];
  if ((longlong *)*param_2 != plVar1) {
    *param_1 = *param_2;
    param_1[2] = param_2[2];
    goto LAB_14001bc1a;
  }
  uVar5 = lVar3 + 1;
  uVar4 = (uint)uVar5;
  if (uVar4 < 8) {
    if ((uVar5 & 4) != 0) {
      *(int *)(param_1 + 2) = (int)param_2[2];
      *(undefined4 *)((longlong)param_1 + (uVar5 & 0xffffffff) + 0xc) =
           *(undefined4 *)((longlong)param_2 + (uVar5 & 0xffffffff) + 0xc);
      lVar3 = param_2[1];
      goto LAB_14001bc1a;
    }
    if (uVar4 == 0) goto LAB_14001bc1a;
    *(char *)(param_1 + 2) = (char)param_2[2];
    if ((uVar5 & 2) != 0) {
      *(undefined2 *)((longlong)param_1 + (uVar5 & 0xffffffff) + 0xe) =
           *(undefined2 *)((longlong)param_2 + (uVar5 & 0xffffffff) + 0xe);
      lVar3 = param_2[1];
      goto LAB_14001bc1a;
    }
  }
  else {
    param_1[2] = param_2[2];
    *(undefined8 *)((longlong)param_1 + (uVar5 & 0xffffffff) + 8) =
         *(undefined8 *)((longlong)param_2 + (uVar5 & 0xffffffff) + 8);
    lVar3 = (longlong)(param_1 + 2) - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
    uVar4 = uVar4 + (int)lVar3 & 0xfffffff8;
    if (7 < uVar4) {
      uVar2 = 0;
      do {
        uVar5 = (ulonglong)uVar2;
        uVar2 = uVar2 + 8;
        *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar5) =
             *(undefined8 *)((longlong)plVar1 + (uVar5 - lVar3));
      } while (uVar2 < uVar4);
    }
  }
  lVar3 = param_2[1];
LAB_14001bc1a:
  param_1[1] = lVar3;
  *param_2 = (longlong)plVar1;
  param_2[1] = 0;
  *(undefined1 *)(param_2 + 2) = 0;
  return;
}


// Function: FUN_14001bce0

void FUN_14001bce0(longlong *param_1,undefined1 *param_2,ulonglong param_3)

{
  undefined1 uVar1;
  longlong *_Dst;
  ulonglong local_20;
  
  _Dst = param_1 + 2;
  *param_1 = (longlong)_Dst;
  if ((param_2 == (undefined1 *)0x0) && (param_3 != 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string: construction from null is not valid",0);
  }
  local_20 = param_3;
  if (param_3 < 0x10) {
    if (param_3 == 1) {
      uVar1 = *param_2;
      param_1[1] = 1;
      *(undefined1 *)(param_1 + 2) = uVar1;
      *(undefined1 *)((longlong)param_1 + 0x11) = 0;
      return;
    }
    if (param_3 == 0) {
      param_1[1] = 0;
      *(undefined1 *)_Dst = 0;
      return;
    }
  }
  else {
    _Dst = (longlong *)FUN_14001f480(param_1,&local_20,0);
    *param_1 = (longlong)_Dst;
    param_1[2] = local_20;
  }
  memcpy(_Dst,param_2,param_3);
  param_1[1] = local_20;
  *(undefined1 *)(*param_1 + local_20) = 0;
  return;
}


// Function: FUN_14001be40

void FUN_14001be40(longlong *param_1,undefined8 *param_2)

{
  undefined1 uVar1;
  ulonglong _Size;
  undefined1 *_Src;
  longlong *_Dst;
  ulonglong local_20;
  
  _Size = param_2[1];
  _Dst = param_1 + 2;
  *param_1 = (longlong)_Dst;
  _Src = (undefined1 *)*param_2;
  local_20 = _Size;
  if (_Size < 0x10) {
    if (_Size == 1) {
      uVar1 = *_Src;
      param_1[1] = 1;
      *(undefined1 *)(param_1 + 2) = uVar1;
      *(undefined1 *)((longlong)param_1 + 0x11) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *(undefined1 *)_Dst = 0;
      return;
    }
  }
  else {
    _Dst = (longlong *)FUN_14001f480(param_1,&local_20,0);
    *param_1 = (longlong)_Dst;
    param_1[2] = local_20;
  }
  memcpy(_Dst,_Src,_Size);
  param_1[1] = local_20;
  *(undefined1 *)(*param_1 + local_20) = 0;
  return;
}


// Function: FUN_14001bee0

void FUN_14001bee0(longlong *param_1,undefined8 *param_2)

{
  FUN_14001bce0(param_1,(undefined1 *)*param_2,*(ulonglong *)((undefined1 *)*param_2 + -0x18));
  return;
}


// Function: FUN_14001bef0

void FUN_14001bef0(longlong *param_1)

{
  param_1[1] = 0;
  *param_1 = (longlong)(param_1 + 2);
  *(undefined1 *)(param_1 + 2) = 0;
  return;
}


// Function: FUN_14001bf10

void FUN_14001bf10(undefined8 *param_1)

{
  if ((undefined8 *)*param_1 != param_1 + 2) {
    free((undefined8 *)*param_1);
    return;
  }
  return;
}


// Function: FUN_14001bf30

undefined8 * FUN_14001bf30(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  size_t _Size;
  undefined8 uVar2;
  undefined8 *_Src;
  undefined8 *_Dst;
  longlong lVar3;
  
  _Size = param_2[1];
  _Dst = (undefined8 *)*param_1;
  _Src = (undefined8 *)*param_2;
  puVar1 = param_2 + 2;
  if (_Dst == param_1 + 2) {
    if (puVar1 == _Src) goto LAB_14001bfb0;
    *param_1 = _Src;
    param_1[1] = _Size;
    param_1[2] = param_2[2];
  }
  else {
    if (puVar1 == _Src) {
LAB_14001bfb0:
      if (param_2 != param_1) {
        lVar3 = 0;
        if (_Size != 0) {
          if (_Size == 1) {
            *(undefined1 *)_Dst = *(undefined1 *)_Src;
            lVar3 = param_2[1];
            _Dst = (undefined8 *)*param_1;
          }
          else {
            memcpy(_Dst,_Src,_Size);
            lVar3 = param_2[1];
            _Dst = (undefined8 *)*param_1;
          }
        }
        param_1[1] = lVar3;
        *(undefined1 *)((longlong)_Dst + lVar3) = 0;
        _Src = (undefined8 *)*param_2;
      }
      goto LAB_14001bf77;
    }
    *param_1 = _Src;
    uVar2 = param_1[2];
    param_1[1] = _Size;
    param_1[2] = param_2[2];
    if (_Dst != (undefined8 *)0x0) {
      *param_2 = _Dst;
      param_2[2] = uVar2;
      _Src = _Dst;
      goto LAB_14001bf77;
    }
  }
  *param_2 = puVar1;
  _Src = puVar1;
LAB_14001bf77:
  param_2[1] = 0;
  *(undefined1 *)_Src = 0;
  return param_1;
}


// Function: FUN_14001c010

undefined8 * FUN_14001c010(undefined8 *param_1,undefined8 *param_2)

{
  FUN_14001f3c0(param_1,param_2);
  return param_1;
}


// Function: FUN_14001c030

void FUN_14001c030(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026b80 + 0x10;
  return;
}


// Function: FUN_14001c0a0

void FUN_14001c0a0(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027840;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_1400278a0;
  return;
}


// Function: FUN_14001c120

void FUN_14001c120(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400278a0;
  FUN_14001b610(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001c150

void FUN_14001c150(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027840;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001c1c0

void FUN_14001c1c0(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026b90 + 0x10;
  return;
}


// Function: FUN_14001c230

void FUN_14001c230(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027840;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_1400278d0;
  return;
}


// Function: FUN_14001c2b0

void FUN_14001c2b0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400278d0;
  FUN_14001b610(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001c2e0

void FUN_14001c2e0(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027840;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001c350

void FUN_14001c350(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026ba0 + 0x10;
  return;
}


// Function: FUN_14001c3c0

void FUN_14001c3c0(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027840;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_140027900;
  return;
}


// Function: FUN_14001c440

void FUN_14001c440(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027900;
  FUN_14001b610(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001c470

void FUN_14001c470(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027840;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001c4e0

void FUN_14001c4e0(void *param_1)

{
  free(param_1);
  return;
}


// Function: FUN_14001c4f0

void FUN_14001c4f0(void)

{
  return;
}


// Function: FUN_14001c500

void FUN_14001c500(undefined8 *param_1,longlong *param_2)

{
  byte *pbVar1;
  undefined1 *local_38 [2];
  undefined1 local_28 [16];
  
  pbVar1 = (byte *)*param_2;
  if ((((param_2[1] != 7) || (*(int *)pbVar1 != 0x3931746d)) || (*(int *)(pbVar1 + 3) != 0x37333939)
      ) && (9 < *pbVar1 - 0x30)) {
    FUN_14001c660(param_1,param_2);
    return;
  }
  local_38[0] = local_28;
  FUN_14001d530((longlong *)local_38,"default",0x14002476e);
  FUN_14001c660(param_1,(longlong *)local_38);
  if (local_38[0] != local_28) {
    free(local_38[0]);
  }
  return;
}


// Function: FUN_14001c5b0

void FUN_14001c5b0(undefined8 *param_1,undefined8 *param_2)

{
  FUN_14001c5e0(param_1,(undefined1 *)*param_2,*(longlong *)((undefined1 *)*param_2 + -0x18));
  return;
}


// Function: FUN_14001c5d0

void FUN_14001c5d0(void)

{
  return;
}


// Function: FUN_14001c5e0

void FUN_14001c5e0(undefined8 *param_1,undefined1 *param_2,longlong param_3)

{
  undefined1 *local_38 [2];
  undefined1 local_28 [16];
  
  local_38[0] = local_28;
  if ((param_2 == (undefined1 *)0x0) && (param_3 != 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string: construction from null is not valid",0);
  }
  FUN_14001d530((longlong *)local_38,param_2,(longlong)(param_2 + param_3));
  FUN_14001c660(param_1,(longlong *)local_38);
  if (local_38[0] != local_28) {
    free(local_38[0]);
  }
  return;
}


// Function: FUN_14001c660

/* WARNING: Removing unreachable block (ram,0x00014001c7fb) */
/* WARNING: Removing unreachable block (ram,0x00014001c771) */
/* WARNING: Removing unreachable block (ram,0x00014001c838) */
/* WARNING: Removing unreachable block (ram,0x00014001c736) */
/* WARNING: Removing unreachable block (ram,0x00014001c7ec) */
/* WARNING: Removing unreachable block (ram,0x00014001c79e) */
/* WARNING: Removing unreachable block (ram,0x00014001c756) */

void FUN_14001c660(undefined8 *param_1,longlong *param_2)

{
  longlong lVar1;
  int *piVar2;
  code *pcVar3;
  byte bVar4;
  
  *param_1 = 0;
  param_1[1] = 0;
  *(undefined4 *)(param_1 + 2) = 0xffffffff;
  lVar1 = param_2[1];
  if (lVar1 == 7) {
    if ((*(int *)*param_2 != 0x61666564) || (*(int *)(*param_2 + 3) != 0x746c7561))
    goto LAB_14001c6db;
LAB_14001c6c0:
    pcVar3 = FUN_14001b900;
LAB_14001c782:
    param_1[1] = pcVar3;
    return;
  }
  if (lVar1 == 6) {
    piVar2 = (int *)*param_2;
    if ((*piVar2 == 0x65736472) && ((short)piVar2[1] == 0x6465)) {
      piVar2 = (int *)cpuid_basic_info(0);
      bVar4 = (byte)piVar2[2];
      if ((*piVar2 == 0) || ((piVar2[1] != 0x68747541 && (piVar2[1] != 0x756e6547))))
      goto LAB_14001c7a4;
      lVar1 = cpuid_Extended_Feature_Enumeration_info(7);
      bVar4 = (byte)*(undefined4 *)(lVar1 + 8);
      if ((*(uint *)(lVar1 + 4) & 0x40000) == 0) goto LAB_14001c7a4;
LAB_14001c7f6:
      lVar1 = cpuid_Version_info(1);
      pcVar3 = FUN_14001b930;
      if ((*(uint *)(lVar1 + 0xc) & 0x40000000) == 0) {
        pcVar3 = FUN_14001b8a0;
      }
      goto LAB_14001c782;
    }
    if ((*piVar2 != 0x61726472) || ((short)piVar2[1] != 0x646e)) {
      if ((*piVar2 != 0x646e6172) || ((short)piVar2[1] != 0x735f)) goto LAB_14001c6db;
      goto LAB_14001c6c0;
    }
  }
  else if (lVar1 == 5) {
    if ((*(int *)*param_2 != 0x6e726472) || ((char)((int *)*param_2)[1] != 'd')) goto LAB_14001c6db;
  }
  else {
    if (lVar1 == 2) {
      if (*(short *)*param_2 != 0x7768) {
LAB_14001c6db:
                    /* WARNING: Subroutine does not return */
        FUN_140021e20("random_device::random_device(const std::string&): unsupported token",
                      (byte)param_2);
      }
    }
    else if ((lVar1 != 8) || (param_2 = (longlong *)*param_2, *param_2 != 0x6572617764726168))
    goto LAB_14001c6db;
    piVar2 = (int *)cpuid_basic_info(0);
    if ((*piVar2 != 0) &&
       (((piVar2[1] == 0x68747541 || (piVar2[1] == 0x756e6547)) &&
        (lVar1 = cpuid_Extended_Feature_Enumeration_info(7), (*(uint *)(lVar1 + 4) & 0x40000) != 0))
       )) goto LAB_14001c7f6;
  }
  piVar2 = (int *)cpuid_basic_info(0);
  bVar4 = (byte)piVar2[2];
  if ((*piVar2 != 0) && ((piVar2[1] == 0x756e6547 || (piVar2[1] == 0x68747541)))) {
    lVar1 = cpuid_Version_info(1);
    bVar4 = (byte)*(undefined4 *)(lVar1 + 8);
    if ((*(uint *)(lVar1 + 0xc) & 0x40000000) != 0) {
      pcVar3 = FUN_14001b850;
      goto LAB_14001c782;
    }
  }
LAB_14001c7a4:
                    /* WARNING: Subroutine does not return */
  FUN_140021e20("random_device::random_device(const std::string&): device not available",bVar4);
}


// Function: FUN_14001c850

void FUN_14001c850(undefined8 *param_1,undefined8 *param_2)

{
  FUN_14001c5e0(param_1,(undefined1 *)*param_2,*(longlong *)((undefined1 *)*param_2 + -0x18));
  return;
}


// Function: FUN_14001c860

ulonglong FUN_14001c860(undefined8 *param_1)

{
  int iVar1;
  ulonglong uVar2;
  int *piVar3;
  byte bVar4;
  longlong lVar6;
  uint *_DstBuf;
  uint local_2c [3];
  uint *puVar5;
  
  if ((code *)param_1[1] != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00014001c87f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar2 = (*(code *)param_1[1])(*param_1);
    return uVar2;
  }
  lVar6 = 4;
  _DstBuf = local_2c;
  do {
    while( true ) {
      puVar5 = _DstBuf;
      iVar1 = _read(*(int *)(param_1 + 2),_DstBuf,(uint)lVar6);
      bVar4 = (byte)puVar5;
      if (iVar1 < 1) break;
      _DstBuf = (uint *)((longlong)_DstBuf + (longlong)iVar1);
      lVar6 = lVar6 - iVar1;
      if (lVar6 == 0) {
        return (ulonglong)local_2c[0];
      }
    }
    if (iVar1 != -1) break;
    piVar3 = _errno();
  } while (*piVar3 == 4);
                    /* WARNING: Subroutine does not return */
  FUN_140021e20("random_device could not be read",bVar4);
}


// Function: FUN_14001c960

void FUN_14001c960(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026bc0 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  return;
}


// Function: FUN_14001c9c0

void FUN_14001c9c0(undefined8 *param_1,longlong param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_9;
  
  *param_1 = PTR_DAT_140026bc0 + 0x10;
  lVar1 = *(longlong *)(param_2 + 8);
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),&local_9,0);
    param_1[1] = psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    param_1[1] = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  param_1[1] = lVar1;
  return;
}


// Function: FUN_14001ca30

void FUN_14001ca30(undefined8 *param_1,longlong *param_2)

{
  longlong lVar1;
  size_t *psVar2;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027960;
  lVar1 = *param_2;
  if (*(int *)(lVar1 + -8) < 0) {
    psVar2 = FUN_1400188c0((size_t *)(lVar1 + -0x18),local_19,0);
    param_1[1] = psVar2;
    return;
  }
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
    param_1[1] = lVar1;
    return;
  }
  LOCK();
  *(int *)(lVar1 + -8) = *(int *)(lVar1 + -8) + 1;
  UNLOCK();
  param_1[1] = lVar1;
  return;
}


// Function: FUN_14001cac0

void FUN_14001cac0(undefined8 *param_1)

{
  FUN_14001cae0(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001cae0

void FUN_14001cae0(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027960;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001cb50

longlong FUN_14001cb50(longlong param_1,longlong param_2)

{
  FUN_140018ab0((longlong *)(param_1 + 8),(longlong *)(param_2 + 8));
  return param_1;
}


// Function: FUN_14001cb70

longlong FUN_14001cb70(longlong param_1,longlong param_2)

{
  FUN_140019260((longlong *)(param_1 + 8),(longlong *)(param_2 + 8));
  return param_1;
}


// Function: FUN_14001cb90

void FUN_14001cb90(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026bc0 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026bd0 + 0x10;
  return;
}


// Function: FUN_14001cc00

void FUN_14001cc00(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027960;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_140027990;
  return;
}


// Function: FUN_14001cc80

void FUN_14001cc80(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027990;
  FUN_14001cae0(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001ccb0

void FUN_14001ccb0(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027960;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001cd20

void FUN_14001cd20(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026bc0 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026be0 + 0x10;
  return;
}


// Function: FUN_14001cd90

void FUN_14001cd90(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027960;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_1400279c0;
  return;
}


// Function: FUN_14001ce10

void FUN_14001ce10(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400279c0;
  FUN_14001cae0(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001ce40

void FUN_14001ce40(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027960;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001ceb0

void FUN_14001ceb0(undefined8 *param_1,char *param_2)

{
  size_t sVar1;
  size_t *psVar2;
  char *pcVar3;
  
  *param_1 = PTR_DAT_140026b60 + 0x10;
  pcVar3 = (char *)0xffffffffffffffff;
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    pcVar3 = param_2 + sVar1;
  }
  psVar2 = FUN_1400183c0(param_2,(longlong)pcVar3);
  param_1[1] = psVar2;
  *param_1 = PTR_DAT_140026bf0 + 0x10;
  return;
}


// Function: FUN_14001cf20

void FUN_14001cf20(undefined8 *param_1,longlong *param_2)

{
  size_t *psVar1;
  undefined1 local_19 [9];
  
  *param_1 = &PTR_FUN_140027840;
  psVar1 = (size_t *)*param_2;
  if ((int)psVar1[-1] < 0) {
    psVar1 = FUN_1400188c0(psVar1 + -3,local_19,0);
  }
  else if (*(int *)PTR_DAT_140026b10 == 0) {
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
  }
  else {
    LOCK();
    *(int *)(psVar1 + -1) = (int)psVar1[-1] + 1;
    UNLOCK();
  }
  param_1[1] = psVar1;
  *param_1 = &PTR_FUN_1400279f0;
  return;
}


// Function: FUN_14001cfa0

void FUN_14001cfa0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_1400279f0;
  FUN_14001b610(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001cfd0

void FUN_14001cfd0(undefined8 *param_1)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  *param_1 = &PTR_FUN_140027840;
  lVar3 = param_1[1];
  if (*(int *)PTR_DAT_140026b10 == 0) {
    iVar2 = *(int *)(lVar3 + -8);
    *(int *)(lVar3 + -8) = iVar2 + -1;
  }
  else {
    LOCK();
    piVar1 = (int *)(lVar3 + -8);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
  }
  if (0 < iVar2) {
    FUN_140020ac0();
    return;
  }
  free((void *)(lVar3 + -0x18));
  FUN_140020ac0();
  return;
}


// Function: FUN_14001d040

void FUN_14001d040(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027a20;
  FUN_140020aa0(param_1);
  free(param_1);
  return;
}


// Function: FUN_14001d070

void FUN_14001d070(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027a20;
  FUN_140020aa0(param_1);
  return;
}


// Function: FUN_14001d080

void FUN_14001d080(undefined8 *param_1)

{
  free((void *)*param_1);
  return;
}


// Function: FUN_14001d090

void FUN_14001d090(undefined8 *param_1)

{
  if ((undefined8 *)*param_1 != param_1 + 2) {
    free((undefined8 *)*param_1);
    return;
  }
  return;
}


// Function: FUN_14001d0b0

ulonglong *
FUN_14001d0b0(ulonglong *param_1,size_t param_2,ulonglong param_3,undefined1 *param_4,
             ulonglong param_5)

{
  undefined1 *_Dst;
  ulonglong uVar1;
  ulonglong *puVar2;
  ulonglong uVar3;
  size_t _Size;
  ulonglong uVar4;
  
  uVar1 = param_1[1];
  if (param_5 <= (param_3 + 0x3fffffffffffffff) - uVar1) {
    puVar2 = (ulonglong *)*param_1;
    uVar3 = (param_5 - param_3) + uVar1;
    if (puVar2 == param_1 + 2) {
      uVar4 = 0xf;
    }
    else {
      uVar4 = param_1[2];
    }
    if (uVar4 < uVar3) {
      FUN_14001f500(param_1,param_2,param_3,param_4,param_5);
    }
    else {
      _Dst = (undefined1 *)((longlong)puVar2 + param_2);
      _Size = uVar1 - (param_2 + param_3);
      if ((param_4 < puVar2) || ((undefined1 *)((longlong)puVar2 + uVar1) < param_4)) {
        if ((_Size != 0) && (param_3 != param_5)) {
          if (_Size == 1) {
            _Dst[param_5] = _Dst[param_3];
          }
          else {
            memmove(_Dst + param_5,_Dst + param_3,_Size);
          }
        }
        if (param_5 != 0) {
          if (param_5 == 1) {
            *_Dst = *param_4;
          }
          else {
            memcpy(_Dst,param_4,param_5);
          }
        }
      }
      else {
        FUN_14001d850(param_1,_Dst,param_3,param_4,param_5,_Size);
      }
    }
    param_1[1] = uVar3;
    *(undefined1 *)(*param_1 + uVar3) = 0;
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80("basic_string::_M_replace",(byte)uVar1);
}


// Function: FUN_14001d230

void FUN_14001d230(longlong param_1,undefined8 param_2)

{
  *(undefined8 *)(param_1 + 0x10) = param_2;
  return;
}


// Function: FUN_14001d240

void FUN_14001d240(undefined8 param_1,undefined8 *param_2)

{
  byte bVar1;
  undefined7 uVar2;
  
  bVar1 = (byte)param_2;
  uVar2 = (undefined7)((ulonglong)param_2 >> 8);
  if (-1 < (longlong)param_2) {
    FUN_1400210d0((size_t)param_2,param_2);
    return;
  }
  FUN_140021b90(param_2,bVar1);
  *param_2 = CONCAT71(uVar2,bVar1);
  return;
}


// Function: FUN_14001d260

void FUN_14001d260(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_14001d270

void FUN_14001d270(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_14001d280

void FUN_14001d280(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_14001d290

void FUN_14001d290(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_14001d2a0

void FUN_14001d2a0(longlong *param_1,ulonglong param_2,char param_3)

{
  char *_Dst;
  
  if (param_2 < 0x10) {
    if (param_2 == 0) goto LAB_14001d2c7;
    _Dst = (char *)*param_1;
    if (param_2 == 1) {
      *_Dst = param_3;
      goto LAB_14001d2c7;
    }
  }
  else {
    if (param_2 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (char *)FUN_1400210d0(param_2 + 1,param_2);
    param_1[2] = param_2;
    *param_1 = (longlong)_Dst;
  }
  memset(_Dst,(int)param_3,param_2);
LAB_14001d2c7:
  param_1[1] = param_2;
  *(undefined1 *)(*param_1 + param_2) = 0;
  return;
}


// Function: FUN_14001d480

void FUN_14001d480(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  undefined1 *_Dst;
  ulonglong _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size < 0x10) {
    _Dst = (undefined1 *)*param_1;
    if (_Size == 1) {
      *_Dst = *param_2;
      param_1[1] = 1;
      *(undefined1 *)(*param_1 + 1) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *_Dst = 0;
      return;
    }
  }
  else {
    if (_Size >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (undefined1 *)FUN_1400210d0(_Size + 1,param_2);
    param_1[2] = _Size;
    *param_1 = (longlong)_Dst;
  }
  memcpy(_Dst,param_2,_Size);
  param_1[1] = _Size;
  *(undefined1 *)(*param_1 + _Size) = 0;
  return;
}


// Function: FUN_14001d530

void FUN_14001d530(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  undefined1 *_Dst;
  ulonglong _Size;
  ulonglong local_20;
  
  _Size = param_3 - (longlong)param_2;
  local_20 = _Size;
  if (_Size < 0x10) {
    _Dst = (undefined1 *)*param_1;
    if (_Size == 1) {
      *_Dst = *param_2;
      param_1[1] = 1;
      *(undefined1 *)(*param_1 + 1) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *_Dst = 0;
      return;
    }
  }
  else {
    _Dst = (undefined1 *)FUN_14001f480(param_1,&local_20,0);
    *param_1 = (longlong)_Dst;
    param_1[2] = local_20;
  }
  memcpy(_Dst,param_2,_Size);
  param_1[1] = local_20;
  *(undefined1 *)(*param_1 + local_20) = 0;
  return;
}


// Function: FUN_14001d5d0

void FUN_14001d5d0(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  undefined1 *_Dst;
  ulonglong _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size < 0x10) {
    _Dst = (undefined1 *)*param_1;
    if (_Size == 1) {
      *_Dst = *param_2;
      param_1[1] = 1;
      *(undefined1 *)(*param_1 + 1) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *_Dst = 0;
      return;
    }
  }
  else {
    if (_Size >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (undefined1 *)FUN_1400210d0(_Size + 1,param_2);
    param_1[2] = _Size;
    *param_1 = (longlong)_Dst;
  }
  memcpy(_Dst,param_2,_Size);
  param_1[1] = _Size;
  *(undefined1 *)(*param_1 + _Size) = 0;
  return;
}


// Function: FUN_14001d690

void FUN_14001d690(longlong *param_1,longlong param_2)

{
  param_1[1] = param_2;
  *(undefined1 *)(*param_1 + param_2) = 0;
  return;
}


// Function: FUN_14001d6a0

void FUN_14001d6a0(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_14001d6c0

void FUN_14001d6c0(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_14001d6e0

void FUN_14001d6e0(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_14001d700

void FUN_14001d700(undefined1 *param_1,undefined1 *param_2,longlong param_3)

{
  size_t _Size;
  
  _Size = param_3 - (longlong)param_2;
  if (_Size == 1) {
    *param_1 = *param_2;
    return;
  }
  if (_Size == 0) {
    return;
  }
  memcpy(param_1,param_2,_Size);
  return;
}


// Function: FUN_14001d720

void FUN_14001d720(longlong *param_1,undefined8 param_2)

{
  FUN_14001f060(param_1,param_2);
  return;
}


// Function: FUN_14001d730

longlong *
FUN_14001d730(longlong *param_1,size_t param_2,ulonglong param_3,ulonglong param_4,char param_5)

{
  undefined1 *_Src;
  longlong lVar1;
  ulonglong uVar2;
  undefined1 *_Dst;
  longlong *plVar3;
  size_t _Size;
  ulonglong uVar4;
  
  lVar1 = param_1[1];
  if (param_4 <= (param_3 + 0x3fffffffffffffff) - lVar1) {
    plVar3 = (longlong *)*param_1;
    uVar4 = (param_4 - param_3) + lVar1;
    if (plVar3 == param_1 + 2) {
      uVar2 = 0xf;
    }
    else {
      uVar2 = param_1[2];
    }
    if (uVar2 < uVar4) {
      FUN_14001f500(param_1,param_2,param_3,(undefined1 *)0x0,param_4);
      plVar3 = (longlong *)*param_1;
    }
    else {
      _Size = lVar1 - (param_3 + param_2);
      if ((_Size != 0) && (param_3 != param_4)) {
        _Src = (undefined1 *)((longlong)plVar3 + param_3 + param_2);
        _Dst = (undefined1 *)((longlong)plVar3 + param_4 + param_2);
        if (_Size == 1) {
          *_Dst = *_Src;
          plVar3 = (longlong *)*param_1;
        }
        else {
          memmove(_Dst,_Src,_Size);
          plVar3 = (longlong *)*param_1;
        }
      }
    }
    if (param_4 != 0) {
      if (param_4 == 1) {
        *(char *)((longlong)plVar3 + param_2) = param_5;
        plVar3 = (longlong *)*param_1;
      }
      else {
        memset((char *)((longlong)plVar3 + param_2),(int)param_5,param_4);
        plVar3 = (longlong *)*param_1;
      }
    }
    param_1[1] = uVar4;
    *(undefined1 *)((longlong)plVar3 + uVar4) = 0;
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80("basic_string::_M_replace_aux",(byte)lVar1);
}


// Function: FUN_14001d850

void FUN_14001d850(undefined8 param_1,undefined1 *param_2,ulonglong param_3,undefined1 *param_4,
                  size_t param_5,size_t param_6)

{
  longlong lVar1;
  undefined1 *puVar2;
  size_t _Size;
  
  if (param_5 - 1 < param_3) {
    if (param_5 == 1) {
      *param_2 = *param_4;
    }
    else {
      memmove(param_2,param_4,param_5);
    }
  }
  if ((param_6 != 0) && (param_5 != param_3)) {
    if (param_6 == 1) {
      param_2[param_5] = param_2[param_3];
    }
    else {
      memmove(param_2 + param_5,param_2 + param_3,param_6);
    }
  }
  if (param_3 < param_5) {
    puVar2 = param_2 + param_3;
    if (puVar2 < param_4 + param_5) {
      if (param_4 < puVar2) {
        _Size = (longlong)puVar2 - (longlong)param_4;
        if (_Size == 1) {
          *param_2 = *param_4;
        }
        else {
          memmove(param_2,param_4,_Size);
        }
        puVar2 = param_2 + param_5;
        param_2 = param_2 + _Size;
        lVar1 = param_5 - _Size;
        if (lVar1 != 1) {
          if (lVar1 == 0) {
            return;
          }
          for (; lVar1 != 0; lVar1 = lVar1 + -1) {
            *param_2 = *puVar2;
            puVar2 = puVar2 + 1;
            param_2 = param_2 + 1;
          }
          return;
        }
      }
      else {
        puVar2 = param_4 + (param_5 - param_3);
        if (param_5 != 1) {
          for (; param_5 != 0; param_5 = param_5 - 1) {
            *param_2 = *puVar2;
            puVar2 = puVar2 + 1;
            param_2 = param_2 + 1;
          }
          return;
        }
      }
      *param_2 = *puVar2;
    }
    else {
      if (param_5 != 1) {
        memmove(param_2,param_4,param_5);
        return;
      }
      *param_2 = *param_4;
    }
  }
  return;
}


// Function: FUN_14001d970

undefined8 FUN_14001d970(undefined8 param_1)

{
  return param_1;
}


// Function: FUN_14001d980

longlong FUN_14001d980(longlong param_1)

{
  return param_1 + 0x10;
}


// Function: FUN_14001d990

void FUN_14001d990(longlong *param_1,ulonglong param_2,char param_3)

{
  char *_Dst;
  
  if (param_2 < 0x10) {
    if (param_2 == 0) goto LAB_14001d9b7;
    _Dst = (char *)*param_1;
    if (param_2 == 1) {
      *_Dst = param_3;
      goto LAB_14001d9b7;
    }
  }
  else {
    if (param_2 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (char *)FUN_1400210d0(param_2 + 1,param_2);
    param_1[2] = param_2;
    *param_1 = (longlong)_Dst;
  }
  memset(_Dst,(int)param_3,param_2);
LAB_14001d9b7:
  param_1[1] = param_2;
  *(undefined1 *)(*param_1 + param_2) = 0;
  return;
}


// Function: FUN_14001da10

longlong FUN_14001da10(longlong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  if (param_2 < (ulonglong)param_1[1]) {
    return *param_1 + param_2;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("basic_string::at: __n (which is %zu) >= this->size() (which is %zu)",param_2,
                param_1[1],param_4);
}


// Function: FUN_14001da50

longlong FUN_14001da50(longlong *param_1)

{
  return *param_1 + -1 + param_1[1];
}


// Function: FUN_14001da60

undefined8 * FUN_14001da60(undefined8 *param_1,undefined8 *param_2)

{
  *param_1 = *param_2;
  return param_1;
}


// Function: FUN_14001da70

void FUN_14001da70(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  uint uVar4;
  undefined8 *puVar5;
  uint uVar6;
  longlong lVar7;
  longlong lVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined8 *puVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  undefined8 *puVar14;
  uint uVar15;
  undefined8 uStack_40;
  undefined8 local_38;
  
  puVar11 = &local_38;
  if (param_1 == param_2) {
    return;
  }
  puVar14 = (undefined8 *)*param_1;
  puVar1 = param_1 + 2;
  puVar5 = (undefined8 *)*param_2;
  if (puVar14 == puVar1) {
    puVar2 = param_2 + 2;
    lVar7 = param_1[1];
    if (puVar2 == puVar5) {
      lVar8 = param_2[1];
      if (lVar7 == 0) {
        if (lVar8 == 0) {
          lVar7 = 0;
          lVar8 = 0;
          goto LAB_14001dabd;
        }
        uVar10 = lVar8 + 1;
        uVar15 = (uint)uVar10;
        if (uVar15 < 8) {
          if ((uVar10 & 4) != 0) {
            *(undefined4 *)puVar14 = *(undefined4 *)(param_2 + 2);
            *(undefined4 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 4)) =
                 *(undefined4 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 4));
            puVar5 = (undefined8 *)*param_2;
            lVar8 = param_2[1];
            goto LAB_14001dcef;
          }
          if (uVar15 == 0) goto LAB_14001dcef;
          *(undefined1 *)puVar14 = *(undefined1 *)(param_2 + 2);
          if ((uVar10 & 2) != 0) {
            *(undefined2 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 2)) =
                 *(undefined2 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 2));
            puVar5 = (undefined8 *)*param_2;
            lVar8 = param_2[1];
            goto LAB_14001dcef;
          }
        }
        else {
          *puVar14 = param_2[2];
          *(undefined8 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 8)) =
               *(undefined8 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 8);
          lVar7 = (longlong)puVar14 - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
          uVar15 = uVar15 + (int)lVar7 & 0xfffffff8;
          if (7 < uVar15) {
            uVar6 = 0;
            do {
              uVar10 = (ulonglong)uVar6;
              uVar6 = uVar6 + 8;
              *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar10) =
                   *(undefined8 *)((longlong)puVar2 + (uVar10 - lVar7));
            } while (uVar6 < uVar15);
          }
        }
        puVar5 = (undefined8 *)*param_2;
        lVar8 = param_2[1];
LAB_14001dcef:
        param_1[1] = lVar8;
        param_2[1] = 0;
        *(undefined1 *)puVar5 = 0;
        return;
      }
      uVar10 = lVar7 + 1;
      uVar15 = (uint)uVar10;
      if (lVar8 == 0) {
        if (uVar15 < 8) {
          if ((uVar10 & 4) != 0) {
            *(undefined4 *)(param_2 + 2) = *(undefined4 *)puVar14;
            *(undefined4 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 0xc) =
                 *(undefined4 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 4));
            puVar14 = (undefined8 *)*param_1;
            lVar7 = param_1[1];
            goto LAB_14001dc9a;
          }
          if (uVar15 == 0) goto LAB_14001dc9a;
          *(undefined1 *)(param_2 + 2) = *(undefined1 *)puVar14;
          if ((uVar10 & 2) != 0) {
            *(undefined2 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 0xe) =
                 *(undefined2 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 2));
            puVar14 = (undefined8 *)*param_1;
            lVar7 = param_1[1];
            goto LAB_14001dc9a;
          }
        }
        else {
          param_2[2] = *puVar14;
          *(undefined8 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 8) =
               *(undefined8 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 8));
          lVar7 = (longlong)puVar2 - ((ulonglong)(param_2 + 3) & 0xfffffffffffffff8);
          uVar15 = uVar15 + (int)lVar7 & 0xfffffff8;
          if (7 < uVar15) {
            uVar6 = 0;
            do {
              uVar10 = (ulonglong)uVar6;
              uVar6 = uVar6 + 8;
              *(undefined8 *)(((ulonglong)(param_2 + 3) & 0xfffffffffffffff8) + uVar10) =
                   *(undefined8 *)((longlong)puVar14 + (uVar10 - lVar7));
            } while (uVar6 < uVar15);
          }
        }
        puVar14 = (undefined8 *)*param_1;
        lVar7 = param_1[1];
LAB_14001dc9a:
        param_2[1] = lVar7;
        param_1[1] = 0;
        *(undefined1 *)puVar14 = 0;
        return;
      }
      uVar9 = lVar8 + 1;
      uVar6 = (uint)uVar9;
      puVar14 = puVar5;
      if (7 < uVar6) {
        uVar12 = 0;
        do {
          uVar4 = (int)uVar12 + 8;
          uVar13 = (ulonglong)uVar4;
          *(undefined8 *)((longlong)&local_38 + uVar12) = *(undefined8 *)((longlong)puVar5 + uVar12)
          ;
          uVar12 = uVar13;
        } while (uVar4 < (uVar6 & 0xfffffff8));
        puVar11 = (undefined8 *)((longlong)&local_38 + uVar13);
        puVar14 = (undefined8 *)(uVar13 + (longlong)puVar5);
      }
      lVar7 = 0;
      if ((uVar9 & 4) != 0) {
        *(undefined4 *)puVar11 = *(undefined4 *)puVar14;
        lVar7 = 4;
      }
      if ((uVar9 & 2) != 0) {
        *(undefined2 *)((longlong)puVar11 + lVar7) = *(undefined2 *)((longlong)puVar14 + lVar7);
        lVar7 = lVar7 + 2;
      }
      if ((uVar9 & 1) != 0) {
        *(undefined1 *)((longlong)puVar11 + lVar7) = *(undefined1 *)((longlong)puVar14 + lVar7);
      }
      if (uVar15 < 8) {
        if ((uVar10 & 4) == 0) {
          if ((uVar15 != 0) &&
             (*(undefined1 *)puVar5 = *(undefined1 *)(param_1 + 2), (uVar10 & 2) != 0)) {
            *(undefined2 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 2)) =
                 *(undefined2 *)((longlong)param_1 + (uVar10 & 0xffffffff) + 0xe);
          }
        }
        else {
          *(undefined4 *)puVar5 = *(undefined4 *)(param_1 + 2);
          *(undefined4 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 4)) =
               *(undefined4 *)((longlong)param_1 + (uVar10 & 0xffffffff) + 0xc);
        }
      }
      else {
        *puVar5 = param_1[2];
        *(undefined8 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 8)) =
             *(undefined8 *)((longlong)param_1 + (uVar10 & 0xffffffff) + 8);
        lVar7 = (longlong)puVar5 - ((ulonglong)(puVar5 + 1) & 0xfffffffffffffff8);
        uVar15 = (int)lVar7 + uVar15 & 0xfffffff8;
        if (7 < uVar15) {
          uVar4 = 0;
          do {
            uVar10 = (ulonglong)uVar4;
            uVar4 = uVar4 + 8;
            *(undefined8 *)(((ulonglong)(puVar5 + 1) & 0xfffffffffffffff8) + uVar10) =
                 *(undefined8 *)((longlong)puVar1 + (uVar10 - lVar7));
          } while (uVar4 < uVar15);
        }
      }
      if (uVar6 < 8) {
        if ((uVar9 & 4) == 0) {
          if (uVar6 != 0) {
            *(undefined1 *)(param_1 + 2) = (undefined1)local_38;
            if ((uVar9 & 2) != 0) {
              *(undefined2 *)((longlong)param_1 + (uVar9 & 0xffffffff) + 0xe) =
                   *(undefined2 *)((longlong)&uStack_40 + (uVar9 & 0xffffffff) + 6);
            }
          }
        }
        else {
          *(undefined4 *)(param_1 + 2) = (undefined4)local_38;
          *(undefined4 *)((longlong)param_1 + (uVar9 & 0xffffffff) + 0xc) =
               *(undefined4 *)((longlong)&uStack_40 + (uVar9 & 0xffffffff) + 4);
        }
      }
      else {
        param_1[2] = CONCAT44(local_38._4_4_,(undefined4)local_38);
        *(undefined8 *)((longlong)param_1 + (uVar9 & 0xffffffff) + 8) =
             *(undefined8 *)((longlong)&uStack_40 + (uVar9 & 0xffffffff));
        lVar7 = (longlong)puVar1 - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
        uVar15 = uVar6 + (int)lVar7 & 0xfffffff8;
        if (7 < uVar15) {
          uVar6 = 0;
          do {
            uVar10 = (ulonglong)uVar6;
            uVar6 = uVar6 + 8;
            *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar10) =
                 *(undefined8 *)((longlong)&local_38 + (uVar10 - lVar7));
          } while (uVar6 < uVar15);
        }
      }
      lVar8 = param_2[1];
      lVar7 = param_1[1];
      goto LAB_14001dabd;
    }
    uVar10 = lVar7 + 1;
    uVar3 = param_2[2];
    uVar15 = (uint)uVar10;
    if (uVar15 < 8) {
      if ((uVar10 & 4) == 0) {
        if (uVar15 != 0) {
          *(undefined1 *)(param_2 + 2) = *(undefined1 *)puVar14;
          if ((uVar10 & 2) == 0) goto LAB_14001dc3d;
          *(undefined2 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 0xe) =
               *(undefined2 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 2));
          lVar7 = param_1[1];
        }
      }
      else {
        *(undefined4 *)(param_2 + 2) = *(undefined4 *)puVar14;
        *(undefined4 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 0xc) =
             *(undefined4 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 4));
        lVar7 = param_1[1];
      }
    }
    else {
      param_2[2] = *puVar14;
      *(undefined8 *)((longlong)param_2 + (uVar10 & 0xffffffff) + 8) =
           *(undefined8 *)((longlong)puVar14 + ((uVar10 & 0xffffffff) - 8));
      lVar7 = (longlong)puVar2 - ((ulonglong)(param_2 + 3) & 0xfffffffffffffff8);
      uVar15 = uVar15 + (int)lVar7 & 0xfffffff8;
      if (7 < uVar15) {
        uVar6 = 0;
        do {
          uVar10 = (ulonglong)uVar6;
          uVar6 = uVar6 + 8;
          *(undefined8 *)(((ulonglong)(param_2 + 3) & 0xfffffffffffffff8) + uVar10) =
               *(undefined8 *)((longlong)puVar14 + (uVar10 - lVar7));
        } while (uVar6 < uVar15);
      }
LAB_14001dc3d:
      lVar7 = param_1[1];
    }
    *param_1 = puVar5;
    *param_2 = puVar2;
    param_1[2] = uVar3;
    lVar8 = param_2[1];
    goto LAB_14001dabd;
  }
  uVar3 = param_1[2];
  if (puVar5 == param_2 + 2) {
    lVar8 = param_2[1];
    uVar10 = lVar8 + 1;
    uVar15 = (uint)uVar10;
    if (uVar15 < 8) {
      if ((uVar10 & 4) == 0) {
        if (uVar15 != 0) {
          *(undefined1 *)(param_1 + 2) = *(undefined1 *)puVar5;
          if ((uVar10 & 2) == 0) goto LAB_14001dbea;
          *(undefined2 *)((longlong)param_1 + (uVar10 & 0xffffffff) + 0xe) =
               *(undefined2 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 2));
          lVar8 = param_2[1];
        }
      }
      else {
        *(undefined4 *)(param_1 + 2) = *(undefined4 *)puVar5;
        *(undefined4 *)((longlong)param_1 + (uVar10 & 0xffffffff) + 0xc) =
             *(undefined4 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 4));
        lVar8 = param_2[1];
      }
    }
    else {
      param_1[2] = *puVar5;
      *(undefined8 *)((longlong)param_1 + (uVar10 & 0xffffffff) + 8) =
           *(undefined8 *)((longlong)puVar5 + ((uVar10 & 0xffffffff) - 8));
      lVar7 = (longlong)puVar1 - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
      uVar15 = uVar15 + (int)lVar7 & 0xfffffff8;
      if (7 < uVar15) {
        uVar6 = 0;
        do {
          uVar10 = (ulonglong)uVar6;
          uVar6 = uVar6 + 8;
          *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar10) =
               *(undefined8 *)((longlong)puVar5 + (uVar10 - lVar7));
        } while (uVar6 < uVar15);
      }
LAB_14001dbea:
      lVar8 = param_2[1];
    }
    *param_2 = puVar14;
    *param_1 = puVar1;
  }
  else {
    *param_1 = puVar5;
    *param_2 = puVar14;
    param_1[2] = param_2[2];
    lVar8 = param_2[1];
  }
  param_2[2] = uVar3;
  lVar7 = param_1[1];
LAB_14001dabd:
  param_1[1] = lVar8;
  param_2[1] = lVar7;
  return;
}


// Function: FUN_14001e030

undefined8 FUN_14001e030(undefined8 *param_1)

{
  return *param_1;
}


// Function: FUN_14001e040

void FUN_14001e040(undefined8 *param_1)

{
  param_1[1] = 0;
  *(undefined1 *)*param_1 = 0;
  return;
}


// Function: FUN_14001e050

longlong FUN_14001e050(longlong *param_1,undefined1 *param_2)

{
  undefined1 *_Src;
  longlong lVar1;
  longlong lVar2;
  size_t _Size;
  longlong lVar3;
  
  lVar1 = *param_1;
  lVar3 = param_1[1] + -1;
  lVar2 = (longlong)param_2 - lVar1;
  _Size = lVar3 - lVar2;
  if (_Size != 0) {
    _Src = (undefined1 *)(lVar1 + 1 + lVar2);
    if (_Size == 1) {
      *param_2 = *_Src;
      lVar3 = param_1[1] + -1;
      lVar1 = *param_1;
    }
    else {
      memmove(param_2,_Src,_Size);
      lVar3 = param_1[1] + -1;
      lVar1 = *param_1;
    }
  }
  param_1[1] = lVar3;
  *(undefined1 *)(lVar1 + lVar3) = 0;
  return *param_1 + lVar2;
}


// Function: FUN_14001e0d0

longlong FUN_14001e0d0(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  longlong lVar1;
  
  lVar1 = (longlong)param_2 - *param_1;
  if (param_3 != *param_1 + param_1[1]) {
    FUN_14001f2a0(param_1,lVar1,param_3 - (longlong)param_2);
    return *param_1 + lVar1;
  }
  param_1[1] = lVar1;
  *param_2 = 0;
  return *param_1 + lVar1;
}


// Function: FUN_14001e130

longlong * FUN_14001e130(longlong *param_1,ulonglong param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  uVar1 = param_1[1];
  if (uVar1 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x140024209,param_2,uVar1
                 );
  }
  if (param_3 != 0xffffffffffffffff) {
    if (param_3 == 0) {
      return param_1;
    }
    if (uVar1 - param_2 <= param_3) {
      param_3 = uVar1 - param_2;
    }
    FUN_14001f2a0(param_1,param_2,param_3);
    return param_1;
  }
  param_1[1] = param_2;
  *(undefined1 *)(*param_1 + param_2) = 0;
  return param_1;
}


// Function: FUN_14001e1b0

longlong * FUN_14001e1b0(longlong *param_1,char *param_2)

{
  ulonglong uVar1;
  size_t sVar2;
  size_t _Size;
  ulonglong uVar3;
  longlong *plVar4;
  
  _Size = strlen(param_2);
  sVar2 = param_1[1];
  if (_Size <= 0x3fffffffffffffff - sVar2) {
    plVar4 = (longlong *)*param_1;
    uVar1 = sVar2 + _Size;
    if (plVar4 == param_1 + 2) {
      uVar3 = 0xf;
    }
    else {
      uVar3 = param_1[2];
    }
    if (uVar3 < uVar1) {
      FUN_14001f500(param_1,sVar2,0,param_2,_Size);
      plVar4 = (longlong *)*param_1;
    }
    else if (_Size != 0) {
      if (_Size == 1) {
        *(char *)((longlong)plVar4 + sVar2) = *param_2;
        plVar4 = (longlong *)*param_1;
      }
      else {
        memcpy((char *)((longlong)plVar4 + sVar2),param_2,_Size);
        plVar4 = (longlong *)*param_1;
      }
    }
    param_1[1] = uVar1;
    *(undefined1 *)((longlong)plVar4 + uVar1) = 0;
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80("basic_string::append",(byte)sVar2);
}


// Function: FUN_14001e560

void FUN_14001e560(longlong *param_1,ulonglong param_2,char param_3)

{
  FUN_14001d730(param_1,param_1[1],0,param_2,param_3);
  return;
}


// Function: FUN_14001e590

undefined8 * FUN_14001e590(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  size_t _Size;
  undefined8 uVar2;
  undefined8 *_Src;
  undefined8 *_Dst;
  longlong lVar3;
  
  _Size = param_2[1];
  _Dst = (undefined8 *)*param_1;
  _Src = (undefined8 *)*param_2;
  puVar1 = param_2 + 2;
  if (_Dst == param_1 + 2) {
    if (puVar1 == _Src) goto LAB_14001e610;
    *param_1 = _Src;
    param_1[1] = _Size;
    param_1[2] = param_2[2];
  }
  else {
    if (puVar1 == _Src) {
LAB_14001e610:
      if (param_1 != param_2) {
        lVar3 = 0;
        if (_Size != 0) {
          if (_Size == 1) {
            *(undefined1 *)_Dst = *(undefined1 *)_Src;
            lVar3 = param_2[1];
            _Dst = (undefined8 *)*param_1;
          }
          else {
            memcpy(_Dst,_Src,_Size);
            lVar3 = param_2[1];
            _Dst = (undefined8 *)*param_1;
          }
        }
        param_1[1] = lVar3;
        *(undefined1 *)((longlong)_Dst + lVar3) = 0;
        _Src = (undefined8 *)*param_2;
      }
      goto LAB_14001e5d7;
    }
    *param_1 = _Src;
    uVar2 = param_1[2];
    param_1[1] = _Size;
    param_1[2] = param_2[2];
    if (_Dst != (undefined8 *)0x0) {
      *param_2 = _Dst;
      param_2[2] = uVar2;
      _Src = _Dst;
      goto LAB_14001e5d7;
    }
  }
  *param_2 = puVar1;
  _Src = puVar1;
LAB_14001e5d7:
  param_2[1] = 0;
  *(undefined1 *)_Src = 0;
  return param_1;
}


// Function: FUN_14001e670

void FUN_14001e670(ulonglong *param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_14001d0b0(param_1,0,param_1[1],param_2,sVar1);
  return;
}


// Function: FUN_14001e6b0

void FUN_14001e6b0(ulonglong *param_1,undefined1 *param_2,ulonglong param_3)

{
  FUN_14001d0b0(param_1,0,param_1[1],param_2,param_3);
  return;
}


// Function: FUN_14001e6d0

undefined8 * FUN_14001e6d0(undefined8 *param_1,undefined8 *param_2)

{
  FUN_14001f3c0(param_1,param_2);
  return param_1;
}


// Function: FUN_14001e6f0

void FUN_14001e6f0(ulonglong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = param_2[1];
  uVar2 = uVar1 - param_3;
  if (param_4 < uVar1 - param_3) {
    uVar2 = param_4;
  }
  if (param_3 <= uVar1) {
    FUN_14001d0b0(param_1,0,param_1[1],(undefined1 *)(*param_2 + param_3),uVar2);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002427e,param_3,uVar1);
}


// Function: FUN_14001e740

void FUN_14001e740(ulonglong *param_1,undefined8 *param_2)

{
  FUN_14001d0b0(param_1,0,param_1[1],(undefined1 *)*param_2,param_2[1]);
  return;
}


// Function: FUN_14001e760

void FUN_14001e760(longlong *param_1,ulonglong param_2,char param_3)

{
  FUN_14001d730(param_1,0,param_1[1],param_2,param_3);
  return;
}


// Function: FUN_14001e780

longlong FUN_14001e780(ulonglong *param_1,longlong param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  
  uVar1 = param_2 - *param_1;
  if (uVar1 <= param_1[1]) {
    FUN_14001d0b0(param_1,uVar1,0,(undefined1 *)*param_3,param_3[1]);
    return *param_1 + uVar1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar1,
                param_1[1]);
}


// Function: FUN_14001e820

longlong FUN_14001e820(longlong *param_1,longlong param_2,ulonglong param_3,char param_4)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  FUN_14001d730(param_1,param_2 - lVar1,0,param_3,param_4);
  return *param_1 + (param_2 - lVar1);
}


// Function: FUN_14001e860

void FUN_14001e860(ulonglong *param_1,longlong param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  
  uVar1 = param_2 - *param_1;
  if (uVar1 <= param_1[1]) {
    FUN_14001d0b0(param_1,uVar1,0,(undefined1 *)*param_3,param_3[1]);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar1,
                param_1[1]);
}


// Function: FUN_14001e910

void FUN_14001e910(ulonglong *param_1,ulonglong param_2,undefined1 *param_3,ulonglong param_4)

{
  if (param_2 <= param_1[1]) {
    FUN_14001d0b0(param_1,param_2,0,param_3,param_4);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,param_2,
                param_1[1]);
}


// Function: FUN_14001e950

void FUN_14001e950(ulonglong *param_1,ulonglong param_2,undefined8 *param_3)

{
  if (param_2 <= param_1[1]) {
    FUN_14001d0b0(param_1,param_2,0,(undefined1 *)*param_3,param_3[1]);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,param_2,
                param_1[1]);
}


// Function: FUN_14001ea10

void FUN_14001ea10(longlong *param_1,ulonglong param_2,ulonglong param_3,char param_4)

{
  if (param_2 <= (ulonglong)param_1[1]) {
    FUN_14001d730(param_1,param_2,0,param_3,param_4);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002423a,param_2,
                param_1[1]);
}


// Function: FUN_14001ea60

void FUN_14001ea60(longlong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
  uVar1 = param_1[1];
  if (param_2 <= uVar1) {
    if (param_2 < uVar1) {
      param_1[1] = param_2;
      *(undefined1 *)(*param_1 + param_2) = 0;
    }
    return;
  }
  FUN_14001d730(param_1,uVar1,0,param_2 - uVar1,'\0');
  return;
}


// Function: FUN_14001eab0

void FUN_14001eab0(longlong *param_1,ulonglong param_2,char param_3)

{
  ulonglong uVar1;
  
  uVar1 = param_1[1];
  if (param_2 <= uVar1) {
    if (param_2 < uVar1) {
      param_1[1] = param_2;
      *(undefined1 *)(*param_1 + param_2) = 0;
    }
    return;
  }
  FUN_14001d730(param_1,uVar1,0,param_2 - uVar1,param_3);
  return;
}


// Function: FUN_14001eb00

void FUN_14001eb00(undefined8 *param_1,undefined8 param_2)

{
  *param_1 = param_2;
  return;
}


// Function: FUN_14001eb10

void FUN_14001eb10(undefined1 *param_1,undefined1 *param_2,size_t param_3)

{
  if (param_3 == 1) {
    *param_1 = *param_2;
    return;
  }
  if (param_3 == 0) {
    return;
  }
  memcpy(param_1,param_2,param_3);
  return;
}


// Function: FUN_14001eb30

void FUN_14001eb30(undefined1 *param_1,undefined1 *param_2,size_t param_3)

{
  if (param_3 == 1) {
    *param_1 = *param_2;
    return;
  }
  if (param_3 == 0) {
    return;
  }
  memmove(param_1,param_2,param_3);
  return;
}


// Function: FUN_14001eb50

void FUN_14001eb50(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = param_1[1];
  uVar2 = param_2 - *param_1;
  uVar3 = param_3 - param_2;
  if (uVar1 - uVar2 < (ulonglong)(param_3 - param_2)) {
    uVar3 = uVar1 - uVar2;
  }
  if (uVar2 <= uVar1) {
    FUN_14001d0b0(param_1,uVar2,uVar3,param_4,param_5 - (longlong)param_4);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar2,uVar1);
}


// Function: FUN_14001ebb0

void FUN_14001ebb0(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = param_1[1];
  uVar2 = param_2 - *param_1;
  uVar3 = param_3 - param_2;
  if (uVar1 - uVar2 < (ulonglong)(param_3 - param_2)) {
    uVar3 = uVar1 - uVar2;
  }
  if (uVar2 <= uVar1) {
    FUN_14001d0b0(param_1,uVar2,uVar3,param_4,param_5 - (longlong)param_4);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar2,uVar1);
}


// Function: FUN_14001ec10

void FUN_14001ec10(ulonglong *param_1,longlong param_2,longlong param_3,undefined8 *param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = param_1[1];
  uVar2 = param_2 - *param_1;
  uVar3 = param_3 - param_2;
  if (uVar1 - uVar2 < (ulonglong)(param_3 - param_2)) {
    uVar3 = uVar1 - uVar2;
  }
  if (uVar2 <= uVar1) {
    FUN_14001d0b0(param_1,uVar2,uVar3,(undefined1 *)*param_4,param_4[1]);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar2,uVar1);
}


// Function: FUN_14001ece0

void FUN_14001ece0(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  longlong param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = param_1[1];
  uVar2 = param_2 - *param_1;
  uVar3 = param_3 - param_2;
  if (uVar1 - uVar2 < (ulonglong)(param_3 - param_2)) {
    uVar3 = uVar1 - uVar2;
  }
  if (uVar2 <= uVar1) {
    FUN_14001d0b0(param_1,uVar2,uVar3,param_4,param_5 - (longlong)param_4);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar2,uVar1);
}


// Function: FUN_14001ed40

void FUN_14001ed40(ulonglong *param_1,longlong param_2,longlong param_3,undefined1 *param_4,
                  ulonglong param_5)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = param_1[1];
  uVar2 = param_2 - *param_1;
  uVar3 = param_3 - param_2;
  if (uVar1 - uVar2 < (ulonglong)(param_3 - param_2)) {
    uVar3 = uVar1 - uVar2;
  }
  if (uVar2 <= uVar1) {
    FUN_14001d0b0(param_1,uVar2,uVar3,param_4,param_5);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar2,uVar1);
}


// Function: FUN_14001edf0

void FUN_14001edf0(ulonglong *param_1,longlong param_2,longlong param_3,undefined8 *param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  
  uVar1 = param_1[1];
  uVar2 = param_2 - *param_1;
  uVar3 = param_3 - param_2;
  if (uVar1 - uVar2 < (ulonglong)(param_3 - param_2)) {
    uVar3 = uVar1 - uVar2;
  }
  if (uVar2 <= uVar1) {
    FUN_14001d0b0(param_1,uVar2,uVar3,(undefined1 *)*param_4,param_4[1]);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,uVar2,uVar1);
}


// Function: FUN_14001ee70

void FUN_14001ee70(ulonglong *param_1,ulonglong param_2,ulonglong param_3,char *param_4)

{
  ulonglong uVar1;
  size_t sVar2;
  ulonglong uVar3;
  
  sVar2 = strlen(param_4);
  uVar1 = param_1[1];
  uVar3 = uVar1 - param_2;
  if (param_3 < uVar1 - param_2) {
    uVar3 = param_3;
  }
  if (param_2 <= uVar1) {
    FUN_14001d0b0(param_1,param_2,uVar3,param_4,sVar2);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,param_2,uVar1);
}


// Function: FUN_14001eee0

void FUN_14001eee0(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined1 *param_4,
                  ulonglong param_5)

{
  ulonglong uVar1;
  
  uVar1 = param_1[1];
  if (uVar1 - param_2 <= param_3) {
    param_3 = uVar1 - param_2;
  }
  if (param_2 <= uVar1) {
    FUN_14001d0b0(param_1,param_2,param_3,param_4,param_5);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,param_2,uVar1);
}


// Function: FUN_14001ef30

void FUN_14001ef30(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 *param_4)

{
  ulonglong uVar1;
  
  uVar1 = param_1[1];
  if (uVar1 - param_2 <= param_3) {
    param_3 = uVar1 - param_2;
  }
  if (param_2 <= uVar1) {
    FUN_14001d0b0(param_1,param_2,param_3,(undefined1 *)*param_4,param_4[1]);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,param_2,uVar1);
}


// Function: FUN_14001f010

void FUN_14001f010(longlong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  char param_5)

{
  ulonglong uVar1;
  
  uVar1 = param_1[1];
  if (uVar1 - param_2 <= param_3) {
    param_3 = uVar1 - param_2;
  }
  if (param_2 <= uVar1) {
    FUN_14001d730(param_1,param_2,param_3,param_4,param_5);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x14002424f,param_2,uVar1);
}


// Function: FUN_14001f060

void FUN_14001f060(longlong *param_1,undefined8 param_2)

{
  longlong *plVar1;
  ulonglong uVar2;
  uint uVar3;
  void *_Dst;
  longlong *plVar4;
  uint uVar5;
  longlong lVar6;
  ulonglong uVar7;
  size_t _Size;
  
  plVar4 = (longlong *)*param_1;
  plVar1 = param_1 + 2;
  if (plVar4 == plVar1) {
    return;
  }
  uVar7 = param_1[1];
  if (uVar7 < 0x10) {
    uVar2 = uVar7 + 1;
    uVar3 = (uint)uVar2;
    if (uVar7 == 0) {
      *(char *)(param_1 + 2) = (char)*plVar4;
      free(plVar4);
      *param_1 = (longlong)plVar1;
      return;
    }
    if (7 < uVar3) {
      param_1[2] = *plVar4;
      *(undefined8 *)((longlong)param_1 + (uVar2 & 0xffffffff) + 8) =
           *(undefined8 *)((longlong)plVar4 + ((uVar2 & 0xffffffff) - 8));
      lVar6 = (longlong)plVar1 - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
      uVar3 = uVar3 + (int)lVar6 & 0xfffffff8;
      if (7 < uVar3) {
        uVar5 = 0;
        do {
          uVar7 = (ulonglong)uVar5;
          uVar5 = uVar5 + 8;
          *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar7) =
               *(undefined8 *)((longlong)plVar4 + (uVar7 - lVar6));
        } while (uVar5 < uVar3);
      }
      goto LAB_14001f0e7;
    }
    if ((uVar2 & 4) == 0) {
      if ((uVar3 != 0) && (*(char *)(param_1 + 2) = (char)*plVar4, (uVar2 & 2) != 0)) {
        *(undefined2 *)((longlong)param_1 + (uVar2 & 0xffffffff) + 0xe) =
             *(undefined2 *)((longlong)plVar4 + ((uVar2 & 0xffffffff) - 2));
      }
      goto LAB_14001f0e7;
    }
  }
  else {
    if ((ulonglong)param_1[2] <= uVar7) {
      return;
    }
    _Size = uVar7 + 1;
    if (-1 < (longlong)_Size) {
      _Dst = (void *)FUN_1400210d0(_Size,param_2);
      plVar4 = (longlong *)*param_1;
      memcpy(_Dst,plVar4,_Size);
      if (plVar1 != plVar4) {
        free(plVar4);
      }
      *param_1 = (longlong)_Dst;
      param_1[2] = uVar7;
      return;
    }
    uVar3 = FUN_140021b90(plVar4,(byte)param_2);
  }
  *(int *)(param_1 + 2) = (int)*plVar4;
  *(undefined4 *)((longlong)param_1 + (ulonglong)uVar3 + 0xc) =
       *(undefined4 *)((longlong)plVar4 + ((ulonglong)uVar3 - 4));
LAB_14001f0e7:
  free(plVar4);
  *param_1 = (longlong)plVar1;
  return;
}


// Function: FUN_14001f1f0

void FUN_14001f1f0(undefined8 *param_1,ulonglong param_2)

{
  size_t _Size;
  undefined8 *_Src;
  undefined1 *_Dst;
  ulonglong uVar1;
  ulonglong local_res10 [3];
  
  if (param_1 + 2 == (undefined8 *)*param_1) {
    uVar1 = 0xf;
  }
  else {
    uVar1 = param_1[2];
  }
  if (param_2 <= uVar1) {
    return;
  }
  local_res10[0] = param_2;
  _Dst = (undefined1 *)FUN_14001f480(param_1,local_res10,uVar1);
  _Src = (undefined8 *)*param_1;
  _Size = param_1[1] + 1;
  if (param_1[1] == 0) {
    *_Dst = *(undefined1 *)_Src;
  }
  else if (_Size != 0) {
    memcpy(_Dst,_Src,_Size);
  }
  if (param_1 + 2 != _Src) {
    free(_Src);
  }
  *param_1 = _Dst;
  param_1[2] = local_res10[0];
  return;
}


// Function: FUN_14001f2a0

void FUN_14001f2a0(longlong *param_1,longlong param_2,longlong param_3)

{
  longlong lVar1;
  undefined1 *_Dst;
  size_t _Size;
  undefined1 *_Src;
  
  lVar1 = param_1[1];
  _Size = lVar1 - (param_2 + param_3);
  if ((_Size != 0) && (param_3 != 0)) {
    _Src = (undefined1 *)(param_2 + param_3 + *param_1);
    _Dst = (undefined1 *)(*param_1 + param_2);
    if (_Size == 1) {
      *_Dst = *_Src;
      lVar1 = param_1[1];
    }
    else {
      memmove(_Dst,_Src,_Size);
      lVar1 = param_1[1];
    }
  }
  param_1[1] = lVar1 - param_3;
  *(undefined1 *)(*param_1 + (lVar1 - param_3)) = 0;
  return;
}


// Function: FUN_14001f310

void FUN_14001f310(longlong *param_1)

{
  longlong lVar1;
  
  lVar1 = param_1[1];
  param_1[1] = lVar1 + -1;
  *(undefined1 *)(*param_1 + -1 + lVar1) = 0;
  return;
}


// Function: FUN_14001f330

longlong * FUN_14001f330(longlong *param_1,undefined1 *param_2,size_t param_3)

{
  ulonglong uVar1;
  size_t sVar2;
  longlong *plVar3;
  ulonglong uVar4;
  
  sVar2 = param_1[1];
  plVar3 = (longlong *)*param_1;
  uVar1 = param_3 + sVar2;
  if (plVar3 == param_1 + 2) {
    uVar4 = 0xf;
  }
  else {
    uVar4 = param_1[2];
  }
  if (uVar4 < uVar1) {
    FUN_14001f500(param_1,sVar2,0,param_2,param_3);
    plVar3 = (longlong *)*param_1;
  }
  else if (param_3 != 0) {
    if (param_3 == 1) {
      *(undefined1 *)((longlong)plVar3 + sVar2) = *param_2;
      plVar3 = (longlong *)*param_1;
    }
    else {
      memcpy((undefined1 *)((longlong)plVar3 + sVar2),param_2,param_3);
      plVar3 = (longlong *)*param_1;
    }
  }
  param_1[1] = uVar1;
  *(undefined1 *)((longlong)plVar3 + uVar1) = 0;
  return param_1;
}


// Function: FUN_14001f3c0

void FUN_14001f3c0(undefined8 *param_1,undefined8 *param_2)

{
  ulonglong _Size;
  undefined8 *_Dst;
  ulonglong uVar1;
  ulonglong local_30;
  
  if (param_1 == param_2) {
    return;
  }
  _Dst = (undefined8 *)*param_1;
  _Size = param_2[1];
  if (param_1 + 2 == _Dst) {
    uVar1 = 0xf;
  }
  else {
    uVar1 = param_1[2];
  }
  if (uVar1 < _Size) {
    local_30 = _Size;
    _Dst = (undefined8 *)FUN_14001f480(param_1,&local_30,uVar1);
    if (param_1 + 2 != (undefined8 *)*param_1) {
      free((undefined8 *)*param_1);
    }
    *param_1 = _Dst;
    param_1[2] = local_30;
  }
  else if (_Size == 0) goto LAB_14001f3f3;
  if (_Size == 1) {
    *(undefined1 *)_Dst = *(undefined1 *)*param_2;
    _Dst = (undefined8 *)*param_1;
  }
  else {
    memcpy(_Dst,(undefined1 *)*param_2,_Size);
    _Dst = (undefined8 *)*param_1;
  }
LAB_14001f3f3:
  param_1[1] = _Size;
  *(undefined1 *)((longlong)_Dst + _Size) = 0;
  return;
}


// Function: FUN_14001f480

void FUN_14001f480(undefined8 param_1,ulonglong *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  size_t sVar3;
  
  uVar1 = *param_2;
  if (0x3fffffffffffffff < uVar1) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::_M_create",(byte)param_2);
  }
  sVar3 = uVar1 + 1;
  if ((param_3 < uVar1) && (uVar2 = param_3 * 2, uVar1 < uVar2)) {
    if (uVar2 < 0x4000000000000000) {
      *param_2 = uVar2;
      FUN_1400210d0(uVar2 + 1,param_2);
      return;
    }
    sVar3 = 0x4000000000000000;
    *param_2 = 0x3fffffffffffffff;
  }
  FUN_1400210d0(sVar3,param_2);
  return;
}


// Function: FUN_14001f500

void FUN_14001f500(undefined8 *param_1,size_t param_2,longlong param_3,undefined1 *param_4,
                  size_t param_5)

{
  undefined1 *_Src;
  undefined8 *_Memory;
  undefined1 *_Dst;
  ulonglong uVar1;
  size_t _Size;
  ulonglong local_50 [2];
  
  local_50[0] = (param_5 - param_3) + param_1[1];
  _Size = param_1[1] - (param_2 + param_3);
  if (param_1 + 2 == (undefined8 *)*param_1) {
    uVar1 = 0xf;
  }
  else {
    uVar1 = param_1[2];
  }
  _Dst = (undefined1 *)FUN_14001f480(param_1,local_50,uVar1);
  if (param_2 != 0) {
    if (param_2 == 1) {
      *_Dst = *(undefined1 *)*param_1;
    }
    else {
      memcpy(_Dst,(undefined1 *)*param_1,param_2);
    }
  }
  if ((param_4 != (undefined1 *)0x0) && (param_5 != 0)) {
    if (param_5 == 1) {
      _Dst[param_2] = *param_4;
    }
    else {
      memcpy(_Dst + param_2,param_4,param_5);
    }
  }
  _Memory = (undefined8 *)*param_1;
  if (_Size != 0) {
    _Src = (undefined1 *)((longlong)_Memory + param_2 + param_3);
    if (_Size == 1) {
      _Dst[param_2 + param_5] = *_Src;
    }
    else {
      memcpy(_Dst + param_2 + param_5,_Src,_Size);
    }
  }
  if (param_1 + 2 != _Memory) {
    free(_Memory);
  }
  *param_1 = _Dst;
  param_1[2] = local_50[0];
  return;
}


// Function: FUN_14001f630

void FUN_14001f630(char *param_1,size_t param_2,char param_3)

{
  if (param_2 == 1) {
    *param_1 = param_3;
    return;
  }
  if (param_2 == 0) {
    return;
  }
  memset(param_1,(int)param_3,param_2);
  return;
}


// Function: FUN_14001f660

void FUN_14001f660(longlong *param_1,undefined1 param_2)

{
  size_t sVar1;
  longlong *plVar2;
  ulonglong uVar3;
  
  sVar1 = param_1[1];
  plVar2 = (longlong *)*param_1;
  if (plVar2 == param_1 + 2) {
    uVar3 = 0xf;
  }
  else {
    uVar3 = param_1[2];
  }
  if (uVar3 < sVar1 + 1) {
    FUN_14001f500(param_1,sVar1,0,(undefined1 *)0x0,1);
    plVar2 = (longlong *)*param_1;
  }
  *(undefined1 *)((longlong)plVar2 + sVar1) = param_2;
  param_1[1] = sVar1 + 1;
  *(undefined1 *)(*param_1 + 1 + sVar1) = 0;
  return;
}


// Function: FUN_14001f6e0

void FUN_14001f6e0(longlong *param_1,longlong *param_2)

{
  longlong *plVar1;
  uint uVar2;
  longlong lVar3;
  uint uVar4;
  ulonglong uVar5;
  
  *param_1 = (longlong)(param_1 + 2);
  plVar1 = param_2 + 2;
  lVar3 = param_2[1];
  if (plVar1 != (longlong *)*param_2) {
    *param_1 = *param_2;
    param_1[2] = param_2[2];
    goto LAB_14001f70a;
  }
  uVar5 = lVar3 + 1;
  uVar4 = (uint)uVar5;
  if (uVar4 < 8) {
    if ((uVar5 & 4) != 0) {
      *(int *)(param_1 + 2) = (int)param_2[2];
      *(undefined4 *)((longlong)param_1 + (uVar5 & 0xffffffff) + 0xc) =
           *(undefined4 *)((longlong)param_2 + (uVar5 & 0xffffffff) + 0xc);
      lVar3 = param_2[1];
      goto LAB_14001f70a;
    }
    if (uVar4 == 0) goto LAB_14001f70a;
    *(char *)(param_1 + 2) = (char)param_2[2];
    if ((uVar5 & 2) != 0) {
      *(undefined2 *)((longlong)param_1 + (uVar5 & 0xffffffff) + 0xe) =
           *(undefined2 *)((longlong)param_2 + (uVar5 & 0xffffffff) + 0xe);
      lVar3 = param_2[1];
      goto LAB_14001f70a;
    }
  }
  else {
    param_1[2] = param_2[2];
    *(undefined8 *)((longlong)param_1 + (uVar5 & 0xffffffff) + 8) =
         *(undefined8 *)((longlong)param_2 + (uVar5 & 0xffffffff) + 8);
    lVar3 = (longlong)(param_1 + 2) - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
    uVar4 = uVar4 + (int)lVar3 & 0xfffffff8;
    if (7 < uVar4) {
      uVar2 = 0;
      do {
        uVar5 = (ulonglong)uVar2;
        uVar2 = uVar2 + 8;
        *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar5) =
             *(undefined8 *)((longlong)plVar1 + (uVar5 - lVar3));
      } while (uVar2 < uVar4);
    }
  }
  lVar3 = param_2[1];
LAB_14001f70a:
  param_1[1] = lVar3;
  *param_2 = (longlong)plVar1;
  param_2[1] = 0;
  *(undefined1 *)(param_2 + 2) = 0;
  return;
}


// Function: FUN_14001f7d0

void FUN_14001f7d0(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  uint uVar3;
  undefined8 *puVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint uVar7;
  
  *param_1 = param_1 + 2;
  puVar4 = (undefined8 *)*param_2;
  puVar1 = param_2 + 2;
  lVar5 = param_2[1];
  if (puVar1 != puVar4) {
    uVar2 = param_2[2];
    *param_1 = puVar4;
    *param_2 = puVar1;
    param_2[1] = 0;
    *(undefined1 *)(param_2 + 2) = 0;
    param_1[1] = lVar5;
    param_1[2] = uVar2;
    return;
  }
  uVar6 = lVar5 + 1;
  uVar7 = (uint)uVar6;
  if (uVar7 < 8) {
    if ((uVar6 & 4) != 0) {
      *(undefined4 *)(param_1 + 2) = *(undefined4 *)(param_2 + 2);
      *(undefined4 *)((longlong)param_1 + (uVar6 & 0xffffffff) + 0xc) =
           *(undefined4 *)((longlong)puVar4 + ((uVar6 & 0xffffffff) - 4));
      puVar4 = (undefined8 *)*param_2;
      lVar5 = param_2[1];
      goto LAB_14001f853;
    }
    if (uVar7 == 0) goto LAB_14001f853;
    *(undefined1 *)(param_1 + 2) = *(undefined1 *)(param_2 + 2);
    if ((uVar6 & 2) != 0) {
      *(undefined2 *)((longlong)param_1 + (uVar6 & 0xffffffff) + 0xe) =
           *(undefined2 *)((longlong)puVar4 + ((uVar6 & 0xffffffff) - 2));
      puVar4 = (undefined8 *)*param_2;
      lVar5 = param_2[1];
      goto LAB_14001f853;
    }
  }
  else {
    param_1[2] = param_2[2];
    *(undefined8 *)((longlong)param_1 + (uVar6 & 0xffffffff) + 8) =
         *(undefined8 *)((longlong)param_2 + (uVar6 & 0xffffffff) + 8);
    lVar5 = (longlong)(param_1 + 2) - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
    uVar7 = uVar7 + (int)lVar5 & 0xfffffff8;
    if (7 < uVar7) {
      uVar3 = 0;
      do {
        uVar6 = (ulonglong)uVar3;
        uVar3 = uVar3 + 8;
        *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar6) =
             *(undefined8 *)((longlong)puVar1 + (uVar6 - lVar5));
      } while (uVar3 < uVar7);
    }
  }
  puVar4 = (undefined8 *)*param_2;
  lVar5 = param_2[1];
LAB_14001f853:
  param_2[1] = 0;
  param_1[1] = lVar5;
  *(undefined1 *)puVar4 = 0;
  return;
}


// Function: FUN_14001f8f0

void FUN_14001f8f0(longlong *param_1,char *param_2)

{
  size_t sVar1;
  
  *param_1 = (longlong)(param_1 + 2);
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    FUN_14001d480(param_1,param_2,(longlong)(param_2 + sVar1));
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021c90("basic_string: construction from null is not valid",0);
}


// Function: FUN_14001f940

void FUN_14001f940(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  *param_1 = (longlong)(param_1 + 2);
  if ((param_2 == (undefined1 *)0x0) && (param_3 != 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string: construction from null is not valid",0);
  }
  FUN_14001d480(param_1,param_2,(longlong)(param_2 + param_3));
  return;
}


// Function: FUN_14001f9a0

void FUN_14001f9a0(longlong *param_1,undefined8 *param_2)

{
  undefined1 uVar1;
  ulonglong _Size;
  undefined1 *_Src;
  longlong *_Dst;
  
  _Size = param_2[1];
  _Dst = param_1 + 2;
  *param_1 = (longlong)_Dst;
  _Src = (undefined1 *)*param_2;
  if (_Size < 0x10) {
    if (_Size == 1) {
      uVar1 = *_Src;
      param_1[1] = 1;
      *(undefined1 *)(param_1 + 2) = uVar1;
      *(undefined1 *)((longlong)param_1 + 0x11) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *(undefined1 *)_Dst = 0;
      return;
    }
  }
  else {
    if (_Size >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (longlong *)FUN_1400210d0(_Size + 1,param_2);
    param_1[2] = _Size;
    *param_1 = (longlong)_Dst;
  }
  memcpy(_Dst,_Src,_Size);
  param_1[1] = _Size;
  *(undefined1 *)(*param_1 + _Size) = 0;
  return;
}


// Function: FUN_14001fb00

void FUN_14001fb00(longlong *param_1,longlong *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),*param_2 + uVar1);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242bc,param_3,uVar1);
}


// Function: FUN_14001fb50

void FUN_14001fb50(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    uVar2 = uVar1 - param_3;
    if (param_4 < uVar1 - param_3) {
      uVar2 = param_4;
    }
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),
                  (longlong)((undefined1 *)(*param_2 + param_3) + uVar2));
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242bc,param_3,uVar1);
}


// Function: FUN_14001fba0

void FUN_14001fba0(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    uVar2 = uVar1 - param_3;
    if (param_4 < uVar1 - param_3) {
      uVar2 = param_4;
    }
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),
                  (longlong)((undefined1 *)(*param_2 + param_3) + uVar2));
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242d7,param_3,uVar1);
}


// Function: FUN_14001fc10

void FUN_14001fc10(longlong *param_1)

{
  param_1[1] = 0;
  *param_1 = (longlong)(param_1 + 2);
  *(undefined1 *)(param_1 + 2) = 0;
  return;
}


// Function: FUN_14001fc30

void FUN_14001fc30(longlong *param_1,ulonglong param_2,char param_3)

{
  longlong *_Dst;
  
  _Dst = param_1 + 2;
  *param_1 = (longlong)_Dst;
  if (param_2 < 0x10) {
    if (param_2 != 0) {
      if (param_2 != 1) goto LAB_14001fc8c;
      *(char *)(param_1 + 2) = param_3;
    }
    param_1[1] = param_2;
    *(undefined1 *)((longlong)_Dst + param_2) = 0;
    return;
  }
  if (param_2 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::_M_create",(byte)param_2);
  }
  _Dst = (longlong *)FUN_1400210d0(param_2 + 1,param_2);
  param_1[2] = param_2;
  *param_1 = (longlong)_Dst;
LAB_14001fc8c:
  memset(_Dst,(int)param_3,param_2);
  param_1[1] = param_2;
  *(undefined1 *)(*param_1 + param_2) = 0;
  return;
}


// Function: FUN_14001fd90

void FUN_14001fd90(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  undefined1 uVar1;
  longlong *_Dst;
  ulonglong _Size;
  
  _Dst = param_1 + 2;
  _Size = param_3 - (longlong)param_2;
  *param_1 = (longlong)_Dst;
  param_1[1] = 0;
  if (_Size < 0x10) {
    if (_Size == 1) {
      uVar1 = *param_2;
      param_1[1] = 1;
      *(undefined1 *)(param_1 + 2) = uVar1;
      *(undefined1 *)((longlong)param_1 + 0x11) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *(undefined1 *)_Dst = 0;
      return;
    }
  }
  else {
    if (_Size >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (longlong *)FUN_1400210d0(_Size + 1,param_2);
    param_1[2] = _Size;
    *param_1 = (longlong)_Dst;
  }
  memcpy(_Dst,param_2,_Size);
  param_1[1] = _Size;
  *(undefined1 *)(*param_1 + _Size) = 0;
  return;
}


// Function: FUN_14001ff30

void FUN_14001ff30(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  undefined8 uVar2;
  uint uVar3;
  undefined8 *puVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint uVar7;
  
  *param_1 = param_1 + 2;
  puVar4 = (undefined8 *)*param_2;
  puVar1 = param_2 + 2;
  lVar5 = param_2[1];
  if (puVar1 != puVar4) {
    uVar2 = param_2[2];
    *param_1 = puVar4;
    *param_2 = puVar1;
    param_2[1] = 0;
    *(undefined1 *)(param_2 + 2) = 0;
    param_1[1] = lVar5;
    param_1[2] = uVar2;
    return;
  }
  uVar6 = lVar5 + 1;
  uVar7 = (uint)uVar6;
  if (uVar7 < 8) {
    if ((uVar6 & 4) != 0) {
      *(undefined4 *)(param_1 + 2) = *(undefined4 *)(param_2 + 2);
      *(undefined4 *)((longlong)param_1 + (uVar6 & 0xffffffff) + 0xc) =
           *(undefined4 *)((longlong)puVar4 + ((uVar6 & 0xffffffff) - 4));
      puVar4 = (undefined8 *)*param_2;
      lVar5 = param_2[1];
      goto LAB_14001ffb3;
    }
    if (uVar7 == 0) goto LAB_14001ffb3;
    *(undefined1 *)(param_1 + 2) = *(undefined1 *)(param_2 + 2);
    if ((uVar6 & 2) != 0) {
      *(undefined2 *)((longlong)param_1 + (uVar6 & 0xffffffff) + 0xe) =
           *(undefined2 *)((longlong)puVar4 + ((uVar6 & 0xffffffff) - 2));
      puVar4 = (undefined8 *)*param_2;
      lVar5 = param_2[1];
      goto LAB_14001ffb3;
    }
  }
  else {
    param_1[2] = param_2[2];
    *(undefined8 *)((longlong)param_1 + (uVar6 & 0xffffffff) + 8) =
         *(undefined8 *)((longlong)param_2 + (uVar6 & 0xffffffff) + 8);
    lVar5 = (longlong)(param_1 + 2) - ((ulonglong)(param_1 + 3) & 0xfffffffffffffff8);
    uVar7 = uVar7 + (int)lVar5 & 0xfffffff8;
    if (7 < uVar7) {
      uVar3 = 0;
      do {
        uVar6 = (ulonglong)uVar3;
        uVar3 = uVar3 + 8;
        *(undefined8 *)(((ulonglong)(param_1 + 3) & 0xfffffffffffffff8) + uVar6) =
             *(undefined8 *)((longlong)puVar1 + (uVar6 - lVar5));
      } while (uVar3 < uVar7);
    }
  }
  puVar4 = (undefined8 *)*param_2;
  lVar5 = param_2[1];
LAB_14001ffb3:
  param_2[1] = 0;
  param_1[1] = lVar5;
  *(undefined1 *)puVar4 = 0;
  return;
}


// Function: FUN_140020050

void FUN_140020050(longlong *param_1,char *param_2)

{
  size_t sVar1;
  
  *param_1 = (longlong)(param_1 + 2);
  if (param_2 != (char *)0x0) {
    sVar1 = strlen(param_2);
    FUN_14001d480(param_1,param_2,(longlong)(param_2 + sVar1));
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021c90("basic_string: construction from null is not valid",0);
}


// Function: FUN_1400200a0

void FUN_1400200a0(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  *param_1 = (longlong)(param_1 + 2);
  if ((param_2 == (undefined1 *)0x0) && (param_3 != 0)) {
                    /* WARNING: Subroutine does not return */
    FUN_140021c90("basic_string: construction from null is not valid",0);
  }
  FUN_14001d480(param_1,param_2,(longlong)(param_2 + param_3));
  return;
}


// Function: FUN_140020100

void FUN_140020100(longlong *param_1,undefined8 *param_2)

{
  undefined1 uVar1;
  ulonglong _Size;
  undefined1 *_Src;
  longlong *_Dst;
  
  _Size = param_2[1];
  _Dst = param_1 + 2;
  *param_1 = (longlong)_Dst;
  _Src = (undefined1 *)*param_2;
  if (_Size < 0x10) {
    if (_Size == 1) {
      uVar1 = *_Src;
      param_1[1] = 1;
      *(undefined1 *)(param_1 + 2) = uVar1;
      *(undefined1 *)((longlong)param_1 + 0x11) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *(undefined1 *)_Dst = 0;
      return;
    }
  }
  else {
    if (_Size >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (longlong *)FUN_1400210d0(_Size + 1,param_2);
    param_1[2] = _Size;
    *param_1 = (longlong)_Dst;
  }
  memcpy(_Dst,_Src,_Size);
  param_1[1] = _Size;
  *(undefined1 *)(*param_1 + _Size) = 0;
  return;
}


// Function: FUN_140020260

void FUN_140020260(longlong *param_1,longlong *param_2,ulonglong param_3)

{
  ulonglong uVar1;
  
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),*param_2 + uVar1);
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242bc,param_3,uVar1);
}


// Function: FUN_1400202b0

void FUN_1400202b0(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    uVar2 = uVar1 - param_3;
    if (param_4 < uVar1 - param_3) {
      uVar2 = param_4;
    }
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),
                  (longlong)((undefined1 *)(*param_2 + param_3) + uVar2));
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242bc,param_3,uVar1);
}


// Function: FUN_140020300

void FUN_140020300(longlong *param_1,longlong *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  *param_1 = (longlong)(param_1 + 2);
  uVar1 = param_2[1];
  if (param_3 <= uVar1) {
    uVar2 = uVar1 - param_3;
    if (param_4 < uVar1 - param_3) {
      uVar2 = param_4;
    }
    FUN_14001d480(param_1,(undefined1 *)(*param_2 + param_3),
                  (longlong)((undefined1 *)(*param_2 + param_3) + uVar2));
    return;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020bd0("%s: __pos (which is %zu) > this->size() (which is %zu)",0x1400242d7,param_3,uVar1);
}


// Function: FUN_140020370

void FUN_140020370(longlong *param_1)

{
  param_1[1] = 0;
  *param_1 = (longlong)(param_1 + 2);
  *(undefined1 *)(param_1 + 2) = 0;
  return;
}


// Function: FUN_140020390

void FUN_140020390(longlong *param_1,ulonglong param_2,char param_3)

{
  longlong *_Dst;
  
  _Dst = param_1 + 2;
  *param_1 = (longlong)_Dst;
  if (param_2 < 0x10) {
    if (param_2 != 0) {
      if (param_2 != 1) goto LAB_1400203ec;
      *(char *)(param_1 + 2) = param_3;
    }
    param_1[1] = param_2;
    *(undefined1 *)((longlong)_Dst + param_2) = 0;
    return;
  }
  if (param_2 >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
    FUN_140021d80("basic_string::_M_create",(byte)param_2);
  }
  _Dst = (longlong *)FUN_1400210d0(param_2 + 1,param_2);
  param_1[2] = param_2;
  *param_1 = (longlong)_Dst;
LAB_1400203ec:
  memset(_Dst,(int)param_3,param_2);
  param_1[1] = param_2;
  *(undefined1 *)(*param_1 + param_2) = 0;
  return;
}


// Function: FUN_1400204f0

void FUN_1400204f0(longlong *param_1,undefined1 *param_2,longlong param_3)

{
  undefined1 uVar1;
  longlong *_Dst;
  ulonglong _Size;
  
  _Dst = param_1 + 2;
  _Size = param_3 - (longlong)param_2;
  *param_1 = (longlong)_Dst;
  param_1[1] = 0;
  if (_Size < 0x10) {
    if (_Size == 1) {
      uVar1 = *param_2;
      param_1[1] = 1;
      *(undefined1 *)(param_1 + 2) = uVar1;
      *(undefined1 *)((longlong)param_1 + 0x11) = 0;
      return;
    }
    if (_Size == 0) {
      param_1[1] = 0;
      *(undefined1 *)_Dst = 0;
      return;
    }
  }
  else {
    if (_Size >> 0x3e != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140021d80("basic_string::_M_create",(byte)param_2);
    }
    _Dst = (longlong *)FUN_1400210d0(_Size + 1,param_2);
    param_1[2] = _Size;
    *param_1 = (longlong)_Dst;
  }
  memcpy(_Dst,param_2,_Size);
  param_1[1] = _Size;
  *(undefined1 *)(*param_1 + _Size) = 0;
  return;
}


// Function: FUN_1400205c0

void FUN_1400205c0(undefined8 *param_1)

{
  if ((undefined8 *)*param_1 != param_1 + 2) {
    free((undefined8 *)*param_1);
    return;
  }
  return;
}


// Function: FUN_1400205e0

undefined8 * FUN_1400205e0(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  size_t _Size;
  undefined8 uVar2;
  undefined8 *_Src;
  undefined8 *_Dst;
  longlong lVar3;
  
  _Size = param_2[1];
  _Dst = (undefined8 *)*param_1;
  _Src = (undefined8 *)*param_2;
  puVar1 = param_2 + 2;
  if (_Dst == param_1 + 2) {
    if (puVar1 == _Src) goto LAB_140020660;
    *param_1 = _Src;
    param_1[1] = _Size;
    param_1[2] = param_2[2];
  }
  else {
    if (puVar1 == _Src) {
LAB_140020660:
      if (param_1 != param_2) {
        lVar3 = 0;
        if (_Size != 0) {
          if (_Size == 1) {
            *(undefined1 *)_Dst = *(undefined1 *)_Src;
            _Dst = (undefined8 *)*param_1;
            lVar3 = param_2[1];
          }
          else {
            memcpy(_Dst,_Src,_Size);
            _Dst = (undefined8 *)*param_1;
            lVar3 = param_2[1];
          }
        }
        param_1[1] = lVar3;
        *(undefined1 *)((longlong)_Dst + lVar3) = 0;
        _Src = (undefined8 *)*param_2;
      }
      goto LAB_140020627;
    }
    *param_1 = _Src;
    uVar2 = param_1[2];
    param_1[1] = _Size;
    param_1[2] = param_2[2];
    if (_Dst != (undefined8 *)0x0) {
      *param_2 = _Dst;
      param_2[2] = uVar2;
      _Src = _Dst;
      goto LAB_140020627;
    }
  }
  *param_2 = puVar1;
  _Src = puVar1;
LAB_140020627:
  param_2[1] = 0;
  *(undefined1 *)_Src = 0;
  return param_1;
}


// Function: FUN_1400206c0

void FUN_1400206c0(ulonglong *param_1,char *param_2)

{
  size_t sVar1;
  
  sVar1 = strlen(param_2);
  FUN_14001d0b0(param_1,0,param_1[1],param_2,sVar1);
  return;
}


// Function: FUN_140020700

undefined8 * FUN_140020700(undefined8 *param_1,undefined8 *param_2)

{
  FUN_14001f3c0(param_1,param_2);
  return param_1;
}


// Function: FUN_140020720

ulonglong * FUN_140020720(ulonglong *param_1,undefined8 *param_2)

{
  FUN_14001d0b0(param_1,0,param_1[1],(undefined1 *)*param_2,param_2[1]);
  return param_1;
}


// Function: FUN_140020750

longlong * FUN_140020750(longlong *param_1,char param_2)

{
  FUN_14001d730(param_1,0,param_1[1],1,param_2);
  return param_1;
}


// Function: FUN_140020780

longlong FUN_140020780(longlong *param_1,longlong param_2)

{
  return *param_1 + param_2;
}


// Function: FUN_140020790

longlong * FUN_140020790(longlong *param_1,char *param_2)

{
  ulonglong uVar1;
  size_t sVar2;
  size_t _Size;
  ulonglong uVar3;
  longlong *plVar4;
  
  _Size = strlen(param_2);
  sVar2 = param_1[1];
  if (_Size <= 0x3fffffffffffffff - sVar2) {
    plVar4 = (longlong *)*param_1;
    uVar1 = _Size + sVar2;
    if (plVar4 == param_1 + 2) {
      uVar3 = 0xf;
    }
    else {
      uVar3 = param_1[2];
    }
    if (uVar3 < uVar1) {
      FUN_14001f500(param_1,sVar2,0,param_2,_Size);
      plVar4 = (longlong *)*param_1;
    }
    else if (_Size != 0) {
      if (_Size == 1) {
        *(char *)((longlong)plVar4 + sVar2) = *param_2;
        plVar4 = (longlong *)*param_1;
      }
      else {
        memcpy((char *)((longlong)plVar4 + sVar2),param_2,_Size);
        plVar4 = (longlong *)*param_1;
      }
    }
    param_1[1] = uVar1;
    *(undefined1 *)((longlong)plVar4 + uVar1) = 0;
    return param_1;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140021d80("basic_string::append",(byte)sVar2);
}


// Function: FUN_140020a30

void FUN_140020a30(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027a50;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_140020a60

void FUN_140020a60(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027a50;
  FUN_140020ac0();
  return;
}


// Function: FUN_140020a70

void FUN_140020a70(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027a80;
  FUN_140020ac0();
  free(param_1);
  return;
}


// Function: FUN_140020aa0

void FUN_140020aa0(undefined8 *param_1)

{
  *param_1 = &PTR_FUN_140027a80;
  FUN_140020ac0();
  return;
}


// Function: FUN_140020ab0

void FUN_140020ab0(void *param_1)

{
  free(param_1);
  return;
}


// Function: FUN_140020ac0

void FUN_140020ac0(void)

{
  return;
}


// Function: FUN_140020ad0

void FUN_140020ad0(void *param_1)

{
  free(param_1);
  return;
}


// Function: FUN_140020ae0

void FUN_140020ae0(void)

{
  return;
}


// Function: FUN_140020af0

void FUN_140020af0(void)

{
                    /* WARNING: Subroutine does not return */
  FUN_140012ac0(*(undefined **)PTR_PTR_140026b40);
}


// Function: FUN_140020b10

undefined * FUN_140020b10(void)

{
  return *(undefined **)PTR_PTR_140026b30;
}


// Function: FUN_140020b20

undefined * FUN_140020b20(undefined1 *param_1)

{
  undefined *puVar1;
  
  if (param_1 == (undefined1 *)0x0) {
    param_1 = &LAB_1400159c0;
  }
  LOCK();
  puVar1 = *(undefined **)PTR_PTR_140026b30;
  *(undefined1 **)PTR_PTR_140026b30 = param_1;
  UNLOCK();
  return puVar1;
}


// Function: FUN_140020b40

undefined * FUN_140020b40(void)

{
  return *(undefined **)PTR_PTR_140026b40;
}


// Function: FUN_140020b50

undefined * FUN_140020b50(undefined *param_1)

{
  undefined *puVar1;
  
  if (param_1 == (undefined *)0x0) {
    param_1 = FUN_140020c70;
  }
  LOCK();
  puVar1 = *(undefined **)PTR_PTR_140026b40;
  *(undefined **)PTR_PTR_140026b40 = param_1;
  UNLOCK();
  return puVar1;
}


// Function: FUN_140020b70

undefined8 FUN_140020b70(void)

{
  return DAT_140023140;
}


// Function: FUN_140020b80

undefined8 FUN_140020b80(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = DAT_140023140;
  LOCK();
  DAT_140023140 = param_1;
  UNLOCK();
  return uVar1;
}


// Function: FUN_140020b90

undefined4 FUN_140020b90(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140021510();
  return CONCAT31((int3)((uint)*(int *)(lVar1 + 8) >> 8),*(int *)(lVar1 + 8) != 0);
}


// Function: FUN_140020bb0

undefined4 FUN_140020bb0(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140021510();
  return *(undefined4 *)(lVar1 + 8);
}


// Function: FUN_140020bd0

void FUN_140020bd0(char *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  size_t sVar2;
  ulonglong uVar3;
  ulonglong *puVar4;
  longlong lVar5;
  ulonglong local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  undefined8 auStack_50 [5];
  char acStack_28 [8];
  ulonglong *local_20;
  
  auStack_50[0] = 0x140020bf0;
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  sVar2 = strlen(param_1);
  lVar5 = sVar2 + 0x200;
  auStack_50[0] = 0x140020c06;
  uVar3 = FUN_14000c120();
  lVar1 = -uVar3;
  local_20 = &local_res10;
  *(undefined8 *)((longlong)auStack_50 + lVar1) = 0x140020c21;
  FUN_140015600(acStack_28 + lVar1,lVar5,param_1,&local_res10);
  *(undefined8 *)((longlong)auStack_50 + lVar1) = 0x140020c2b;
  puVar4 = FUN_1400211b0(0x10,(byte)lVar5);
  *(undefined8 *)((longlong)auStack_50 + lVar1) = 0x140020c39;
  FUN_14001c350(puVar4,acStack_28 + lVar1);
                    /* WARNING: Subroutine does not return */
  *(undefined **)((longlong)auStack_50 + lVar1) = &UNK_140020c4f;
  FUN_140021a30((longlong)puVar4,&PTR_PTR_140027160,FUN_14001c470);
}


// Function: FUN_140020c70

void FUN_140020c70(void)

{
                    /* WARNING: Subroutine does not return */
  FUN_140012aa0(*(undefined **)PTR_PTR_140026b30);
}


// Function: FUN_140020f70

longlong * FUN_140020f70(longlong *param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  
  puVar1 = (undefined1 *)*param_3;
  puVar2 = (undefined1 *)*param_2;
  uVar3 = *(ulonglong *)(puVar1 + -0x18);
  uVar4 = *(ulonglong *)(puVar2 + -0x18);
  puVar5 = (undefined8 *)FUN_140018930(0,0);
  *(undefined4 *)(puVar5 + 2) = 0;
  *puVar5 = 0;
  *(undefined1 *)(puVar5 + 3) = 0;
  *param_1 = (longlong)(puVar5 + 3);
  FUN_14001a020(param_1,uVar4 + uVar3);
  FUN_140018d10(param_1,puVar2,uVar4);
  FUN_140018d10(param_1,puVar1,uVar3);
  return param_1;
}


// Function: FUN_140021010

longlong * FUN_140021010(longlong *param_1,undefined1 param_2,undefined8 *param_3)

{
  undefined1 *puVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  undefined1 local_res10 [24];
  
  puVar1 = (undefined1 *)*param_3;
  uVar2 = *(ulonglong *)(puVar1 + -0x18);
  local_res10[0] = param_2;
  puVar3 = (undefined8 *)FUN_140018930(0,0);
  *(undefined4 *)(puVar3 + 2) = 0;
  *puVar3 = 0;
  *(undefined1 *)(puVar3 + 3) = 0;
  *param_1 = (longlong)(puVar3 + 3);
  FUN_14001a020(param_1,uVar2 + 1);
  FUN_140018d10(param_1,local_res10,1);
  FUN_140018d10(param_1,puVar1,uVar2);
  return param_1;
}


// Function: FUN_1400210d0

void FUN_1400210d0(size_t param_1,undefined8 param_2)

{
  size_t _Size;
  void *pvVar1;
  code *pcVar2;
  ulonglong *puVar3;
  
  _Size = 1;
  if (param_1 != 0) {
    _Size = param_1;
  }
  while( true ) {
    pvVar1 = malloc(_Size);
    if (pvVar1 != (void *)0x0) {
      return;
    }
    pcVar2 = (code *)FUN_140020b70();
    if (pcVar2 == (code *)0x0) break;
    (*pcVar2)();
  }
  puVar3 = FUN_1400211b0(8,(byte)param_2);
  *puVar3 = (ulonglong)(PTR_DAT_140026c20 + 0x10);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar3,&PTR_PTR_140027260,FUN_140020aa0);
}


// Function: FUN_1400211b0

ulonglong * FUN_1400211b0(longlong param_1,byte param_2)

{
  ulonglong *puVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  
  puVar1 = malloc(param_1 + 0xa0U);
  if (puVar1 == (ulonglong *)0x0) {
    puVar1 = FUN_1400146d0(param_1 + 0xa0U,param_2);
    if (puVar1 == (ulonglong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140020c70();
    }
  }
  *puVar1 = 0;
  puVar1[0x13] = 0;
  puVar3 = (undefined8 *)((ulonglong)(puVar1 + 1) & 0xfffffffffffffff8);
  for (uVar2 = (ulonglong)
               (((int)puVar1 - (int)(undefined8 *)((ulonglong)(puVar1 + 1) & 0xfffffffffffffff8)) +
                0xa0U >> 3); uVar2 != 0; uVar2 = uVar2 - 1) {
    *puVar3 = 0;
    puVar3 = puVar3 + 1;
  }
  return puVar1 + 0x14;
}


// Function: FUN_140021220

longlong FUN_140021220(longlong *param_1)

{
  longlong *plVar1;
  longlong *plVar2;
  int iVar3;
  longlong *plVar4;
  
  plVar4 = (longlong *)FUN_140021510();
  plVar1 = param_1 + -10;
  plVar2 = (longlong *)*plVar4;
  if (*param_1 + 0xb8b1aabcbcd4d500U < 2) {
    iVar3 = (int)param_1[-5];
    if (iVar3 < 0) {
      iVar3 = -iVar3;
    }
    *(int *)(param_1 + -5) = iVar3 + 1;
    *(int *)(plVar4 + 1) = (int)plVar4[1] + -1;
    if (plVar2 != plVar1) {
      param_1[-6] = (longlong)plVar2;
      *plVar4 = (longlong)plVar1;
    }
    return param_1[-1];
  }
  if (plVar2 == (longlong *)0x0) {
    *plVar4 = (longlong)plVar1;
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020c70();
}


// Function: FUN_1400212a0

void FUN_1400212a0(longlong *param_1)

{
  if (param_1 != (longlong *)0x0) {
    FUN_140021220(param_1);
    if (*param_1 + 0xb8b1aabcbcd4d500U < 2) {
                    /* WARNING: Subroutine does not return */
      FUN_140012aa0((undefined *)param_1[-7]);
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020c70();
}


// Function: FUN_1400213d0

longlong FUN_1400213d0(void)

{
  longlong *plVar1;
  longlong lVar2;
  
  plVar1 = (longlong *)FUN_140021510();
  plVar1 = (longlong *)*plVar1;
  lVar2 = 0;
  if (plVar1 != (longlong *)0x0) {
    if ((*(byte *)(plVar1 + 10) & 1) != 0) {
      plVar1 = (longlong *)(*plVar1 + -0x90);
    }
    lVar2 = *plVar1;
  }
  return lVar2;
}


// Function: FUN_140021400

void FUN_140021400(void)

{
  longlong lVar1;
  longlong *plVar2;
  int iVar3;
  
  plVar2 = (longlong *)FUN_140021520();
  lVar1 = *plVar2;
  if (lVar1 != 0) {
    if (1 < *(longlong *)(lVar1 + 0x50) + 0xb8b1aabcbcd4d500U) {
      *plVar2 = 0;
      FUN_14000ca10(lVar1 + 0x50);
      return;
    }
    iVar3 = *(int *)(lVar1 + 0x28);
    if (iVar3 < 0) {
      iVar3 = iVar3 + 1;
      if (iVar3 == 0) {
        *plVar2 = *(longlong *)(lVar1 + 0x20);
      }
    }
    else {
      iVar3 = iVar3 + -1;
      if (iVar3 == 0) {
        *plVar2 = *(longlong *)(lVar1 + 0x20);
        FUN_14000ca10(lVar1 + 0x50);
        return;
      }
      if (iVar3 == -1) {
                    /* WARNING: Subroutine does not return */
        FUN_140020c70();
      }
    }
    *(int *)(lVar1 + 0x28) = iVar3;
  }
  return;
}


// Function: FUN_140021490

void FUN_140021490(void *param_1)

{
  if ((param_1 < (void *)(DAT_140023198 + (longlong)DAT_140023190)) && (DAT_140023190 < param_1)) {
    FUN_140014570((longlong)param_1,(byte)(void *)(DAT_140023198 + (longlong)DAT_140023190));
    return;
  }
  free(param_1);
  return;
}


// Function: FUN_1400214c0

void FUN_1400214c0(longlong param_1)

{
  void *_Memory;
  
  _Memory = (void *)(param_1 + -0xa0);
  if ((_Memory < (void *)(DAT_140023198 + (longlong)DAT_140023190)) && (DAT_140023190 < _Memory)) {
    FUN_140014570((longlong)_Memory,(byte)(void *)(DAT_140023198 + (longlong)DAT_140023190));
    return;
  }
  free(_Memory);
  return;
}


// Function: FUN_140021500

undefined8 FUN_140021500(longlong param_1)

{
  return *(undefined8 *)(param_1 + -8);
}


// Function: FUN_140021510

void FUN_140021510(void)

{
  FUN_14000cca0((size_t *)&DAT_1400232a0);
  return;
}


// Function: FUN_140021520

void FUN_140021520(void)

{
  FUN_14000cca0((size_t *)&DAT_1400232a0);
  return;
}


// Function: FUN_140021530

ulonglong FUN_140021530(longlong param_1)

{
  undefined *puVar1;
  DWORD DVar2;
  ulonglong in_RAX;
  undefined8 uVar3;
  ulonglong *puVar4;
  PCONDITION_VARIABLE pRVar5;
  byte bVar6;
  code *pcVar7;
  PCONDITION_VARIABLE pRVar8;
  ulonglong uVar9;
  
  puVar1 = PTR_DAT_140026b10;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    *(undefined1 *)(param_1 + 1) = 0;
  }
  else {
    bVar6 = 0x10;
    in_RAX = FUN_14000c370((int *)&DAT_140023270,FUN_140015510);
    if ((*(int *)puVar1 != 0) && (in_RAX = FUN_14000c4c0(DAT_140023230), (int)in_RAX != 0)) {
      puVar4 = FUN_1400211b0(8,bVar6);
      *puVar4 = (ulonglong)&PTR_FUN_140027750;
                    /* WARNING: Subroutine does not return */
      FUN_140021a30((longlong)puVar4,&PTR_PTR_140027040,FUN_1400157a0);
    }
    *(undefined1 *)(param_1 + 1) = 0;
    if (*(int *)puVar1 != 0) {
      in_RAX = FUN_14000c370((int *)&DAT_140023260,FUN_1400154c0);
      bVar6 = (byte)*(int *)puVar1;
      if (*(int *)puVar1 != 0) {
        pRVar5 = DAT_140023220;
        uVar3 = FUN_14000c170(DAT_140023220);
        if ((int)uVar3 != 0) {
          FUN_140015c20(pRVar5,bVar6);
          puVar1 = PTR_DAT_140026b10;
          if (*(char *)&pRVar5->Ptr == '\0') {
            if (*(int *)PTR_DAT_140026b10 == 0) {
              uVar9 = 0;
              if (*(char *)&pRVar5->Ptr == '\0') {
                if (*(char *)((longlong)&pRVar5->Ptr + 1) != '\0') {
                  puVar4 = FUN_1400211b0(8,bVar6);
                  FUN_140015720(puVar4);
                    /* WARNING: Subroutine does not return */
                  FUN_140021a30((longlong)puVar4,&PTR_PTR_140027020,FUN_140015760);
                }
                *(undefined1 *)((longlong)&pRVar5->Ptr + 1) = 1;
                uVar9 = 1;
              }
            }
            else {
              pcVar7 = FUN_140015510;
              FUN_14000c370((int *)&DAT_140023270,FUN_140015510);
              if ((*(int *)puVar1 != 0) && (uVar3 = FUN_14000c4c0(DAT_140023230), (int)uVar3 != 0))
              {
                puVar4 = FUN_1400211b0(8,(byte)pcVar7);
                *puVar4 = (ulonglong)&PTR_FUN_140027750;
                    /* WARNING: Subroutine does not return */
                FUN_140021a30((longlong)puVar4,&PTR_PTR_140027040,FUN_1400157a0);
              }
              while (bVar6 = (byte)pcVar7, *(char *)&pRVar5->Ptr == '\0') {
                if (*(char *)((longlong)&pRVar5->Ptr + 1) == '\0') {
                  *(undefined1 *)((longlong)&pRVar5->Ptr + 1) = 1;
                  uVar9 = 1;
                  goto LAB_1400216f5;
                }
                pRVar8 = DAT_140023220;
                if ((*(int *)puVar1 != 0) &&
                   (FUN_14000c370((int *)&DAT_140023260,FUN_1400154c0), pRVar8 = DAT_140023220,
                   *(int *)puVar1 != 0)) {
                  FUN_14000c370((int *)&DAT_140023270,FUN_140015510);
                }
                pcVar7 = (code *)DAT_140023230;
                DVar2 = FUN_14000c1b0(pRVar8,DAT_140023230);
                if (DVar2 != 0) {
                  puVar4 = FUN_1400211b0(8,(byte)pcVar7);
                  *puVar4 = (ulonglong)&PTR_FUN_140027780;
                    /* WARNING: Subroutine does not return */
                  FUN_140021a30((longlong)puVar4,&PTR_PTR_140027060,FUN_1400157e0);
                }
              }
              uVar9 = 0;
LAB_1400216f5:
              if ((*(int *)puVar1 != 0) && (uVar3 = FUN_14000c520(DAT_140023230), (int)uVar3 != 0))
              {
                puVar4 = FUN_1400211b0(8,bVar6);
                *puVar4 = (ulonglong)&PTR_FUN_1400277b0;
                    /* WARNING: Subroutine does not return */
                FUN_140021a30((longlong)puVar4,&PTR_PTR_140027080,FUN_140015820);
              }
            }
          }
          else {
            uVar9 = 0;
          }
          return uVar9;
        }
        in_RAX = (ulonglong)*(uint *)puVar1;
        if ((*(uint *)puVar1 != 0) && (in_RAX = FUN_14000c520(DAT_140023230), (int)in_RAX != 0)) {
          puVar4 = FUN_1400211b0(8,bVar6);
          *puVar4 = (ulonglong)&PTR_FUN_1400277b0;
                    /* WARNING: Subroutine does not return */
          FUN_140021a30((longlong)puVar4,&PTR_PTR_140027080,FUN_140015820);
        }
      }
    }
  }
  return in_RAX;
}


// Function: FUN_140021630

undefined4 FUN_140021630(char *param_1,byte param_2)

{
  undefined *puVar1;
  DWORD DVar2;
  undefined8 uVar3;
  ulonglong *puVar4;
  byte bVar5;
  code *pcVar6;
  undefined4 uVar7;
  PCONDITION_VARIABLE pRVar8;
  
  puVar1 = PTR_DAT_140026b10;
  if (*param_1 == '\0') {
    if (*(int *)PTR_DAT_140026b10 == 0) {
      uVar7 = 0;
      if (*param_1 == '\0') {
        if (param_1[1] != '\0') {
          puVar4 = FUN_1400211b0(8,param_2);
          FUN_140015720(puVar4);
                    /* WARNING: Subroutine does not return */
          FUN_140021a30((longlong)puVar4,&PTR_PTR_140027020,FUN_140015760);
        }
        param_1[1] = '\x01';
        uVar7 = 1;
      }
    }
    else {
      pcVar6 = FUN_140015510;
      FUN_14000c370((int *)&DAT_140023270,FUN_140015510);
      if ((*(int *)puVar1 != 0) && (uVar3 = FUN_14000c4c0(DAT_140023230), (int)uVar3 != 0)) {
        puVar4 = FUN_1400211b0(8,(byte)pcVar6);
        *puVar4 = (ulonglong)&PTR_FUN_140027750;
                    /* WARNING: Subroutine does not return */
        FUN_140021a30((longlong)puVar4,&PTR_PTR_140027040,FUN_1400157a0);
      }
      while (bVar5 = (byte)pcVar6, *param_1 == '\0') {
        if (param_1[1] == '\0') {
          param_1[1] = '\x01';
          uVar7 = 1;
          goto LAB_1400216f5;
        }
        pRVar8 = DAT_140023220;
        if ((*(int *)puVar1 != 0) &&
           (FUN_14000c370((int *)&DAT_140023260,FUN_1400154c0), pRVar8 = DAT_140023220,
           *(int *)puVar1 != 0)) {
          FUN_14000c370((int *)&DAT_140023270,FUN_140015510);
        }
        pcVar6 = (code *)DAT_140023230;
        DVar2 = FUN_14000c1b0(pRVar8,DAT_140023230);
        if (DVar2 != 0) {
          puVar4 = FUN_1400211b0(8,(byte)pcVar6);
          *puVar4 = (ulonglong)&PTR_FUN_140027780;
                    /* WARNING: Subroutine does not return */
          FUN_140021a30((longlong)puVar4,&PTR_PTR_140027060,FUN_1400157e0);
        }
      }
      uVar7 = 0;
LAB_1400216f5:
      if ((*(int *)puVar1 != 0) && (uVar3 = FUN_14000c520(DAT_140023230), (int)uVar3 != 0)) {
        puVar4 = FUN_1400211b0(8,bVar5);
        *puVar4 = (ulonglong)&PTR_FUN_1400277b0;
                    /* WARNING: Subroutine does not return */
        FUN_140021a30((longlong)puVar4,&PTR_PTR_140027080,FUN_140015820);
      }
    }
  }
  else {
    uVar7 = 0;
  }
  return uVar7;
}


// Function: FUN_140021870

PCONDITION_VARIABLE FUN_140021870(undefined1 *param_1)

{
  PCONDITION_VARIABLE in_RAX;
  undefined8 uVar1;
  ulonglong *puVar2;
  undefined *puVar3;
  PCONDITION_VARIABLE pRVar4;
  byte bVar5;
  PVOID pvVar6;
  PVOID pvVar7;
  
  puVar3 = PTR_DAT_140026b10;
  if (*(int *)PTR_DAT_140026b10 == 0) {
    param_1[1] = 0;
    *param_1 = 1;
  }
  else {
    bVar5 = 0x10;
    in_RAX = (PCONDITION_VARIABLE)FUN_14000c370((int *)&DAT_140023270,FUN_140015510);
    pvVar7 = (PVOID)(ulonglong)*(uint *)puVar3;
    if (*(uint *)puVar3 != 0) {
      in_RAX = (PCONDITION_VARIABLE)FUN_14000c4c0(DAT_140023230);
      if ((int)in_RAX != 0) {
        puVar2 = FUN_1400211b0(8,bVar5);
        *puVar2 = (ulonglong)&PTR_FUN_140027750;
                    /* WARNING: Subroutine does not return */
        FUN_140021a30((longlong)puVar2,&PTR_PTR_140027040,FUN_1400157a0);
      }
    }
    param_1[1] = 0;
    *param_1 = 1;
    if (*(int *)puVar3 != 0) {
      in_RAX = (PCONDITION_VARIABLE)FUN_14000c370((int *)&DAT_140023260,FUN_1400154c0);
      pvVar6 = (PVOID)(ulonglong)*(uint *)puVar3;
      if (*(uint *)puVar3 != 0) {
        pRVar4 = DAT_140023220;
        uVar1 = FUN_14000c170(DAT_140023220);
        if ((int)uVar1 != 0) {
          FUN_140015c20(pRVar4,(byte)pvVar6);
          *(undefined4 *)&pRVar4[-0x14].Ptr = 0;
          pRVar4[-0x12].Ptr = pvVar6;
          pRVar4[-0x11].Ptr = pvVar7;
          puVar3 = FUN_140020b40();
          pRVar4[-0x10].Ptr = puVar3;
          puVar3 = FUN_140020b10();
          pRVar4[-0xf].Ptr = puVar3;
          pRVar4[-8].Ptr = (PVOID)0x474e5543432b2b00;
          pRVar4[-7].Ptr = FUN_140012900;
          return pRVar4 + -0x14;
        }
        in_RAX = (PCONDITION_VARIABLE)(ulonglong)*(uint *)puVar3;
        if (*(uint *)puVar3 != 0) {
          in_RAX = (PCONDITION_VARIABLE)FUN_14000c520(DAT_140023230);
          if ((int)in_RAX != 0) {
            puVar2 = FUN_1400211b0(8,(byte)pvVar6);
            *puVar2 = (ulonglong)&PTR_FUN_1400277b0;
                    /* WARNING: Subroutine does not return */
            FUN_140021a30((longlong)puVar2,&PTR_PTR_140027080,FUN_140015820);
          }
        }
      }
    }
  }
  return in_RAX;
}


// Function: FUN_140021980

longlong FUN_140021980(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  undefined *puVar1;
  
  *(undefined4 *)(param_1 + -0xa0) = 0;
  *(undefined8 *)(param_1 + -0x90) = param_2;
  *(undefined8 *)(param_1 + -0x88) = param_3;
  puVar1 = FUN_140020b40();
  *(undefined **)(param_1 + -0x80) = puVar1;
  puVar1 = FUN_140020b10();
  *(undefined **)(param_1 + -0x78) = puVar1;
  *(undefined8 *)(param_1 + -0x40) = 0x474e5543432b2b00;
  *(code **)(param_1 + -0x38) = FUN_140012900;
  return param_1 + -0xa0;
}


// Function: FUN_1400219e0

void FUN_1400219e0(void)

{
  longlong lVar1;
  longlong *plVar2;
  
  plVar2 = (longlong *)FUN_140021510();
  lVar1 = *plVar2;
  *(int *)(plVar2 + 1) = (int)plVar2[1] + 1;
  if (lVar1 != 0) {
    if (*(longlong *)(lVar1 + 0x50) + 0xb8b1aabcbcd4d500U < 2) {
      *(int *)(lVar1 + 0x28) = -*(int *)(lVar1 + 0x28);
    }
    else {
      *plVar2 = 0;
    }
    FUN_14000c9c0((longlong *)(lVar1 + 0x50));
    FUN_140021220((longlong *)(lVar1 + 0x50));
  }
                    /* WARNING: Subroutine does not return */
  FUN_140020c70();
}


// Function: FUN_140021a30

void FUN_140021a30(longlong param_1,undefined8 param_2,undefined8 param_3)

{
  longlong lVar1;
  undefined4 *puVar2;
  
  lVar1 = FUN_140021510();
  *(int *)(lVar1 + 8) = *(int *)(lVar1 + 8) + 1;
  puVar2 = (undefined4 *)FUN_140021980(param_1,param_2,param_3);
  *puVar2 = 1;
  FUN_14000c8d0((ULONG_PTR)(puVar2 + 0x18));
  FUN_140021220((longlong *)(puVar2 + 0x18));
                    /* WARNING: Subroutine does not return */
  FUN_140020c70();
}


// Function: FUN_140021a80

void FUN_140021a80(PEXCEPTION_RECORD param_1,PVOID param_2,PCONTEXT param_3,ULONG_PTR *param_4)

{
  FUN_14000c6b0(param_1,param_2,param_3,param_4,FUN_140012b90);
  return;
}


// Function: FUN_140021ad0

void FUN_140021ad0(void)

{
  if (*(int *)PTR_DAT_140026b10 == 0) {
    return;
  }
  DeleteCriticalSection((LPCRITICAL_SECTION)&DAT_140023160);
  return;
}


// Function: FUN_140021b40

void FUN_140021b40(void)

{
  FUN_140001440((_onexit_t)&LAB_140021aa0);
  return;
}


// Function: FUN_140021b50

void FUN_140021b50(undefined8 param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(8,param_2);
  *puVar1 = (ulonglong)(PTR_DAT_140026bb0 + 0x10);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027180,FUN_14001c4f0);
}


// Function: FUN_140021b90

void FUN_140021b90(undefined8 param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(8,param_2);
  *puVar1 = (ulonglong)(PTR_DAT_140026c20 + 0x10);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027260,FUN_140020aa0);
}


// Function: FUN_140021bd0

void FUN_140021bd0(undefined8 param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(8,param_2);
  *puVar1 = (ulonglong)(PTR_DAT_140026c00 + 0x10);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027220,FUN_14001d070);
}


// Function: FUN_140021c10

void FUN_140021c10(undefined8 param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(8,param_2);
  *puVar1 = (ulonglong)(PTR_DAT_140026c10 + 0x10);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027240,FUN_140020a60);
}


// Function: FUN_140021c50

void FUN_140021c50(undefined8 param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(8,param_2);
  *puVar1 = (ulonglong)(PTR_DAT_140026b50 + 0x10);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_1400270c0,FUN_14001b410);
}


// Function: FUN_140021c90

void FUN_140021c90(char *param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(0x10,param_2);
  FUN_14001b490(puVar1,param_1);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_1400270e0,FUN_14001b610);
}


// Function: FUN_140021d80

void FUN_140021d80(char *param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(0x10,param_2);
  FUN_14001c1c0(puVar1,param_1);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_140027140,FUN_14001c2e0);
}


// Function: FUN_140021e20

void FUN_140021e20(char *param_1,byte param_2)

{
  ulonglong *puVar1;
  
  puVar1 = FUN_1400211b0(0x10,param_2);
  FUN_14001c960(puVar1,param_1);
                    /* WARNING: Subroutine does not return */
  FUN_140021a30((longlong)puVar1,&PTR_PTR_1400271a0,FUN_14001cae0);
}


// Function: FUN_140021f60

void FUN_140021f60(void)

{
  if (DAT_140023190 != (void *)0x0) {
    free(DAT_140023190);
    DAT_140023190 = (void *)0x0;
  }
  return;
}


// Function: FUN_140021f90

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_140021f90(void)

{
  size_t sVar1;
  int iVar2;
  int iVar3;
  ulong uVar4;
  char *pcVar5;
  size_t *psVar6;
  longlong *plVar7;
  longlong *plVar8;
  longlong *local_70;
  size_t local_68;
  char *local_60;
  int local_58;
  undefined8 local_50;
  char *local_48;
  int local_40;
  size_t local_38;
  
  if (*(int *)PTR_DAT_140026b10 != 0) {
    InitializeCriticalSection((LPCRITICAL_SECTION)&DAT_140023160);
  }
  DAT_140023198 = 0;
  _DAT_140023188 = (undefined1  [16])0x0;
  pcVar5 = getenv("GLIBCXX_TUNABLES");
  local_58 = 0;
  local_68 = 8;
  local_60 = "obj_size";
  local_50 = 9;
  local_48 = "obj_count";
  local_40 = 0x100;
  if (pcVar5 == (char *)0x0) {
    DAT_140023198 = 0x16000;
  }
  else {
    do {
      plVar8 = (longlong *)(pcVar5 + (*pcVar5 == ':'));
      plVar7 = plVar8;
      if (((*plVar8 == 0x2e78786362696c67) &&
          (*(longlong *)((longlong)plVar8 + 7) == 0x6c6f6f705f68652e)) &&
         (*(char *)((longlong)plVar8 + 0xf) == '.')) {
        plVar7 = plVar8 + 2;
        psVar6 = &local_68;
        do {
          sVar1 = *psVar6;
          if (((sVar1 == 0) || (iVar2 = memcmp((void *)psVar6[1],plVar7,sVar1), iVar2 == 0)) &&
             (*(char *)((longlong)plVar7 + sVar1) == '=')) {
            uVar4 = strtoul((char *)((longlong)plVar8 + sVar1 + 0x11),(char **)&local_70,0);
            plVar7 = local_70;
            if ((((char)*local_70 == ':') || ((char)*local_70 == '\0')) && (-1 < (int)uVar4)) {
              *(ulong *)(psVar6 + 2) = uVar4;
            }
            break;
          }
          psVar6 = psVar6 + 3;
        } while (psVar6 != &local_38);
      }
      pcVar5 = strchr((char *)plVar7,0x3a);
    } while (pcVar5 != (char *)0x0);
    iVar2 = 0x1000;
    if (local_40 < 0x1001) {
      iVar2 = local_40;
    }
    iVar3 = local_58;
    if (local_58 == 0) {
      iVar3 = 6;
    }
    DAT_140023198 = ((longlong)iVar3 + 0x26) * (longlong)iVar2 * 8;
    if (DAT_140023198 == 0) goto LAB_1400220d7;
  }
  sVar1 = DAT_140023198;
  psVar6 = malloc(DAT_140023198);
  DAT_140023190 = psVar6;
  if (psVar6 == (size_t *)0x0) {
    DAT_140023198 = 0;
  }
  else {
    DAT_140023188 = psVar6;
    *psVar6 = sVar1;
    psVar6[1] = 0;
  }
LAB_1400220d7:
  FUN_140001440(FUN_140021ad0);
  return;
}


// Function: FUN_140022180

void FUN_140022180(undefined8 param_1,undefined8 param_2,ulonglong param_3,undefined8 param_4)

{
  code *pcVar1;
  longlong unaff_RBX;
  
  *(undefined8 *)(unaff_RBX + 0x18) = param_2;
  FUN_140001aa0((FILE *)&stack0x00000034,&DAT_14002492c,param_3,param_4);
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}


// Function: FUN_1400221a0

void FUN_1400221a0(void)

{
  char *pcVar1;
  char cVar2;
  int iVar3;
  undefined8 *puVar4;
  longlong lVar5;
  char *pcVar6;
  bool bVar7;
  LPSTARTUPINFOA p_Var8;
  uint uVar9;
  _STARTUPINFOA local_98;
  
  bVar7 = false;
  FUN_14000b120();
  puVar4 = (undefined8 *)FUN_140011c60();
  pcVar6 = (char *)*puVar4;
  if (pcVar6 != (char *)0x0) {
    do {
      cVar2 = *pcVar6;
      if (cVar2 < '!') {
        if (cVar2 == '\0') goto LAB_140022220;
        if (!bVar7) goto LAB_140022208;
        bVar7 = true;
      }
      else if (cVar2 == '\"') {
        bVar7 = (bool)(bVar7 ^ 1);
      }
      iVar3 = _ismbblead((int)cVar2);
      if (iVar3 != 0) {
        pcVar6 = pcVar6 + (pcVar6[1] != '\0');
      }
      pcVar6 = pcVar6 + 1;
    } while( true );
  }
  pcVar6 = "";
  goto LAB_140022220;
LAB_140022208:
  if (cVar2 != '\0') {
    do {
      pcVar1 = pcVar6 + 1;
      pcVar6 = pcVar6 + 1;
      if (*pcVar1 == '\0') break;
    } while (*pcVar1 < '!');
  }
LAB_140022220:
  p_Var8 = &local_98;
  for (lVar5 = 0xd; lVar5 != 0; lVar5 = lVar5 + -1) {
    *(undefined8 *)p_Var8 = 0;
    p_Var8 = (LPSTARTUPINFOA)&p_Var8->lpReserved;
  }
  GetStartupInfoA(&local_98);
  uVar9 = 10;
  if (((byte)local_98.dwFlags & 1) != 0) {
    uVar9 = (uint)local_98.wShowWindow;
  }
  FUN_140012440((HINSTANCE)PTR_IMAGE_DOS_HEADER_140026c70,0,pcVar6,uVar9);
  return;
}

